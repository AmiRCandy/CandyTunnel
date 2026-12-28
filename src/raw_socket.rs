//! Raw-socket I/O layer.
//!
//! Provides two abstractions:
//!
//! - [`RawSender`] – builds and transmits spoofed IPv4/UDP, IPv4/ICMP, or
//!   IPv4/TCP packets
//!   via a `SOCK_RAW | IPPROTO_RAW` socket with `IP_HDRINCL`.
//! - [`RawReceiver`] – receives raw IP packets from a `SOCK_RAW | IPPROTO_UDP`,
//!   `SOCK_RAW | IPPROTO_ICMP`, or `SOCK_RAW | IPPROTO_TCP` socket and
//!   demultiplexes them into
//!   `CandyPacket`s.
//!
//! Both types are bridge objects between the blocking raw-socket world and the
//! async task graph.  Each spawns background `std::thread`s that communicate
//! through `async-channel` channels.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use pnet_packet::icmp::{
    echo_request::MutableEchoRequestPacket, IcmpCode, IcmpPacket, IcmpTypes,
};
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::MutableIpv4Packet;
use pnet_packet::tcp::MutableTcpPacket;
use pnet_packet::udp::MutableUdpPacket;
use pnet_packet::Packet;
use async_channel as mpsc;

use crate::bpf::{attach_filter, BpfSpec};
use crate::config::{DpiObfuscation, TunnelProtocol};
use crate::crypto::FrameCrypto;
use crate::packet::CandyPacket;
use crate::mux_fec::{decode_packets_from_frame, decode_payload, FecDecoder, MuxFecConfig};

// ── Constants ────────────────────────────────────────────────────────────────

const IP_HDR_LEN: usize = 20;
const UDP_HDR_LEN: usize = 8;
const TCP_HDR_LEN: usize = 20;
const ICMP_ECHO_HDR_LEN: usize = 8;
/// Minimal RFC 2784 GRE header: 2-byte flags/version (both zero) + 2-byte protocol type.
const GRE_HDR_LEN: usize = 4;
/// GRE protocol type – 0x0800 = IPv4 payload (used as a plausible inner type).
const GRE_PROTO_IPV4: u16 = 0x0800;

/// Default TTL when TTL jitter is disabled.
const SPOOF_TTL: u8 = 64;
/// Realistic OS TTL pool: Linux=64, Windows=128, Cisco/BSD=255.
const TTL_POOL: [u8; 3] = [64, 128, 255];
/// Fake TLS Application Data record header: type=0x17, version=TLS1.2, len follows.
const TLS_RECORD_TYPE: u8 = 0x17;
const TLS_VERSION: [u8; 2] = [0x03, 0x03];
/// DSCP value pool: 0=default, 0x28=AF11 (assured forwarding), 0x10=CS1.
const DSCP_POOL: [u8; 3] = [0x00, 0x28, 0x10];
/// Magic byte that marks a padding-suffixed frame on the wire.
/// The last byte of a padded payload is the pad length (1–255).
/// This is stripped by the receiver before decoding.
const PAD_MARKER_SHIFT: u8 = 0; // pad_len stored as the last byte

/// Fast wrapping counter for IPv4 identification field.
/// Avoids calling `rand::random()` on every outgoing packet.
static IP_ID_COUNTER: AtomicU16 = AtomicU16::new(1);

/// Socket / send-path knobs that used to be hard-coded.
#[derive(Clone)]
pub struct IoTune {
    pub sock_buf_bytes: usize,
    pub force_sock_buf: bool,
    pub enable_bpf: bool,
    pub set_df: bool,
    pub io_workers: usize,
    pub fast_path: bool,
    pub drop_oldest: bool,
    pub bpf: Option<BpfSpec>,
    pub arq: Option<std::sync::Arc<crate::arq::ArqRuntime>>,
}

impl Default for IoTune {
    fn default() -> Self {
        Self {
            sock_buf_bytes: 4 * 1024 * 1024,
            force_sock_buf: true,
            enable_bpf: true,
            set_df: false,
            io_workers: 1,
            fast_path: false,
            drop_oldest: false,
            bpf: None,
            arq: None,
        }
    }
}

thread_local! {
    static SEND_BUF: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(Vec::with_capacity(2048));
}

// ── Outgoing packet descriptor ────────────────────────────────────────────────

/// A request to transmit a single spoofed packet.
#[derive(Debug)]
pub enum OutPacket {
    /// Send a UDP packet carrying `payload` on the data channel.
    Udp {
        src_ip:   Ipv4Addr,
        dst_ip:   Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload:  Bytes,
    },
    /// Send an ICMP Echo Request carrying `payload` on the control channel.
    Icmp {
        src_ip:  Ipv4Addr,
        dst_ip:  Ipv4Addr,
        id:      u16,
        seq:     u16,
        payload: Bytes,
    },
    /// Send an ICMP Echo Reply (server → client) on the control channel.
    IcmpReply {
        src_ip:  Ipv4Addr,
        dst_ip:  Ipv4Addr,
        id:      u16,
        seq:     u16,
        payload: Bytes,
    },
    /// Send a raw IPv4 packet with protocol number 58 and no L4 header.
    Proto58 {
        src_ip:  Ipv4Addr,
        dst_ip:  Ipv4Addr,
        payload: Bytes,
    },
    /// Send an IP-in-IP (protocol 4) packet.  The `payload` is placed
    /// directly after the outer IPv4 header with no additional L4 header.
    Ipip {
        src_ip:  Ipv4Addr,
        dst_ip:  Ipv4Addr,
        payload: Bytes,
    },
    /// Send a GRE (protocol 47, RFC 2784) packet.
    /// A minimal 4-byte GRE header (flags=0, proto=0x0800 IPv4) is inserted
    /// between the outer IPv4 header and the CandyTunnel payload.
    Gre {
        src_ip:  Ipv4Addr,
        dst_ip:  Ipv4Addr,
        payload: Bytes,
    },
    /// Send a TCP packet carrying `payload` on the data channel.
    Tcp {
        src_ip:   Ipv4Addr,
        dst_ip:   Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq:      u32,
        ack:      u32,
        flags:    u8,
        payload:  Bytes,
    },
}

/// A received packet that has been validated and parsed.
#[derive(Debug)]
pub struct InPacket {
    /// True source IP (from the IP header).
    pub src_ip: Ipv4Addr,
    /// Parsed CandyTunnel application packet.
    pub pkt:    CandyPacket,
}

/// A raw UDP datagram (payload only) received from a spoofed packet.
#[derive(Debug)]
pub struct UdpDatagram {
    pub src_ip:   Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload:  Bytes,
}

// ── Port filtering ───────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct PortFilter {
    pub(crate) single: u16,
    set: Option<Arc<HashSet<u16>>>,
    pub(crate) range: Option<(u16, u16)>,
}

impl PortFilter {
    pub fn new(single: u16, pool: Option<Arc<Vec<u16>>>, range: Option<(u16, u16)>) -> Self {
        let set = pool.and_then(|ports| {
            if ports.is_empty() {
                None
            } else {
                Some(Arc::new(ports.iter().copied().collect()))
            }
        });
        Self { single, set, range }
    }

    pub fn matches(&self, port: u16) -> bool {
        if let Some((min_port, max_port)) = self.range {
            if port >= min_port && port <= max_port {
                return true;
            }
        }
        if let Some(set) = &self.set {
            set.contains(&port)
        } else {
            port == self.single
        }
    }
}

// ── RawSender ────────────────────────────────────────────────────────────────

/// Sends spoofed IPv4 packets using a background thread.
///
/// Clone the inner `mpsc::Sender` to send packets from multiple tasks.
#[derive(Clone)]
pub struct RawSender {
    tx: mpsc::Sender<OutPacket>,
    rx: mpsc::Receiver<OutPacket>,
    drop_oldest: bool,
    fast: Option<Arc<FastSend>>,
}

struct FastSend {
    fd: RawFd,
    crypto: FrameCrypto,
    dpi: DpiObfuscation,
    set_df: bool,
    arq: Option<std::sync::Arc<crate::arq::ArqRuntime>>,
}

impl Drop for FastSend {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl RawSender {
    /// Spawn the background sender thread and return a `RawSender` handle.
    pub fn spawn(capacity: usize, crypto: FrameCrypto, dpi: DpiObfuscation) -> Result<Self> {
        Self::spawn_tuned(capacity, crypto, dpi, IoTune::default())
    }

    pub fn spawn_tuned(
        capacity: usize,
        crypto: FrameCrypto,
        dpi: DpiObfuscation,
        tune: IoTune,
    ) -> Result<Self> {
        log::debug!(
            "raw sender spawn capacity={} crypto={:?} padding={} ttl_jitter={} fake_tls={} dscp={} workers={} fast={}",
            capacity.max(1), crypto.mode(),
            dpi.packet_padding, dpi.ttl_jitter, dpi.fake_tls_header, dpi.random_dscp,
            tune.io_workers, tune.fast_path,
        );
        let cap = capacity.max(1);
        let (tx, rx): (mpsc::Sender<OutPacket>, mpsc::Receiver<OutPacket>) = mpsc::bounded(cap);

        if tune.fast_path {
            let fd = create_raw_send_socket_tuned(&tune)?;
            return Ok(Self {
                tx,
                rx,
                drop_oldest: tune.drop_oldest,
                fast: Some(Arc::new(FastSend { fd, crypto, dpi, set_df: tune.set_df, arq: tune.arq.clone() })),
            });
        }

        let workers = tune.io_workers.max(1);
        let mut fds = Vec::with_capacity(workers);
        for _ in 0..workers {
            fds.push(create_raw_send_socket_tuned(&tune)?);
        }
        for (i, fd) in fds.into_iter().enumerate() {
            let rx_w = rx.clone();
            let crypto_w = crypto.clone();
            let dpi_w = dpi.clone();
            let tune_w = tune.clone();
            std::thread::Builder::new()
                .name(format!("raw-send-{i}"))
                .spawn(move || {
                    send_worker_loop(fd, rx_w, crypto_w, dpi_w, tune_w);
                })
                .context("spawn raw send thread")?;
        }

        Ok(Self { tx, rx, drop_oldest: tune.drop_oldest, fast: None })
    }

    /// Blocking send used by the ARQ ACK path on receive threads.
    pub fn send_blocking(&self, pkt: OutPacket) -> Result<()> {
        if let Some(fast) = &self.fast {
            let out = prepare_out_packet(pkt, &fast.crypto, &fast.dpi, fast.arq.as_deref());
            return send_out_packet_df(fast.fd, out, &fast.dpi, fast.set_df);
        }
        self.tx.send_blocking(pkt).context("raw sender closed")
    }

    /// Enqueue an [`OutPacket`] for transmission.
    pub async fn send(&self, pkt: OutPacket) -> Result<()> {
        if let Some(fast) = &self.fast {
            let mut batch = vec![pkt];
            while let Ok(more) = self.rx.try_recv() {
                batch.push(more);
                if batch.len() >= 32 { break; }
            }
            // Fast path still encrypts/pads on the caller, then sendmmsg.
            let fd = fast.fd;
            let crypto = fast.crypto.clone();
            let dpi = fast.dpi.clone();
            let set_df = fast.set_df;
            for out in batch {
                let out = prepare_out_packet(out, &crypto, &dpi, fast.arq.as_deref());
                if let Err(e) = send_out_packet_df(fd, out, &dpi, set_df) {
                    log::warn!("raw-send error: {}", e);
                }
            }
            return Ok(());
        }
        if self.drop_oldest {
            crate::queue::send_drop_oldest(&self.tx, &self.rx, pkt)
                .map_err(|_| anyhow::anyhow!("raw sender closed"))?;
            return Ok(());
        }
        self.tx.send(pkt).await.context("raw sender closed")
    }
}

fn map_payload(pkt: OutPacket, f: impl Fn(Bytes) -> Bytes) -> OutPacket {
    match pkt {
        OutPacket::Udp { src_ip, dst_ip, src_port, dst_port, payload } =>
            OutPacket::Udp { src_ip, dst_ip, src_port, dst_port, payload: f(payload) },
        OutPacket::Icmp { src_ip, dst_ip, id, seq, payload } =>
            OutPacket::Icmp { src_ip, dst_ip, id, seq, payload: f(payload) },
        OutPacket::IcmpReply { src_ip, dst_ip, id, seq, payload } =>
            OutPacket::IcmpReply { src_ip, dst_ip, id, seq, payload: f(payload) },
        OutPacket::Proto58 { src_ip, dst_ip, payload } =>
            OutPacket::Proto58 { src_ip, dst_ip, payload: f(payload) },
        OutPacket::Tcp { src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload } =>
            OutPacket::Tcp { src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload: f(payload) },
        OutPacket::Ipip { src_ip, dst_ip, payload } =>
            OutPacket::Ipip { src_ip, dst_ip, payload: f(payload) },
        OutPacket::Gre { src_ip, dst_ip, payload } =>
            OutPacket::Gre { src_ip, dst_ip, payload: f(payload) },
    }
}

fn prepare_out_packet(
    out: OutPacket,
    crypto: &FrameCrypto,
    dpi: &DpiObfuscation,
    arq: Option<&crate::arq::ArqRuntime>,
) -> OutPacket {
    let out = if dpi.fake_tls_header { apply_fake_tls(out) } else { out };
    let out = if let Some(arq) = arq {
        // Do not wrap pure ARQ ACK frames a second time.
        map_payload(out, |p| {
            if crate::arq::is_arq_frame(&p) { p } else { arq.wrap_outgoing(p) }
        })
    } else {
        out
    };
    let out = if dpi.packet_padding {
        apply_padding(out, dpi.packet_padding_max)
    } else { out };
    if crypto.is_enabled() {
        encrypt_out_packet(out, crypto)
    } else {
        out
    }
}

fn send_worker_loop(
    fd: RawFd,
    rx: mpsc::Receiver<OutPacket>,
    crypto: FrameCrypto,
    dpi: DpiObfuscation,
    tune: IoTune,
) {
    let mut pending: Vec<OutPacket> = Vec::with_capacity(32);
    while let Ok(first) = rx.recv_blocking() {
        pending.clear();
        pending.push(first);
        while pending.len() < 32 {
            match rx.try_recv() {
                Ok(p) => pending.push(p),
                Err(_) => break,
            }
        }
        let mut wires: Vec<(Vec<u8>, Ipv4Addr)> = Vec::with_capacity(pending.len());
        for out in pending.drain(..) {
            let out = prepare_out_packet(out, &crypto, &dpi, tune.arq.as_deref());
            match build_wire_packet(out, &dpi, tune.set_df) {
                Ok(pair) => wires.push(pair),
                Err(e) => log::warn!("raw-send build: {e}"),
            }
        }
        if let Err(e) = raw_sendmmsg(fd, &wires) {
            log::warn!("raw-send error: {}", e);
        }
    }
    unsafe { libc::close(fd) };
}

// ── RawReceiver ───────────────────────────────────────────────────────────────

/// Receives and parses incoming raw IP packets in a background thread.
pub struct RawReceiver {
    rx: mpsc::Receiver<InPacket>,
}

/// Receives raw UDP payloads without CandyPacket decoding.
pub struct RawUdpReceiver {
    rx: mpsc::Receiver<UdpDatagram>,
}

impl RawReceiver {
    /// Spawn background threads for reception and return a `RawReceiver`.
    ///
    /// `icmp_id` – the ICMP identifier to match (filters out foreign pings).
    /// `allow_any_icmp_id` – accept any ICMP identifier.
    /// `allowed` – set of peer IPs whose packets are trusted.
    pub fn spawn(
        protocol:    TunnelProtocol,
        port_filter: PortFilter,
        icmp_id:     u16,
        allow_any_icmp_id: bool,
        allowed:     Vec<Ipv4Addr>,
        mux_fec:     MuxFecConfig,
        capacity:    usize,
        crypto:      FrameCrypto,
        dpi:         DpiObfuscation,
    ) -> Result<Self> {
        Self::spawn_tuned(
            protocol, port_filter, icmp_id, allow_any_icmp_id, allowed,
            mux_fec, capacity, crypto, dpi, IoTune::default(),
        )
    }

    pub fn spawn_tuned(
        protocol:    TunnelProtocol,
        port_filter: PortFilter,
        icmp_id:     u16,
        allow_any_icmp_id: bool,
        allowed:     Vec<Ipv4Addr>,
        mux_fec:     MuxFecConfig,
        capacity:    usize,
        crypto:      FrameCrypto,
        dpi:         DpiObfuscation,
        tune:        IoTune,
    ) -> Result<Self> {
        log::debug!(
            "raw receiver spawn proto={:?} allow_any_icmp_id={} allowed_peers={} mux_fec={} crypto={:?} padding={}",
            protocol,
            allow_any_icmp_id,
            allowed.len(),
            mux_fec.is_enabled(),
            crypto.mode(),
            dpi.packet_padding,
        );
        let cap = capacity.max(1);
        let (tx, rx): (mpsc::Sender<InPacket>, mpsc::Receiver<InPacket>) = mpsc::bounded(cap);

        let padding = dpi.packet_padding;
        let fake_tls = dpi.fake_tls_header;
        let proto_num = protocol_number(protocol)?;
        let recv_fd = create_raw_recv_socket_tuned(proto_num, &tune)?;
        maybe_attach_bpf(recv_fd, protocol, &port_filter, icmp_id, allow_any_icmp_id, &allowed, &tune);
        let arq = tune.arq.clone();

        match protocol {
            TunnelProtocol::Udp => {
                std::thread::Builder::new()
                    .name("raw-recv-udp".into())
                    .spawn(move || {
                        udp_recv_loop(recv_fd, port_filter, &allowed, tx, mux_fec, crypto, padding, arq);
                    })
                    .context("spawn udp recv thread")?;
            }
            TunnelProtocol::Icmp => {
                std::thread::Builder::new()
                    .name("raw-recv-icmp".into())
                    .spawn(move || {
                        icmp_recv_loop(
                            recv_fd, icmp_id, allow_any_icmp_id,
                            &allowed, tx, mux_fec, crypto, padding, arq,
                        );
                    })
                    .context("spawn icmp recv thread")?;
            }
            TunnelProtocol::Proto58 => {
                std::thread::Builder::new()
                    .name("raw-recv-proto58".into())
                    .spawn(move || {
                        proto58_recv_loop(recv_fd, &allowed, tx, mux_fec, crypto, padding, arq);
                    })
                    .context("spawn proto58 recv thread")?;
            }
            TunnelProtocol::Tcp => {
                std::thread::Builder::new()
                    .name("raw-recv-tcp".into())
                    .spawn(move || {
                        tcp_recv_loop(recv_fd, port_filter, &allowed, tx, crypto, padding, fake_tls, arq);
                    })
                    .context("spawn tcp recv thread")?;
            }
            TunnelProtocol::Ipip => {
                std::thread::Builder::new()
                    .name("raw-recv-ipip".into())
                    .spawn(move || {
                        ipip_recv_loop(recv_fd, &allowed, tx, mux_fec, crypto, padding, arq);
                    })
                    .context("spawn ipip recv thread")?;
            }
            TunnelProtocol::Gre => {
                std::thread::Builder::new()
                    .name("raw-recv-gre".into())
                    .spawn(move || {
                        gre_recv_loop(recv_fd, &allowed, tx, mux_fec, crypto, padding, arq);
                    })
                    .context("spawn gre recv thread")?;
            }
            TunnelProtocol::Quic => {
                bail!("raw receiver does not support quic");
            }
        }

        Ok(Self { rx })
    }

    /// Await the next validated incoming packet.
    pub async fn recv(&mut self) -> Option<InPacket> {
        self.rx.recv().await.ok()
    }
}

impl RawUdpReceiver {
    /// Spawn background thread for UDP payload reception.
    pub fn spawn(port_filter: PortFilter, allowed: Vec<Ipv4Addr>, capacity: usize) -> Result<Self> {
        Self::spawn_crypto(port_filter, allowed, capacity, FrameCrypto::none(), false, IoTune::default())
    }

    pub fn spawn_crypto(
        port_filter: PortFilter,
        allowed: Vec<Ipv4Addr>,
        capacity: usize,
        crypto: FrameCrypto,
        padding: bool,
        tune: IoTune,
    ) -> Result<Self> {
        let cap = capacity.max(1);
        let (tx, rx): (mpsc::Sender<UdpDatagram>, mpsc::Receiver<UdpDatagram>) = mpsc::bounded(cap);
        let udp_fd = create_raw_recv_socket_tuned(libc::IPPROTO_UDP as libc::c_int, &tune)?;
        maybe_attach_bpf(
            udp_fd,
            TunnelProtocol::Udp,
            &port_filter,
            0,
            true,
            &allowed,
            &tune,
        );
        std::thread::Builder::new()
            .name("raw-recv-udp-raw".into())
            .spawn(move || {
                udp_payload_loop(udp_fd, port_filter, &allowed, tx, crypto, padding);
            })
            .context("spawn udp raw recv thread")?;

        Ok(Self { rx })
    }

    pub async fn recv(&mut self) -> Option<UdpDatagram> {
        self.rx.recv().await.ok()
    }
}

// ── Socket creation helpers ───────────────────────────────────────────────────

/// 4 MiB kernel socket send/receive buffer – large enough to absorb 1 Gbps+ bursts.
const SOCK_BUF_SIZE: libc::c_int = 4 * 1024 * 1024;
const SO_RCVBUFFORCE: libc::c_int = 33;
const SO_SNDBUFFORCE: libc::c_int = 32;

fn getsock_buf(fd: RawFd, opt: libc::c_int) -> libc::c_int {
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&val) as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &mut val as *mut _ as *mut libc::c_void,
            &mut len,
        );
    }
    val
}

fn set_sock_buf_tuned(fd: RawFd, tune: &IoTune) {
    let size = tune.sock_buf_bytes.min(i32::MAX as usize) as libc::c_int;
    unsafe {
        let mut snd_forced = false;
        let mut rcv_forced = false;
        if tune.force_sock_buf {
            snd_forced = libc::setsockopt(
                fd, libc::SOL_SOCKET, SO_SNDBUFFORCE,
                &size as *const _ as *const libc::c_void,
                std::mem::size_of_val(&size) as libc::socklen_t,
            ) == 0;
            rcv_forced = libc::setsockopt(
                fd, libc::SOL_SOCKET, SO_RCVBUFFORCE,
                &size as *const _ as *const libc::c_void,
                std::mem::size_of_val(&size) as libc::socklen_t,
            ) == 0;
            if !snd_forced || !rcv_forced {
                log::debug!("SO_*BUFFORCE failed, falling back to SO_*BUF");
            }
        }
        // A later SO_SNDBUF/SO_RCVBUF is clamped to rmem_max/wmem_max and would
        // undo a successful FORCE. Only fall back for the direction that failed.
        if !snd_forced {
            libc::setsockopt(
                fd, libc::SOL_SOCKET, libc::SO_SNDBUF,
                &size as *const _ as *const libc::c_void,
                std::mem::size_of_val(&size) as libc::socklen_t,
            );
        }
        if !rcv_forced {
            libc::setsockopt(
                fd, libc::SOL_SOCKET, libc::SO_RCVBUF,
                &size as *const _ as *const libc::c_void,
                std::mem::size_of_val(&size) as libc::socklen_t,
            );
        }
    }
    // Linux doubles the requested value; log what the kernel actually applied.
    let eff_snd = getsock_buf(fd, libc::SO_SNDBUF);
    let eff_rcv = getsock_buf(fd, libc::SO_RCVBUF);
    log::info!("socket buffers fd={fd} snd={eff_snd} rcv={eff_rcv} requested={size}");
}

fn set_sock_buf(fd: RawFd) {
    set_sock_buf_tuned(fd, &IoTune { sock_buf_bytes: SOCK_BUF_SIZE as usize, ..IoTune::default() });
}

fn create_raw_send_socket() -> Result<RawFd> {
    create_raw_send_socket_tuned(&IoTune::default())
}

fn create_raw_send_socket_tuned(tune: &IoTune) -> Result<RawFd> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("socket(AF_INET, SOCK_RAW, IPPROTO_RAW) failed – CAP_NET_RAW required");
    }
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of_val(&one) as libc::socklen_t,
        );
    }
    set_sock_buf_tuned(fd, tune);
    Ok(fd)
}

fn create_raw_recv_socket(proto: libc::c_int) -> Result<RawFd> {
    create_raw_recv_socket_tuned(proto, &IoTune::default())
}

fn create_raw_recv_socket_tuned(proto: libc::c_int, tune: &IoTune) -> Result<RawFd> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, proto) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("socket(AF_INET, SOCK_RAW, …) failed – CAP_NET_RAW required");
    }
    set_sock_buf_tuned(fd, tune);
    Ok(fd)
}

fn protocol_number(protocol: TunnelProtocol) -> Result<libc::c_int> {
    Ok(match protocol {
        TunnelProtocol::Udp | TunnelProtocol::Quic => libc::IPPROTO_UDP as libc::c_int,
        TunnelProtocol::Icmp => libc::IPPROTO_ICMP as libc::c_int,
        TunnelProtocol::Proto58 => libc::IPPROTO_ICMPV6 as libc::c_int,
        TunnelProtocol::Tcp => libc::IPPROTO_TCP as libc::c_int,
        TunnelProtocol::Ipip => libc::IPPROTO_IPIP as libc::c_int,
        TunnelProtocol::Gre => 47,
    })
}

fn maybe_attach_bpf(
    fd: RawFd,
    protocol: TunnelProtocol,
    port_filter: &PortFilter,
    icmp_id: u16,
    allow_any_icmp_id: bool,
    allowed: &[Ipv4Addr],
    tune: &IoTune,
) {
    if !tune.enable_bpf {
        return;
    }
    let spec = tune.bpf.clone().unwrap_or_else(|| BpfSpec {
        protocol,
        data_port: port_filter.single,
        port_range: port_filter.range,
        icmp_id: if allow_any_icmp_id { None } else { Some(icmp_id) },
        peer_ips: allowed.iter().map(|ip| u32::from_be_bytes(ip.octets())).collect(),
    });
    match attach_filter(fd, &spec) {
        Ok(n) => log::info!("BPF filter attached proto={protocol:?} insns={n}"),
        Err(e) => log::warn!("BPF attach failed (continuing with userspace filter): {e}"),
    }
}

// ── Packet transmission ───────────────────────────────────────────────────────

fn send_out_packet(fd: RawFd, out: OutPacket, dpi: &DpiObfuscation) -> Result<()> {
    send_out_packet_df(fd, out, dpi, false)
}

fn send_out_packet_df(fd: RawFd, out: OutPacket, dpi: &DpiObfuscation, set_df: bool) -> Result<()> {
    let (raw, dst) = build_wire_packet(out, dpi, set_df)?;
    raw_sendto(fd, &raw, dst)
}

fn build_wire_packet(out: OutPacket, dpi: &DpiObfuscation, set_df: bool) -> Result<(Vec<u8>, Ipv4Addr)> {
    let (mut raw, dst) = match out {
        OutPacket::Udp { src_ip, dst_ip, src_port, dst_port, payload } => {
            (build_udp_packet(src_ip, dst_ip, src_port, dst_port, &payload), dst_ip)
        }
        OutPacket::Icmp { src_ip, dst_ip, id, seq, payload } => {
            (build_icmp_echo(src_ip, dst_ip, id, seq, &payload, false), dst_ip)
        }
        OutPacket::IcmpReply { src_ip, dst_ip, id, seq, payload } => {
            (build_icmp_echo(src_ip, dst_ip, id, seq, &payload, true), dst_ip)
        }
        OutPacket::Proto58 { src_ip, dst_ip, payload } => {
            (build_proto58_packet(src_ip, dst_ip, &payload), dst_ip)
        }
        OutPacket::Tcp { src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload } => {
            (build_tcp_packet(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, &payload), dst_ip)
        }
        OutPacket::Ipip { src_ip, dst_ip, payload } => {
            (build_ipip_packet(src_ip, dst_ip, &payload), dst_ip)
        }
        OutPacket::Gre { src_ip, dst_ip, payload } => {
            (build_gre_packet(src_ip, dst_ip, &payload), dst_ip)
        }
    };
    if set_df && raw.len() >= 8 {
        raw[6] |= 0x40; // DF bit
        raw[10] = 0;
        raw[11] = 0;
        let cksum = ipv4_checksum_raw(&raw[..IP_HDR_LEN.min(raw.len())]);
        raw[10] = (cksum >> 8) as u8;
        raw[11] = (cksum & 0xff) as u8;
    }
    patch_ip_header(&mut raw, dpi);
    Ok((raw, dst))
}

// ── DPI obfuscation helpers ──────────────────────────────────────────────────────

/// Patch TTL and DSCP in an already-built wire packet (bytes 8 and 1).
/// Also recomputes the IPv4 checksum.
fn patch_ip_header(raw: &mut [u8], dpi: &DpiObfuscation) {
    if raw.len() < IP_HDR_LEN { return; }

    if dpi.ttl_jitter {
        // Pick a random TTL from the realistic OS pool.
        let idx = (rand::random::<u8>() as usize) % TTL_POOL.len();
        raw[8] = TTL_POOL[idx];
    }
    if dpi.random_dscp {
        // Byte 1 of IPv4 header = DSCP(6 bits) | ECN(2 bits).
        // Preserve ECN (lower 2 bits), replace DSCP.
        let ecn = raw[1] & 0x03;
        let idx = (rand::random::<u8>() as usize) % DSCP_POOL.len();
        raw[1] = (DSCP_POOL[idx] & 0xfc) | ecn;
    }
    // Recompute checksum if any field changed.
    if dpi.ttl_jitter || dpi.random_dscp {
        // Zero checksum field then recompute.
        raw[10] = 0;
        raw[11] = 0;
        let cksum = ipv4_checksum_raw(&raw[..IP_HDR_LEN]);
        raw[10] = (cksum >> 8) as u8;
        raw[11] = (cksum & 0xff) as u8;
    }
}

/// Pure-Rust IPv4 header checksum (RFC 1071) – avoids re-parsing with pnet.
fn ipv4_checksum_raw(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    if i < hdr.len() { sum += (hdr[i] as u32) << 8; }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

/// Append `1..=max_pad` random bytes and store the count in the final byte.
/// Format: `[ original payload ][ random_bytes... ][ pad_len : 1 byte ]`
/// The receiver reads the last byte as `pad_len` and strips `pad_len + 1` bytes.
fn apply_padding(pkt: OutPacket, max_pad: u8) -> OutPacket {
    let max = max_pad.max(1);
    let pad_len = 1u8.max(rand::random::<u8>() % max + 1);
    let add_pad = |payload: Bytes| -> Bytes {
        let mut buf = bytes::BytesMut::with_capacity(payload.len() + pad_len as usize + 1);
        buf.extend_from_slice(&payload);
        let start = buf.len();
        buf.resize(start + pad_len as usize, 0);
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf[start..]);
        buf.extend_from_slice(&[pad_len]); // length marker
        buf.freeze()
    };
    match pkt {
        OutPacket::Udp   { src_ip, dst_ip, src_port, dst_port, payload } =>
            OutPacket::Udp { src_ip, dst_ip, src_port, dst_port, payload: add_pad(payload) },
        OutPacket::Icmp  { src_ip, dst_ip, id, seq, payload } =>
            OutPacket::Icmp { src_ip, dst_ip, id, seq, payload: add_pad(payload) },
        OutPacket::IcmpReply { src_ip, dst_ip, id, seq, payload } =>
            OutPacket::IcmpReply { src_ip, dst_ip, id, seq, payload: add_pad(payload) },
        OutPacket::Proto58 { src_ip, dst_ip, payload } =>
            OutPacket::Proto58 { src_ip, dst_ip, payload: add_pad(payload) },
        OutPacket::Tcp   { src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload } =>
            OutPacket::Tcp { src_ip, dst_ip, src_port, dst_port, seq, ack, flags,
                             payload: add_pad(payload) },
        OutPacket::Ipip  { src_ip, dst_ip, payload } =>
            OutPacket::Ipip { src_ip, dst_ip, payload: add_pad(payload) },
        OutPacket::Gre   { src_ip, dst_ip, payload } =>
            OutPacket::Gre { src_ip, dst_ip, payload: add_pad(payload) },
    }
}

/// Strip padding added by [`apply_padding`] from a received payload.
/// Returns `None` if the payload is too short to contain a valid pad marker.
pub fn strip_padding(mut payload: Bytes) -> Option<Bytes> {
    if payload.is_empty() { return Some(payload); }
    let pad_len = *payload.last()? as usize;
    let total_strip = pad_len + 1; // random bytes + length marker
    if payload.len() <= total_strip { return None; }
    let new_len = payload.len() - total_strip;
    payload.truncate(new_len);
    Some(payload)
}

/// Prepend a fake TLS Application Data record header to TCP payloads.
/// DPI that only checks the first 5 bytes of TCP data sees a valid TLS record.
/// Only applied to TCP; other protocols are returned unchanged.
fn apply_fake_tls(pkt: OutPacket) -> OutPacket {
    let wrap = |payload: Bytes| -> Bytes {
        // TLS record: type(1) + version(2) + length(2) + data
        let inner_len = payload.len() as u16;
        let mut buf = bytes::BytesMut::with_capacity(5 + payload.len());
        buf.extend_from_slice(&[TLS_RECORD_TYPE]);
        buf.extend_from_slice(&TLS_VERSION);
        buf.extend_from_slice(&inner_len.to_be_bytes());
        buf.extend_from_slice(&payload);
        buf.freeze()
    };
    match pkt {
        OutPacket::Tcp { src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload } =>
            OutPacket::Tcp { src_ip, dst_ip, src_port, dst_port, seq, ack, flags,
                             payload: wrap(payload) },
        other => other, // only TCP gets the fake TLS header
    }
}

/// Encrypt the payload bytes of an [`OutPacket`] using the supplied cipher.
fn encrypt_out_packet(pkt: OutPacket, cipher: &FrameCrypto) -> OutPacket {
    match pkt {
        OutPacket::Udp { src_ip, dst_ip, src_port, dst_port, payload } =>
            OutPacket::Udp { src_ip, dst_ip, src_port, dst_port,
                payload: cipher.encrypt(&payload) },
        OutPacket::Icmp { src_ip, dst_ip, id, seq, payload } =>
            OutPacket::Icmp { src_ip, dst_ip, id, seq,
                payload: cipher.encrypt(&payload) },
        OutPacket::IcmpReply { src_ip, dst_ip, id, seq, payload } =>
            OutPacket::IcmpReply { src_ip, dst_ip, id, seq,
                payload: cipher.encrypt(&payload) },
        OutPacket::Proto58 { src_ip, dst_ip, payload } =>
            OutPacket::Proto58 { src_ip, dst_ip,
                payload: cipher.encrypt(&payload) },
        OutPacket::Tcp { src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload } =>
            OutPacket::Tcp { src_ip, dst_ip, src_port, dst_port, seq, ack, flags,
                payload: cipher.encrypt(&payload) },
        OutPacket::Ipip { src_ip, dst_ip, payload } =>
            OutPacket::Ipip { src_ip, dst_ip,
                payload: cipher.encrypt(&payload) },
        OutPacket::Gre { src_ip, dst_ip, payload } =>
            OutPacket::Gre { src_ip, dst_ip,
                payload: cipher.encrypt(&payload) },
    }
}

fn raw_sendmmsg(fd: RawFd, packets: &[(Vec<u8>, Ipv4Addr)]) -> Result<()> {
    if packets.is_empty() {
        return Ok(());
    }
    if packets.len() == 1 {
        return raw_sendto(fd, &packets[0].0, packets[0].1);
    }
    let mut addrs: Vec<libc::sockaddr_in> = Vec::with_capacity(packets.len());
    let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(packets.len());
    for (data, dst) in packets {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = 0;
        addr.sin_addr = libc::in_addr { s_addr: u32::from(*dst).to_be() };
        addrs.push(addr);
        iovecs.push(libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        });
    }
    let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(packets.len());
    for i in 0..packets.len() {
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_name = &mut addrs[i] as *mut _ as *mut libc::c_void;
        hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        hdr.msg_iov = &mut iovecs[i];
        hdr.msg_iovlen = 1;
        msgs.push(libc::mmsghdr { msg_hdr: hdr, msg_len: 0 });
    }
    let n = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), msgs.len() as u32, 0) };
    if n < 0 {
        // Fallback to per-packet sendto if sendmmsg is unavailable.
        for (data, dst) in packets {
            raw_sendto(fd, data, *dst)?;
        }
        return Ok(());
    }
    if (n as usize) < packets.len() {
        for (data, dst) in packets.iter().skip(n as usize) {
            raw_sendto(fd, data, *dst)?;
        }
    }
    Ok(())
}

fn raw_sendto(fd: RawFd, data: &[u8], dst: Ipv4Addr) -> Result<()> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port   = 0;
    addr.sin_addr   = libc::in_addr { s_addr: u32::from(dst).to_be() };

    let n = unsafe {
        libc::sendto(
            fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            0,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error()).context("sendto failed");
    }
    Ok(())
}

// ── Packet reception loops ────────────────────────────────────────────────────

fn udp_recv_loop(
    fd:        RawFd,
    port_filter: PortFilter,
    allowed:   &[Ipv4Addr],
    tx:        mpsc::Sender<InPacket>,
    mux_fec:   MuxFecConfig,
    crypto:    FrameCrypto,
    padding:   bool,
    arq:       Option<std::sync::Arc<crate::arq::ArqRuntime>>,
) {
    let mut buf = vec![0u8; RECV_BATCH * RECV_SLOT];
    let mut fec_state = if mux_fec.enable_fec { Some(FecDecoder::new()) } else { None };
    loop {
        let batch = match raw_recvmmsg(fd, &mut buf) {
            Ok(v) if !v.is_empty() => v,
            Ok(_) => continue,
            Err(e) => { log::warn!("udp recvmmsg: {}", e); continue; }
        };
        for (n, src_ip, start) in batch {
        let data = &buf[start..start + n];

        // Validate source IP against whitelist
        if !is_allowed(src_ip, allowed) {
            log::trace!("udp drop src_not_allowed={}", src_ip);
            continue;
        }

        // Parse IP header (variable-length)
        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if data.len() < ihl + UDP_HDR_LEN {
            continue;
        }
        let udp_data = &data[ihl..];

        // Check destination port
        let dst_port = u16::from_be_bytes([udp_data[2], udp_data[3]]);
        if !port_filter.matches(dst_port) {
            log::trace!("udp drop dst_port={}", dst_port);
            continue;
        }

        // UDP payload starts at offset 8
        if udp_data.len() < UDP_HDR_LEN {
            continue;
        }
        let raw_payload = bytes::Bytes::copy_from_slice(&udp_data[UDP_HDR_LEN..]);
        let payload = match crypto.decrypt(raw_payload) {
            Some(p) => p,
            None => { log::trace!("udp decrypt failed"); continue; }
        };
        let payload = if padding {
            match strip_padding(payload) { Some(p) => p, None => { log::trace!("udp pad strip failed"); continue; } }
        } else { payload };
        let inners = unwrap_arq_payloads(payload, arq.as_deref());
        for payload in inners {
        if mux_fec.is_enabled() {
            match decode_payload(payload) {
                Ok(frame) => match decode_packets_from_frame(frame, fec_state.as_mut()) {
                    Ok(pkts) => {
                        for pkt in pkts {
                            let _ = tx.send_blocking(InPacket { src_ip, pkt });
                        }
                    }
                    Err(e) => log::trace!("udp mux decode: {}", e),
                },
                Err(e) => log::trace!("udp mux frame: {}", e),
            }
        } else {
            match CandyPacket::decode(payload) {
                Ok(pkt) => { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
                Err(e) => log::trace!("udp decode: {}", e),
            }
        }
        }
        }
    }
}

fn unwrap_arq_payloads(
    payload: Bytes,
    arq: Option<&crate::arq::ArqRuntime>,
) -> Vec<Bytes> {
    let Some(arq) = arq else { return vec![payload]; };
    let (inners, replies) = arq.unwrap_incoming(&payload);
    if !replies.is_empty() {
        arq.emit_frames(replies);
    }
    inners
}

fn udp_payload_loop(
    fd:        RawFd,
    port_filter: PortFilter,
    allowed:   &[Ipv4Addr],
    tx:        mpsc::Sender<UdpDatagram>,
    crypto:    FrameCrypto,
    padding:   bool,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        let batch = match raw_recvmmsg(fd, &mut buf) {
            Ok(v) if !v.is_empty() => v,
            Ok(_) => continue,
            Err(e) => { log::warn!("udp recvfrom: {}", e); continue; }
        };
        for (n, src_ip, start) in batch {
        let data = &buf[start..start + n];

        if !is_allowed(src_ip, allowed) {
            log::trace!("udp-raw drop src_not_allowed={}", src_ip);
            continue;
        }

        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if data.len() < ihl + UDP_HDR_LEN {
            continue;
        }
        let udp_data = &data[ihl..];

        let src_port = u16::from_be_bytes([udp_data[0], udp_data[1]]);
        let dst_port = u16::from_be_bytes([udp_data[2], udp_data[3]]);
        if !port_filter.matches(dst_port) {
            log::trace!("udp-raw drop dst_port={}", dst_port);
            continue;
        }

        if udp_data.len() < UDP_HDR_LEN {
            continue;
        }
        let raw_payload = bytes::Bytes::copy_from_slice(&udp_data[UDP_HDR_LEN..]);
        // QUIC datagrams share this path. v4.1 skipped decrypt/unpad here, so
        // enable_xor / packet_padding broke QUIC. Reverse both before quiche.
        let payload = match crypto.decrypt(raw_payload) {
            Some(p) => p,
            None => { log::trace!("udp-raw decrypt failed"); continue; }
        };
        let payload = if padding {
            match strip_padding(payload) {
                Some(p) => p,
                None => { log::trace!("udp-raw pad strip failed"); continue; }
            }
        } else { payload };
        let _ = tx.send_blocking(UdpDatagram {
            src_ip,
            src_port,
            dst_port,
            payload,
        });
        }
    }
}

/// Unwrap a QUIC UDP payload the same way the live receiver does.
pub fn unwrap_quic_payload(crypto: &FrameCrypto, padding: bool, payload: Bytes) -> Option<Bytes> {
    let payload = crypto.decrypt(payload)?;
    if padding {
        strip_padding(payload)
    } else {
        Some(payload)
    }
}

/// Wrap a QUIC UDP payload the same way the raw sender does.
pub fn wrap_quic_payload(crypto: &FrameCrypto, padding: bool, padding_max: u8, payload: Bytes) -> Bytes {
    let payload = if padding {
        let dummy = OutPacket::Udp {
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip: Ipv4Addr::UNSPECIFIED,
            src_port: 0,
            dst_port: 0,
            payload,
        };
        match apply_padding(dummy, padding_max) {
            OutPacket::Udp { payload, .. } => payload,
            _ => unreachable!(),
        }
    } else {
        payload
    };
    if crypto.is_enabled() {
        crypto.encrypt(&payload)
    } else {
        payload
    }
}

fn icmp_recv_loop(
    fd:      RawFd,
    icmp_id: u16,
    allow_any_icmp_id: bool,
    allowed: &[Ipv4Addr],
    tx:      mpsc::Sender<InPacket>,
    mux_fec: MuxFecConfig,
    crypto:  FrameCrypto,
    padding: bool,
    arq:     Option<std::sync::Arc<crate::arq::ArqRuntime>>,
) {
    let mut buf = vec![0u8; 65535];
    let mut fec_state = if mux_fec.enable_fec { Some(FecDecoder::new()) } else { None };
    loop {
        let (n, src_ip) = match raw_recvfrom(fd, &mut buf) {
            Ok(v)  => v,
            Err(e) => { log::warn!("icmp recvfrom: {}", e); continue; }
        };
        let data = &buf[..n];

        if !is_allowed(src_ip, allowed) {
            log::trace!("icmp drop src_not_allowed={}", src_ip);
            continue;
        }

        // Parse IP header
        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if data.len() < ihl + ICMP_ECHO_HDR_LEN {
            continue;
        }
        let icmp_data = &data[ihl..];

        // Type must be 8 (echo request) or 0 (echo reply)
        let icmp_type = icmp_data[0];
        if icmp_type != 8 && icmp_type != 0 {
            continue;
        }

        // Match our ICMP identifier unless randomization is enabled.
        let id = u16::from_be_bytes([icmp_data[4], icmp_data[5]]);
        if !allow_any_icmp_id && id != icmp_id {
            log::trace!("icmp drop id_mismatch id={}", id);
            continue;
        }

        let raw_payload = bytes::Bytes::copy_from_slice(&icmp_data[ICMP_ECHO_HDR_LEN..]);
        let payload = match crypto.decrypt(raw_payload) {
            Some(p) => p,
            None => { log::trace!("icmp decrypt failed"); continue; }
        };
        let payload = if padding {
            match strip_padding(payload) { Some(p) => p, None => { log::trace!("icmp pad strip failed"); continue; } }
        } else { payload };
        for payload in unwrap_arq_payloads(payload, arq.as_deref()) {
        if mux_fec.is_enabled() {
            match decode_payload(payload) {
                Ok(frame) => match decode_packets_from_frame(frame, fec_state.as_mut()) {
                    Ok(pkts) => {
                        for pkt in pkts { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
                    }
                    Err(e) => log::trace!("icmp mux decode: {}", e),
                },
                Err(e) => log::trace!("icmp mux frame: {}", e),
            }
        } else {
            match CandyPacket::decode(payload) {
                Ok(pkt) => { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
                Err(e) => log::trace!("icmp decode: {}", e),
            }
        }
        }
    }
}

fn proto58_recv_loop(
    fd:      RawFd,
    allowed: &[Ipv4Addr],
    tx:      mpsc::Sender<InPacket>,
    mux_fec: MuxFecConfig,
    crypto:  FrameCrypto,
    padding: bool,
    arq:     Option<std::sync::Arc<crate::arq::ArqRuntime>>,
) {
    let mut buf = vec![0u8; 65535];
    let mut fec_state = if mux_fec.enable_fec { Some(FecDecoder::new()) } else { None };
    loop {
        let (n, src_ip) = match raw_recvfrom(fd, &mut buf) {
            Ok(v)  => v,
            Err(e) => { log::warn!("proto58 recvfrom: {}", e); continue; }
        };
        let data = &buf[..n];

        if !is_allowed(src_ip, allowed) {
            log::trace!("proto58 drop src_not_allowed={}", src_ip);
            continue;
        }

        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if data.len() < ihl {
            continue;
        }
        let raw_payload = bytes::Bytes::copy_from_slice(&data[ihl..]);
        let payload = match crypto.decrypt(raw_payload) {
            Some(p) => p,
            None => { log::trace!("proto58 decrypt failed"); continue; }
        };
        let payload = if padding {
            match strip_padding(payload) { Some(p) => p, None => { log::trace!("proto58 pad strip failed"); continue; } }
        } else { payload };
        for payload in unwrap_arq_payloads(payload, arq.as_deref()) {
        if mux_fec.is_enabled() {
            match decode_payload(payload) {
                Ok(frame) => match decode_packets_from_frame(frame, fec_state.as_mut()) {
                    Ok(pkts) => {
                        for pkt in pkts { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
                    }
                    Err(e) => log::trace!("proto58 mux decode: {}", e),
                },
                Err(e) => log::trace!("proto58 mux frame: {}", e),
            }
        } else {
            match CandyPacket::decode(payload) {
                Ok(pkt) => { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
                Err(e) => log::trace!("proto58 decode: {}", e),
            }
        }
        }
    }
}

/// IP-in-IP (protocol 4) receive loop.
///
/// The kernel delivers the full outer IPv4 packet via the raw socket.  We
/// skip the outer IP header and treat the remaining bytes as the CandyTunnel
/// payload (possibly XOR-encrypted, possibly a mux frame).
fn ipip_recv_loop(
    fd:      RawFd,
    allowed: &[Ipv4Addr],
    tx:      mpsc::Sender<InPacket>,
    mux_fec: MuxFecConfig,
    crypto:  FrameCrypto,
    padding: bool,
    arq:     Option<std::sync::Arc<crate::arq::ArqRuntime>>,
) {
    let mut buf = vec![0u8; 65535];
    let mut fec_state = if mux_fec.enable_fec { Some(FecDecoder::new()) } else { None };
    loop {
        let (n, src_ip) = match raw_recvfrom(fd, &mut buf) {
            Ok(v)  => v,
            Err(e) => { log::warn!("ipip recvfrom: {}", e); continue; }
        };
        let data = &buf[..n];

        if !is_allowed(src_ip, allowed) {
            log::trace!("ipip drop src_not_allowed={}", src_ip);
            continue;
        }

        // Skip the outer IPv4 header (variable length).
        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if data.len() <= ihl {
            continue;
        }
        let raw_payload = bytes::Bytes::copy_from_slice(&data[ihl..]);
        let payload = match crypto.decrypt(raw_payload) {
            Some(p) => p,
            None => { log::trace!("ipip decrypt failed"); continue; }
        };
        let payload = if padding {
            match strip_padding(payload) { Some(p) => p, None => { log::trace!("ipip pad strip failed"); continue; } }
        } else { payload };
        for payload in unwrap_arq_payloads(payload, arq.as_deref()) {
        if mux_fec.is_enabled() {
            match decode_payload(payload) {
                Ok(frame) => match decode_packets_from_frame(frame, fec_state.as_mut()) {
                    Ok(pkts) => {
                        for pkt in pkts { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
                    }
                    Err(e) => log::trace!("ipip mux decode: {}", e),
                },
                Err(e) => log::trace!("ipip mux frame: {}", e),
            }
        } else {
            match CandyPacket::decode(payload) {
                Ok(pkt) => { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
                Err(e) => log::trace!("ipip decode: {}", e),
            }
        }
        }
    }
}

/// GRE (protocol 47) receive loop.
///
/// Skips the outer IPv4 header then the 4-byte minimal GRE header, then
/// treats the remaining bytes as the CandyTunnel payload.
fn gre_recv_loop(
    fd:      RawFd,
    allowed: &[Ipv4Addr],
    tx:      mpsc::Sender<InPacket>,
    mux_fec: MuxFecConfig,
    crypto:  FrameCrypto,
    padding: bool,
    arq:     Option<std::sync::Arc<crate::arq::ArqRuntime>>,
) {
    let mut buf = vec![0u8; 65535];
    let mut fec_state = if mux_fec.enable_fec { Some(FecDecoder::new()) } else { None };
    loop {
        let (n, src_ip) = match raw_recvfrom(fd, &mut buf) {
            Ok(v)  => v,
            Err(e) => { log::warn!("gre recvfrom: {}", e); continue; }
        };
        let data = &buf[..n];

        if !is_allowed(src_ip, allowed) {
            log::trace!("gre drop src_not_allowed={}", src_ip);
            continue;
        }

        // Skip outer IPv4 header (variable length).
        let ihl = ((data[0] & 0x0f) as usize) * 4;
        // Require at least outer IP header + 4-byte GRE header.
        if data.len() < ihl + GRE_HDR_LEN {
            continue;
        }

        // Skip the 4-byte minimal GRE header.
        let payload_start = ihl + GRE_HDR_LEN;
        if data.len() <= payload_start {
            continue;
        }
        let raw_payload = bytes::Bytes::copy_from_slice(&data[payload_start..]);
        let payload = match crypto.decrypt(raw_payload) {
            Some(p) => p,
            None => { log::trace!("gre decrypt failed"); continue; }
        };
        let payload = if padding {
            match strip_padding(payload) { Some(p) => p, None => { log::trace!("gre pad strip failed"); continue; } }
        } else { payload };
        for payload in unwrap_arq_payloads(payload, arq.as_deref()) {
        if mux_fec.is_enabled() {
            match decode_payload(payload) {
                Ok(frame) => match decode_packets_from_frame(frame, fec_state.as_mut()) {
                    Ok(pkts) => {
                        for pkt in pkts { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
                    }
                    Err(e) => log::trace!("gre mux decode: {}", e),
                },
                Err(e) => log::trace!("gre mux frame: {}", e),
            }
        } else {
            match CandyPacket::decode(payload) {
                Ok(pkt) => { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
                Err(e)  => log::trace!("gre decode: {}", e),
            }
        }
        }
    }
}

fn tcp_recv_loop(
    fd:        RawFd,
    port_filter: PortFilter,
    allowed:   &[Ipv4Addr],
    tx:        mpsc::Sender<InPacket>,
    crypto:    FrameCrypto,
    padding:   bool,
    fake_tls:  bool,
    arq:       Option<std::sync::Arc<crate::arq::ArqRuntime>>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, src_ip) = match raw_recvfrom(fd, &mut buf) {
            Ok(v)  => v,
            Err(e) => { log::warn!("tcp recvfrom: {}", e); continue; }
        };
        let data = &buf[..n];

        if !is_allowed(src_ip, allowed) {
            log::trace!("tcp drop src_not_allowed={}", src_ip);
            continue;
        }

        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if data.len() < ihl + TCP_HDR_LEN {
            continue;
        }
        let tcp_data = &data[ihl..];
        let tcp = match pnet_packet::tcp::TcpPacket::new(tcp_data) {
            Some(p) => p,
            None => continue,
        };

        let dst_port = tcp.get_destination();
        if !port_filter.matches(dst_port) {
            log::trace!("tcp drop dst_port={}", dst_port);
            continue;
        }

        let raw_payload = tcp.payload();
        if raw_payload.is_empty() {
            continue;
        }

        let payload = match crypto.decrypt(Bytes::copy_from_slice(raw_payload)) {
            Some(p) => p,
            None => { log::trace!("tcp decrypt failed"); continue; }
        };
        // Strip fake TLS record header (5 bytes) if enabled.
        let payload = if fake_tls {
            if payload.len() < 5 { log::trace!("tcp tls strip too short"); continue; }
            payload.slice(5..)
        } else { payload };
        let payload = if padding {
            match strip_padding(payload) { Some(p) => p, None => { log::trace!("tcp pad strip failed"); continue; } }
        } else { payload };
        for payload in unwrap_arq_payloads(payload, arq.as_deref()) {
        match CandyPacket::decode(payload) {
            Ok(pkt) => { let _ = tx.send_blocking(InPacket { src_ip, pkt }); }
            Err(e) => log::trace!("tcp decode: {}", e),
        }
        }
    }
}

const RECV_BATCH: usize = 16;
/// Full IPv4 datagram. A 2048-byte slot truncated jumbo / high-MTU frames.
const RECV_SLOT: usize = 65535;

/// Receive up to [`RECV_BATCH`] packets into `buf`.
///
/// `recvmmsg` with a NULL timeout waits until the full vector is filled, which
/// stalls a handshake that only has one packet in flight. Block for the first
/// packet with `recvfrom`, then drain any already-queued packets with
/// `MSG_DONTWAIT`.
fn raw_recvmmsg(fd: RawFd, buf: &mut [u8]) -> Result<Vec<(usize, Ipv4Addr, usize)>> {
    if buf.len() < RECV_SLOT {
        let (n, ip) = raw_recvfrom(fd, buf)?;
        return Ok(vec![(n, ip, 0)]);
    }
    let (n0, ip0) = raw_recvfrom(fd, &mut buf[..RECV_SLOT])?;
    let mut out = vec![(n0, ip0, 0)];
    let max_slots = (buf.len() / RECV_SLOT).min(RECV_BATCH);
    for i in 1..max_slots {
        let start = i * RECV_SLOT;
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut addrlen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                fd,
                buf[start..start + RECV_SLOT].as_mut_ptr() as *mut libc::c_void,
                RECV_SLOT,
                libc::MSG_DONTWAIT,
                &mut addr as *mut libc::sockaddr_in as *mut libc::sockaddr,
                &mut addrlen,
            )
        };
        if n < 0 {
            break;
        }
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        out.push((n as usize, ip, start));
    }
    Ok(out)
}

fn raw_recvfrom(fd: RawFd, buf: &mut [u8]) -> Result<(usize, Ipv4Addr)> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut addrlen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            &mut addr as *mut libc::sockaddr_in as *mut libc::sockaddr,
            &mut addrlen,
        )
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error()).context("recvfrom failed");
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    Ok((n as usize, ip))
}

fn is_allowed(ip: Ipv4Addr, allowed: &[Ipv4Addr]) -> bool {
    // If caller provided an empty allow-list, treat that as "allow all".
    if allowed.is_empty() {
        true
    } else {
        allowed.contains(&ip)
    }
}

// ── Packet builders ───────────────────────────────────────────────────────────

/// Build a spoofed IPv4/UDP packet.
pub fn build_udp_packet(
    src_ip:   Ipv4Addr,
    dst_ip:   Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload:  &[u8],
) -> Vec<u8> {
    let udp_total = UDP_HDR_LEN + payload.len();
    let ip_total  = IP_HDR_LEN + udp_total;

    let mut buf = vec![0u8; ip_total];

    // Fill UDP header (starts at byte 20)
    {
        let udp_buf = &mut buf[IP_HDR_LEN..];
        let mut pkt = MutableUdpPacket::new(udp_buf).unwrap();
        pkt.set_source(src_port);
        pkt.set_destination(dst_port);
        pkt.set_length(udp_total as u16);
        pkt.set_payload(payload);
        let cksum = pnet_packet::udp::ipv4_checksum(&pkt.to_immutable(), &src_ip, &dst_ip);
        pkt.set_checksum(cksum);
    }

    fill_ipv4_header(&mut buf, src_ip, dst_ip, IpNextHeaderProtocols::Udp, ip_total);
    buf
}

/// Build a spoofed IPv4/ICMP echo request (or reply) packet.
pub fn build_icmp_echo(
    src_ip:  Ipv4Addr,
    dst_ip:  Ipv4Addr,
    id:      u16,
    seq:     u16,
    payload: &[u8],
    reply:   bool,
) -> Vec<u8> {
    let icmp_total = ICMP_ECHO_HDR_LEN + payload.len();
    let ip_total   = IP_HDR_LEN + icmp_total;

    let mut buf = vec![0u8; ip_total];

    {
        let icmp_buf = &mut buf[IP_HDR_LEN..];
        let mut pkt  = MutableEchoRequestPacket::new(icmp_buf).unwrap();
        pkt.set_icmp_type(if reply { IcmpTypes::EchoReply } else { IcmpTypes::EchoRequest });
        pkt.set_icmp_code(IcmpCode::new(0));
        pkt.set_identifier(id);
        pkt.set_sequence_number(seq);
        pkt.set_payload(payload);
        // Compute ICMP checksum over the full ICMP portion.
        let cksum = pnet_packet::icmp::checksum(
            &IcmpPacket::new(pkt.packet()).unwrap(),
        );
        pkt.set_checksum(cksum);
    }

    fill_ipv4_header(&mut buf, src_ip, dst_ip, IpNextHeaderProtocols::Icmp, ip_total);
    buf
}

/// Build a spoofed IPv4 packet with protocol number 58 and no L4 header.
pub fn build_proto58_packet(
    src_ip:  Ipv4Addr,
    dst_ip:  Ipv4Addr,
    payload: &[u8],
) -> Vec<u8> {
    let ip_total = IP_HDR_LEN + payload.len();
    let mut buf = vec![0u8; ip_total];

    buf[IP_HDR_LEN..].copy_from_slice(payload);
    fill_ipv4_header(&mut buf, src_ip, dst_ip, IpNextHeaderProtocols::Icmpv6, ip_total);
    buf
}

/// Build an IP-in-IP (protocol 4) packet.
///
/// The outer IPv4 header uses `src_ip` / `dst_ip` with `protocol = 4`.
/// `payload` is placed directly after the outer header with no L4 header.
pub fn build_ipip_packet(
    src_ip:  Ipv4Addr,
    dst_ip:  Ipv4Addr,
    payload: &[u8],
) -> Vec<u8> {
    let ip_total = IP_HDR_LEN + payload.len();
    let mut buf = vec![0u8; ip_total];
    buf[IP_HDR_LEN..].copy_from_slice(payload);
    // Protocol 4 = IP-in-IP (IANA assigned)
    fill_ipv4_header(&mut buf, src_ip, dst_ip, IpNextHeaderProtocols::Ipv4, ip_total);
    buf
}

/// Build a minimal GRE (protocol 47, RFC 2784) packet.
///
/// Wire layout:
/// ```text
/// [ Outer IPv4 header : 20 B  (proto = 47) ]
/// [ GRE header        :  4 B  (flags=0, proto=0x0800) ]
/// [ CandyTunnel payload      ]
/// ```
pub fn build_gre_packet(
    src_ip:  Ipv4Addr,
    dst_ip:  Ipv4Addr,
    payload: &[u8],
) -> Vec<u8> {
    let ip_total = IP_HDR_LEN + GRE_HDR_LEN + payload.len();
    let mut buf = vec![0u8; ip_total];

    // GRE header at offset 20: flags/version = 0x0000, protocol = 0x0800
    buf[IP_HDR_LEN]     = 0x00; // flags + version (no checksum, no key, no seq)
    buf[IP_HDR_LEN + 1] = 0x00;
    buf[IP_HDR_LEN + 2] = (GRE_PROTO_IPV4 >> 8) as u8;
    buf[IP_HDR_LEN + 3] = (GRE_PROTO_IPV4 & 0xff) as u8;

    buf[IP_HDR_LEN + GRE_HDR_LEN..].copy_from_slice(payload);

    // Protocol 47 = GRE
    fill_ipv4_header(&mut buf, src_ip, dst_ip, IpNextHeaderProtocols::Gre, ip_total);
    buf
}

/// Build a spoofed IPv4/TCP packet.
pub fn build_tcp_packet(
    src_ip:   Ipv4Addr,
    dst_ip:   Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq:      u32,
    ack:      u32,
    flags:    u8,
    payload:  &[u8],
) -> Vec<u8> {
    let tcp_total = TCP_HDR_LEN + payload.len();
    let ip_total = IP_HDR_LEN + tcp_total;

    let mut buf = vec![0u8; ip_total];

    {
        let tcp_buf = &mut buf[IP_HDR_LEN..];
        let mut pkt = MutableTcpPacket::new(tcp_buf).unwrap();
        pkt.set_source(src_port);
        pkt.set_destination(dst_port);
        pkt.set_sequence(seq);
        pkt.set_acknowledgement(ack);
        pkt.set_data_offset(5);
        pkt.set_flags(flags);
        pkt.set_window(65535);
        pkt.set_payload(payload);
        let cksum = pnet_packet::tcp::ipv4_checksum(&pkt.to_immutable(), &src_ip, &dst_ip);
        pkt.set_checksum(cksum);
    }

    fill_ipv4_header(&mut buf, src_ip, dst_ip, IpNextHeaderProtocols::Tcp, ip_total);
    buf
}

fn fill_ipv4_header(
    buf:      &mut [u8],
    src_ip:   Ipv4Addr,
    dst_ip:   Ipv4Addr,
    protocol: pnet_packet::ip::IpNextHeaderProtocol,
    ip_total: usize,
) {
    let mut pkt = MutableIpv4Packet::new(buf).unwrap();
    pkt.set_version(4);
    pkt.set_header_length(5); // 5 × 4 = 20 bytes
    pkt.set_dscp(0);
    pkt.set_ecn(0);
    pkt.set_total_length(ip_total as u16);
    pkt.set_identification(IP_ID_COUNTER.fetch_add(1, Ordering::Relaxed));
    // Leave DF clear: let the network fragment if needed.  CandyTunnel already
    // limits payload to the configured MTU so fragmentation is rare in practice,
    // but a hard DF causes silent black-holes when the path MTU is smaller.
    pkt.set_flags(0u8);
    pkt.set_fragment_offset(0);
    pkt.set_ttl(SPOOF_TTL);
    pkt.set_next_level_protocol(protocol);
    pkt.set_source(src_ip);
    pkt.set_destination(dst_ip);
    pkt.set_checksum(0); // zero before computing
    let cksum = pnet_packet::ipv4::checksum(&pkt.to_immutable());
    pkt.set_checksum(cksum);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CryptoMode, FrameCrypto};

    #[test]
    fn padding_roundtrip_bulk() {
        let pkt = OutPacket::Udp {
            src_ip: Ipv4Addr::LOCALHOST,
            dst_ip: Ipv4Addr::LOCALHOST,
            src_port: 1,
            dst_port: 2,
            payload: Bytes::from_static(b"hello-pad"),
        };
        let padded = apply_padding(pkt, 32);
        let payload = match padded {
            OutPacket::Udp { payload, .. } => payload,
            _ => panic!("udp"),
        };
        let stripped = strip_padding(payload).unwrap();
        assert_eq!(&stripped[..], b"hello-pad");
    }

    #[test]
    fn quic_xor_padding_roundtrip() {
        let crypto = FrameCrypto::from_mode(CryptoMode::ChaCha20, "quic-key");
        let inner = Bytes::from_static(b"quic-datagram-bytes");
        let wrapped = wrap_quic_payload(&crypto, true, 24, inner.clone());
        assert_ne!(wrapped, inner);
        let unwrapped = unwrap_quic_payload(&crypto, true, wrapped).unwrap();
        assert_eq!(unwrapped, inner);
    }

    #[test]
    fn quic_aead_padding_roundtrip() {
        let crypto = FrameCrypto::from_mode(CryptoMode::Aead, "quic-aead");
        let inner = Bytes::from_static(b"\xca\xfe\x5f\x00payload");
        let wrapped = wrap_quic_payload(&crypto, true, 16, inner.clone());
        let unwrapped = unwrap_quic_payload(&crypto, true, wrapped).unwrap();
        assert_eq!(unwrapped, inner);
    }

    #[test]
    fn quic_plain_is_identity() {
        let crypto = FrameCrypto::none();
        let inner = Bytes::from_static(b"plain-quic");
        let wrapped = wrap_quic_payload(&crypto, false, 0, inner.clone());
        assert_eq!(wrapped, inner);
        assert_eq!(unwrap_quic_payload(&crypto, false, wrapped).unwrap(), inner);
    }
}
