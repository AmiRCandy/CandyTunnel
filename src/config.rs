//! Configuration types for CandyTunnel.
//!
//! Both client and server share this configuration schema. Load with
//! `Config::from_file("config/client.toml")`.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
use std::sync::Arc;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rand::seq::SliceRandom;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::mux_fec::MuxFecConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelProtocol {
    Udp,
    Icmp,
    Tcp,
    Quic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelRole {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PerfMode {
    Throughput,
    Latency,
    Balanced,
}

/// Top-level configuration loaded from a TOML file.
#[derive(Debug, Clone)]
pub struct Config {
    /// Whether this configuration is for client or server.
    pub role: TunnelRole,
    /// The real (physical) IPv4 address of this node.
    pub real_ip: Ipv4Addr,

    /// The real IPv4 address of the remote peer.
    pub peer_real_ip: Ipv4Addr,

    /// The spoofed source IP this node puts in outgoing packets.
    pub spoofed_ip: Ipv4Addr,

    /// The spoofed source IP the peer uses (expected in incoming packets).
    pub peer_spoofed_ip: Ipv4Addr,

    /// Optional pool of spoofed IPs for rotation.  If empty, `spoofed_ip` is
    /// always used.
    pub spoofed_ip_pool: Vec<Ipv4Addr>,

    /// Transport protocol used for packets sent by this node.
    pub uplink_protocol: TunnelProtocol,

    /// Transport protocol used for packets received by this node.
    pub downlink_protocol: TunnelProtocol,

    /// UDP/TCP destination port used for the data channel.
    pub data_port: u16,

    /// Enable random data port selection per packet (UDP/TCP only).
    pub shuffle_data_port: bool,

    /// Enable multiplexing for UDP/ICMP transports.
    pub enable_multiplex: bool,

    /// Multiplex flush interval (ms).
    pub multiplex_flush_ms: u64,

    /// Maximum payload size for multiplexed frames (bytes).
    pub multiplex_max_payload: usize,

    /// Enable XOR FEC for UDP/ICMP transports.
    pub enable_fec: bool,

    /// FEC group size (data frames per parity frame).
    pub fec_group_size: u8,

    /// QUIC SNI / server name (client only).
    pub quic_server_name: String,

    /// QUIC certificate (PEM) path (server only).
    pub quic_cert: String,

    /// QUIC private key (PEM) path (server only).
    pub quic_key: String,

    /// QUIC ALPN label (e.g. "h3").
    pub quic_alpn: String,

    /// QUIC idle timeout (ms).
    pub quic_idle_timeout_ms: u64,

    /// QUIC max connection data (bytes).
    pub quic_max_data: u64,

    /// QUIC max stream data per stream (bytes).
    pub quic_max_stream_data: u64,

    /// QUIC max bidirectional streams.
    pub quic_max_streams_bidi: u64,

    /// Performance tuning mode.
    pub perf_mode: PerfMode,

    /// Enable automatic tuning based on system resources.
    pub auto_tune: bool,

    /// ICMP echo identifier used to distinguish CandyTunnel control packets
    /// from regular ping traffic.
    pub icmp_id: u16,

    /// Whitelist of peer real IPs whose packets are accepted. In addition to
    /// `peer_real_ip`, any address in this list is trusted.
    pub allowed_peers: Vec<Ipv4Addr>,

    /// Number of independent parallel tunnels to maintain.
    pub tunnel_count: usize,

    /// Pre-shared key (hex string) used to authenticate packets.  Both sides
    /// must share the same key.
    pub pre_shared_key: String,

    /// Network interface name to bind raw sockets to (e.g. "eth0", "ens3").
    pub interface: String,

    /// TUN interface name (e.g. "candy0").
    pub tun_name: String,

    /// Local TUN interface IPv4 address.
    pub tun_ip: Ipv4Addr,

    /// Remote TUN interface IPv4 address.
    pub tun_peer_ip: Ipv4Addr,

    /// Netmask for the TUN interface.
    pub tun_netmask: Ipv4Addr,

    /// Maximum payload size per tunnel packet (bytes, default 1380).
    pub mtu: usize,

    /// MTU for the TUN interface (clamped to `mtu`).
    pub tun_mtu: usize,

    /// Channel capacity for per-tunnel queues.
    pub channel_capacity: usize,

    /// Channel capacity for raw I/O and mux queues.
    pub io_channel_capacity: usize,

    /// Tokio runtime worker threads (0 = auto).
    pub runtime_worker_threads: usize,

    /// Client-side port filter (TCP/UDP). When set, overrides `forward_port`.
    pub forward_ports: Vec<u16>,

    /// Legacy single port (TCP/UDP). Used only if `forward_ports` is empty.
    /// Set to 0 to forward all ports.
    pub forward_port: u16,
}

#[derive(Debug, Deserialize)]
struct ConfigFile {
    #[serde(default = "default_tunnel_role")]
    role: TunnelRole,
    real_ip: Ipv4Addr,
    peer_real_ip: Ipv4Addr,
    spoofed_ip: Ipv4Addr,
    peer_spoofed_ip: Ipv4Addr,
    #[serde(default)]
    spoofed_ip_pool: Vec<Ipv4Addr>,
    #[serde(default)]
    uplink_protocol: Option<TunnelProtocol>,
    #[serde(default)]
    downlink_protocol: Option<TunnelProtocol>,
    #[serde(default)]
    protocol: Option<TunnelProtocol>,
    data_port: u16,
    #[serde(default)]
    enable_multiplex: bool,
    #[serde(default = "default_multiplex_flush_ms")]
    multiplex_flush_ms: u64,
    #[serde(default = "default_multiplex_max_payload")]
    multiplex_max_payload: usize,
    #[serde(default)]
    enable_fec: bool,
    #[serde(default = "default_fec_group_size")]
    fec_group_size: u8,
    #[serde(default = "default_quic_server_name")]
    quic_server_name: String,
    #[serde(default = "default_quic_cert")]
    quic_cert: String,
    #[serde(default = "default_quic_key")]
    quic_key: String,
    #[serde(default = "default_quic_alpn")]
    quic_alpn: String,
    #[serde(default = "default_quic_idle_timeout_ms")]
    quic_idle_timeout_ms: u64,
    #[serde(default = "default_quic_max_data")]
    quic_max_data: u64,
    #[serde(default = "default_quic_max_stream_data")]
    quic_max_stream_data: u64,
    #[serde(default = "default_quic_max_streams_bidi")]
    quic_max_streams_bidi: u64,
    #[serde(default = "default_perf_mode")]
    perf_mode: PerfMode,
    #[serde(default = "default_auto_tune")]
    auto_tune: bool,
    icmp_id: u16,
    #[serde(default)]
    allowed_peers: Vec<Ipv4Addr>,
    #[serde(default = "default_tunnel_count")]
    tunnel_count: usize,
    pre_shared_key: String,
    interface: String,
    #[serde(default = "default_tun_name")]
    tun_name: String,
    tun_ip: Ipv4Addr,
    tun_peer_ip: Ipv4Addr,
    #[serde(default = "default_tun_netmask")]
    tun_netmask: Ipv4Addr,
    #[serde(default = "default_mtu")]
    mtu: usize,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: usize,
    #[serde(default = "default_channel_capacity")]
    channel_capacity: usize,
    #[serde(default = "default_io_channel_capacity")]
    io_channel_capacity: usize,
    #[serde(default = "default_runtime_worker_threads")]
    runtime_worker_threads: usize,
    #[serde(default)]
    forward_ports: Vec<u16>,
    #[serde(default = "default_forward_port")]
    forward_port: u16,
    #[serde(default = "default_shuffle_data_port")]
    shuffle_data_port: bool,
}

fn default_tunnel_count() -> usize { 4 }
fn default_mtu() -> usize { 1380 }
fn default_tunnel_protocol() -> TunnelProtocol { TunnelProtocol::Udp }
fn default_tunnel_role() -> TunnelRole { TunnelRole::Client }
fn default_tun_name() -> String { "candy0".to_string() }
fn default_tun_netmask() -> Ipv4Addr { Ipv4Addr::new(255, 255, 255, 252) }
fn default_tun_mtu() -> usize { default_mtu() }
fn default_channel_capacity() -> usize { 4096 }
fn default_forward_port() -> u16 { 0 }
fn default_shuffle_data_port() -> bool { false }
fn default_quic_server_name() -> String { "CandyTunnel".to_string() }
fn default_quic_cert() -> String { "config/quic_cert.pem".to_string() }
fn default_quic_key() -> String { "config/quic_key.pem".to_string() }
fn default_quic_alpn() -> String { "h3".to_string() }
fn default_quic_idle_timeout_ms() -> u64 { 30_000 }
fn default_quic_max_data() -> u64 { 10_000_000 }
fn default_quic_max_stream_data() -> u64 { 1_000_000 }
fn default_quic_max_streams_bidi() -> u64 { 64 }
fn default_perf_mode() -> PerfMode { PerfMode::Balanced }
fn default_auto_tune() -> bool { false }
fn default_multiplex_flush_ms() -> u64 { 2 }
fn default_multiplex_max_payload() -> usize { 1200 }
fn default_fec_group_size() -> u8 { 4 }
fn default_io_channel_capacity() -> usize { 4096 }
fn default_runtime_worker_threads() -> usize { 0 }

const SHUFFLE_PORT_MIN: u16 = 49152;
const SHUFFLE_PORT_MAX: u16 = 65535;
const SHUFFLE_PORT_POOL_SIZE: usize = 512;
const SHUFFLE_PORT_ATTEMPTS: usize = SHUFFLE_PORT_POOL_SIZE * 20;

impl Config {
    /// Load configuration from a TOML file.
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Cannot read config '{}': {}", path, e))?;
        let raw: ConfigFile = toml::from_str(&content)
            .map_err(|e| anyhow::anyhow!("Invalid config '{}': {}", path, e))?;

        let fallback_protocol = raw.protocol.unwrap_or_else(default_tunnel_protocol);

        Ok(Self {
            role: raw.role,
            real_ip: raw.real_ip,
            peer_real_ip: raw.peer_real_ip,
            spoofed_ip: raw.spoofed_ip,
            peer_spoofed_ip: raw.peer_spoofed_ip,
            spoofed_ip_pool: raw.spoofed_ip_pool,
            uplink_protocol: raw.uplink_protocol.unwrap_or(fallback_protocol),
            downlink_protocol: raw.downlink_protocol.unwrap_or(fallback_protocol),
            data_port: raw.data_port,
            shuffle_data_port: raw.shuffle_data_port,
            enable_multiplex: raw.enable_multiplex,
            multiplex_flush_ms: raw.multiplex_flush_ms,
            multiplex_max_payload: raw.multiplex_max_payload,
            enable_fec: raw.enable_fec,
            fec_group_size: raw.fec_group_size,
            quic_server_name: raw.quic_server_name,
            quic_cert: raw.quic_cert,
            quic_key: raw.quic_key,
            quic_alpn: raw.quic_alpn,
            quic_idle_timeout_ms: raw.quic_idle_timeout_ms,
            quic_max_data: raw.quic_max_data,
            quic_max_stream_data: raw.quic_max_stream_data,
            quic_max_streams_bidi: raw.quic_max_streams_bidi,
            perf_mode: raw.perf_mode,
            auto_tune: raw.auto_tune,
            icmp_id: raw.icmp_id,
            allowed_peers: raw.allowed_peers,
            tunnel_count: raw.tunnel_count,
            pre_shared_key: raw.pre_shared_key,
            interface: raw.interface,
            tun_name: raw.tun_name,
            tun_ip: raw.tun_ip,
            tun_peer_ip: raw.tun_peer_ip,
            tun_netmask: raw.tun_netmask,
            mtu: raw.mtu,
            tun_mtu: raw.tun_mtu,
            channel_capacity: raw.channel_capacity,
            io_channel_capacity: raw.io_channel_capacity,
            runtime_worker_threads: raw.runtime_worker_threads,
            forward_ports: raw.forward_ports,
            forward_port: raw.forward_port,
            shuffle_data_port: raw.shuffle_data_port,
        })
    }

    /// Build a deterministic pool of data ports for shuffle mode.
    pub fn build_data_port_pool(&self) -> anyhow::Result<Option<Arc<Vec<u16>>>> {
        if !self.shuffle_data_port {
            return Ok(None);
        }

        let mut hasher = Sha256::new();
        hasher.update(self.pre_shared_key.as_bytes());
        hasher.update(self.data_port.to_be_bytes());
        let seed = hasher.finalize();
        let mut seed_bytes = [0u8; 32];
        seed_bytes.copy_from_slice(&seed);
        let mut rng = StdRng::from_seed(seed_bytes);

        let mut ports = Vec::with_capacity(SHUFFLE_PORT_POOL_SIZE);
        let mut seen = HashSet::with_capacity(SHUFFLE_PORT_POOL_SIZE * 2);

        for _ in 0..SHUFFLE_PORT_ATTEMPTS {
            let port = rng.gen_range(SHUFFLE_PORT_MIN..=SHUFFLE_PORT_MAX);
            if seen.insert(port) {
                ports.push(port);
                if ports.len() >= SHUFFLE_PORT_POOL_SIZE {
                    break;
                }
            }
        }

        if ports.is_empty() {
            anyhow::bail!("shuffle_data_port enabled but no ports were generated");
        }

        let mut unavailable = Vec::new();
        for port in &ports {
            if !is_port_available(self.real_ip, *port) {
                unavailable.push(*port);
            }
        }

        if !unavailable.is_empty() {
            let sample: Vec<u16> = unavailable.iter().copied().take(8).collect();
            anyhow::bail!(
                "shuffle_data_port enabled but {} ports are unavailable on {} (sample: {:?})",
                unavailable.len(),
                self.real_ip,
                sample
            );
        }

        Ok(Some(Arc::new(ports)))
    }

    /// Returns true if `ip` is a trusted peer address.
    pub fn is_peer_allowed(&self, ip: &Ipv4Addr) -> bool {
        *ip == self.peer_real_ip
            || *ip == self.peer_spoofed_ip
            || self.allowed_peers.contains(ip)
    }

    /// Pick a (possibly random) spoofed source IP from the configured pool.
    /// Falls back to `spoofed_ip` when the pool is empty.
    pub fn pick_spoofed_ip(&self) -> Ipv4Addr {
        if self.spoofed_ip_pool.is_empty() {
            return self.spoofed_ip;
        }
        *self
            .spoofed_ip_pool
            .choose(&mut rand::thread_rng())
            .unwrap_or(&self.spoofed_ip)
    }

    /// Normalized client port filter list. Empty means "no filter".
    pub fn effective_forward_ports(&self) -> Vec<u16> {
        let mut ports = if !self.forward_ports.is_empty() {
            self.forward_ports.clone()
        } else if self.forward_port != 0 {
            vec![self.forward_port]
        } else {
            Vec::new()
        };

        ports.retain(|p| *p != 0);
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    pub fn mux_fec_config(&self) -> MuxFecConfig {
        MuxFecConfig {
            enable_multiplex: self.enable_multiplex,
            multiplex_flush_ms: self.multiplex_flush_ms,
            multiplex_max_payload: self.multiplex_max_payload.min(self.mtu.max(256)),
            enable_fec: self.enable_fec,
            fec_group_size: self.fec_group_size,
        }
    }
}

pub fn pick_data_port(data_port: u16, pool: &Option<Arc<Vec<u16>>>) -> u16 {
    if let Some(ports) = pool {
        if let Some(port) = ports.choose(&mut rand::thread_rng()).copied() {
            return port;
        }
    }
    data_port
}

fn is_port_available(ip: Ipv4Addr, port: u16) -> bool {
    let addr = SocketAddrV4::new(ip, port);
    let tcp_ok = TcpListener::bind(addr).is_ok();
    if !tcp_ok {
        return false;
    }
    let udp_ok = UdpSocket::bind(addr).is_ok();
    tcp_ok && udp_ok
}
