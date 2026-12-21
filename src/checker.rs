//! Checker mode: find which spoofed IPs actually work between two servers,
//! and benchmark every one that does.
//!
//! The same `checker` binary and the same IP list file are uploaded to both
//! machines.  One side runs `checker server`, the other `checker client`.
//! The two sides stay in lock-step over a TCP control channel on their
//! *real* IPs (authenticated with HMAC-SHA256 over the config's
//! `pre_shared_key`) and walk the list sequentially, in order, to the end:
//!
//! 1. For candidate IP `X`, **both** sides set `spoofed_ip = X`,
//!    `spoofed_ip_pool = [X]` and `peer_spoofed_ip = X`.
//! 2. Probe: the client sends a CandyPacket `Syn` with source spoofed as
//!    `X` to the server's real IP; the server checker replies `SynAck`
//!    with source spoofed as `X` to the client's real IP.  A received
//!    `SynAck` therefore proves the spoofed path in *both* directions.
//! 3. If the probe succeeds, both sides bring up a real 1-tunnel
//!    CandyTunnel session (TUN included) with spoof `X` and run iperf3
//!    through it: upload first, then download (`-R`), each against a
//!    fresh one-off `iperf3 -s -1` bound only to the server TUN IP.
//! 4. The session is torn down, the result row is appended to the CSV
//!    (flushed immediately), and the loop continues with the next IP —
//!    unreachable or failing IPs never stop the run.
//!
//! Notes / limitations:
//! - QUIC transport is not supported in checker mode (same as the older
//!   `--check` sweep); it bails with a clear error.
//! - Mux/FEC, XOR and DPI settings from the config are honoured: probe
//!   packets go through the same `MuxFecSender` framing as tunnel traffic
//!   when mux/FEC is enabled for a transport that supports it, otherwise
//!   they are sent as plain `OutPacket`s exactly like check mode.  (The
//!   older `--check` sweep always sends plain packets, so it silently
//!   fails when the receiver expects mux frames; checker does not.)
//! - One `RawSender`/`RawReceiver` pair is spawned for the whole run.
//!   The receiver allow-list is the peer real/spoofed IPs plus *every*
//!   candidate in the uploaded list, so per-IP sessions never leak
//!   receiver threads/fds.  Packets whose source is not the current
//!   candidate are ignored during probe/session phases.
//! - The server only ever tries IPs present in its own uploaded list,
//!   and (unless `--allow-any-control-peer`) only accepts the control
//!   connection from `peer_real_ip`.  If the control connection drops,
//!   the server tears down any session and exits cleanly; restart it to
//!   run again.
//! - iperf3 is an external prerequisite on both machines
//!   (`apt install iperf3`); checker verifies it exists at startup.
//! - Root, or `CAP_NET_RAW` + `CAP_NET_ADMIN`, is required on both sides
//!   (raw sockets + TUN), same as the normal client/server.

use std::collections::HashSet;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use async_channel as mpsc;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use pnet_packet::tcp::TcpFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use crate::config::{Config, TunnelProtocol, TunnelRole};
use crate::mux_fec::MuxFecSender;
use crate::packet::{CandyPacket, PacketKind};
use crate::raw_socket::{InPacket, OutPacket, PortFilter, RawReceiver, RawSender};
use crate::tun::TunDevice;
use crate::tun_bridge::{run_tun_reader, TunnelPool};
use crate::tunnel::{PacketSender, PeerAddr, TunnelManager};

/// Control-protocol version spoken by this checker build.
pub const CHECKER_PROTOCOL_VERSION: u32 = 1;
/// Default TCP port for the real-IP control channel.
pub const DEFAULT_CONTROL_PORT: u16 = 51999;
/// Default iperf3 port (inside the tunnel, on the TUN IPs).
pub const DEFAULT_IPERF_PORT: u16 = 5201;
/// Maximum number of addresses one CIDR line may expand to.
pub const MAX_CIDR_EXPANSION: u64 = 4096;
/// Maximum total candidate IPs after expansion/dedup.
pub const MAX_CANDIDATES: usize = 65536;

const AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const CONTROL_REPLY_TIMEOUT: Duration = Duration::from_secs(60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const SESSION_SETTLE: Duration = Duration::from_millis(800);
/// Payload marker distinguishing checker probe Syn/SynAck from real
/// tunnel-open Syn packets, so a late/duplicated probe packet can never
/// be mistaken for a session tunnel (or vice versa).
const PROBE_MARKER: &[u8] = b"candy-checker-probe";

// ── Options ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct CheckerServerOptions {
    pub ips_path: String,
    pub control_port: u16,
    /// Bind address for the control listener; `None` = `cfg.real_ip`.
    pub control_bind: Option<Ipv4Addr>,
    pub iperf_port: u16,
    pub iperf_bin: String,
    /// Accept the control connection from any source IP (default: only
    /// `cfg.peer_real_ip`).  HMAC auth still applies either way.
    pub allow_any_control_peer: bool,
    /// How long to wait for the client to connect (seconds, 0 = forever).
    pub accept_timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct CheckerClientOptions {
    pub ips_path: String,
    pub out_path: String,
    pub json_path: Option<String>,
    pub control_port: u16,
    /// Control host; `None` = `cfg.peer_real_ip`.
    pub control_host: Option<Ipv4Addr>,
    pub iperf_port: u16,
    pub iperf_bin: String,
    /// Seconds per iperf3 direction.
    pub iperf_time_secs: u64,
    pub probe_timeout: Duration,
    pub probe_retries: u32,
    /// How long to keep retrying the control connection (seconds).
    pub connect_timeout_secs: u64,
}

// ── IP list parsing ───────────────────────────────────────────────────────────

/// Result of parsing an IP list file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpList {
    pub ips: Vec<Ipv4Addr>,
    /// Lines that could not be parsed (reported, never silently dropped).
    pub invalid: Vec<String>,
}

/// Parse an IP list: one IPv4 per line, blank lines and `#` comments are
/// ignored, duplicates are removed preserving first-seen order, and
/// `a.b.c.d/n` CIDR lines are expanded (all addresses in the range,
/// capped at [`MAX_CIDR_EXPANSION`] per line).  Invalid lines are
/// collected in [`IpList::invalid`].
pub fn parse_ip_list(content: &str) -> IpList {
    let mut ips: Vec<Ipv4Addr> = Vec::new();
    let mut seen: HashSet<Ipv4Addr> = HashSet::new();
    let mut invalid: Vec<String> = Vec::new();

    let mut push = |ip: Ipv4Addr, ips: &mut Vec<Ipv4Addr>| {
        if seen.insert(ip) {
            ips.push(ip);
        }
    };

    for raw_line in content.lines() {
        // Strip inline comments too: "1.2.3.4  # candidate".
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(ip) = line.parse::<Ipv4Addr>() {
            push(ip, &mut ips);
            continue;
        }
        match expand_cidr(line) {
            Ok(expanded) => {
                for ip in expanded {
                    push(ip, &mut ips);
                }
            }
            Err(_) => invalid.push(raw_line.trim().to_string()),
        }
        if ips.len() > MAX_CANDIDATES {
            invalid.push(format!(
                "(list truncated: more than {} candidates)",
                MAX_CANDIDATES
            ));
            ips.truncate(MAX_CANDIDATES);
            break;
        }
    }

    IpList { ips, invalid }
}

fn expand_cidr(line: &str) -> Result<Vec<Ipv4Addr>> {
    let (addr, prefix) = line
        .split_once('/')
        .ok_or_else(|| anyhow!("not an IPv4 or CIDR"))?;
    let base: Ipv4Addr = addr.trim().parse().context("bad CIDR address")?;
    let prefix: u32 = prefix.trim().parse().context("bad CIDR prefix")?;
    if prefix > 32 {
        bail!("CIDR prefix /{} out of range", prefix);
    }
    let count: u64 = 1u64 << (32 - prefix);
    if count > MAX_CIDR_EXPANSION {
        bail!(
            "CIDR /{} expands to {} addresses (cap {})",
            prefix,
            count,
            MAX_CIDR_EXPANSION
        );
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32::from(base) & mask;
    Ok((0..count)
        .map(|i| Ipv4Addr::from(network + i as u32))
        .collect())
}

pub fn read_ip_list(path: &str) -> Result<IpList> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("read IP list {}", path))?;
    let list = parse_ip_list(&content);
    if !list.invalid.is_empty() {
        log::warn!(
            "IP list {}: {} invalid line(s) ignored, e.g. {:?}",
            path,
            list.invalid.len(),
            &list.invalid[..list.invalid.len().min(5)]
        );
    }
    if list.ips.is_empty() {
        bail!("no valid IPs found in {}", path);
    }
    Ok(list)
}

/// SHA-256 over the ordered list; both sides compare it so a mismatched
/// upload is caught before the loop starts.
pub fn ip_list_hash(ips: &[Ipv4Addr]) -> String {
    let mut hasher = Sha256::new();
    for ip in ips {
        hasher.update(ip.to_string().as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

pub fn is_candidate(list: &[Ipv4Addr], ip: Ipv4Addr) -> bool {
    list.contains(&ip)
}

// ── Results ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckResult {
    pub ip: String,
    /// ok | partial | iperf_failed | unreachable | error
    pub status: String,
    pub latency_ms: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub download_mbps: Option<f64>,
    pub error: String,
}

impl CheckResult {
    fn new(ip: Ipv4Addr, status: &str) -> Self {
        Self {
            ip: ip.to_string(),
            status: status.to_string(),
            latency_ms: None,
            upload_mbps: None,
            download_mbps: None,
            error: String::new(),
        }
    }

    pub fn csv_header() -> &'static str {
        "ip,status,latency_ms,upload_mbps,download_mbps,error"
    }

    pub fn to_csv_row(&self) -> String {
        let fmt = |v: Option<f64>| match v {
            Some(x) => format!("{:.2}", x),
            None => String::new(),
        };
        [
            csv_escape(&self.ip),
            csv_escape(&self.status),
            fmt(self.latency_ms),
            fmt(self.upload_mbps),
            fmt(self.download_mbps),
            csv_escape(&self.error),
        ]
        .join(",")
    }

    /// Ranking key: the slower direction decides how good an IP is.
    fn score(&self) -> Option<f64> {
        match (self.upload_mbps, self.download_mbps) {
            (Some(u), Some(d)) => Some(u.min(d)),
            _ => None,
        }
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

// ── Control protocol ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IperfDirection {
    /// Client → server (normal iperf3).
    Upload,
    /// Server → client (`iperf3 -R`).
    Download,
}

impl std::fmt::Display for IperfDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IperfDirection::Upload => write!(f, "upload"),
            IperfDirection::Download => write!(f, "download"),
        }
    }
}

/// Line-delimited JSON messages on the control channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMsg {
    /// Server → client: auth challenge.
    Challenge { nonce: String },
    /// Client → server: HMAC response + run parameters.
    Hello {
        version: u32,
        mac: String,
        ips_count: usize,
        ips_hash: String,
        probe_timeout_ms: u64,
        probe_retries: u32,
        iperf_time_secs: u64,
        iperf_port: u16,
    },
    /// Server → client: auth accepted (server proves itself too).
    Welcome {
        mac: String,
        ips_count: usize,
        ips_hash: String,
        iperf_port: u16,
    },
    /// Either side: unrecoverable setup error, connection will close.
    Fatal { error: String },
    /// Client → server: start testing this candidate.
    TryIp { index: usize, ip: Ipv4Addr },
    /// Server → client: candidate accepted, probe responder is running.
    Ready { index: usize, ip: Ipv4Addr },
    /// Server → client: candidate not in the server's own list.
    Rejected { index: usize, reason: String },
    /// Client → server: probe outcome.
    ProbeResult {
        index: usize,
        reachable: bool,
        latency_ms: Option<f64>,
    },
    /// Server → client: tunnel session (TUN + manager) is up.
    SessionReady { index: usize },
    /// Server → client: session could not be started.
    SessionError { index: usize, error: String },
    /// Client → server: start a one-off iperf3 server for this direction.
    StartIperf {
        index: usize,
        direction: IperfDirection,
    },
    /// Server → client: iperf3 server spawned (or failed to spawn).
    IperfReady {
        index: usize,
        direction: IperfDirection,
        ok: bool,
        error: String,
    },
    /// Client → server: iperf3 client run finished.
    IperfDone {
        index: usize,
        direction: IperfDirection,
        ok: bool,
        mbps: Option<f64>,
        error: String,
    },
    /// Server → client: one-off iperf3 server exited (or was killed).
    IperfAck {
        index: usize,
        direction: IperfDirection,
        ok: bool,
    },
    /// Client → server: both directions done, tear the session down.
    FinishIp { index: usize },
    /// Server → client: session torn down, ready for the next IP.
    Finished { index: usize },
    /// Client → server: abandon this IP, tear down whatever exists.
    AbortIp { index: usize, error: String },
    /// Server → client: generic acknowledgement (probe-fail / abort).
    Ack { index: usize },
    /// Client → server: list finished.
    Done,
    /// Server → client: goodbye.
    Bye,
}

fn hmac_hex(psk: &str, parts: &[&str]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(psk.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(b"candy-checker-v1");
    for part in parts {
        mac.update(b"|");
        mac.update(part.as_bytes());
    }
    hex::encode(mac.finalize().into_bytes())
}

pub fn client_auth_mac(psk: &str, nonce: &str) -> String {
    hmac_hex(psk, &["client", nonce])
}

pub fn server_auth_mac(psk: &str, nonce: &str) -> String {
    hmac_hex(psk, &["server", nonce])
}

pub fn verify_mac(psk: &str, role: &str, nonce: &str, mac_hex: &str) -> bool {
    let expected = hmac_hex(psk, &[role, nonce]);
    let (Ok(given), Ok(want)) = (hex::decode(mac_hex), hex::decode(&expected)) else {
        return false;
    };
    // Constant-time compare via HMAC verification of the expected value.
    let mut mac = Hmac::<Sha256>::new_from_slice(psk.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(b"candy-checker-v1");
    mac.update(b"|");
    mac.update(role.as_bytes());
    mac.update(b"|");
    mac.update(nonce.as_bytes());
    mac.verify_slice(&given).is_ok() && given.len() == want.len()
}

struct ControlConn {
    lines: Lines<BufReader<OwnedReadHalf>>,
    writer: OwnedWriteHalf,
}

impl ControlConn {
    fn new(stream: TcpStream) -> Self {
        let (read_half, writer) = stream.into_split();
        Self {
            lines: BufReader::new(read_half).lines(),
            writer,
        }
    }

    async fn send(&mut self, msg: &ControlMsg) -> Result<()> {
        let mut line = serde_json::to_string(msg).context("serialize control message")?;
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .context("send control message")?;
        self.writer.flush().await.context("flush control message")?;
        log::trace!("checker control >> {}", line.trim());
        Ok(())
    }

    /// `Ok(None)` = peer closed the connection.
    async fn recv(&mut self, timeout: Duration) -> Result<Option<ControlMsg>> {
        let next = tokio::time::timeout(timeout, self.lines.next_line())
            .await
            .map_err(|_| anyhow!("control channel timed out after {:?}", timeout))?
            .context("read control message")?;
        match next {
            None => Ok(None),
            Some(line) => {
                log::trace!("checker control << {}", line.trim());
                let msg: ControlMsg = serde_json::from_str(line.trim())
                    .with_context(|| format!("parse control message: {}", line.trim()))?;
                Ok(Some(msg))
            }
        }
    }

    async fn expect(&mut self, timeout: Duration, what: &str) -> Result<ControlMsg> {
        match self.recv(timeout).await? {
            Some(ControlMsg::Fatal { error }) => {
                bail!("peer reported fatal error while waiting for {}: {}", what, error)
            }
            Some(msg) => Ok(msg),
            None => bail!("control connection closed while waiting for {}", what),
        }
    }
}

/// Server side of the auth handshake.  Returns the client's Hello.
async fn server_handshake(
    conn: &mut ControlConn,
    psk: &str,
    ips: &[Ipv4Addr],
    iperf_port: u16,
) -> Result<ControlMsg> {
    let nonce = hex::encode(rand::random::<[u8; 32]>());
    conn.send(&ControlMsg::Challenge {
        nonce: nonce.clone(),
    })
    .await?;
    let hello = conn.expect(AUTH_TIMEOUT, "hello").await?;
    let ControlMsg::Hello {
        version,
        mac,
        ips_count,
        ips_hash,
        iperf_port: client_iperf_port,
        ..
    } = &hello
    else {
        let _ = conn
            .send(&ControlMsg::Fatal {
                error: "expected hello".to_string(),
            })
            .await;
        bail!("expected hello, got {:?}", hello);
    };
    if *version != CHECKER_PROTOCOL_VERSION {
        let _ = conn
            .send(&ControlMsg::Fatal {
                error: format!(
                    "checker protocol version mismatch: client {} server {}",
                    version, CHECKER_PROTOCOL_VERSION
                ),
            })
            .await;
        bail!("checker protocol version mismatch (client {})", version);
    }
    if !verify_mac(psk, "client", &nonce, mac) {
        let _ = conn
            .send(&ControlMsg::Fatal {
                error: "authentication failed (pre_shared_key mismatch?)".to_string(),
            })
            .await;
        bail!("checker client authentication failed");
    }
    if *client_iperf_port != iperf_port {
        let _ = conn
            .send(&ControlMsg::Fatal {
                error: format!(
                    "iperf port mismatch: client {} server {}",
                    client_iperf_port, iperf_port
                ),
            })
            .await;
        bail!(
            "iperf port mismatch: client {} server {}",
            client_iperf_port,
            iperf_port
        );
    }
    if *ips_count != ips.len() || *ips_hash != ip_list_hash(ips) {
        let _ = conn
            .send(&ControlMsg::Fatal {
                error: format!(
                    "IP list mismatch: client has {} IPs, server has {} — upload the same ips file to both machines",
                    ips_count,
                    ips.len()
                ),
            })
            .await;
        bail!(
            "IP list mismatch: client {} IPs, server {} IPs",
            ips_count,
            ips.len()
        );
    }
    conn.send(&ControlMsg::Welcome {
        mac: server_auth_mac(psk, &nonce),
        ips_count: ips.len(),
        ips_hash: ip_list_hash(ips),
        iperf_port,
    })
    .await?;
    Ok(hello)
}

/// Client side of the auth handshake.  Returns the server's Welcome.
async fn client_handshake(
    conn: &mut ControlConn,
    psk: &str,
    hello: ControlMsg,
    ips: &[Ipv4Addr],
) -> Result<()> {
    let challenge = conn.expect(AUTH_TIMEOUT, "challenge").await?;
    let ControlMsg::Challenge { nonce } = challenge else {
        bail!("expected challenge, got {:?}", challenge);
    };
    let mut hello = hello;
    if let ControlMsg::Hello { mac, .. } = &mut hello {
        *mac = client_auth_mac(psk, &nonce);
    }
    conn.send(&hello).await?;
    let welcome = conn.expect(AUTH_TIMEOUT, "welcome").await?;
    let ControlMsg::Welcome {
        mac,
        ips_count,
        ips_hash,
        ..
    } = welcome
    else {
        bail!("expected welcome, got {:?}", welcome);
    };
    if !verify_mac(psk, "server", &nonce, &mac) {
        bail!("checker server authentication failed (pre_shared_key mismatch?)");
    }
    if ips_count != ips.len() || ips_hash != ip_list_hash(ips) {
        bail!(
            "IP list mismatch: server has {} IPs, client has {} — upload the same ips file to both machines",
            ips_count,
            ips.len()
        );
    }
    Ok(())
}

// ── Shared validation ─────────────────────────────────────────────────────────

fn validate_common(cfg: &Config, want_role: TunnelRole) -> Result<()> {
    if cfg.role != want_role {
        bail!(
            "config role is {:?} but checker was started as {:?} — use the matching config file",
            cfg.role,
            want_role
        );
    }
    if cfg.uplink_protocol == TunnelProtocol::Quic
        || cfg.downlink_protocol == TunnelProtocol::Quic
    {
        bail!("checker mode is not supported with quic transport (same limitation as --check)");
    }
    if cfg.pre_shared_key.trim().is_empty() {
        bail!("pre_shared_key is empty — checker control channel authentication needs it");
    }
    if cfg.pre_shared_key.contains("change-this") {
        log::warn!(
            "pre_shared_key still looks like the example placeholder — set a real secret on both sides"
        );
    }
    if cfg.channel_capacity == 0 {
        bail!("channel_capacity must be > 0");
    }
    Ok(())
}

/// Verify the iperf3 binary exists and is executable, with a clear error.
pub fn check_iperf_bin(iperf_bin: &str) -> Result<PathBuf> {
    let is_executable = |p: &Path| -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(p)
                .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            p.is_file()
        }
    };

    if iperf_bin.contains('/') {
        let path = PathBuf::from(iperf_bin);
        if is_executable(&path) {
            return Ok(path);
        }
        bail!(
            "iperf3 binary not found or not executable: {} (install iperf3 or pass --iperf-bin <path>)",
            iperf_bin
        );
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(iperf_bin);
            if is_executable(&candidate) {
                return Ok(candidate);
            }
        }
    }
    bail!(
        "iperf3 binary '{}' not found in PATH — install it (e.g. apt install iperf3) or pass --iperf-bin <path>",
        iperf_bin
    )
}

/// Clone the config for one candidate: both sides spoof `candidate`,
/// expect the peer to spoof `candidate`, single tunnel.
pub fn candidate_config(cfg: &Config, candidate: Ipv4Addr) -> Config {
    let mut c = cfg.clone();
    c.spoofed_ip = candidate;
    c.spoofed_ip_pool = vec![candidate];
    c.peer_spoofed_ip = candidate;
    if !c.allowed_peers.contains(&candidate) {
        c.allowed_peers.push(candidate);
    }
    c.tunnel_count = 1;
    c
}

// ── Raw network plumbing (one pair for the whole run) ─────────────────────────

struct CheckerNet {
    sender: RawSender,
    /// Every validated incoming CandyPacket, from the one RawReceiver.
    packets_rx: mpsc::Receiver<InPacket>,
    data_ports: Option<Arc<Vec<u16>>>,
}

fn spawn_net(cfg: &Config, ips: &[Ipv4Addr]) -> Result<CheckerNet> {
    let sender = RawSender::spawn(cfg.io_channel_capacity, cfg.xor_cipher(), cfg.dpi_obfuscation())
        .context("spawn raw sender (CAP_NET_RAW / root required)")?;
    let data_ports = cfg.build_data_port_pool()?;
    let port_filter = PortFilter::new(cfg.data_port, data_ports.clone(), cfg.shuffle_port_range());

    // Allow the peer's real/configured spoof IPs plus every candidate, so
    // one receiver serves the whole list (no per-IP thread/fd leaks).
    let mut allowed: Vec<Ipv4Addr> = cfg.allowed_peers.clone();
    for ip in [cfg.peer_real_ip, cfg.peer_spoofed_ip] {
        if !allowed.contains(&ip) {
            allowed.push(ip);
        }
    }
    for ip in ips {
        if !allowed.contains(ip) {
            allowed.push(*ip);
        }
    }

    let mut receiver = RawReceiver::spawn(
        cfg.downlink_protocol,
        port_filter,
        cfg.icmp_id,
        cfg.random_icmp_id,
        allowed,
        cfg.mux_fec_config(),
        cfg.io_channel_capacity,
        cfg.xor_cipher(),
        cfg.dpi_obfuscation(),
    )
    .context("spawn raw receiver (CAP_NET_RAW / root required)")?;

    let (tx, rx): (mpsc::Sender<InPacket>, mpsc::Receiver<InPacket>) =
        mpsc::bounded(cfg.io_channel_capacity.max(1));
    tokio::spawn(async move {
        while let Some(pkt) = receiver.recv().await {
            if tx.send(pkt).await.is_err() {
                break;
            }
        }
    });

    Ok(CheckerNet {
        sender,
        packets_rx: rx,
        data_ports,
    })
}

impl CheckerNet {
    fn drain_stale(&self) {
        while self.packets_rx.try_recv().is_ok() {}
    }
}

fn mux_supported(cfg: &Config) -> bool {
    cfg.mux_fec_config().is_enabled()
        && matches!(
            cfg.uplink_protocol,
            TunnelProtocol::Udp
                | TunnelProtocol::Icmp
                | TunnelProtocol::Proto58
                | TunnelProtocol::Ipip
                | TunnelProtocol::Gre
        )
}

/// How CandyPackets leave this machine for one candidate: through the
/// mux/FEC framer when enabled (so the peer's receiver, which expects
/// mux frames, can decode probe packets too), otherwise plain — the
/// same framing the tunnel session itself will use.
#[derive(Clone)]
enum Egress {
    Mux(MuxFecSender),
    Plain,
}

fn make_egress(net: &CheckerNet, cfg: &Config) -> Result<(Egress, Option<MuxFecSender>)> {
    if mux_supported(cfg) {
        let addr = PeerAddr {
            local_spoof: cfg.spoofed_ip,
            peer_real: cfg.peer_real_ip,
            data_port: cfg.data_port,
            data_ports: net.data_ports.clone(),
            icmp_id: cfg.icmp_id,
            random_icmp_id: cfg.random_icmp_id,
            is_server: cfg.role == TunnelRole::Server,
        };
        let mux = MuxFecSender::spawn(
            cfg.mux_fec_config(),
            net.sender.clone(),
            addr,
            cfg.uplink_protocol,
            cfg.io_channel_capacity,
        )?;
        Ok((Egress::Mux(mux.clone()), Some(mux)))
    } else {
        Ok((Egress::Plain, None))
    }
}

impl Egress {
    async fn send(&self, net: &CheckerNet, cfg: &Config, pkt: CandyPacket) -> Result<()> {
        match self {
            Egress::Mux(mux) => mux.send(pkt).await,
            Egress::Plain => {
                let out = build_out_packet(cfg, pkt, &net.data_ports)?;
                net.sender.send(out).await
            }
        }
    }
}

/// Plain (non-mux) outgoing packet for `pkt`, source spoofed per config.
/// Mirrors `check::build_out_packet`, generalised to any packet kind.
fn build_out_packet(
    cfg: &Config,
    pkt: CandyPacket,
    data_ports: &Option<Arc<Vec<u16>>>,
) -> Result<OutPacket> {
    let seq = pkt.seq;
    let payload = pkt.encode();
    let data_port = crate::config::pick_data_port(cfg.data_port, data_ports);
    let src_ip = cfg.spoofed_ip;
    let dst_ip = cfg.peer_real_ip;
    match cfg.uplink_protocol {
        TunnelProtocol::Udp => Ok(OutPacket::Udp {
            src_ip,
            dst_ip,
            src_port: data_port,
            dst_port: data_port,
            payload,
        }),
        TunnelProtocol::Icmp => Ok(OutPacket::Icmp {
            src_ip,
            dst_ip,
            id: cfg.pick_icmp_id(),
            seq: (seq & 0xffff) as u16,
            payload,
        }),
        TunnelProtocol::Proto58 => Ok(OutPacket::Proto58 {
            src_ip,
            dst_ip,
            payload,
        }),
        TunnelProtocol::Tcp => Ok(OutPacket::Tcp {
            src_ip,
            dst_ip,
            src_port: data_port,
            dst_port: data_port,
            seq,
            ack: seq.wrapping_add(payload.len().max(1) as u32),
            flags: (TcpFlags::PSH | TcpFlags::ACK) as u8,
            payload,
        }),
        TunnelProtocol::Ipip => Ok(OutPacket::Ipip {
            src_ip,
            dst_ip,
            payload,
        }),
        TunnelProtocol::Gre => Ok(OutPacket::Gre {
            src_ip,
            dst_ip,
            payload,
        }),
        TunnelProtocol::Quic => bail!("checker mode does not support quic"),
    }
}

// ── Probe phase ───────────────────────────────────────────────────────────────

/// Client probe: send Syn spoofed as the candidate, wait for the server's
/// SynAck spoofed as the same candidate.  Returns latency in ms.
async fn probe_client(
    net: &CheckerNet,
    cfg: &Config,
    egress: &Egress,
    timeout: Duration,
    retries: u32,
) -> Result<Option<f64>> {
    let candidate = cfg.spoofed_ip;
    net.drain_stale();
    for attempt in 1..=retries.max(1) {
        let tunnel_id: u32 = rand::random();
        let seq: u32 = rand::random();
        let start = Instant::now();
        let mut syn = CandyPacket::new_syn(tunnel_id, seq);
        syn.payload = Bytes::from_static(PROBE_MARKER);
        egress
            .send(net, cfg, syn)
            .await
            .context("send probe Syn")?;
        let deadline = start + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, net.packets_rx.recv()).await {
                Ok(Ok(incoming)) => {
                    if incoming.src_ip == candidate
                        && incoming.pkt.kind == PacketKind::SynAck
                        && incoming.pkt.tunnel_id == tunnel_id
                        && incoming.pkt.payload.as_ref() == PROBE_MARKER
                    {
                        return Ok(Some(start.elapsed().as_secs_f64() * 1000.0));
                    }
                    // Stale/foreign packet: keep waiting until deadline.
                }
                Ok(Err(_)) => bail!("raw receiver closed during probe"),
                Err(_) => break, // attempt timed out
            }
        }
        log::debug!(
            "checker probe {} attempt {}/{} timed out",
            candidate,
            attempt,
            retries.max(1)
        );
    }
    Ok(None)
}

/// Server probe responder: answer every Syn from the candidate with a
/// SynAck spoofed as the same candidate, until aborted by the caller.
fn spawn_probe_responder(
    net_packets: mpsc::Receiver<InPacket>,
    net_sender: RawSender,
    data_ports: Option<Arc<Vec<u16>>>,
    cfg: Arc<Config>,
    egress: Egress,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let candidate = cfg.spoofed_ip;
        let net = CheckerNet {
            sender: net_sender,
            packets_rx: net_packets.clone(),
            data_ports,
        };
        while let Ok(incoming) = net_packets.recv().await {
            if incoming.src_ip != candidate
                || incoming.pkt.kind != PacketKind::Syn
                || incoming.pkt.payload.as_ref() != PROBE_MARKER
            {
                continue;
            }
            let mut ack = CandyPacket::new_syn_ack(
                incoming.pkt.tunnel_id,
                incoming.pkt.seq.wrapping_add(1),
            );
            ack.payload = Bytes::from_static(PROBE_MARKER);
            if let Err(e) = egress.send(&net, &cfg, ack).await {
                log::warn!("checker probe SynAck for {} failed: {}", candidate, e);
            }
        }
    })
}

// ── Tunnel session (one candidate) ────────────────────────────────────────────

struct Session {
    manager: TunnelManager,
    tunnel_id: Option<u32>,
    tasks: Vec<JoinHandle<()>>,
    // Kept alive for the session; dropped on teardown.
    _tun: Arc<TunDevice>,
    _pool: TunnelPool,
}

async fn start_session(
    net: &CheckerNet,
    cfg: Arc<Config>,
    mux_fec: Option<MuxFecSender>,
    is_server: bool,
    forward_ports: Vec<u16>,
) -> Result<Session> {
    let candidate = cfg.spoofed_ip;
    let tun_mtu = if cfg.tun_mtu == 0 {
        cfg.mtu
    } else {
        cfg.tun_mtu.min(cfg.mtu)
    };
    let tun = Arc::new(
        TunDevice::create(
            &cfg.tun_name,
            cfg.tun_ip,
            cfg.tun_peer_ip,
            cfg.tun_netmask,
            tun_mtu,
        )
        .with_context(|| {
            format!(
                "create TUN {} (CAP_NET_ADMIN / root required; is another CandyTunnel using it?)",
                cfg.tun_name
            )
        })?,
    );
    let pool = TunnelPool::new();

    let (net_to_tun_tx, net_to_tun_rx): (mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>) =
        mpsc::bounded(cfg.channel_capacity.max(1));

    let mut tasks: Vec<JoinHandle<()>> = Vec::new();

    // tunnel -> TUN writer (own copy so we get an abort handle;
    // tun_bridge::spawn_tun_writer does not return one).
    {
        let tun = tun.clone();
        tasks.push(tokio::spawn(async move {
            while let Ok(pkt) = net_to_tun_rx.recv().await {
                if let Err(e) = tun.write_packet(&pkt).await {
                    log::warn!("checker tun write: {}", e);
                }
            }
        }));
    }

    // TUN -> tunnel reader.  On the client the forward filter only lets
    // the iperf port through (iperf originates locally, so no iptables
    // NAT / PortForwardGuard is applied); the server forwards everything
    // so iperf replies (ephemeral destination ports) get back.
    {
        let tun = tun.clone();
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(e) = run_tun_reader(tun, pool, &forward_ports).await {
                log::warn!("checker tun reader stopped: {}", e);
            }
        }));
    }

    let peer_addr = PeerAddr {
        local_spoof: candidate,
        peer_real: cfg.peer_real_ip,
        data_port: cfg.data_port,
        data_ports: net.data_ports.clone(),
        icmp_id: cfg.icmp_id,
        random_icmp_id: cfg.random_icmp_id,
        is_server,
    };
    let manager = TunnelManager::new(
        PacketSender::Raw {
            sender: net.sender.clone(),
            addr: peer_addr,
            mux_fec,
        },
        cfg.clone(),
    );

    // Incoming dispatch: only packets spoofed as the current candidate
    // belong to this session.
    {
        let manager = manager.clone();
        let pool = pool.clone();
        let packets_rx = net.packets_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut current_tunnel: Option<u32> = None;
            while let Ok(incoming) = packets_rx.recv().await {
                if incoming.src_ip != candidate {
                    continue;
                }
                // Late/duplicated probe packets are not session tunnels.
                if incoming.pkt.kind == PacketKind::Syn
                    && incoming.pkt.payload.as_ref() == PROBE_MARKER
                {
                    continue;
                }
                match manager.handle_incoming(incoming.src_ip, incoming.pkt).await {
                    Ok(Some((syn_pkt, src_ip))) => {
                        if !is_server {
                            continue;
                        }
                        if current_tunnel == Some(syn_pkt.tunnel_id) {
                            // Duplicate of the Syn we already accepted.
                            continue;
                        }
                        if let Some(old) = current_tunnel.take() {
                            // Client retried its handshake with a new
                            // tunnel id: drop the abandoned tunnel so
                            // the pool only ever holds the live one.
                            pool.remove_tunnel(old).await;
                            manager.close_tunnel(old).await;
                        }
                        match manager.accept_syn(syn_pkt, src_ip).await {
                            Ok((tid, app_rx, net_tx)) => {
                                current_tunnel = Some(tid);
                                pool.add_tunnel(tid, net_tx).await;
                                let tx = net_to_tun_tx.clone();
                                tokio::spawn(async move {
                                    while let Ok(pkt) = app_rx.recv().await {
                                        if tx.send(pkt).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                                log::info!("checker tunnel {} ready (spoof {})", tid, candidate);
                            }
                            Err(e) => log::warn!("checker accept_syn: {}", e),
                        }
                    }
                    Ok(None) => {}
                    Err(e) => log::warn!("checker handle_incoming: {}", e),
                }
            }
        }));
    }

    // Heartbeat / cleanup tick, same cadence as app.rs.
    {
        let manager = manager.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if let Err(e) = manager.tick().await {
                    log::warn!("checker tick: {}", e);
                }
            }
        }));
    }

    Ok(Session {
        manager,
        tunnel_id: None,
        tasks,
        _tun: tun,
        _pool: pool,
    })
}

impl Session {
    /// Client side: open the single tunnel and wait for establishment.
    /// Retries with a fresh tunnel id if the Syn/SynAck is lost
    /// (TunnelManager does not retransmit Syn on its own).
    async fn open_client_tunnel(&mut self, cfg: &Config) -> Result<()> {
        let mut last_err = None;
        for attempt in 1..=3 {
            let (tid, app_rx, net_tx) = self.manager.open_tunnel().await?;
            if self
                .manager
                .wait_established(tid, HANDSHAKE_TIMEOUT / 3)
                .await
            {
                self.tunnel_id = Some(tid);
                return self.finish_open_client_tunnel(tid, app_rx, net_tx).await;
            }
            log::warn!(
                "checker tunnel handshake attempt {}/3 timed out (spoof {})",
                attempt,
                cfg.spoofed_ip
            );
            self.manager.close_tunnel(tid).await;
            drop(app_rx);
            drop(net_tx);
            last_err = Some(anyhow!(
                "tunnel handshake timed out after {:?} (spoof {})",
                HANDSHAKE_TIMEOUT,
                cfg.spoofed_ip
            ));
        }
        Err(last_err.unwrap())
    }

    async fn finish_open_client_tunnel(
        &mut self,
        tid: u32,
        app_rx: mpsc::Receiver<Bytes>,
        net_tx: mpsc::Sender<Bytes>,
    ) -> Result<()> {
        self._pool.add_tunnel(tid, net_tx).await;
        // app_rx -> TUN: reuse the writer channel via a forwarding task.
        // The writer task owns the receiving end; forward through the
        // pool-side channel created in start_session by way of a fresh
        // bridge task writing directly to the TUN device.
        let tun = self._tun.clone();
        self.tasks.push(tokio::spawn(async move {
            while let Ok(pkt) = app_rx.recv().await {
                if let Err(e) = tun.write_packet(&pkt).await {
                    log::warn!("checker tun write: {}", e);
                }
            }
        }));
        Ok(())
    }

    async fn teardown(mut self) {
        if let Some(tid) = self.tunnel_id.take() {
            self.manager.close_tunnel(tid).await;
        }
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        // Drop manager/pool/TUN (fields drop with self), then give the
        // TUN reader thread a moment to notice and close its fd so the
        // interface name is free for the next candidate.
        drop(self);
        tokio::time::sleep(SESSION_SETTLE).await;
    }
}

// ── iperf3 ────────────────────────────────────────────────────────────────────

/// Parse `iperf3 -J` client output into Mbps.  Prefers
/// `end.sum_received` (what actually arrived), falls back to
/// `end.sum_sent`.  Works for both normal and `-R` runs because iperf3
/// reports both sums from the client's point of view either way.
pub fn parse_iperf_mbps(json_text: &str) -> Result<f64> {
    let value: serde_json::Value =
        serde_json::from_str(json_text).context("parse iperf3 JSON output")?;
    if let Some(error) = value.get("error").and_then(|e| e.as_str()) {
        if !error.is_empty() {
            bail!("iperf3 error: {}", error);
        }
    }
    let end = value
        .get("end")
        .ok_or_else(|| anyhow!("iperf3 JSON has no \"end\" section"))?;
    for key in ["sum_received", "sum_sent"] {
        if let Some(bps) = end
            .get(key)
            .and_then(|s| s.get("bits_per_second"))
            .and_then(|b| b.as_f64())
        {
            if bps > 0.0 {
                return Ok(bps / 1_000_000.0);
            }
        }
    }
    bail!("iperf3 JSON has no usable bits_per_second in end.sum_received/sum_sent")
}

async fn run_iperf_client(
    iperf_bin: &Path,
    cfg: &Config,
    iperf_port: u16,
    iperf_time_secs: u64,
    direction: IperfDirection,
) -> Result<f64> {
    let mut cmd = Command::new(iperf_bin);
    cmd.arg("-c")
        .arg(cfg.tun_peer_ip.to_string())
        .arg("-B")
        .arg(cfg.tun_ip.to_string())
        .arg("-p")
        .arg(iperf_port.to_string())
        .arg("-t")
        .arg(iperf_time_secs.to_string())
        .arg("--connect-timeout")
        .arg("10000")
        .arg("-J")
        .kill_on_drop(true);
    if direction == IperfDirection::Download {
        cmd.arg("-R");
    }
    log::info!(
        "checker iperf3 {}: {} -c {} -B {} -p {} -t {}{}",
        direction,
        iperf_bin.display(),
        cfg.tun_peer_ip,
        cfg.tun_ip,
        iperf_port,
        iperf_time_secs,
        if direction == IperfDirection::Download {
            " -R"
        } else {
            ""
        }
    );
    let output = tokio::time::timeout(
        Duration::from_secs(iperf_time_secs + 30),
        cmd.output(),
    )
    .await
    .map_err(|_| anyhow!("iperf3 {} timed out", direction))?
    .context("run iperf3 client")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() && stdout.trim().is_empty() {
        bail!(
            "iperf3 {} exited with {}: {}",
            direction,
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    parse_iperf_mbps(&stdout)
        .with_context(|| format!("iperf3 {} result", direction))
}

fn spawn_iperf_server(iperf_bin: &Path, cfg: &Config, iperf_port: u16) -> Result<Child> {
    log::info!(
        "checker iperf3 server: {} -s -1 -B {} -p {}",
        iperf_bin.display(),
        cfg.tun_ip,
        iperf_port
    );
    Command::new(iperf_bin)
        .arg("-s")
        .arg("-1")
        .arg("-B")
        .arg(cfg.tun_ip.to_string())
        .arg("-p")
        .arg(iperf_port.to_string())
        .kill_on_drop(true)
        .spawn()
        .context("spawn iperf3 server")
}

async fn wait_iperf_server(child: &mut Child, timeout: Duration) -> bool {
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => status.success(),
        Ok(Err(e)) => {
            log::warn!("checker iperf3 server wait: {}", e);
            false
        }
        Err(_) => {
            log::warn!("checker iperf3 server did not exit in time, killing it");
            let _ = child.kill().await;
            false
        }
    }
}

// ── Server ────────────────────────────────────────────────────────────────────

pub async fn run_checker_server(cfg: Arc<Config>, opts: CheckerServerOptions) -> Result<()> {
    validate_common(&cfg, TunnelRole::Server)?;
    let iperf_bin = check_iperf_bin(&opts.iperf_bin)?;
    let list = read_ip_list(&opts.ips_path)?;
    let ips = list.ips;
    log::info!(
        "checker server: {} candidate IPs from {}, real={} peer={}",
        ips.len(),
        opts.ips_path,
        cfg.real_ip,
        cfg.peer_real_ip
    );

    let net = spawn_net(&cfg, &ips)?;

    let bind_ip = opts.control_bind.unwrap_or(cfg.real_ip);
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(bind_ip), opts.control_port))
        .await
        .with_context(|| {
            format!(
                "bind checker control channel on {}:{}",
                bind_ip, opts.control_port
            )
        })?;
    log::info!(
        "checker server waiting for client on {}:{} (start checker client on the other machine)",
        bind_ip,
        opts.control_port
    );

    let accept = listener.accept();
    let (stream, peer_addr) = if opts.accept_timeout_secs == 0 {
        accept.await.context("accept checker client")?
    } else {
        tokio::time::timeout(Duration::from_secs(opts.accept_timeout_secs), accept)
            .await
            .map_err(|_| {
                anyhow!(
                    "no checker client connected within {}s",
                    opts.accept_timeout_secs
                )
            })?
            .context("accept checker client")?
    };
    if !opts.allow_any_control_peer && peer_addr.ip() != IpAddr::V4(cfg.peer_real_ip) {
        bail!(
            "checker control connection from unexpected address {} (expected peer_real_ip {}; use --allow-any-control-peer to override)",
            peer_addr.ip(),
            cfg.peer_real_ip
        );
    }
    log::info!("checker client connected from {}", peer_addr);

    let mut conn = ControlConn::new(stream);
    let hello = server_handshake(&mut conn, &cfg.pre_shared_key, &ips, opts.iperf_port).await?;
    let ControlMsg::Hello {
        probe_timeout_ms,
        probe_retries,
        iperf_time_secs,
        ..
    } = hello
    else {
        unreachable!("server_handshake only returns Hello");
    };
    log::info!(
        "checker client authenticated; probe {}x{}ms, iperf {}s/direction",
        probe_retries,
        probe_timeout_ms,
        iperf_time_secs
    );

    let probe_wait = Duration::from_millis(probe_timeout_ms)
        .saturating_mul(probe_retries.max(1))
        + Duration::from_secs(30);
    let idle_wait = Duration::from_secs(iperf_time_secs + 300);

    loop {
        let msg = match conn.recv(idle_wait).await {
            Ok(Some(msg)) => msg,
            Ok(None) => {
                log::warn!("checker client disconnected; server exiting");
                return Ok(());
            }
            Err(e) => {
                log::warn!("checker control channel error: {}; server exiting", e);
                return Err(e);
            }
        };
        match msg {
            ControlMsg::Done => {
                let _ = conn.send(&ControlMsg::Bye).await;
                log::info!("checker server done");
                return Ok(());
            }
            ControlMsg::TryIp { index, ip } => {
                handle_try_ip_server(
                    &mut conn,
                    &net,
                    &cfg,
                    &ips,
                    &iperf_bin,
                    opts.iperf_port,
                    iperf_time_secs,
                    probe_wait,
                    index,
                    ip,
                )
                .await?;
            }
            other => {
                let _ = conn
                    .send(&ControlMsg::Fatal {
                        error: format!("unexpected message {:?}", other),
                    })
                    .await;
                bail!("unexpected control message from client: {:?}", other);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_try_ip_server(
    conn: &mut ControlConn,
    net: &CheckerNet,
    cfg: &Arc<Config>,
    ips: &[Ipv4Addr],
    iperf_bin: &Path,
    iperf_port: u16,
    iperf_time_secs: u64,
    probe_wait: Duration,
    index: usize,
    ip: Ipv4Addr,
) -> Result<()> {
    if !is_candidate(ips, ip) {
        log::warn!(
            "checker server rejecting {}: not in its own IP list",
            ip
        );
        conn.send(&ControlMsg::Rejected {
            index,
            reason: format!("{} is not in the server's IP list", ip),
        })
        .await?;
        return Ok(());
    }

    let cfg_i = Arc::new(candidate_config(cfg, ip));
    log::info!("[{}/{}] checker trying spoof {}", index + 1, ips.len(), ip);
    net.drain_stale();
    let (egress, mux_fec) = make_egress(net, &cfg_i)?;
    let responder = spawn_probe_responder(
        net.packets_rx.clone(),
        net.sender.clone(),
        net.data_ports.clone(),
        cfg_i.clone(),
        egress,
    );
    conn.send(&ControlMsg::Ready { index, ip }).await?;

    let probe_msg = conn.expect(probe_wait, "probe result").await;
    responder.abort();
    let _ = responder.await;
    let reachable = match probe_msg? {
        ControlMsg::ProbeResult {
            index: i,
            reachable,
            latency_ms,
        } if i == index => {
            log::info!(
                "checker probe {} reachable={} latency={:?}ms",
                ip,
                reachable,
                latency_ms
            );
            reachable
        }
        other => bail!("expected probe result for {}, got {:?}", ip, other),
    };

    if !reachable {
        conn.send(&ControlMsg::Ack { index }).await?;
        return Ok(());
    }

    // Bring up the real tunnel session for this candidate.
    net.drain_stale();
    let session = match start_session(net, cfg_i.clone(), mux_fec, true, Vec::new()).await {
        Ok(session) => session,
        Err(e) => {
            log::warn!("checker session for {} failed to start: {}", ip, e);
            conn.send(&ControlMsg::SessionError {
                index,
                error: format!("{:#}", e),
            })
            .await?;
            // Client answers with AbortIp; acknowledge to stay in sync.
            match conn.expect(CONTROL_REPLY_TIMEOUT, "abort").await? {
                ControlMsg::AbortIp { .. } => {
                    conn.send(&ControlMsg::Ack { index }).await?;
                    return Ok(());
                }
                other => bail!("expected abort after session error, got {:?}", other),
            }
        }
    };
    conn.send(&ControlMsg::SessionReady { index }).await?;

    // iperf directions until the client finishes or aborts this IP.
    let result = server_iperf_loop(
        conn,
        &cfg_i,
        iperf_bin,
        iperf_port,
        iperf_time_secs,
        index,
    )
    .await;
    session.teardown().await;
    match result? {
        ServerIpOutcome::Finished => {
            conn.send(&ControlMsg::Finished { index }).await?;
        }
        ServerIpOutcome::Aborted => {
            conn.send(&ControlMsg::Ack { index }).await?;
        }
    }
    Ok(())
}

enum ServerIpOutcome {
    Finished,
    Aborted,
}

async fn server_iperf_loop(
    conn: &mut ControlConn,
    cfg_i: &Arc<Config>,
    iperf_bin: &Path,
    iperf_port: u16,
    iperf_time_secs: u64,
    index: usize,
) -> Result<ServerIpOutcome> {
    loop {
        let msg = conn
            .expect(
                Duration::from_secs(iperf_time_secs + 120),
                "start iperf / finish / abort",
            )
            .await?;
        match msg {
            ControlMsg::FinishIp { index: i } if i == index => {
                return Ok(ServerIpOutcome::Finished)
            }
            ControlMsg::AbortIp { index: i, error } if i == index => {
                log::warn!("checker client aborted {}: {}", cfg_i.spoofed_ip, error);
                return Ok(ServerIpOutcome::Aborted);
            }
            ControlMsg::StartIperf {
                index: i,
                direction,
            } if i == index => {
                let mut child = match spawn_iperf_server(iperf_bin, cfg_i, iperf_port) {
                    Ok(mut child) => {
                        // Give iperf3 a moment to bind the TUN IP; do not
                        // probe-connect, that would consume the one-off
                        // server.  Just confirm it did not die instantly.
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        match child.try_wait() {
                            Ok(Some(status)) => {
                                conn.send(&ControlMsg::IperfReady {
                                    index,
                                    direction,
                                    ok: false,
                                    error: format!(
                                        "iperf3 server exited immediately ({}) — is {}:{} free?",
                                        status, cfg_i.tun_ip, iperf_port
                                    ),
                                })
                                .await?;
                                None
                            }
                            Ok(None) => {
                                conn.send(&ControlMsg::IperfReady {
                                    index,
                                    direction,
                                    ok: true,
                                    error: String::new(),
                                })
                                .await?;
                                Some(child)
                            }
                            Err(e) => {
                                conn.send(&ControlMsg::IperfReady {
                                    index,
                                    direction,
                                    ok: false,
                                    error: format!("iperf3 server wait failed: {}", e),
                                })
                                .await?;
                                None
                            }
                        }
                    }
                    Err(e) => {
                        conn.send(&ControlMsg::IperfReady {
                            index,
                            direction,
                            ok: false,
                            error: format!("{:#}", e),
                        })
                        .await?;
                        None
                    }
                };

                let done = conn
                    .expect(
                        Duration::from_secs(iperf_time_secs + 90),
                        "iperf done",
                    )
                    .await?;
                let client_ok = match done {
                    ControlMsg::IperfDone {
                        index: i,
                        direction: d,
                        ok,
                        mbps,
                        error,
                    } if i == index && d == direction => {
                        log::info!(
                            "checker iperf {} {} ok={} mbps={:?} {}",
                            cfg_i.spoofed_ip,
                            direction,
                            ok,
                            mbps,
                            error
                        );
                        ok
                    }
                    other => bail!("expected iperf done, got {:?}", other),
                };
                let server_ok = match child.as_mut() {
                    Some(child) => {
                        wait_iperf_server(child, Duration::from_secs(20)).await
                    }
                    None => false,
                };
                conn.send(&ControlMsg::IperfAck {
                    index,
                    direction,
                    ok: client_ok && server_ok,
                })
                .await?;
            }
            other => bail!("unexpected control message during iperf phase: {:?}", other),
        }
    }
}

// ── Client ────────────────────────────────────────────────────────────────────

pub async fn run_checker_client(
    cfg: Arc<Config>,
    opts: CheckerClientOptions,
) -> Result<Vec<CheckResult>> {
    validate_common(&cfg, TunnelRole::Client)?;
    let iperf_bin = check_iperf_bin(&opts.iperf_bin)?;
    let list = read_ip_list(&opts.ips_path)?;
    let ips = list.ips;
    log::info!(
        "checker client: {} candidate IPs from {}, real={} peer={}",
        ips.len(),
        opts.ips_path,
        cfg.real_ip,
        cfg.peer_real_ip
    );

    let net = spawn_net(&cfg, &ips)?;

    // Results CSV is written incrementally so progress survives a crash.
    let mut csv = std::fs::File::create(&opts.out_path)
        .with_context(|| format!("create results file {}", opts.out_path))?;
    writeln!(csv, "{}", CheckResult::csv_header())?;
    csv.flush()?;

    let host = opts.control_host.unwrap_or(cfg.peer_real_ip);
    let stream = connect_control(host, opts.control_port, opts.connect_timeout_secs).await?;
    let mut conn = ControlConn::new(stream);
    client_handshake(
        &mut conn,
        &cfg.pre_shared_key,
        ControlMsg::Hello {
            version: CHECKER_PROTOCOL_VERSION,
            mac: String::new(), // filled in by client_handshake
            ips_count: ips.len(),
            ips_hash: ip_list_hash(&ips),
            probe_timeout_ms: opts.probe_timeout.as_millis() as u64,
            probe_retries: opts.probe_retries,
            iperf_time_secs: opts.iperf_time_secs,
            iperf_port: opts.iperf_port,
        },
        &ips,
    )
    .await?;
    log::info!("checker server authenticated; starting sweep of {} IPs", ips.len());

    let mut results: Vec<CheckResult> = Vec::with_capacity(ips.len());
    for (index, ip) in ips.iter().enumerate() {
        let result = check_one_ip_client(
            &mut conn,
            &net,
            &cfg,
            &iperf_bin,
            &opts,
            index,
            *ip,
            ips.len(),
        )
        .await?;
        println!(
            "[{}/{}] {} {} latency={} upload={} download={}{}",
            index + 1,
            ips.len(),
            result.ip,
            result.status,
            result
                .latency_ms
                .map(|v| format!("{:.1}ms", v))
                .unwrap_or_else(|| "-".to_string()),
            result
                .upload_mbps
                .map(|v| format!("{:.1}Mbps", v))
                .unwrap_or_else(|| "-".to_string()),
            result
                .download_mbps
                .map(|v| format!("{:.1}Mbps", v))
                .unwrap_or_else(|| "-".to_string()),
            if result.error.is_empty() {
                String::new()
            } else {
                format!(" ({})", result.error)
            }
        );
        writeln!(csv, "{}", result.to_csv_row())?;
        csv.flush()?;
        results.push(result);
    }

    conn.send(&ControlMsg::Done).await?;
    let _ = conn.recv(CONTROL_REPLY_TIMEOUT).await;

    if let Some(json_path) = &opts.json_path {
        let text = serde_json::to_string_pretty(&results).context("serialize results JSON")?;
        std::fs::write(json_path, text)
            .with_context(|| format!("write results JSON {}", json_path))?;
    }

    print_summary(&results, &opts.out_path);
    Ok(results)
}

async fn connect_control(host: Ipv4Addr, port: u16, timeout_secs: u64) -> Result<TcpStream> {
    let addr = SocketAddr::new(IpAddr::V4(host), port);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => {
                if Instant::now() >= deadline {
                    bail!(
                        "cannot connect to checker server at {}:{} ({}) — is `checker server` running there?",
                        host,
                        port,
                        e
                    );
                }
                log::info!(
                    "checker server at {}:{} not reachable yet ({}), retrying…",
                    host,
                    port,
                    e
                );
            }
            Err(_) => {
                if Instant::now() >= deadline {
                    bail!(
                        "timed out connecting to checker server at {}:{} — is `checker server` running there?",
                        host,
                        port
                    );
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn check_one_ip_client(
    conn: &mut ControlConn,
    net: &CheckerNet,
    cfg: &Arc<Config>,
    iperf_bin: &Path,
    opts: &CheckerClientOptions,
    index: usize,
    ip: Ipv4Addr,
    total: usize,
) -> Result<CheckResult> {
    let mut result = CheckResult::new(ip, "error");
    log::info!("[{}/{}] checker trying spoof {}", index + 1, total, ip);

    conn.send(&ControlMsg::TryIp { index, ip }).await?;
    match conn.expect(CONTROL_REPLY_TIMEOUT, "ready").await? {
        ControlMsg::Ready { index: i, .. } if i == index => {}
        ControlMsg::Rejected { reason, .. } => {
            result.error = reason;
            return Ok(result);
        }
        other => bail!("expected ready for {}, got {:?}", ip, other),
    }

    let cfg_i = Arc::new(candidate_config(cfg, ip));
    let (egress, mux_fec) = make_egress(net, &cfg_i)?;
    let latency = match probe_client(net, &cfg_i, &egress, opts.probe_timeout, opts.probe_retries)
        .await
    {
        Ok(latency) => latency,
        Err(e) => {
            log::warn!("checker probe {} error: {}", ip, e);
            result.error = format!("probe error: {:#}", e);
            None
        }
    };
    result.latency_ms = latency;
    conn.send(&ControlMsg::ProbeResult {
        index,
        reachable: latency.is_some(),
        latency_ms: latency,
    })
    .await?;

    if latency.is_none() {
        match conn.expect(CONTROL_REPLY_TIMEOUT, "ack").await? {
            ControlMsg::Ack { index: i } if i == index => {}
            other => bail!("expected ack for unreachable {}, got {:?}", ip, other),
        }
        result.status = "unreachable".to_string();
        return Ok(result);
    }

    // Server brings its session up first, then we bring ours up.
    match conn
        .expect(CONTROL_REPLY_TIMEOUT, "session ready")
        .await?
    {
        ControlMsg::SessionReady { index: i } if i == index => {}
        ControlMsg::SessionError { error, .. } => {
            conn.send(&ControlMsg::AbortIp {
                index,
                error: error.clone(),
            })
            .await?;
            let _ = conn.expect(CONTROL_REPLY_TIMEOUT, "ack").await?;
            result.error = format!("server session failed: {}", error);
            return Ok(result);
        }
        other => bail!("expected session ready for {}, got {:?}", ip, other),
    }

    net.drain_stale();
    let session_result = async {
        let mut session = start_session(
            net,
            cfg_i.clone(),
            mux_fec,
            false,
            vec![opts.iperf_port],
        )
        .await?;
        if let Err(e) = session.open_client_tunnel(&cfg_i).await {
            session.teardown().await;
            return Err(e);
        }
        Ok::<Session, anyhow::Error>(session)
    }
    .await;
    let session = match session_result {
        Ok(session) => session,
        Err(e) => {
            conn.send(&ControlMsg::AbortIp {
                index,
                error: format!("{:#}", e),
            })
            .await?;
            let _ = conn.expect(CONTROL_REPLY_TIMEOUT, "ack").await?;
            result.error = format!("client session failed: {:#}", e);
            return Ok(result);
        }
    };

    // iperf3 upload, then download, each against a fresh one-off server.
    let mut errors: Vec<String> = Vec::new();
    for direction in [IperfDirection::Upload, IperfDirection::Download] {
        match run_one_iperf_direction(conn, iperf_bin, &cfg_i, opts, index, direction).await {
            Ok(mbps) => match direction {
                IperfDirection::Upload => result.upload_mbps = Some(mbps),
                IperfDirection::Download => result.download_mbps = Some(mbps),
            },
            Err(e) => {
                // Control-channel failures are fatal to the whole run
                // (the two sides can no longer stay in sync); iperf
                // failures are recorded and the sweep continues.  The
                // distinction is made inside run_one_iperf_direction by
                // only returning Err for iperf-level problems and
                // propagating control errors with a marker.
                if e.to_string().contains(CONTROL_FATAL_MARKER) {
                    session.teardown().await;
                    return Err(e);
                }
                errors.push(format!("{}: {:#}", direction, e));
            }
        }
    }

    conn.send(&ControlMsg::FinishIp { index }).await?;
    let finished = conn.expect(CONTROL_REPLY_TIMEOUT, "finished").await;
    session.teardown().await;
    match finished? {
        ControlMsg::Finished { index: i } if i == index => {}
        other => bail!("expected finished for {}, got {:?}", ip, other),
    }

    result.status = match (result.upload_mbps, result.download_mbps) {
        (Some(_), Some(_)) => "ok",
        (Some(_), None) | (None, Some(_)) => "partial",
        (None, None) => "iperf_failed",
    }
    .to_string();
    result.error = errors.join("; ");
    Ok(result)
}

const CONTROL_FATAL_MARKER: &str = "checker-control-fatal";

async fn run_one_iperf_direction(
    conn: &mut ControlConn,
    iperf_bin: &Path,
    cfg_i: &Arc<Config>,
    opts: &CheckerClientOptions,
    index: usize,
    direction: IperfDirection,
) -> Result<f64> {
    conn.send(&ControlMsg::StartIperf { index, direction })
        .await
        .map_err(|e| anyhow!("{}: {:#}", CONTROL_FATAL_MARKER, e))?;
    let ready = conn
        .expect(CONTROL_REPLY_TIMEOUT, "iperf ready")
        .await
        .map_err(|e| anyhow!("{}: {:#}", CONTROL_FATAL_MARKER, e))?;
    let server_ready = match ready {
        ControlMsg::IperfReady {
            index: i,
            direction: d,
            ok,
            error,
        } if i == index && d == direction => {
            if ok {
                Ok(())
            } else {
                Err(anyhow!("server iperf3 failed to start: {}", error))
            }
        }
        other => {
            return Err(anyhow!(
                "{}: expected iperf ready, got {:?}",
                CONTROL_FATAL_MARKER,
                other
            ))
        }
    };

    let outcome = match server_ready {
        Ok(()) => {
            run_iperf_client(
                iperf_bin,
                cfg_i,
                opts.iperf_port,
                opts.iperf_time_secs,
                direction,
            )
            .await
        }
        Err(e) => Err(e),
    };

    conn.send(&ControlMsg::IperfDone {
        index,
        direction,
        ok: outcome.is_ok(),
        mbps: outcome.as_ref().ok().copied(),
        error: outcome
            .as_ref()
            .err()
            .map(|e| format!("{:#}", e))
            .unwrap_or_default(),
    })
    .await
    .map_err(|e| anyhow!("{}: {:#}", CONTROL_FATAL_MARKER, e))?;

    match conn
        .expect(
            Duration::from_secs(opts.iperf_time_secs + 90),
            "iperf ack",
        )
        .await
        .map_err(|e| anyhow!("{}: {:#}", CONTROL_FATAL_MARKER, e))?
    {
        ControlMsg::IperfAck {
            index: i,
            direction: d,
            ..
        } if i == index && d == direction => {}
        other => {
            return Err(anyhow!(
                "{}: expected iperf ack, got {:?}",
                CONTROL_FATAL_MARKER,
                other
            ))
        }
    }

    outcome
}

fn print_summary(results: &[CheckResult], out_path: &str) {
    let reachable = results.iter().filter(|r| r.latency_ms.is_some()).count();
    let tested = results.iter().filter(|r| r.score().is_some()).count();
    println!();
    println!(
        "checker done: {} total, {} reachable, {} fully tested (upload+download)",
        results.len(),
        reachable,
        tested
    );
    let mut ranked: Vec<&CheckResult> = results.iter().filter(|r| r.score().is_some()).collect();
    ranked.sort_by(|a, b| {
        b.score()
            .unwrap_or(0.0)
            .partial_cmp(&a.score().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    if !ranked.is_empty() {
        println!("top IPs by min(upload, download):");
        for r in ranked.iter().take(10) {
            println!(
                "  {}  up {:.1} Mbps  down {:.1} Mbps  latency {:.1}ms",
                r.ip,
                r.upload_mbps.unwrap_or(0.0),
                r.download_mbps.unwrap_or(0.0),
                r.latency_ms.unwrap_or(0.0)
            );
        }
    }
    println!("results written to {}", out_path);
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_list_parsing_comments_dupes_invalid() {
        let list = parse_ip_list(
            "# candidates\n\
             1.2.3.4\n\
             \n\
             5.6.7.8   # inline comment\n\
             1.2.3.4\n\
             not-an-ip\n\
             999.1.1.1\n\
             9.9.9.9\n",
        );
        assert_eq!(
            list.ips,
            vec![
                Ipv4Addr::new(1, 2, 3, 4),
                Ipv4Addr::new(5, 6, 7, 8),
                Ipv4Addr::new(9, 9, 9, 9),
            ]
        );
        assert_eq!(list.invalid.len(), 2);
        assert!(list.invalid.iter().any(|l| l.contains("not-an-ip")));
    }

    #[test]
    fn ip_list_cidr_expansion_and_cap() {
        let list = parse_ip_list("10.0.0.0/30\n10.0.0.1\n192.168.1.7/32\n");
        assert_eq!(
            list.ips,
            vec![
                Ipv4Addr::new(10, 0, 0, 0),
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
                Ipv4Addr::new(10, 0, 0, 3),
                Ipv4Addr::new(192, 168, 1, 7),
            ]
        );
        assert!(list.invalid.is_empty());

        // /8 would expand to 16M addresses: reported invalid, not expanded.
        let list = parse_ip_list("10.0.0.0/8\n1.1.1.1\n");
        assert_eq!(list.ips, vec![Ipv4Addr::new(1, 1, 1, 1)]);
        assert_eq!(list.invalid.len(), 1);

        // Host bits set in the base address are masked off.
        let list = parse_ip_list("10.0.0.5/30\n");
        assert_eq!(list.ips[0], Ipv4Addr::new(10, 0, 0, 4));
        assert_eq!(list.ips.len(), 4);
    }

    #[test]
    fn iperf_json_upload_and_download() {
        // Upload: sum_received is what the server got.
        let upload = r#"{
            "start": {"connected": []},
            "end": {
                "sum_sent":     {"bits_per_second": 95000000.0},
                "sum_received": {"bits_per_second": 90000000.0}
            }
        }"#;
        assert_eq!(parse_iperf_mbps(upload).unwrap(), 90.0);

        // Download (-R): same shape, sum_received is what the client got.
        let download = r#"{
            "end": {
                "sum_sent":     {"bits_per_second": 120000000.0},
                "sum_received": {"bits_per_second": 110000000.0}
            }
        }"#;
        assert_eq!(parse_iperf_mbps(download).unwrap(), 110.0);

        // Fallback to sum_sent when sum_received is missing/zero.
        let fallback = r#"{"end": {"sum_sent": {"bits_per_second": 50000000.0}}}"#;
        assert_eq!(parse_iperf_mbps(fallback).unwrap(), 50.0);
    }

    #[test]
    fn iperf_json_errors() {
        assert!(parse_iperf_mbps(r#"{"error": "unable to connect"}"#).is_err());
        assert!(parse_iperf_mbps(r#"{"end": {}}"#).is_err());
        assert!(parse_iperf_mbps("not json").is_err());
        assert!(parse_iperf_mbps(
            r#"{"end": {"sum_received": {"bits_per_second": 0.0}}}"#
        )
        .is_err());
    }

    #[test]
    fn control_msg_roundtrip() {
        let msgs = vec![
            ControlMsg::TryIp {
                index: 3,
                ip: Ipv4Addr::new(1, 2, 3, 4),
            },
            ControlMsg::ProbeResult {
                index: 3,
                reachable: true,
                latency_ms: Some(12.5),
            },
            ControlMsg::StartIperf {
                index: 3,
                direction: IperfDirection::Download,
            },
            ControlMsg::IperfDone {
                index: 3,
                direction: IperfDirection::Upload,
                ok: true,
                mbps: Some(90.0),
                error: String::new(),
            },
            ControlMsg::Done,
        ];
        for msg in msgs {
            let line = serde_json::to_string(&msg).unwrap();
            let back: ControlMsg = serde_json::from_str(&line).unwrap();
            assert_eq!(msg, back);
        }
        // Wire format is tagged, line-delimited JSON.
        let line = serde_json::to_string(&ControlMsg::Done).unwrap();
        assert_eq!(line, r#"{"type":"done"}"#);
    }

    #[test]
    fn hmac_auth_accept_and_reject() {
        let nonce = "0123456789abcdef";
        let mac = client_auth_mac("secret-key", nonce);
        assert!(verify_mac("secret-key", "client", nonce, &mac));
        // Wrong key, wrong role, wrong nonce, garbage mac: all reject.
        assert!(!verify_mac("other-key", "client", nonce, &mac));
        assert!(!verify_mac("secret-key", "server", nonce, &mac));
        assert!(!verify_mac("secret-key", "client", "deadbeef", &mac));
        assert!(!verify_mac("secret-key", "client", nonce, "not-hex"));
        assert!(!verify_mac("secret-key", "client", nonce, ""));
        // Server mac is domain-separated from client mac.
        assert_ne!(mac, server_auth_mac("secret-key", nonce));
    }

    #[test]
    fn csv_row_formatting_and_escaping() {
        let mut r = CheckResult::new(Ipv4Addr::new(1, 2, 3, 4), "ok");
        r.latency_ms = Some(12.345);
        r.upload_mbps = Some(90.0);
        r.download_mbps = Some(110.25);
        assert_eq!(r.to_csv_row(), "1.2.3.4,ok,12.35,90.00,110.25,");

        let mut r = CheckResult::new(Ipv4Addr::new(5, 6, 7, 8), "unreachable");
        assert_eq!(r.to_csv_row(), "5.6.7.8,unreachable,,,,");

        r.status = "error".to_string();
        r.error = "failed, \"quoted\"".to_string();
        assert_eq!(
            r.to_csv_row(),
            "5.6.7.8,error,,,,\"failed, \"\"quoted\"\"\""
        );
        assert_eq!(
            CheckResult::csv_header(),
            "ip,status,latency_ms,upload_mbps,download_mbps,error"
        );
    }

    #[test]
    fn candidate_config_sets_both_spoof_sides() {
        let cfg = Config::from_file("config/client.toml").unwrap();
        let candidate = Ipv4Addr::new(203, 0, 113, 9);
        let c = candidate_config(&cfg, candidate);
        assert_eq!(c.spoofed_ip, candidate);
        assert_eq!(c.spoofed_ip_pool, vec![candidate]);
        assert_eq!(c.peer_spoofed_ip, candidate);
        assert!(c.allowed_peers.contains(&candidate));
        assert_eq!(c.tunnel_count, 1);
        // Original config is untouched.
        assert_ne!(cfg.spoofed_ip, candidate);
    }

    #[test]
    fn candidate_membership_and_list_hash() {
        let ips = vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2)];
        assert!(is_candidate(&ips, Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_candidate(&ips, Ipv4Addr::new(3, 3, 3, 3)));
        assert_eq!(ip_list_hash(&ips), ip_list_hash(&ips.clone()));
        assert_ne!(
            ip_list_hash(&ips),
            ip_list_hash(&[Ipv4Addr::new(2, 2, 2, 2), Ipv4Addr::new(1, 1, 1, 1)])
        );
    }

    #[test]
    fn iperf_bin_missing_is_clear_error() {
        let err = check_iperf_bin("/nonexistent/iperf3").unwrap_err();
        assert!(err.to_string().contains("--iperf-bin"));
        let err = check_iperf_bin("definitely-not-a-real-binary-xyz").unwrap_err();
        assert!(err.to_string().contains("iperf3"));
    }

    /// Loopback control-channel handshake: auth succeeds with the right
    /// PSK and matching lists, and is rejected with the wrong PSK.
    #[tokio::test]
    async fn control_handshake_loopback() {
        let ips = vec![Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)];
        let hello = |psk_ips: &[Ipv4Addr]| ControlMsg::Hello {
            version: CHECKER_PROTOCOL_VERSION,
            mac: String::new(),
            ips_count: psk_ips.len(),
            ips_hash: ip_list_hash(psk_ips),
            probe_timeout_ms: 3000,
            probe_retries: 3,
            iperf_time_secs: 10,
            iperf_port: DEFAULT_IPERF_PORT,
        };

        // Happy path.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_ips = ips.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut conn = ControlConn::new(stream);
            server_handshake(&mut conn, "shared-secret", &server_ips, DEFAULT_IPERF_PORT)
                .await
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut conn = ControlConn::new(stream);
        client_handshake(&mut conn, "shared-secret", hello(&ips), &ips)
            .await
            .unwrap();
        let server_hello = server.await.unwrap().unwrap();
        assert!(matches!(server_hello, ControlMsg::Hello { .. }));

        // Wrong PSK on the client: server rejects, client sees Fatal.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_ips = ips.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut conn = ControlConn::new(stream);
            server_handshake(&mut conn, "shared-secret", &server_ips, DEFAULT_IPERF_PORT)
                .await
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut conn = ControlConn::new(stream);
        let client_result =
            client_handshake(&mut conn, "wrong-secret", hello(&ips), &ips).await;
        assert!(client_result.is_err());
        assert!(server.await.unwrap().is_err());

        // Mismatched IP lists are caught at handshake time.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_ips = ips.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut conn = ControlConn::new(stream);
            server_handshake(&mut conn, "shared-secret", &server_ips, DEFAULT_IPERF_PORT)
                .await
        });
        let other_ips = vec![Ipv4Addr::new(9, 9, 9, 9)];
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut conn = ControlConn::new(stream);
        let client_result = client_handshake(
            &mut conn,
            "shared-secret",
            hello(&other_ips),
            &other_ips,
        )
        .await;
        assert!(client_result.is_err());
        assert!(server.await.unwrap().is_err());
    }
}
