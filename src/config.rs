//! Configuration types for Candy-Spoof.
//!
//! Both client and server share this configuration schema. Load with
//! `Config::from_file("config/client.toml")`.

use std::net::Ipv4Addr;

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelProtocol {
    Udp,
    Icmp,
}

/// Top-level configuration loaded from a TOML file.
#[derive(Debug, Clone)]
pub struct Config {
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

    /// UDP destination port used for the data channel.
    pub data_port: u16,

    /// ICMP echo identifier used to distinguish Candy-Spoof control packets
    /// from regular ping traffic.
    pub icmp_id: u16,

    /// Whitelist of peer real IPs whose packets are accepted. In addition to
    /// `peer_real_ip`, any address in this list is trusted.
    #[serde(default)]
    pub allowed_peers: Vec<Ipv4Addr>,

    /// Number of independent parallel tunnels to maintain.
    #[serde(default = "default_tunnel_count")]
    pub tunnel_count: usize,

    /// Pre-shared key (hex string) used to authenticate packets.  Both sides
    /// must share the same key.
    pub pre_shared_key: String,

    /// Network interface name to bind raw sockets to (e.g. "eth0", "ens3").
    pub interface: String,

    /// TUN interface name (e.g. "candy0").
    #[serde(default = "default_tun_name")]
    pub tun_name: String,

    /// Local TUN interface IPv4 address.
    pub tun_ip: Ipv4Addr,

    /// Remote TUN interface IPv4 address.
    pub tun_peer_ip: Ipv4Addr,

    /// Netmask for the TUN interface.
    #[serde(default = "default_tun_netmask")]
    pub tun_netmask: Ipv4Addr,

    /// Maximum payload size per tunnel packet (bytes, default 1380).
    #[serde(default = "default_mtu")]
    pub mtu: usize,

    /// MTU for the TUN interface (clamped to `mtu`).
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: usize,

    /// Channel capacity for per-tunnel queues.
    #[serde(default = "default_channel_capacity")]
    pub channel_capacity: usize,

    /// Client-side port filter (TCP/UDP). When set, overrides `forward_port`.
    #[serde(default)]
    pub forward_ports: Vec<u16>,

    /// Legacy single port (TCP/UDP). Used only if `forward_ports` is empty.
    /// Set to 0 to forward all ports.
    pub forward_port: u16,
}

#[derive(Debug, Deserialize)]
struct ConfigFile {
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
    #[serde(default)]
    forward_ports: Vec<u16>,
    #[serde(default = "default_forward_port")]
    forward_port: u16,
}

fn default_tunnel_count() -> usize { 4 }
fn default_mtu() -> usize { 1380 }
fn default_tunnel_protocol() -> TunnelProtocol { TunnelProtocol::Udp }
fn default_tun_name() -> String { "candy0".to_string() }
fn default_tun_netmask() -> Ipv4Addr { Ipv4Addr::new(255, 255, 255, 252) }
fn default_tun_mtu() -> usize { default_mtu() }
fn default_channel_capacity() -> usize { 4096 }
fn default_forward_port() -> u16 { 0 }

impl Config {
    /// Load configuration from a TOML file.
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Cannot read config '{}': {}", path, e))?;
        let raw: ConfigFile = toml::from_str(&content)
            .map_err(|e| anyhow::anyhow!("Invalid config '{}': {}", path, e))?;

        let fallback_protocol = raw.protocol.unwrap_or_else(default_tunnel_protocol);

        Ok(Self {
            real_ip: raw.real_ip,
            peer_real_ip: raw.peer_real_ip,
            spoofed_ip: raw.spoofed_ip,
            peer_spoofed_ip: raw.peer_spoofed_ip,
            spoofed_ip_pool: raw.spoofed_ip_pool,
            uplink_protocol: raw.uplink_protocol.unwrap_or(fallback_protocol),
            downlink_protocol: raw.downlink_protocol.unwrap_or(fallback_protocol),
            data_port: raw.data_port,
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
            forward_ports: raw.forward_ports,
            forward_port: raw.forward_port,
        })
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
        use rand::seq::SliceRandom;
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
}
