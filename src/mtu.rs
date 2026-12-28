//! Path-MTU and header-overhead math.
//!
//! CandyTunnel's configured `mtu` historically described the TUN payload, but
//! the outer IPv4 header, L4 header, nonce, padding, mux, and ARQ headers are
//! added afterwards. That can push the wire packet over 1500 bytes and force
//! fragmentation. This module computes the effective TUN MTU from the real
//! overhead so packets stay inside `path_mtu`.

use crate::config::{Config, TunnelProtocol};
use crate::crypto::CryptoMode;

/// Outer IPv4 header without options.
pub const IPV4_HDR: usize = 20;
pub const UDP_HDR: usize = 8;
pub const TCP_HDR: usize = 20;
pub const ICMP_HDR: usize = 8;
pub const GRE_HDR: usize = 4;
/// Mux/FEC frame header plus one length prefix (single-packet frame).
pub const MUX_HDR: usize = 9 + 1 + 2;
/// ARQ header size when the optional reliable layer is enabled.
pub const ARQ_HDR: usize = crate::arq::ARQ_HEADER_LEN;
/// CandyPacket application header.
pub const CANDY_HDR: usize = crate::packet::HEADER_SIZE;
/// Fake TLS record prefix used only on TCP.
pub const FAKE_TLS_HDR: usize = 5;

/// Per-protocol L4 overhead sitting between the outer IPv4 header and payload.
pub fn l4_overhead(proto: TunnelProtocol) -> usize {
    match proto {
        TunnelProtocol::Udp | TunnelProtocol::Quic => UDP_HDR,
        TunnelProtocol::Tcp => TCP_HDR,
        TunnelProtocol::Icmp => ICMP_HDR,
        TunnelProtocol::Gre => GRE_HDR,
        TunnelProtocol::Proto58 | TunnelProtocol::Ipip => 0,
    }
}

/// Bytes added around a TUN packet before it hits the wire.
#[derive(Debug, Clone, Copy)]
pub struct OverheadInput {
    pub protocol: TunnelProtocol,
    pub crypto: CryptoMode,
    pub padding: bool,
    pub padding_max: u8,
    pub mux: bool,
    pub fec: bool,
    pub arq: bool,
    pub fake_tls: bool,
}

impl OverheadInput {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            protocol: cfg.uplink_protocol,
            crypto: cfg.effective_crypto_mode(),
            padding: cfg.packet_padding,
            padding_max: cfg.packet_padding_max,
            mux: cfg.enable_multiplex
                && !matches!(cfg.uplink_protocol, TunnelProtocol::Tcp | TunnelProtocol::Quic),
            fec: cfg.enable_fec
                && !matches!(cfg.uplink_protocol, TunnelProtocol::Tcp | TunnelProtocol::Quic),
            arq: cfg.enable_arq
                && !matches!(cfg.uplink_protocol, TunnelProtocol::Tcp | TunnelProtocol::Quic),
            fake_tls: cfg.fake_tls_header && cfg.uplink_protocol == TunnelProtocol::Tcp,
        }
    }
}

/// Total extra bytes beyond the TUN IP packet.
pub fn total_overhead(input: OverheadInput) -> usize {
    let mut n = IPV4_HDR + l4_overhead(input.protocol) + CANDY_HDR;
    n += input.crypto.overhead();
    if input.padding {
        n += input.padding_max.max(1) as usize + 1;
    }
    if input.mux || input.fec {
        n += MUX_HDR;
    }
    if input.fec {
        // Parity frames carry one u16 length per group member. Budget the
        // default group of 8 so a full parity frame still fits path_mtu.
        n += 8 * 2;
    }
    if input.arq {
        n += ARQ_HDR;
    }
    if input.fake_tls {
        n += FAKE_TLS_HDR;
    }
    n
}

/// Largest TUN payload that keeps the outer packet within `path_mtu`.
pub fn effective_tun_mtu(path_mtu: usize, input: OverheadInput) -> usize {
    let overhead = total_overhead(input);
    // Never raise the result above the bytes that actually remain.
    path_mtu.saturating_sub(overhead)
}

/// Clamp configured MTU values so the wire packet fits in `path_mtu`.
pub fn clamp_config_mtu(cfg: &mut Config) {
    if !cfg.auto_mtu {
        return;
    }
    let input = OverheadInput::from_config(cfg);
    let effective = effective_tun_mtu(cfg.path_mtu, input);
    if cfg.mtu > effective {
        log::info!(
            "auto_mtu: clamping mtu {} -> {} (path_mtu={} overhead={})",
            cfg.mtu,
            effective,
            cfg.path_mtu,
            total_overhead(input)
        );
        cfg.mtu = effective;
    }
    if cfg.tun_mtu == 0 || cfg.tun_mtu > cfg.mtu {
        cfg.tun_mtu = cfg.mtu;
    }
    if cfg.multiplex_max_payload > cfg.mtu {
        cfg.multiplex_max_payload = cfg.mtu;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> OverheadInput {
        OverheadInput {
            protocol: TunnelProtocol::Udp,
            crypto: CryptoMode::None,
            padding: false,
            padding_max: 64,
            mux: false,
            fec: false,
            arq: false,
            fake_tls: false,
        }
    }

    #[test]
    fn udp_plain_overhead() {
        // IPv4 + UDP + Candy header
        assert_eq!(total_overhead(base()), 20 + 8 + 14);
    }

    #[test]
    fn aead_padding_mux_arq_overhead() {
        let mut i = base();
        i.crypto = CryptoMode::Aead;
        i.padding = true;
        i.padding_max = 64;
        i.mux = true;
        i.arq = true;
        let oh = total_overhead(i);
        assert_eq!(oh, 20 + 8 + 14 + 28 + 65 + MUX_HDR + ARQ_HDR);
        let tun = effective_tun_mtu(1500, i);
        assert!(tun + oh <= 1500);
        assert!(tun >= 576);
    }

    #[test]
    fn gre_smaller_than_tcp() {
        let mut gre = base();
        gre.protocol = TunnelProtocol::Gre;
        let mut tcp = base();
        tcp.protocol = TunnelProtocol::Tcp;
        tcp.fake_tls = true;
        assert!(total_overhead(gre) < total_overhead(tcp));
    }

    #[test]
    fn wire_fits_path_mtu() {
        let mut i = base();
        i.crypto = CryptoMode::ChaCha20;
        i.mux = true;
        i.padding = true;
        let path = 1500;
        let tun = effective_tun_mtu(path, i);
        assert!(tun + total_overhead(i) <= path);
    }
}
