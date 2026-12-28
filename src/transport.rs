//! Transport abstraction over CandyTunnel's packet carriers.
//!
//! Dispatch used to be a `match` spread across `raw_socket`, `tunnel`, and
//! `mux_fec`. [`Transport`] is the single send-side interface; receivers stay
//! protocol-specific because their kernel sockets differ.

use std::sync::Arc;

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use bytes::Bytes;

use crate::config::TunnelProtocol;
use crate::mux_fec::MuxFecSender;
use crate::packet::CandyPacket;
use crate::quic::QuicSender;
use crate::raw_socket::{OutPacket, RawSender};
use crate::tunnel::PeerAddr;

/// Send-side transport for encoded CandyPackets.
#[async_trait]
pub trait Transport: Send + Sync {
    async fn send_packet(&self, pkt: CandyPacket) -> Result<()>;
    fn protocol(&self) -> TunnelProtocol;
}

/// Raw spoofed-IPv4 transport (UDP/ICMP/TCP/IPIP/GRE/Proto58), optionally
/// fronted by the mux/FEC aggregator.
#[derive(Clone)]
pub struct RawTransport {
    sender: RawSender,
    addr: PeerAddr,
    protocol: TunnelProtocol,
    mux: Option<MuxFecSender>,
}

impl RawTransport {
    pub fn new(
        sender: RawSender,
        addr: PeerAddr,
        protocol: TunnelProtocol,
        mux: Option<MuxFecSender>,
    ) -> Self {
        Self { sender, addr, protocol, mux }
    }

    /// Build an [`OutPacket`] for a already-encoded payload.
    pub fn build_out(
        protocol: TunnelProtocol,
        addr: &PeerAddr,
        payload: Bytes,
        icmp_seq: u16,
        tcp_seq: u32,
        tcp_ack: u32,
    ) -> Result<OutPacket> {
        Ok(match protocol {
            TunnelProtocol::Udp => OutPacket::Udp {
                src_ip: addr.local_spoof,
                dst_ip: addr.peer_real,
                src_port: addr.pick_data_port(),
                dst_port: addr.pick_data_port(),
                payload,
            },
            TunnelProtocol::Icmp => OutPacket::Icmp {
                src_ip: addr.local_spoof,
                dst_ip: addr.peer_real,
                id: addr.pick_icmp_id(),
                seq: icmp_seq,
                payload,
            },
            TunnelProtocol::Proto58 => OutPacket::Proto58 {
                src_ip: addr.local_spoof,
                dst_ip: addr.peer_real,
                payload,
            },
            TunnelProtocol::Ipip => OutPacket::Ipip {
                src_ip: addr.local_spoof,
                dst_ip: addr.peer_real,
                payload,
            },
            TunnelProtocol::Gre => OutPacket::Gre {
                src_ip: addr.local_spoof,
                dst_ip: addr.peer_real,
                payload,
            },
            TunnelProtocol::Tcp => OutPacket::Tcp {
                src_ip: addr.local_spoof,
                dst_ip: addr.peer_real,
                src_port: addr.pick_data_port(),
                dst_port: addr.pick_data_port(),
                seq: tcp_seq,
                ack: tcp_ack,
                flags: (pnet_packet::tcp::TcpFlags::PSH | pnet_packet::tcp::TcpFlags::ACK) as u8,
                payload,
            },
            TunnelProtocol::Quic => {
                return Err(anyhow!("raw transport cannot emit QUIC"));
            }
        })
    }
}

#[async_trait]
impl Transport for RawTransport {
    async fn send_packet(&self, pkt: CandyPacket) -> Result<()> {
        if let Some(mux) = &self.mux {
            return mux.send(pkt).await;
        }
        let enc = pkt.encode();
        let out = Self::build_out(self.protocol, &self.addr, enc, (pkt.seq & 0xffff) as u16, pkt.seq, 0)?;
        self.sender.send(out).await
    }

    fn protocol(&self) -> TunnelProtocol {
        self.protocol
    }
}

/// QUIC transport wrapping [`QuicSender`].
#[derive(Clone)]
pub struct QuicTransport {
    inner: QuicSender,
}

impl QuicTransport {
    pub fn new(inner: QuicSender) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl Transport for QuicTransport {
    async fn send_packet(&self, pkt: CandyPacket) -> Result<()> {
        self.inner.send(pkt).await
    }

    fn protocol(&self) -> TunnelProtocol {
        TunnelProtocol::Quic
    }
}

/// Object-safe handle stored on the tunnel manager.
#[derive(Clone)]
pub struct DynTransport {
    inner: Arc<dyn Transport>,
}

impl DynTransport {
    pub fn new(t: impl Transport + 'static) -> Self {
        Self { inner: Arc::new(t) }
    }

    pub async fn send_packet(&self, pkt: CandyPacket) -> Result<()> {
        self.inner.send_packet(pkt).await
    }

    pub fn protocol(&self) -> TunnelProtocol {
        self.inner.protocol()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TunnelProtocol;
    use std::net::Ipv4Addr;

    fn addr() -> PeerAddr {
        PeerAddr {
            local_spoof: Ipv4Addr::new(8, 8, 4, 4),
            peer_real: Ipv4Addr::new(203, 0, 113, 1),
            data_port: 51820,
            data_ports: None,
            icmp_id: 0x4321,
            random_icmp_id: false,
            is_server: false,
        }
    }

    #[test]
    fn raw_transport_builds_udp_and_gre() {
        let a = addr();
        let udp = RawTransport::build_out(
            TunnelProtocol::Udp,
            &a,
            Bytes::from_static(b"hi"),
            1,
            1,
            0,
        )
        .unwrap();
        match udp {
            OutPacket::Udp { dst_port, payload, .. } => {
                assert_eq!(dst_port, 51820);
                assert_eq!(&payload[..], b"hi");
            }
            _ => panic!("expected udp"),
        }
        let gre = RawTransport::build_out(
            TunnelProtocol::Gre,
            &a,
            Bytes::from_static(b"g"),
            1,
            1,
            0,
        )
        .unwrap();
        assert!(matches!(gre, OutPacket::Gre { .. }));
    }

    #[test]
    fn quic_rejected_on_raw_builder() {
        let err = RawTransport::build_out(
            TunnelProtocol::Quic,
            &addr(),
            Bytes::from_static(b"q"),
            0,
            0,
            0,
        );
        assert!(err.is_err());
    }
}
