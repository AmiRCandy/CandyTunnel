//! Candy-Spoof **client** binary.
//!
//! Creates a local TUN interface and forwards IP packets to the remote
//! Candy-Spoof server via a spoofed UDP/ICMP tunnel.
//!
//! Usage:
//!   cargo run --bin client -- --config config/client.toml

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use bytes::Bytes;
use clap::Parser;
use async_channel as mpsc;

use candy_spoof::config::Config;
use candy_spoof::config::TunnelProtocol;
use candy_spoof::quic::spawn_quic_client;
use candy_spoof::raw_socket::{RawReceiver, RawSender};
use candy_spoof::port_forward::PortForwardGuard;
use candy_spoof::tun::TunDevice;
use candy_spoof::tun_bridge::{
    run_tun_reader, spawn_tun_writer, spawn_tunnel_to_tun, TunnelPool,
};
use candy_spoof::tunnel::{PacketSender, PeerAddr, TunnelManager};

#[derive(Parser, Debug)]
#[command(name = "client", about = "Candy-Spoof client (TUN forwarder)")]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "config/client.toml")]
    config: String,

    /// Override log level (e.g. debug, info, warn).
    #[arg(short, long)]
    log_level: Option<String>,
}

fn main() -> Result<()> {
    smol::block_on(async_main())
}

async fn async_main() -> Result<()> {
    let args = Args::parse();

    // Initialise logging.
    let level = args
        .log_level
        .as_deref()
        .unwrap_or("info");
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level)).init();

    let cfg = Arc::new(Config::from_file(&args.config)?);

    log::info!(
        "Candy-Spoof client starting | real={} spoof={} peer={}",
        cfg.real_ip,
        cfg.spoofed_ip,
        cfg.peer_real_ip
    );

    let use_quic = cfg.uplink_protocol == TunnelProtocol::Quic
        || cfg.downlink_protocol == TunnelProtocol::Quic;
    if use_quic
        && (cfg.uplink_protocol != TunnelProtocol::Quic
            || cfg.downlink_protocol != TunnelProtocol::Quic)
    {
        bail!("quic requires both uplink_protocol and downlink_protocol = quic");
    }
    if use_quic && cfg.mux_fec_config().is_enabled() {
        log::warn!("mux/fec is ignored when using quic transport");
    }

    // Build the raw socket sender (used for both raw and QUIC modes).
    let sender = RawSender::spawn()?;

    let mut allowed = cfg.allowed_peers.clone();
    allowed.push(cfg.peer_real_ip);
    allowed.push(cfg.peer_spoofed_ip);

    let (packet_sender, mut receiver) = if use_quic {
        let (qs, qr) = spawn_quic_client(sender, cfg.clone(), allowed)?;
        (PacketSender::Quic(qs), PacketReceiver::Quic(qr))
    } else {
        let rx = RawReceiver::spawn(
            cfg.downlink_protocol,
            cfg.data_port,
            cfg.icmp_id,
            allowed,
            cfg.mux_fec_config(),
        )?;
        let peer_addr = PeerAddr {
            local_spoof: cfg.pick_spoofed_ip(),
            peer_real:   cfg.peer_real_ip,
            data_port:   cfg.data_port,
            icmp_id:     cfg.icmp_id,
            is_server:   false,
        };
        let mux_fec = if cfg.mux_fec_config().is_enabled() {
            Some(candy_spoof::mux_fec::MuxFecSender::spawn(
                cfg.mux_fec_config(),
                sender.clone(),
                peer_addr.clone(),
                cfg.uplink_protocol,
            )?)
        } else {
            None
        };
        (
            PacketSender::Raw { sender, addr: peer_addr, mux_fec },
            PacketReceiver::Raw(rx),
        )
    };

    let manager = TunnelManager::new(packet_sender, cfg.clone());

    // ── Background task: process incoming packets ─────────────────────────────
    let mgr2 = manager.clone();
    smol::spawn(async move {
        loop {
            let Some(incoming) = receiver.recv().await else { break; };
            // The server never initiates tunnels, so SYN packets are
            // unexpected on the client side – just log and ignore.
            if let Err(e) = mgr2
                .handle_incoming(incoming.src_ip, incoming.pkt)
                .await
            {
                log::warn!("handle_incoming: {}", e);
            }
        }
    })
    .detach();

    // ── Background task: periodic housekeeping (retransmit, heartbeat) ───────
    let mgr3 = manager.clone();
    smol::spawn(async move {
        loop {
                smol::Timer::after(Duration::from_millis(100)).await;
            if let Err(e) = mgr3.tick().await {
                log::warn!("tick: {}", e);
            }
        }
    })
    .detach();

    // ── Foreground: TUN + port forwarding ───────────────────────────────────
    run_tun_client(cfg, manager).await?;

    Ok(())
}

enum PacketReceiver {
    Raw(RawReceiver),
    Quic(candy_spoof::quic::QuicReceiver),
}

impl PacketReceiver {
    async fn recv(&mut self) -> Option<candy_spoof::raw_socket::InPacket> {
        match self {
            PacketReceiver::Raw(r) => r.recv().await,
            PacketReceiver::Quic(r) => r.recv().await,
        }
    }
}

async fn run_tun_client(cfg: Arc<Config>, manager: TunnelManager) -> Result<()> {
    if cfg.tunnel_count == 0 {
        bail!("tunnel_count must be > 0");
    }
    if cfg.channel_capacity == 0 {
        bail!("channel_capacity must be > 0");
    }

    let tun_mtu = if cfg.tun_mtu == 0 {
        cfg.mtu
    } else {
        cfg.tun_mtu.min(cfg.mtu)
    };
    if cfg.tun_mtu > cfg.mtu {
        log::warn!("tun_mtu {} > mtu {} - clamping", cfg.tun_mtu, cfg.mtu);
    }

    let tun = Arc::new(TunDevice::create(
        &cfg.tun_name,
        cfg.tun_ip,
        cfg.tun_peer_ip,
        cfg.tun_netmask,
        tun_mtu,
    )?);

    let forward_ports = cfg.effective_forward_ports();

    // Install client-side port forwarding rules (iptables on Linux).
    let _port_forward = PortForwardGuard::apply(&cfg)?;

    let pool = TunnelPool::new();

    let (net_to_tun_tx, net_to_tun_rx): (mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>) = mpsc::bounded(cfg.channel_capacity);
    spawn_tun_writer(tun.clone(), net_to_tun_rx);

    for _ in 0..cfg.tunnel_count {
        let (tid, app_rx, net_tx) = manager.open_tunnel().await?;
        if !manager.wait_established(tid, Duration::from_secs(15)).await {
            bail!("tunnel {} handshake timed out", tid);
        }
        pool.add_tunnel(tid, net_tx).await;
        spawn_tunnel_to_tun(app_rx, net_to_tun_tx.clone());
    }

    log::info!("{} tunnels established", cfg.tunnel_count);

    log::info!(
        "TUN {} up ({} <-> {}) mtu {}",
        tun.name(),
        cfg.tun_ip,
        cfg.tun_peer_ip,
        tun.mtu()
    );

    if forward_ports.is_empty() {
        log::warn!("forward_ports empty - forwarding all TCP/UDP ports");
    } else {
        log::info!("forwarding TCP/UDP ports {:?}", forward_ports);
    }

    run_tun_reader(tun, pool, &forward_ports).await
}
