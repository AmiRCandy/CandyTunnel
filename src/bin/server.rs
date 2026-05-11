//! Candy-Spoof **server** binary.
//!
//! Listens for incoming tunnel connections from clients and forwards raw IP
//! packets to the local TUN interface.
//!
//! Usage:
//!   cargo run --bin server -- --config config/server.toml

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use bytes::Bytes;
use clap::Parser;
use async_channel as mpsc;

use candy_spoof::config::Config;
use candy_spoof::config::TunnelProtocol;
use candy_spoof::quic::spawn_quic_server;
use candy_spoof::raw_socket::{RawReceiver, RawSender};
use candy_spoof::tun::TunDevice;
use candy_spoof::tun_bridge::{
    run_tun_reader, spawn_tun_writer, spawn_tunnel_to_tun, TunnelPool,
};
use candy_spoof::tunnel::{PacketSender, PeerAddr, TunnelManager};

#[derive(Parser, Debug)]
#[command(name = "server", about = "Candy-Spoof server (tunnel endpoint)")]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "config/server.toml")]
    config: String,

    /// Override log level.
    #[arg(short, long)]
    log_level: Option<String>,
}

fn main() -> Result<()> {
    smol::block_on(async_main())
}

async fn async_main() -> Result<()> {
    let args = Args::parse();

    let level = args.log_level.as_deref().unwrap_or("info");
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level)).init();

    let cfg = Arc::new(Config::from_file(&args.config)?);

    if cfg.channel_capacity == 0 {
        bail!("channel_capacity must be > 0");
    }

    log::info!(
        "Candy-Spoof server starting | real={} spoof={} peer={}",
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

    let sender = RawSender::spawn()?;

    let mut allowed = cfg.allowed_peers.clone();
    allowed.push(cfg.peer_real_ip);
    allowed.push(cfg.peer_spoofed_ip);

    let (packet_sender, mut receiver) = if use_quic {
        let (qs, qr) = spawn_quic_server(sender, cfg.clone(), allowed)?;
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
            is_server:   true,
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

    let tun_mtu = if cfg.tun_mtu == 0 { cfg.mtu } else { cfg.tun_mtu.min(cfg.mtu) };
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

    let pool = TunnelPool::new();

    let (net_to_tun_tx, net_to_tun_rx): (mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>) = mpsc::bounded(cfg.channel_capacity);
    spawn_tun_writer(tun.clone(), net_to_tun_rx);

    // TUN -> tunnel forwarding (no port filter on server).
    let tun_reader = tun.clone();
    let pool_reader = pool.clone();
    smol::spawn(async move {
        if let Err(e) = run_tun_reader(tun_reader, pool_reader, &[]).await {
            log::warn!("tun reader stopped: {}", e);
        }
    })
    .detach();

    log::info!(
        "TUN {} up ({} <-> {}) mtu {}",
        tun.name(),
        cfg.tun_ip,
        cfg.tun_peer_ip,
        tun.mtu()
    );

    // ── Periodic housekeeping ────────────────────────────────────────────────
    let mgr_tick = manager.clone();
    smol::spawn(async move {
        loop {
            smol::Timer::after(Duration::from_millis(100)).await;
            if let Err(e) = mgr_tick.tick().await {
                log::warn!("tick: {}", e);
            }
        }
    })
    .detach();

    // ── Main receive loop ────────────────────────────────────────────────────
    loop {
        let incoming = match receiver.recv().await {
            Some(p) => p,
            None    => break,
        };

        if !cfg.is_peer_allowed(&incoming.src_ip) {
            log::trace!("dropping packet from disallowed IP {}", incoming.src_ip);
            continue;
        }

        match manager
            .handle_incoming(incoming.src_ip, incoming.pkt)
            .await
        {
            Ok(Some((syn_pkt, src_ip))) => {
                // New tunnel request – accept it and register for TUN forwarding.
                match manager.accept_syn(syn_pkt, src_ip).await {
                    Ok((tid, app_rx, net_tx)) => {
                        pool.add_tunnel(tid, net_tx).await;
                        spawn_tunnel_to_tun(app_rx, net_to_tun_tx.clone());
                        log::info!("tunnel {} ready", tid);
                    }
                    Err(e) => log::warn!("accept_syn: {}", e),
                }
            }
            Ok(None) => {}
            Err(e) => log::warn!("handle_incoming: {}", e),
        }
    }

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
