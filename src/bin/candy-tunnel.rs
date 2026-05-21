//! CandyTunnel unified binary (client/server).
//!
//! Usage:
//!   candy-tunnel --config /etc/candy-spoof/client.toml

use std::sync::Arc;

use anyhow::{bail, Result};
use clap::Parser;

use CandyTunnel::app::{run_client, run_server};
use CandyTunnel::config::{Config, TunnelRole};
use CandyTunnel::logging::init_logging;
use CandyTunnel::tuning::{apply_auto_tune, effective_runtime_threads};

#[derive(Parser, Debug)]
#[command(name = "candy-tunnel", about = "CandyTunnel unified client/server")]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "config/client.toml")]
    config: String,

    /// Override log level (e.g. debug, info, warn).
    #[arg(short, long)]
    log_level: Option<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    let level = args.log_level.as_deref().unwrap_or("info");
    init_logging(level);

    let mut cfg = Config::from_file(&args.config)?;
    let summary = apply_auto_tune(&mut cfg);
    if let Some(s) = &summary {
        log::info!(target: "tuning", "auto_tune={} mode={:?} cpu_cores={} mem_gb={:.1} nic_mbps={:?}", cfg.auto_tune, s.perf_mode, s.profile.cpu_cores, s.profile.mem_gb, s.profile.nic_mbps);
        log::info!(target: "tuning", "runtime_threads={} tunnels={} channel_capacity={} io_channel_capacity={} mux={} flush_ms={} mux_payload={}", s.runtime_worker_threads, s.tunnel_count, s.channel_capacity, s.io_channel_capacity, s.enable_multiplex, s.multiplex_flush_ms, s.multiplex_max_payload);
    }

    let cfg = Arc::new(cfg);
    let threads = effective_runtime_threads(&cfg);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()?;
    rt.block_on(async_main(cfg))
}

async fn async_main(cfg: Arc<Config>) -> Result<()> {
    match cfg.role {
        TunnelRole::Client => run_client(cfg).await,
        TunnelRole::Server => run_server(cfg).await,
        #[allow(unreachable_patterns)]
        _ => bail!("unknown role"),
    }
}
