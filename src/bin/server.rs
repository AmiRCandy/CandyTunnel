//! CandyTunnel **server** binary.
//!
//! Listens for incoming tunnel connections from clients and forwards raw IP
//! packets to the local TUN interface.
//!
//! Usage:
//!   cargo run --bin server -- --config config/server.toml

use std::sync::Arc;

use anyhow::Result;
use clap::Parser;

use CandyTunnel::app::{run_server, verify_license};
use CandyTunnel::config::Config;
use CandyTunnel::logging::init_logging;
use CandyTunnel::tuning::{apply_auto_tune, effective_runtime_threads};

#[derive(Parser, Debug)]
#[command(name = "server", about = "CandyTunnel server (tunnel endpoint)")]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "config/server.toml")]
    config: String,

    /// Override log level.
    #[arg(short, long)]
    log_level: Option<String>,

    /// Allow any source IP (bypass allowlist) for check mode.
    #[arg(long)]
    check_allow_any: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();

    let mut cfg = Config::from_file(&args.config)?;
    let level = args
        .log_level
        .as_deref()
        .unwrap_or(cfg.log_level.as_str());
    init_logging(level);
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
    rt.block_on(async_main(cfg, args.check_allow_any))
}

async fn async_main(cfg: Arc<Config>, allow_any: bool) -> Result<()> {
    // Prompt for license password here (binary-level interaction)
    let password = rpassword::prompt_password("License password: ")?;
    verify_license(&password).await?;

    run_server(cfg, allow_any).await
}
