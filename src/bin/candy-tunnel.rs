//! CandyTunnel unified binary (client/server).
//!
//! Usage:
//!   candy-tunnel --config /etc/candy-spoof/client.toml

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::Parser;

use CandyTunnel::app::{run_client, run_server};
use CandyTunnel::check::{run_spoof_check, CheckOptions};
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

    /// Run spoofed IP check mode (client role only).
    #[arg(long)]
    check: bool,

    /// IP list file (one IPv4 per line) used for check mode.
    #[arg(long, required_if_eq("check", "true"))]
    check_ips: Option<String>,

    /// Output file for check results.
    #[arg(long, default_value = "check_latency.txt")]
    check_out: String,

    /// Timeout per IP in milliseconds.
    #[arg(long, default_value = "1500")]
    check_timeout_ms: u64,

    /// Concurrent workers for check mode.
    #[arg(long, default_value = "64")]
    check_workers: usize,

    /// Allow any source IP (bypass allowlist) for check mode on server.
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
    rt.block_on(async_main(cfg, args))
}

async fn async_main(cfg: Arc<Config>, args: Args) -> Result<()> {
    match cfg.role {
        TunnelRole::Client => {
            if args.check {
                let ips_path = args.check_ips.unwrap_or_else(|| "check_ips.txt".to_string());
                let opts = CheckOptions {
                    ips_path,
                    out_path: args.check_out,
                    timeout: Duration::from_millis(args.check_timeout_ms),
                    workers: args.check_workers,
                };
                return run_spoof_check(cfg, opts).await;
            }
            run_client(cfg).await
        }
        TunnelRole::Server => run_server(cfg, args.check_allow_any).await,
        #[allow(unreachable_patterns)]
        _ => bail!("unknown role"),
    }
}
