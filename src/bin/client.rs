//! CandyTunnel **client** binary.
//!
//! Creates a local TUN interface and forwards IP packets to the remote
//! CandyTunnel server via a spoofed UDP/ICMP tunnel.
//!
//! Usage:
//!   cargo run --bin client -- --config config/client.toml

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;

use CandyTunnel::app::run_client;
use CandyTunnel::check::{run_spoof_check, CheckOptions};
use CandyTunnel::config::Config;
use CandyTunnel::logging::init_logging;
use CandyTunnel::tuning::{apply_auto_tune, effective_runtime_threads};

#[derive(Parser, Debug)]
#[command(name = "client", about = "CandyTunnel client (TUN forwarder)")]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "config/client.toml")]
    config: String,

    /// Override log level (e.g. debug, info, warn).
    #[arg(short, long)]
    log_level: Option<String>,

    /// Run spoofed IP check mode (no TUN, no tunnel forwarding).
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
}

fn main() -> Result<()> {
    let args = Args::parse();

    // Initialise logging.
    let level = args
        .log_level
        .as_deref()
        .unwrap_or("info");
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
    rt.block_on(async_main(cfg, args))?;

    Ok(())
}

async fn async_main(cfg: Arc<Config>, args: Args) -> Result<()> {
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
