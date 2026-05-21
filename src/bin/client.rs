//! CandyTunnel **client** binary.
//!
//! Creates a local TUN interface and forwards IP packets to the remote
//! CandyTunnel server via a spoofed UDP/ICMP tunnel.
//!
//! Usage:
//!   cargo run --bin client -- --config config/client.toml

use std::sync::Arc;

use anyhow::Result;
use clap::Parser;

use CandyTunnel::app::run_client;
use CandyTunnel::config::Config;

#[derive(Parser, Debug)]
#[command(name = "client", about = "CandyTunnel client (TUN forwarder)")]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "config/client.toml")]
    config: String,

    /// Override log level (e.g. debug, info, warn).
    #[arg(short, long)]
    log_level: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    async_main().await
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
    run_client(cfg).await?;

    Ok(())
}
