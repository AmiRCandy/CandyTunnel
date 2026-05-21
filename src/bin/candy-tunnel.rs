//! CandyTunnel unified binary (client/server).
//!
//! Usage:
//!   candy-tunnel --config /etc/candy-spoof/client.toml

use std::sync::Arc;

use anyhow::{bail, Result};
use clap::Parser;

use CandyTunnel::app::{run_client, run_server};
use CandyTunnel::config::{Config, TunnelRole};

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

#[tokio::main]
async fn main() -> Result<()> {
    async_main().await
}

async fn async_main() -> Result<()> {
    let args = Args::parse();

    let level = args.log_level.as_deref().unwrap_or("info");
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level)).init();

    let cfg = Arc::new(Config::from_file(&args.config)?);

    match cfg.role {
        TunnelRole::Client => run_client(cfg).await,
        TunnelRole::Server => run_server(cfg).await,
        #[allow(unreachable_patterns)]
        _ => bail!("unknown role"),
    }
}
