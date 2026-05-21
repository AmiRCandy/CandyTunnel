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

#[derive(Parser, Debug)]
#[command(name = "server", about = "CandyTunnel server (tunnel endpoint)")]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "config/server.toml")]
    config: String,

    /// Override log level.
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
    // Prompt for license password here (binary-level interaction)
    let password = rpassword::prompt_password("License password: ")?;
    verify_license(&password).await?;

    run_server(cfg).await
}
