//! CandyTunnel **checker** binary.
//!
//! Upload this binary, the same IP list file, and the normal
//! client/server configs to both machines, then:
//!
//! ```text
//! # server machine:
//! sudo ./checker server --config config/server.toml --ips ips.txt
//!
//! # client machine:
//! sudo ./checker client --config config/client.toml --ips ips.txt \
//!     --out checker_results.csv --json checker_results.json
//! ```
//!
//! Both sides try to reach each other spoofing each IP in the list in
//! turn; every IP that reaches gets an iperf3 upload + download test
//! through a real CandyTunnel session.  See `src/checker.rs` for the
//! full design and limitations (no QUIC, iperf3 required, root /
//! CAP_NET_RAW + CAP_NET_ADMIN required).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};

use CandyTunnel::checker::{
    run_checker_client, run_checker_server, CheckerClientOptions, CheckerServerOptions,
    DEFAULT_CONTROL_PORT, DEFAULT_IPERF_PORT,
};
use CandyTunnel::config::Config;
use CandyTunnel::logging::{init_logging, print_banner};
use CandyTunnel::tuning::effective_runtime_threads;

#[derive(Parser, Debug)]
#[command(
    name = "checker",
    about = "CandyTunnel checker: test every spoof IP in a list between two servers, iperf3-benchmark the ones that reach"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the checker server side (start this first).
    Server {
        /// Path to the server TOML configuration file.
        #[arg(short, long, default_value = "config/server.toml")]
        config: String,

        /// IP list file (one IPv4 or CIDR per line). Must be identical
        /// to the client's list.
        #[arg(long, default_value = "ips.txt")]
        ips: String,

        /// TCP port for the control channel (real IPs).
        #[arg(long, default_value_t = DEFAULT_CONTROL_PORT)]
        control_port: u16,

        /// Bind address for the control channel (default: real_ip from config).
        #[arg(long)]
        control_bind: Option<std::net::Ipv4Addr>,

        /// iperf3 port inside the tunnel.
        #[arg(long, default_value_t = DEFAULT_IPERF_PORT)]
        iperf_port: u16,

        /// Path to the iperf3 binary.
        #[arg(long, default_value = "iperf3")]
        iperf_bin: String,

        /// Accept the control connection from any source IP instead of
        /// only peer_real_ip (HMAC auth still applies).
        #[arg(long)]
        allow_any_control_peer: bool,

        /// Seconds to wait for the client to connect (0 = forever).
        #[arg(long, default_value_t = 600)]
        accept_timeout_secs: u64,

        /// Override log level (e.g. debug, info, warn).
        #[arg(short, long)]
        log_level: Option<String>,
    },
    /// Run the checker client side (drives the sweep, writes results).
    Client {
        /// Path to the client TOML configuration file.
        #[arg(short, long, default_value = "config/client.toml")]
        config: String,

        /// IP list file (one IPv4 or CIDR per line). Must be identical
        /// to the server's list.
        #[arg(long, default_value = "ips.txt")]
        ips: String,

        /// CSV results file (written incrementally).
        #[arg(long, default_value = "checker_results.csv")]
        out: String,

        /// Also write results as a JSON array to this file.
        #[arg(long)]
        json: Option<String>,

        /// TCP port for the control channel (real IPs).
        #[arg(long, default_value_t = DEFAULT_CONTROL_PORT)]
        control_port: u16,

        /// Checker server address (default: peer_real_ip from config).
        #[arg(long)]
        control_host: Option<std::net::Ipv4Addr>,

        /// iperf3 port inside the tunnel.
        #[arg(long, default_value_t = DEFAULT_IPERF_PORT)]
        iperf_port: u16,

        /// Path to the iperf3 binary.
        #[arg(long, default_value = "iperf3")]
        iperf_bin: String,

        /// Seconds per iperf3 direction (upload, then download).
        #[arg(long, default_value_t = 10)]
        iperf_time: u64,

        /// Probe timeout per attempt in milliseconds.
        #[arg(long, default_value_t = 3000)]
        probe_timeout_ms: u64,

        /// Probe attempts per IP before marking it unreachable.
        #[arg(long, default_value_t = 3)]
        probe_retries: u32,

        /// Seconds to keep retrying the control connection.
        #[arg(long, default_value_t = 60)]
        connect_timeout_secs: u64,

        /// Override log level (e.g. debug, info, warn).
        #[arg(short, long)]
        log_level: Option<String>,
    },
}

fn main() -> Result<()> {
    let args = Args::parse();

    let (config_path, log_level) = match &args.command {
        Command::Server {
            config, log_level, ..
        } => (config.clone(), log_level.clone()),
        Command::Client {
            config, log_level, ..
        } => (config.clone(), log_level.clone()),
    };

    let cfg = Config::from_file(&config_path)?;
    let level = log_level.as_deref().unwrap_or(cfg.log_level.as_str());
    init_logging(level);
    let role = match &args.command {
        Command::Server { .. } => "checker server",
        Command::Client { .. } => "checker client",
    };
    print_banner(role, env!("CARGO_PKG_VERSION"));
    // Deliberately no apply_auto_tune here: it can flip enable_multiplex
    // based on local perf_mode, and the two checker sides must agree on
    // wire framing exactly as configured.  Checker also always uses a
    // single tunnel per candidate (candidate_config forces it).

    let cfg = Arc::new(cfg);
    let threads = effective_runtime_threads(&cfg);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()?;
    rt.block_on(async_main(cfg, args.command))
}

async fn async_main(cfg: Arc<Config>, command: Command) -> Result<()> {
    match command {
        Command::Server {
            ips,
            control_port,
            control_bind,
            iperf_port,
            iperf_bin,
            allow_any_control_peer,
            accept_timeout_secs,
            ..
        } => {
            run_checker_server(
                cfg,
                CheckerServerOptions {
                    ips_path: ips,
                    control_port,
                    control_bind,
                    iperf_port,
                    iperf_bin,
                    allow_any_control_peer,
                    accept_timeout_secs,
                },
            )
            .await
        }
        Command::Client {
            ips,
            out,
            json,
            control_port,
            control_host,
            iperf_port,
            iperf_bin,
            iperf_time,
            probe_timeout_ms,
            probe_retries,
            connect_timeout_secs,
            ..
        } => {
            run_checker_client(
                cfg,
                CheckerClientOptions {
                    ips_path: ips,
                    out_path: out,
                    json_path: json,
                    control_port,
                    control_host,
                    iperf_port,
                    iperf_bin,
                    iperf_time_secs: iperf_time,
                    probe_timeout: Duration::from_millis(probe_timeout_ms),
                    probe_retries,
                    connect_timeout_secs,
                },
            )
            .await?;
            Ok(())
        }
    }
}
