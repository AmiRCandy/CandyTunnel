//! Logging setup – coloured, structured, human-friendly output.
//!
//! Output format (to stderr):
//! ```
//! 2026-06-02 14:23:01.456  INFO  [candy_tunnel::app]  CandyTunnel client starting …
//! ```
//!
//! Level colours (only when stderr is a TTY):
//!   ERROR  →  bright red
//!   WARN   →  bright yellow
//!   INFO   →  bright cyan
//!   DEBUG  →  bright blue
//!   TRACE  →  dim white

use std::io::Write;

use env_logger::{Builder, Env, fmt::Color};
use log::Level;

/// Initialise the global logger with the CandyTunnel pretty formatter.
pub fn init_logging(level: &str) {
    let env = Env::default().default_filter_or(level);
    let mut builder = Builder::from_env(env);

    builder.format(|buf, record| {
        // ── Timestamp ─────────────────────────────────────────────────────
        let ts = buf.timestamp_millis();

        // ── Level badge (coloured when TTY) ───────────────────────────────
        let level_style = match record.level() {
            Level::Error => buf.default_level_style(Level::Error)
                              .set_color(Color::Red).set_bold(true).clone(),
            Level::Warn  => buf.default_level_style(Level::Warn)
                              .set_color(Color::Yellow).set_bold(true).clone(),
            Level::Info  => buf.default_level_style(Level::Info)
                              .set_color(Color::Cyan).set_bold(true).clone(),
            Level::Debug => buf.default_level_style(Level::Debug)
                              .set_color(Color::Blue).set_bold(true).clone(),
            Level::Trace => buf.default_level_style(Level::Trace)
                              .set_color(Color::White).clone(),
        };

        // Badge text – fixed 5-char width so columns line up.
        let badge = match record.level() {
            Level::Error => "ERROR",
            Level::Warn  => "WARN ",
            Level::Info  => "INFO ",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        };

        // ── Target (trim noisy crate prefix) ──────────────────────────────
        let target = record.target();
        // Strip the crate name prefix (e.g. "CandyTunnel::app" → "app")
        let target = if let Some(short) = target.strip_prefix("CandyTunnel::") {
            short
        } else {
            target
        };

        // ── Dim style for the timestamp and target ─────────────────────────
        let mut dim = buf.style();
        dim.set_dimmed(true);

        // ── Separator colour (dim) ─────────────────────────────────────────
        let mut sep = buf.style();
        sep.set_color(Color::Black).set_bold(true);

        writeln!(
            buf,
            "{dim_ts}  {level}  {dim_target:<28}  {msg}",
            dim_ts     = dim.value(ts),
            level      = level_style.value(badge),
            dim_target = dim.value(format!("[{target}]")),
            msg        = record.args(),
        )
    });

    builder.init();
}

/// Print a stylised startup banner to stderr.
///
/// Call this once after `init_logging`, before any other log output.
pub fn print_banner(role: &str, version: &str) {
    // Use ANSI directly – bypass the logger so it prints exactly once.
    eprintln!(
        "\n\
         \x1b[1;38;5;208m  ██████╗ █████╗ ███╗   ██╗██████╗ ██╗   ██╗\x1b[0m\n\
         \x1b[1;38;5;214m ██╔════╝██╔══██╗████╗  ██║██╔══██╗╚██╗ ██╔╝\x1b[0m\n\
         \x1b[1;38;5;220m ██║     ███████║██╔██╗ ██║██║  ██║ ╚████╔╝ \x1b[0m\n\
         \x1b[1;38;5;226m ██║     ██╔══██║██║╚██╗██║██║  ██║  ╚██╔╝  \x1b[0m\n\
         \x1b[1;38;5;229m ╚██████╗██║  ██║██║ ╚████║██████╔╝   ██║   \x1b[0m\n\
         \x1b[1;38;5;231m  ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═════╝    ╚═╝   \x1b[0m\n\
         \x1b[2m  ─────────────────────────────────────────────\x1b[0m\n\
         \x1b[1;36m  Tunnel\x1b[0m  \x1b[2mv{version}\x1b[0m   \x1b[1;33m{role}\x1b[0m\n\
         \x1b[2m  ─────────────────────────────────────────────\x1b[0m\n",
        version = version,
        role    = role.to_uppercase(),
    );
}

/// Log the auto-tune summary in a structured, readable block.
pub fn log_tune_summary(summary: &CandyTunnel::tuning::TuningSummary) {
    log::info!(target: "tuning",
        "┌─ Auto-Tune Results ───────────────────────────────");
    log::info!(target: "tuning",
        "│  mode={:?}  cores={}  mem={:.1}GB  nic={:?}Mbps",
        summary.perf_mode,
        summary.profile.cpu_cores,
        summary.profile.mem_gb,
        summary.profile.nic_mbps,
    );
    log::info!(target: "tuning",
        "│  threads={}  tunnels={}  chan={}  io_chan={}",
        summary.runtime_worker_threads,
        summary.tunnel_count,
        summary.channel_capacity,
        summary.io_channel_capacity,
    );
    log::info!(target: "tuning",
        "│  mux={}  flush={}ms  payload={}B",
        summary.enable_multiplex,
        summary.multiplex_flush_ms,
        summary.multiplex_max_payload,
    );
    log::info!(target: "tuning",
        "└───────────────────────────────────────────────────");
}
