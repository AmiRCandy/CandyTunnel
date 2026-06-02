//! Logging setup – coloured, structured, human-friendly output.
//!
//! Uses raw ANSI escape codes instead of `env_logger`'s unstable Style API
//! so it compiles against any `env_logger` version and any terminal.
//!
//! Output format:
//! ```
//! 2026-06-02 14:23:01.456  INFO   [app]                         CandyTunnel client starting …
//! ```
//! Level colours:
//!   ERROR → bold bright-red      WARN  → bold bright-yellow
//!   INFO  → bold bright-cyan     DEBUG → bold bright-blue
//!   TRACE → dim white

use std::io::Write;

use env_logger::{Builder, Env};
use log::Level;

use crate::tuning::TuningSummary;

// ── ANSI helpers ──────────────────────────────────────────────────────────────

const RESET:     &str = "\x1b[0m";
const DIM:       &str = "\x1b[2m";
const BOLD:      &str = "\x1b[1m";

// Foreground colours (bright variants for better contrast on dark terminals)
const RED:       &str = "\x1b[1;91m";  // bold bright-red
const YELLOW:    &str = "\x1b[1;93m";  // bold bright-yellow
const CYAN:      &str = "\x1b[1;96m";  // bold bright-cyan
const BLUE:      &str = "\x1b[1;94m";  // bold bright-blue
const WHITE_DIM: &str = "\x1b[2;37m";  // dim white

// ── Logger ────────────────────────────────────────────────────────────────────

/// Initialise the global logger with the CandyTunnel pretty formatter.
pub fn init_logging(level: &str) {
    let env = Env::default().default_filter_or(level);
    let mut builder = Builder::from_env(env);

    builder.format(|buf, record| {
        // Timestamp (always dim)
        let ts = buf.timestamp_millis();

        // Level badge – fixed 5-char width so columns align
        let (color, badge) = match record.level() {
            Level::Error => (RED,       "ERROR"),
            Level::Warn  => (YELLOW,    "WARN "),
            Level::Info  => (CYAN,      "INFO "),
            Level::Debug => (BLUE,      "DEBUG"),
            Level::Trace => (WHITE_DIM, "TRACE"),
        };

        // Strip the crate prefix so "[CandyTunnel::app]" becomes "[app]"
        let target = record.target();
        let target = target.strip_prefix("CandyTunnel::").unwrap_or(target);
        let target_label = format!("[{target}]");

        writeln!(
            buf,
            "{DIM}{ts}{RESET}  {color}{badge}{RESET}  {DIM}{target_label:<28}{RESET}  {msg}",
            ts           = ts,
            color        = color,
            badge        = badge,
            target_label = target_label,
            msg          = record.args(),
        )
    });

    builder.init();
}

// ── Banner ────────────────────────────────────────────────────────────────────

/// Print a stylised startup banner to stderr.
/// Call once after `init_logging`.
pub fn print_banner(role: &str, version: &str) {
    eprintln!(
        "\n\
{c1} ██████╗ █████╗ ███╗   ██╗██████╗ ██╗   ██╗{R}\n\
{c2}██╔════╝██╔══██╗████╗  ██║██╔══██╗╚██╗ ██╔╝{R}\n\
{c3}██║     ███████║██╔██╗ ██║██║  ██║ ╚████╔╝ {R}\n\
{c4}██║     ██╔══██║██║╚██╗██║██║  ██║  ╚██╔╝  {R}\n\
{c5}╚██████╗██║  ██║██║ ╚████║██████╔╝   ██║   {R}\n\
{c6} ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═════╝    ╚═╝  {R}\n\
{DIM} ─────────────────────────────────────────{R}\n\
 {BOLD}{CYAN}CandyTunnel{R}  {DIM}v{version}{R}  {YELLOW}{role}{R}\n\
{DIM} ─────────────────────────────────────────{R}\n",
        c1 = "\x1b[1;38;5;208m",
        c2 = "\x1b[1;38;5;214m",
        c3 = "\x1b[1;38;5;220m",
        c4 = "\x1b[1;38;5;226m",
        c5 = "\x1b[1;38;5;229m",
        c6 = "\x1b[1;38;5;231m",
        R      = RESET,
        DIM    = DIM,
        BOLD   = BOLD,
        CYAN   = CYAN,
        YELLOW = YELLOW,
        version = version,
        role    = role.to_uppercase(),
    );
}

// ── Tune summary ──────────────────────────────────────────────────────────────

/// Log the auto-tune result as a readable bordered block.
pub fn log_tune_summary(s: &TuningSummary) {
    log::info!(target: "tuning", "┌─ Auto-Tune ────────────────────────────────────");
    log::info!(target: "tuning", "│  mode={:?}  cores={}  mem={:.1}GB  nic={nic}Mbps",
        s.perf_mode, s.profile.cpu_cores, s.profile.mem_gb,
        nic = s.profile.nic_mbps.map(|n| n.to_string()).unwrap_or_else(|| "?".into()),
    );
    log::info!(target: "tuning", "│  threads={}  tunnels={}  chan={}  io_chan={}",
        s.runtime_worker_threads, s.tunnel_count,
        s.channel_capacity, s.io_channel_capacity,
    );
    log::info!(target: "tuning", "│  mux={}  flush={}ms  payload={}B",
        s.enable_multiplex, s.multiplex_flush_ms, s.multiplex_max_payload,
    );
    log::info!(target: "tuning", "└────────────────────────────────────────────────");
}
