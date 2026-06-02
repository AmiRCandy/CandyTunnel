//! Logging setup helpers.

use env_logger::{Builder, Env};

pub fn init_logging(level: &str) {
    let env = Env::default().default_filter_or(level);
    let mut builder = Builder::from_env(env);

    builder.format(|buf, record| {
        use std::io::Write;
        let ts = buf.timestamp_millis();
        let msg = record.args().to_string().replace('"', "\\\"");
        writeln!(
            buf,
            "ts={} level={} target={} msg=\"{}\"",
            ts,
            record.level(),
            record.target(),
            msg
        )
    });

    builder.init();
}
