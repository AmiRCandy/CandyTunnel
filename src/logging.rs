//! Logging setup helpers.

use env_logger::{Builder, Env};

pub fn init_logging(level: &str) {
    let env = Env::default().default_filter_or(level);
    let mut builder = Builder::from_env(env);

    builder.format(|buf, record| {
        use std::io::Write;
        let ts = buf.timestamp_millis();
        writeln!(buf, "{} {:<5} {} - {}", ts, record.level(), record.target(), record.args())
    });

    builder.init();
}
