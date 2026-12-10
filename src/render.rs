//! Output formatting: a live table on TTY, plain text otherwise, or NDJSON.

use std::io::{IsTerminal, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::stats::{Report, State};

pub struct Row {
    pub iface: String,
    pub port: u16,
    pub report: Report,
}

#[derive(Serialize)]
pub struct JsonRow {
    pub ts_ms: u64,
    pub window_secs: u64,
    pub backend: String,
    pub iface: String,
    pub port: u16,
    pub state: String,
    pub degraded: bool,
    pub expected: u64,
    pub received: u64,
    pub lost: u64,
    pub loss_pct: f64,
    pub rolling_loss_pct: f64,
    pub rate_pps: f64,
    pub rx_mbps: f64,
    pub sessions: usize,
    pub loss_valid: bool,
    pub new_session: bool,
}

impl JsonRow {
    pub fn from_row(row: &Row, ts_ms: u64, window_secs: u64, backend: &str) -> Self {
        let r = &row.report;
        Self {
            ts_ms,
            window_secs,
            backend: backend.to_string(),
            iface: row.iface.clone(),
            port: row.port,
            state: r.state.as_str().to_string(),
            degraded: r.degraded,
            expected: r.expected,
            received: r.received,
            lost: r.lost,
            loss_pct: r.loss * 100.0,
            rolling_loss_pct: r.roll_loss * 100.0,
            rate_pps: r.rate,
            rx_mbps: r.rx_mbps,
            sessions: r.sessions,
            loss_valid: r.loss_valid,
            new_session: r.new_session,
        }
    }
}

pub struct Config {
    pub format: Format,
    pub color: bool,
    pub window_secs: u64,
    pub backend: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Table,
    Json,
}

fn colorize(s: &str, code: &str, enabled: bool) -> String {
    if !enabled {
        return s.to_string();
    }
    format!("\x1b[{code}m{s}\x1b[0m")
}

/// Format state padded to `width` visible columns BEFORE applying ANSI color
/// escapes, so columns after STATE never shift when color is enabled.
fn state_str_padded(state: State, width: usize, color: bool) -> String {
    let padded = format!("{:<width$}", state.as_str());
    let code = match state {
        State::Ok => "32",
        State::Saturated => "36",
        State::Degraded => "31",
        State::Idle => "90",
        State::Rekey => "33",
        State::Insufficient => "33",
    };
    colorize(&padded, code, color)
}

pub fn format_table_row(row: &Row, color: bool) -> String {
    let r = &row.report;
    let loss = r.loss * 100.0;
    let roll = r.roll_loss * 100.0;
    let loss_str = if r.loss_valid {
        format!("{loss:>7.2}%")
    } else {
        "      -".to_string()
    };
    let roll_str = if r.roll_expected > 0 {
        format!("{roll:>8.2}%")
    } else {
        "       -".to_string()
    };
    let state = state_str_padded(r.state, 10, color);
    format!(
        "{:<14} {:<6} {} {:>8} {:>9} {:>7} {} {} {:>6.0}pps {:>7.2}M",
        row.iface,
        row.port,
        state,
        r.received,
        r.expected,
        r.lost,
        loss_str,
        roll_str,
        r.rate,
        r.rx_mbps
    )
}

pub fn print_header(cfg: &Config, backend_desc: &str, started_unix: u64) {
    if cfg.format != Format::Table {
        return; // keep stdout clean for machine-readable output
    }
    println!(
        "wgmon: WireGuard ingress link quality  backend={backend_desc}  window={}s",
        cfg.window_secs
    );
    println!("started={started_unix}  (Ctrl-C to stop)");
    println!();
}

pub fn report(rows: &[Row], cfg: &Config) -> std::io::Result<()> {
    match cfg.format {
        Format::Json => {
            let ts_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            for row in rows {
                let json = serde_json::to_string(&JsonRow::from_row(
                    row,
                    ts_ms,
                    cfg.window_secs,
                    &cfg.backend,
                ))?;
                println!("{json}");
            }
        }
        Format::Table => {
            let tty = std::io::stdout().is_terminal();
            if tty && cfg.color {
                print!("\x1b[2J\x1b[H");
            }
            let header = format!(
                "{:<14} {:<6} {:<10} {:>8} {:>9} {:>7} {:>8} {:>9} {:>9} {:>9}",
                "INTERFACE",
                "PORT",
                "STATE",
                "RX",
                "EXPECTED",
                "LOST",
                "LOSS",
                "ROLL. LOSS",
                "RATE",
                "BW"
            );
            println!("{header}");
            println!("{}", "-".repeat(99));
            for row in rows {
                println!("{}", format_table_row(row, cfg.color));
            }
        }
    }
    std::io::stdout().flush()
}

pub fn print_tui_footer(status: Option<&str>) -> std::io::Result<()> {
    println!();
    println!("keys: [p] trigger probe   [h] run hooks   [q] quit");
    if let Some(msg) = status {
        println!("status: {msg}");
    }
    std::io::stdout().flush()
}

/// One-shot table for --once (no screen clearing).
pub fn report_once(rows: &[Row], cfg: &Config) -> std::io::Result<()> {
    let plain = Config {
        format: cfg.format,
        color: false,
        window_secs: cfg.window_secs,
        backend: cfg.backend.clone(),
    };
    report(rows, &plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for next in chars.by_ref() {
                    if next == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn colored_table_row_aligns_identically_to_plain() {
        for state in [
            State::Ok,
            State::Degraded,
            State::Saturated,
            State::Idle,
            State::Rekey,
            State::Insufficient,
        ] {
            let row = Row {
                iface: "wg0".to_string(),
                port: 51820,
                report: Report {
                    state,
                    degraded: state == State::Degraded,
                    expected: 200,
                    received: 195,
                    lost: 5,
                    loss: 0.025,
                    roll_expected: 200,
                    roll_received: 195,
                    roll_loss: 0.025,
                    rate: 39.0,
                    rx_mbps: 1.23,
                    sessions: 1,
                    loss_valid: true,
                    new_session: false,
                },
            };
            let plain = format_table_row(&row, false);
            let colored = format_table_row(&row, true);
            assert_eq!(strip_ansi(&colored), plain);
        }
    }
}
