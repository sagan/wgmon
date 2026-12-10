//! Ordered event hooks (shell commands and Jinja2-compatible template files).

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::config::{HookConfig, HookEventKind};
use crate::probe::run_with_timeout;
use crate::render::Row;
use crate::stats::State;

#[derive(Debug, Clone, Serialize)]
pub struct IfaceSnapshot {
    pub iface: String,
    pub port: u16,
    pub state: String,
    pub degraded: bool,
    pub old_state: Option<String>,
    pub expected: u64,
    pub received: u64,
    pub lost: u64,
    pub loss_pct: f64,
    pub rolling_loss_pct: f64,
    pub rate_pps: f64,
    pub rx_mbps: f64,
    pub max_rx_mbps: Option<f64>,
    pub peer_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HookContext {
    pub event: &'static str,
    pub timestamp: u64,
    pub current: Option<IfaceSnapshot>,
    pub interfaces: BTreeMap<String, IfaceSnapshot>,
}

#[derive(Debug, Clone)]
pub struct HookEvent {
    pub kind: HookEventKind,
    pub force: bool,
    pub ctx: HookContext,
}

pub struct HookManager {
    tx: Option<mpsc::Sender<HookEvent>>,
    ignore_noisy: bool,
    startup_fired: bool,
    prev_states: HashMap<String, State>,
}

impl HookManager {
    pub fn spawn(
        hooks: Vec<HookConfig>,
        ignore_noisy: bool,
        verbose: bool,
        status_sink: Option<Arc<Mutex<Option<String>>>>,
    ) -> Self {
        if hooks.is_empty() {
            return Self {
                tx: None,
                ignore_noisy,
                startup_fired: false,
                prev_states: HashMap::new(),
            };
        }

        let (tx, rx) = mpsc::channel::<HookEvent>();
        std::thread::Builder::new()
            .name("wgmon-hook".into())
            .spawn(move || {
                while let Ok(mut ev) = rx.recv() {
                    // Coalesce backlogged state_change events during flapping so
                    // slow hooks run against the latest snapshot instead of
                    // piling up stale transitions. Never drop startup/manual events.
                    if ev.kind == HookEventKind::StateChange && !ev.force {
                        while let Ok(next) = rx.try_recv() {
                            if next.kind == HookEventKind::StateChange && !next.force {
                                ev = next;
                            } else {
                                // Run the coalesced state change first, then handle `next`.
                                run_hook_batch(&hooks, &ev, verbose, &status_sink);
                                ev = next;
                                break;
                            }
                        }
                    }
                    run_hook_batch(&hooks, &ev, verbose, &status_sink);
                }
            })
            .expect("failed to spawn hook worker thread");

        Self {
            tx: Some(tx),
            ignore_noisy,
            startup_fired: false,
            prev_states: HashMap::new(),
        }
    }

    pub fn trigger_manual(
        &self,
        rows: &[Row],
        peer_ips: &HashMap<String, Option<IpAddr>>,
        max_rx_mbps: &HashMap<String, Option<f64>>,
    ) -> bool {
        let Some(ref tx) = self.tx else {
            return false;
        };
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let interfaces = build_interfaces_map(rows, peer_ips, max_rx_mbps);
        tx.send(HookEvent {
            kind: HookEventKind::StateChange,
            force: true,
            ctx: HookContext {
                event: "manual",
                timestamp,
                current: None,
                interfaces,
            },
        })
        .is_ok()
    }

    pub fn process_tick(
        &mut self,
        rows: &[Row],
        peer_ips: &HashMap<String, Option<IpAddr>>,
        max_rx_mbps: &HashMap<String, Option<f64>>,
    ) {
        let Some(ref tx) = self.tx else {
            return;
        };

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let interfaces = build_interfaces_map(rows, peer_ips, max_rx_mbps);

        if !self.startup_fired {
            self.startup_fired = true;
            for row in rows {
                if !self.ignore_noisy || is_significant_state(row.report.state) {
                    self.prev_states.insert(row.iface.clone(), row.report.state);
                }
            }
            let _ = tx.send(HookEvent {
                kind: HookEventKind::Startup,
                force: false,
                ctx: HookContext {
                    event: "startup",
                    timestamp,
                    current: None,
                    interfaces,
                },
            });
            return;
        }

        let transitions = detect_transitions(rows, &mut self.prev_states, self.ignore_noisy);
        for (iface, old_state) in transitions {
            let mut current = interfaces.get(&iface).cloned();
            if let Some(ref mut c) = current {
                c.old_state = Some(old_state.as_str().to_string());
            }
            let _ = tx.send(HookEvent {
                kind: HookEventKind::StateChange,
                force: false,
                ctx: HookContext {
                    event: "state_change",
                    timestamp,
                    current,
                    interfaces: interfaces.clone(),
                },
            });
        }
    }
}

fn run_hook_batch(
    hooks: &[HookConfig],
    ev: &HookEvent,
    verbose: bool,
    status_sink: &Option<Arc<Mutex<Option<String>>>>,
) {
    let mut ran = 0usize;
    let mut last_err: Option<String> = None;
    for (idx, hook) in hooks.iter().enumerate() {
        if !ev.force && !hook.handles(ev.kind) {
            continue;
        }
        let name = hook.display_name(idx);
        if verbose && status_sink.is_none() {
            println!("wgmon: running hook {name} for event={}", ev.ctx.event);
        }
        if let Err(e) = execute_hook(hook, &ev.ctx, verbose, status_sink.is_none()) {
            let msg = format!("hook {name} failed: {e}");
            if status_sink.is_none() {
                println!("wgmon: {msg}");
            }
            last_err = Some(msg);
        } else {
            ran += 1;
        }
    }
    if let Some(ref sink) = status_sink {
        if let Ok(mut s) = sink.lock() {
            *s = Some(match last_err {
                Some(err) => err,
                None => format!("ran {ran} hook(s) (event={})", ev.ctx.event),
            });
        }
    }
}

fn build_interfaces_map(
    rows: &[Row],
    peer_ips: &HashMap<String, Option<IpAddr>>,
    max_rx_mbps: &HashMap<String, Option<f64>>,
) -> BTreeMap<String, IfaceSnapshot> {
    let mut interfaces = BTreeMap::new();
    for row in rows {
        let r = &row.report;
        interfaces.insert(
            row.iface.clone(),
            IfaceSnapshot {
                iface: row.iface.clone(),
                port: row.port,
                state: r.state.as_str().to_string(),
                degraded: r.degraded,
                old_state: None,
                expected: r.expected,
                received: r.received,
                lost: r.lost,
                loss_pct: r.loss * 100.0,
                rolling_loss_pct: r.roll_loss * 100.0,
                rate_pps: r.rate,
                rx_mbps: r.rx_mbps,
                max_rx_mbps: max_rx_mbps.get(&row.iface).copied().flatten(),
                peer_ip: peer_ips
                    .get(&row.iface)
                    .and_then(|p| p.map(|ip| ip.to_string())),
            },
        );
    }
    interfaces
}

fn is_significant_state(s: State) -> bool {
    matches!(s, State::Ok | State::Saturated | State::Degraded)
}

fn detect_transitions(
    rows: &[Row],
    prev_states: &mut HashMap<String, State>,
    ignore_noisy: bool,
) -> Vec<(String, State)> {
    let mut out = Vec::new();
    for row in rows {
        let new_state = row.report.state;
        if ignore_noisy && !is_significant_state(new_state) {
            continue;
        }
        let prev = prev_states.get(&row.iface).copied();
        if prev != Some(new_state) {
            prev_states.insert(row.iface.clone(), new_state);
            if let Some(old) = prev {
                out.push((row.iface.clone(), old));
            } else if ignore_noisy {
                // First time reaching a significant state after startup IDLE/LOW.
                out.push((row.iface.clone(), State::Idle));
            }
        }
    }
    out
}

fn execute_hook(
    hook: &HookConfig,
    ctx: &HookContext,
    verbose: bool,
    log_stdout: bool,
) -> Result<()> {
    match hook {
        HookConfig::Shell {
            command,
            timeout_secs,
            ..
        } => {
            run_shell_hook(command, *timeout_secs, ctx)?;
            if log_stdout {
                println!(
                    "wgmon: shell hook `{command}` succeeded (event={})",
                    ctx.event
                );
            }
            Ok(())
        }
        HookConfig::Template {
            content,
            template,
            output,
            ..
        } => {
            let src = match (content, template) {
                (Some(c), _) => c.clone(),
                (None, Some(path)) => std::fs::read_to_string(path)
                    .with_context(|| format!("failed to read template {}", path.display()))?,
                (None, None) => bail!("template hook has neither `content` nor `template`"),
            };
            let changed = render_template_str(&src, output, ctx)?;
            if log_stdout && (changed || verbose) {
                println!(
                    "wgmon: template -> {} (changed={changed}, event={})",
                    output.display(),
                    ctx.event
                );
            }
            Ok(())
        }
    }
}

fn run_shell_hook(command: &str, timeout_secs: u64, ctx: &HookContext) -> Result<()> {
    let mut cmd = Command::new("sh");
    cmd.args(["-c", command]);
    cmd.env("WGMON_EVENT", ctx.event);
    cmd.env("WGMON_TIMESTAMP", ctx.timestamp.to_string());
    let all_json = serde_json::to_string(&ctx.interfaces)?;
    cmd.env("WGMON_ALL_JSON", all_json);

    if let Some(ref cur) = ctx.current {
        cmd.env("WGMON_IFACE", &cur.iface);
        cmd.env("WGMON_PORT", cur.port.to_string());
        cmd.env("WGMON_NEW_STATE", &cur.state);
        cmd.env("WGMON_DEGRADED", if cur.degraded { "1" } else { "0" });
        if let Some(ref old) = cur.old_state {
            cmd.env("WGMON_OLD_STATE", old);
        }
        cmd.env("WGMON_LOSS_PCT", format!("{:.2}", cur.loss_pct));
        cmd.env(
            "WGMON_ROLL_LOSS_PCT",
            format!("{:.2}", cur.rolling_loss_pct),
        );
        cmd.env("WGMON_RX_PPS", format!("{:.2}", cur.rate_pps));
        cmd.env("WGMON_RX_MBPS", format!("{:.2}", cur.rx_mbps));
        cmd.env("WGMON_EXPECTED", cur.expected.to_string());
        cmd.env("WGMON_RECEIVED", cur.received.to_string());
        cmd.env("WGMON_LOST", cur.lost.to_string());
        if let Some(ref ip) = cur.peer_ip {
            cmd.env("WGMON_PEER_IP", ip);
        }
    }

    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    cmd.process_group(0);
    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn shell hook `{command}`"))?;
    let (status, stderr) = run_with_timeout(child, Duration::from_secs(timeout_secs))?;
    if !status.success() {
        if stderr.is_empty() {
            bail!("shell hook `{command}` exited with {status}");
        }
        bail!("shell hook `{command}` exited with {status}: {stderr}");
    }
    Ok(())
}

/// Render `src` (Jinja2 template string) with `ctx` and atomically write to
/// `output_path` only if the content differs from the existing file. Returns
/// `true` if written.
pub fn render_template_str(src: &str, output_path: &Path, ctx: &HookContext) -> Result<bool> {
    let mut env = minijinja::Environment::new();
    env.add_template("tmpl", src)
        .context("invalid Jinja2 template")?;
    let tmpl = env.get_template("tmpl")?;
    let rendered = tmpl
        .render(ctx)
        .context("failed to render Jinja2 template")?;

    if let Ok(existing) = std::fs::read_to_string(output_path) {
        if existing == rendered {
            return Ok(false);
        }
    }

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        output_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("wgmon"),
        std::process::id()
    );
    let tmp_path = output_path.with_file_name(tmp_name);
    {
        let mut f = std::fs::File::create(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        f.write_all(rendered.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, output_path)
        .with_context(|| format!("failed to rename temp file to {}", output_path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::Report;

    fn make_row(iface: &str, state: State) -> Row {
        Row {
            iface: iface.to_string(),
            port: 51820,
            report: Report {
                state,
                degraded: state == State::Degraded,
                expected: 100,
                received: 100,
                lost: 0,
                loss: 0.0,
                roll_expected: 100,
                roll_received: 100,
                roll_loss: 0.0,
                rate: 20.0,
                rx_mbps: 1.0,
                sessions: 1,
                loss_valid: true,
                new_session: false,
            },
        }
    }

    #[test]
    fn noisy_transitions_are_suppressed() {
        let mut prev = HashMap::new();
        // Initial IDLE -> LOW produces no transition when ignore_noisy = true.
        assert!(detect_transitions(&[make_row("wg0", State::Idle)], &mut prev, true).is_empty());
        assert!(
            detect_transitions(&[make_row("wg0", State::Insufficient)], &mut prev, true).is_empty()
        );

        // First significant state (OK) fires IDLE -> OK.
        let t1 = detect_transitions(&[make_row("wg0", State::Ok)], &mut prev, true);
        assert_eq!(t1, vec![("wg0".to_string(), State::Idle)]);

        // Dropping to LOW then returning to OK does NOT fire.
        assert!(
            detect_transitions(&[make_row("wg0", State::Insufficient)], &mut prev, true).is_empty()
        );
        assert!(detect_transitions(&[make_row("wg0", State::Ok)], &mut prev, true).is_empty());

        // Transitioning to DEGRADED fires OK -> DEGRADED.
        let t2 = detect_transitions(&[make_row("wg0", State::Degraded)], &mut prev, true);
        assert_eq!(t2, vec![("wg0".to_string(), State::Ok)]);
    }

    #[test]
    fn template_renders_and_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("wgmon-hook-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out_path = dir.join("bird.conf");
        let tmpl = "{% for name, info in interfaces|items %}\
             {{ name }}={{ info.state }}{% if info.state == 'DEGRADED' %} cost=1000{% else %} cost=10{% endif %}\n\
             {% endfor %}";

        let mut interfaces = BTreeMap::new();
        interfaces.insert(
            "wg0".to_string(),
            IfaceSnapshot {
                iface: "wg0".to_string(),
                port: 51820,
                state: "DEGRADED".to_string(),
                degraded: true,
                old_state: Some("OK".to_string()),
                expected: 100,
                received: 80,
                lost: 20,
                loss_pct: 20.0,
                rolling_loss_pct: 20.0,
                rate_pps: 16.0,
                rx_mbps: 1.5,
                max_rx_mbps: Some(10.0),
                peer_ip: Some("10.0.0.2".to_string()),
            },
        );
        let ctx = HookContext {
            event: "state_change",
            timestamp: 12345,
            current: interfaces.get("wg0").cloned(),
            interfaces,
        };

        assert!(render_template_str(tmpl, &out_path, &ctx).unwrap());
        assert_eq!(
            std::fs::read_to_string(&out_path).unwrap(),
            "wg0=DEGRADED cost=1000\n"
        );
        // Second render with identical context skips rewriting.
        assert!(!render_template_str(tmpl, &out_path, &ctx).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
