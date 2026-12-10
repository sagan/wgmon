mod bpf;
mod config;
mod hook;
mod probe;
mod render;
mod stats;
mod wg;

use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use std::collections::{HashMap, HashSet};
use std::io::IsTerminal;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use config::{FileConfig, HookBackend};
use probe::ProbeSizing;
use render::{Config as RenderConfig, Format, Row};
use stats::{Config as LossConfig, State, Tracker};

#[derive(Debug, Clone, Copy, PartialEq, ValueEnum)]
enum OutFormat {
    Table,
    Json,
}

impl From<OutFormat> for Format {
    fn from(f: OutFormat) -> Self {
        match f {
            OutFormat::Table => Format::Table,
            OutFormat::Json => Format::Json,
        }
    }
}

/// Passive WireGuard ingress link-quality monitor (eBPF).
#[derive(Parser, Debug)]
#[command(name = "wgmon", version, about, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    watch_default: WatchArgs,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the interactive TUI / table / JSON monitor (reads wgmon.yaml if present; no auto probes/hooks).
    Watch(WatchArgs),
    /// Run the watcher daemon with active probes and event hooks (requires wgmon.yaml).
    Run(RunArgs),
    /// Generate a sample wgmon.yaml configuration for this host's WireGuard interfaces.
    Genconf,
}

#[derive(ClapArgs, Debug)]
struct WatchArgs {
    /// Optional YAML config file (default: /etc/wgmon.yaml if present).
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// WireGuard interface(s) to monitor (repeatable).
    /// Default: all interfaces reported by `wg show interfaces`.
    #[arg(short, long)]
    interface: Vec<String>,

    /// Observation window in seconds (overrides config interval_secs).
    #[arg(long)]
    interval: Option<u64>,

    /// Baseline, wait one window, print one report, and exit.
    #[arg(long, default_value_t = false)]
    once: bool,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutFormat::Table)]
    format: OutFormat,

    /// Disable ANSI colors.
    #[arg(long, default_value_t = false)]
    no_color: bool,

    /// Override eBPF backend from config (auto | kprobe | tc | socket).
    #[arg(long, value_enum)]
    hook: Option<HookBackend>,

    /// Override physical interface(s) for tc / socket backends.
    #[arg(long)]
    dev: Vec<String>,

    /// Enable verbose diagnostics.
    #[arg(short, long, default_value_t = false)]
    verbose: bool,
}

#[derive(ClapArgs, Debug)]
struct RunArgs {
    /// Path to YAML config file (default: /etc/wgmon.yaml).
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// WireGuard interface(s) to monitor (repeatable).
    /// Default: all interfaces reported by `wg show interfaces`.
    #[arg(short, long)]
    interface: Vec<String>,

    /// Observation window in seconds (overrides config interval_secs).
    #[arg(long)]
    interval: Option<u64>,

    /// Enable verbose diagnostics.
    #[arg(short, long, default_value_t = false)]
    verbose: bool,
}

/// Shared monitoring core used by both `wgmon watch` and `wgmon run`.
struct Monitor<'a> {
    ifaces: Vec<wg::WgIface>,
    backend: bpf::Backend<'a>,
    trackers: HashMap<String, Tracker>,
    base_cfg: LossConfig,
    peer_ips: HashMap<String, Option<IpAddr>>,
    max_rx_map: HashMap<String, Option<f64>>,
    gc_secs: u64,
}

impl<'a> Monitor<'a> {
    fn new(
        objects: &'a mut bpf::OpenObjects,
        interfaces: &[String],
        hook_backend: HookBackend,
        dev: &[String],
        file_cfg: &FileConfig,
    ) -> Result<Self> {
        let mut ifaces = wg::discover().context("failed to discover WireGuard interfaces")?;
        if !interfaces.is_empty() {
            let want: HashSet<&str> = interfaces.iter().map(String::as_str).collect();
            ifaces.retain(|i| want.contains(i.name.as_str()));
            if ifaces.is_empty() {
                anyhow::bail!(
                    "none of the requested interfaces were found: {:?}",
                    interfaces
                );
            }
        }

        let discovered_names: HashSet<&str> = ifaces.iter().map(|i| i.name.as_str()).collect();
        for cfg_name in file_cfg.interfaces.keys() {
            if !discovered_names.contains(cfg_name.as_str()) {
                eprintln!(
                    "wgmon: warning: config references interface `{cfg_name}` which was not discovered"
                );
            }
        }

        let ports: Vec<u16> = ifaces.iter().map(|i| i.port).collect();
        let dev_ifindexes: Vec<i32> = match hook_backend {
            HookBackend::Tc | HookBackend::Socket | HookBackend::Auto => {
                let devs = match wg::tc_devices(&ifaces, dev) {
                    Ok(d) => d,
                    Err(e) => {
                        if hook_backend == HookBackend::Tc {
                            eprintln!("wgmon: {e}");
                        }
                        Vec::new()
                    }
                };
                let mut idxs = Vec::new();
                for d in &devs {
                    match wg::interface_index(d) {
                        Ok(i) => idxs.push(i),
                        Err(e) => eprintln!("wgmon: cannot resolve device {d}: {e}"),
                    }
                }
                idxs
            }
            HookBackend::Kprobe => Vec::new(),
        };

        let backend = bpf::load(
            objects,
            hook_backend,
            &dev_ifindexes,
            &ports,
            file_cfg.kprobe_symbol,
        )
        .context("failed to load eBPF backend")?;

        let base_cfg = LossConfig {
            min_packets: file_cfg.min_packets,
            loss_threshold: file_cfg.loss_threshold,
            degrade_after: file_cfg.degrade_after,
            recover_after: file_cfg.recover_after,
            saturation_ratio: file_cfg.saturation_ratio,
            max_rx_mbps: None,
        };

        let peer_ips: HashMap<String, Option<IpAddr>> = ifaces
            .iter()
            .map(|i| {
                let ip = file_cfg
                    .interfaces
                    .get(&i.name)
                    .and_then(|c| c.peer_ip)
                    .or(i.primary_ip);
                (i.name.clone(), ip)
            })
            .collect();

        let max_rx_map: HashMap<String, Option<f64>> = ifaces
            .iter()
            .map(|i| {
                let bw = file_cfg.interfaces.get(&i.name).and_then(|c| c.max_rx_mbps);
                (i.name.clone(), bw)
            })
            .collect();

        Ok(Self {
            ifaces,
            backend,
            trackers: HashMap::new(),
            base_cfg,
            peer_ips,
            max_rx_map,
            gc_secs: file_cfg.gc_secs,
        })
    }

    /// Snapshot the BPF map, step all interface trackers, and optionally GC stale entries.
    fn tick(&mut self, run_gc: bool, verbose: bool) -> Result<(u64, Vec<Row>)> {
        let snap = stats::snapshot(self.backend.stats_map())?;
        let now_ns = stats::monotonic_ns();

        let mut rows = Vec::with_capacity(self.ifaces.len());
        for iface in &self.ifaces {
            let entry = self
                .trackers
                .entry(iface.name.clone())
                .or_insert_with(|| Tracker::new(now_ns));
            let mut iface_loss_cfg = self.base_cfg.clone();
            iface_loss_cfg.max_rx_mbps = self.max_rx_map.get(&iface.name).copied().flatten();
            let report = entry.step(now_ns, &snap, iface.port, &iface_loss_cfg);
            rows.push(Row {
                iface: iface.name.clone(),
                port: iface.port,
                report,
            });
        }

        if run_gc {
            if let Err(e) = stats::gc_stale(self.backend.stats_map(), &snap, now_ns, self.gc_secs) {
                if verbose {
                    eprintln!("wgmon: gc failed: {e}");
                }
            }
        }

        Ok((now_ns, rows))
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Genconf) => cmd_genconf(),
        Some(Command::Watch(args)) => cmd_watch(args),
        Some(Command::Run(args)) => cmd_run(args),
        None => cmd_watch(cli.watch_default),
    }
}

fn cmd_genconf() -> Result<()> {
    let ifaces = match wg::discover() {
        Ok(list) => list,
        Err(e) => {
            eprintln!("warning: {e}; generating template with placeholder interface `wg0`");
            Vec::new()
        }
    };
    print!("{}", config::generate_sample(&ifaces));
    Ok(())
}

fn install_signal_handler() -> Result<Arc<AtomicBool>> {
    let stopped = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stopped);
    ctrlc::set_handler(move || {
        flag.store(true, Ordering::Relaxed);
    })?;
    Ok(stopped)
}

fn sleep_interruptible(duration: Duration, stopped: &AtomicBool) {
    let started = Instant::now();
    while !stopped.load(Ordering::Relaxed) && started.elapsed() < duration {
        std::thread::sleep(Duration::from_millis(50));
    }
}

struct TermRawGuard {
    orig: libc::termios,
}

impl TermRawGuard {
    fn enable() -> Option<Self> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(0, &mut orig) } != 0 {
            return None;
        }
        let mut raw = orig;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO);
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) } != 0 {
            return None;
        }
        Some(Self { orig })
    }
}

impl Drop for TermRawGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.orig);
        }
    }
}

fn poll_key() -> Option<u8> {
    let mut b = 0u8;
    let n = unsafe { libc::read(0, &mut b as *mut u8 as *mut libc::c_void, 1) };
    if n == 1 {
        Some(b)
    } else {
        None
    }
}

fn cmd_watch(args: WatchArgs) -> Result<()> {
    if args.verbose {
        eprintln!("wgmon watch: args={args:?}");
    }

    let file_cfg = config::load_optional(args.config.as_deref())?;
    let interval_secs = args.interval.unwrap_or(file_cfg.interval_secs).max(1);
    let hook_backend = args.hook.unwrap_or(file_cfg.hook);
    let dev = if args.dev.is_empty() {
        &file_cfg.dev
    } else {
        &args.dev
    };

    let mut objects = bpf::OpenObjects::uninit();
    let mut monitor = Monitor::new(&mut objects, &args.interface, hook_backend, dev, &file_cfg)?;
    let stopped = install_signal_handler()?;

    let backend_desc = monitor.backend.description();
    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let render_cfg = RenderConfig {
        format: args.format.into(),
        color: !args.no_color && std::io::stdout().is_terminal(),
        window_secs: interval_secs,
        backend: backend_desc.clone(),
    };

    let interval = Duration::from_secs(interval_secs);

    // One-shot mode: baseline existing counters, wait one observation window,
    // then take the measurement and print it.
    if args.once {
        let _ = monitor.tick(false, args.verbose)?;
        sleep_interruptible(interval, &stopped);
        if !stopped.load(Ordering::Relaxed) {
            let (_, rows) = monitor.tick(false, args.verbose)?;
            render::report_once(&rows, &render_cfg)?;
        }
        return Ok(());
    }

    let tui_interactive = args.format == OutFormat::Table
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal();
    let _raw_guard = if tui_interactive {
        TermRawGuard::enable()
    } else {
        None
    };

    let sizing = ProbeSizing {
        interval_secs,
        min_packets: file_cfg.min_packets,
        recover_after: file_cfg.recover_after,
    };
    let tui_status: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let probe_mgr = if tui_interactive {
        Some(probe::ProbeManager::spawn(
            sizing,
            args.verbose,
            Some(Arc::clone(&tui_status)),
        ))
    } else {
        None
    };
    let hook_mgr = if tui_interactive {
        Some(hook::HookManager::spawn(
            file_cfg.hooks.clone(),
            file_cfg.ignore_noisy_transitions,
            args.verbose,
            Some(Arc::clone(&tui_status)),
        ))
    } else {
        None
    };

    render::print_header(&render_cfg, &backend_desc, started_unix);

    loop {
        if stopped.load(Ordering::Relaxed) {
            break;
        }
        let (_, rows) = monitor.tick(true, args.verbose)?;
        render::report(&rows, &render_cfg)?;
        if tui_interactive {
            let status_snapshot = tui_status.lock().unwrap().clone();
            render::print_tui_footer(status_snapshot.as_deref())?;
        }

        let started = Instant::now();
        while !stopped.load(Ordering::Relaxed) && started.elapsed() < interval {
            if tui_interactive {
                if let Some(key) = poll_key() {
                    match key {
                        b'q' | b'Q' => {
                            stopped.store(true, Ordering::Relaxed);
                            break;
                        }
                        b'p' | b'P' => {
                            let mut triggered = Vec::new();
                            if let Some(ref mgr) = probe_mgr {
                                for iface in &monitor.ifaces {
                                    if let Some(probe_cfg) = file_cfg.probe_for(&iface.name) {
                                        let peer_ip =
                                            monitor.peer_ips.get(&iface.name).copied().flatten();
                                        if mgr.trigger_manual(
                                            &iface.name,
                                            iface.port,
                                            peer_ip,
                                            iface.mtu,
                                            probe_cfg,
                                        ) {
                                            triggered.push(iface.name.as_str());
                                        }
                                    }
                                }
                            }
                            let msg = if triggered.is_empty() {
                                "no probe configured (or already running)".to_string()
                            } else {
                                format!("triggered probe(s): {}", triggered.join(", "))
                            };
                            *tui_status.lock().unwrap() = Some(msg.clone());
                            render::report(&rows, &render_cfg)?;
                            render::print_tui_footer(Some(&msg))?;
                        }
                        b'h' | b'H' => {
                            let ok = hook_mgr.as_ref().is_some_and(|m| {
                                m.trigger_manual(&rows, &monitor.peer_ips, &monitor.max_rx_map)
                            });
                            let msg = if ok {
                                "triggered configured hooks (manual)".to_string()
                            } else {
                                "no hooks configured in wgmon.yaml".to_string()
                            };
                            *tui_status.lock().unwrap() = Some(msg.clone());
                            render::report(&rows, &render_cfg)?;
                            render::print_tui_footer(Some(&msg))?;
                        }
                        _ => {}
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    if args.format == OutFormat::Table {
        println!("wgmon: stopped");
    } else {
        eprintln!("wgmon: stopped");
    }
    Ok(())
}

fn cmd_run(args: RunArgs) -> Result<()> {
    let file_cfg = config::load_required(args.config.as_deref())?;
    let interval_secs = args.interval.unwrap_or(file_cfg.interval_secs).max(1);

    let mut objects = bpf::OpenObjects::uninit();
    let mut monitor = Monitor::new(
        &mut objects,
        &args.interface,
        file_cfg.hook,
        &file_cfg.dev,
        &file_cfg,
    )?;

    println!(
        "wgmon: daemon started (backend={}, interfaces={}, hooks={}, interval={}s)",
        monitor.backend.description(),
        monitor
            .ifaces
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>()
            .join(","),
        file_cfg.hooks.len(),
        interval_secs
    );

    let stopped = install_signal_handler()?;
    let sizing = ProbeSizing {
        interval_secs,
        min_packets: file_cfg.min_packets,
        recover_after: file_cfg.recover_after,
    };
    let probe_mgr = probe::ProbeManager::spawn(sizing, args.verbose, None);
    let mut hook_mgr = hook::HookManager::spawn(
        file_cfg.hooks.clone(),
        file_cfg.ignore_noisy_transitions,
        args.verbose,
        None,
    );

    let mut last_states: HashMap<String, State> = HashMap::new();
    let interval = Duration::from_secs(interval_secs);
    let recent_traffic_ns = (file_cfg.recover_after.max(1) as u64)
        .saturating_mul(interval_secs)
        .saturating_mul(1_000_000_000);

    loop {
        if stopped.load(Ordering::Relaxed) {
            break;
        }
        let (now_ns, rows) = monitor.tick(true, args.verbose)?;

        for (iface, row) in monitor.ifaces.iter().zip(rows.iter()) {
            let report = &row.report;
            let prev = last_states.insert(iface.name.clone(), report.state);
            if let Some(old) = prev {
                if old != report.state {
                    println!(
                        "wgmon: {} state {} -> {} (degraded={}, loss={:.2}%, rx={:.2}Mbps, pps={:.0})",
                        iface.name,
                        old.as_str(),
                        report.state.as_str(),
                        report.degraded,
                        report.loss * 100.0,
                        report.rx_mbps,
                        report.rate
                    );
                }
            } else if args.verbose {
                println!(
                    "wgmon: {} initial state={} (peer_ip={:?})",
                    iface.name,
                    report.state.as_str(),
                    monitor.peer_ips.get(&iface.name).copied().flatten()
                );
            }

            if let Some(entry) = monitor.trackers.get(&iface.name) {
                if entry.is_degraded() && !entry.has_recent_traffic(now_ns, recent_traffic_ns) {
                    if let Some(probe_cfg) = file_cfg.probe_for(&iface.name) {
                        let peer_ip = monitor.peer_ips.get(&iface.name).copied().flatten();
                        probe_mgr.maybe_trigger(
                            &iface.name,
                            iface.port,
                            peer_ip,
                            iface.mtu,
                            probe_cfg,
                        );
                    }
                }
            }
        }

        hook_mgr.process_tick(&rows, &monitor.peer_ips, &monitor.max_rx_map);
        sleep_interruptible(interval, &stopped);
    }

    println!("wgmon: daemon stopped");
    Ok(())
}
