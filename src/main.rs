mod bpf;
mod config;
mod hook;
mod probe;
mod render;
mod stats;
mod wg;

use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use std::collections::HashMap;
use std::io::IsTerminal;
use std::mem::MaybeUninit;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use render::{Config as RenderConfig, Format, Row};
use stats::{Config as LossConfig, State, Tracker};

#[derive(Debug, Clone, Copy, PartialEq, ValueEnum)]
enum Hook {
    Auto,
    Kprobe,
    Tc,
    Socket,
}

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

impl From<config::HookBackend> for bpf::Hook {
    fn from(h: config::HookBackend) -> Self {
        match h {
            config::HookBackend::Auto => bpf::Hook::Auto,
            config::HookBackend::Kprobe => bpf::Hook::Kprobe,
            config::HookBackend::Tc => bpf::Hook::Tc,
            config::HookBackend::Socket => bpf::Hook::Socket,
        }
    }
}

impl From<config::KprobeSym> for bpf::KprobeSymbol {
    fn from(s: config::KprobeSym) -> Self {
        match s {
            config::KprobeSym::Auto => bpf::KprobeSymbol::Auto,
            config::KprobeSym::ConsumeData => bpf::KprobeSymbol::ConsumeData,
            config::KprobeSym::Receive => bpf::KprobeSymbol::Receive,
        }
    }
}

impl From<Hook> for config::HookBackend {
    fn from(h: Hook) -> Self {
        match h {
            Hook::Auto => config::HookBackend::Auto,
            Hook::Kprobe => config::HookBackend::Kprobe,
            Hook::Tc => config::HookBackend::Tc,
            Hook::Socket => config::HookBackend::Socket,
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

    /// Print one report and exit.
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
    hook: Option<Hook>,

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

fn discover_and_load_bpf<'a>(
    interfaces: &[String],
    hook_backend: config::HookBackend,
    kprobe_sym: config::KprobeSym,
    dev: &[String],
    open_object: &'a mut MaybeUninit<libbpf_rs::OpenObject>,
    open_object_tc: &'a mut MaybeUninit<libbpf_rs::OpenObject>,
    open_object_sock: &'a mut MaybeUninit<libbpf_rs::OpenObject>,
) -> Result<(Vec<wg::WgIface>, bpf::Backend<'a>)> {
    let mut ifaces = wg::discover().context("failed to discover WireGuard interfaces")?;
    if !interfaces.is_empty() {
        let want: std::collections::HashSet<&str> =
            interfaces.iter().map(String::as_str).collect();
        ifaces.retain(|i| want.contains(i.name.as_str()));
        if ifaces.is_empty() {
            anyhow::bail!(
                "none of the requested interfaces were found: {:?}",
                interfaces
            );
        }
    }
    let ports: Vec<u16> = ifaces.iter().map(|i| i.port).collect();

    let dev_ifindexes: Vec<i32> = match hook_backend {
        config::HookBackend::Tc | config::HookBackend::Socket | config::HookBackend::Auto => {
            let devs = match wg::tc_devices(&ifaces, dev) {
                Ok(d) => d,
                Err(e) => {
                    if hook_backend == config::HookBackend::Tc {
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
        config::HookBackend::Kprobe => Vec::new(),
    };

    let hook: bpf::Hook = hook_backend.into();
    let symbol: bpf::KprobeSymbol = kprobe_sym.into();
    let backend = bpf::load(
        open_object,
        open_object_tc,
        open_object_sock,
        &hook,
        &dev_ifindexes,
        &ports,
        &symbol,
    )
    .context("failed to load eBPF backend")?;

    Ok((ifaces, backend))
}

fn install_ctrlc() -> Result<Arc<AtomicBool>> {
    let stopped = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stopped);
    ctrlc::set_handler(move || {
        flag.store(true, Ordering::Relaxed);
    })?;
    Ok(stopped)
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
    let hook_backend = args.hook.map(Into::into).unwrap_or(file_cfg.hook);
    let dev = if args.dev.is_empty() {
        &file_cfg.dev
    } else {
        &args.dev
    };

    let mut open_object = MaybeUninit::uninit();
    let mut open_object_tc = MaybeUninit::uninit();
    let mut open_object_sock = MaybeUninit::uninit();
    let (ifaces, backend) = discover_and_load_bpf(
        &args.interface,
        hook_backend,
        file_cfg.kprobe_symbol,
        dev,
        &mut open_object,
        &mut open_object_tc,
        &mut open_object_sock,
    )?;

    let stopped = install_ctrlc()?;
    let base_cfg = LossConfig {
        min_packets: file_cfg.min_packets,
        loss_threshold: file_cfg.loss_threshold,
        degrade_after: file_cfg.degrade_after,
        recover_after: file_cfg.recover_after,
        saturation_ratio: file_cfg.saturation_ratio,
        max_rx_mbps: None,
    };

    let peer_ips: HashMap<String, Option<std::net::IpAddr>> = ifaces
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
            let bw = file_cfg
                .interfaces
                .get(&i.name)
                .and_then(|c| c.max_rx_mbps);
            (i.name.clone(), bw)
        })
        .collect();

    let tui_interactive = args.format == OutFormat::Table
        && !args.once
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal();
    let _raw_guard = if tui_interactive {
        TermRawGuard::enable()
    } else {
        None
    };

    let tui_status: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let probe_mgr = if tui_interactive {
        Some(probe::ProbeManager::spawn(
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

    let mut trackers: HashMap<String, Tracker> = HashMap::new();
    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let render_cfg = RenderConfig {
        format: args.format.into(),
        color: !args.no_color && std::io::stdout().is_terminal(),
        window_secs: interval_secs,
    };
    render::print_header(&render_cfg, &backend.description(), started_unix);

    let interval = Duration::from_secs(interval_secs);
    loop {
        if stopped.load(Ordering::Relaxed) {
            break;
        }
        let snap = stats::snapshot(backend.stats_map())?;
        let now_ns = stats::monotonic_ns();

        let mut rows: Vec<Row> = Vec::new();
        for iface in &ifaces {
            let entry = trackers
                .entry(iface.name.clone())
                .or_insert_with(|| Tracker::new(now_ns));
            let mut iface_loss_cfg = base_cfg.clone();
            iface_loss_cfg.max_rx_mbps = max_rx_map.get(&iface.name).copied().flatten();
            let report = entry.step(now_ns, &snap, iface.port, &iface_loss_cfg);
            rows.push(Row {
                iface: iface.name.clone(),
                port: iface.port,
                report,
            });
        }

        if args.once {
            render::report_once(&rows, &render_cfg)?;
            break;
        }
        render::report(&rows, &render_cfg)?;
        if tui_interactive {
            let status_snapshot = tui_status.lock().unwrap().clone();
            render::print_tui_footer(status_snapshot.as_deref())?;
        }

        if let Err(e) = stats::gc_stale(backend.stats_map(), file_cfg.gc_secs) {
            if args.verbose {
                eprintln!("wgmon: gc failed: {e}");
            }
        }

        let started = std::time::Instant::now();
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
                                for iface in &ifaces {
                                    if let Some(probe_cfg) = file_cfg.probe_for(&iface.name) {
                                        let peer_ip = peer_ips.get(&iface.name).copied().flatten();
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
                            let ok = hook_mgr
                                .as_ref()
                                .is_some_and(|m| m.trigger_manual(&rows, &peer_ips, &max_rx_map));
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

    let mut open_object = MaybeUninit::uninit();
    let mut open_object_tc = MaybeUninit::uninit();
    let mut open_object_sock = MaybeUninit::uninit();
    let (ifaces, backend) = discover_and_load_bpf(
        &args.interface,
        file_cfg.hook,
        file_cfg.kprobe_symbol,
        &file_cfg.dev,
        &mut open_object,
        &mut open_object_tc,
        &mut open_object_sock,
    )?;

    println!(
        "wgmon: daemon started (backend={}, interfaces={}, hooks={}, interval={}s)",
        backend.description(),
        ifaces
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>()
            .join(","),
        file_cfg.hooks.len(),
        interval_secs
    );

    let stopped = install_ctrlc()?;
    let base_cfg = LossConfig {
        min_packets: file_cfg.min_packets,
        loss_threshold: file_cfg.loss_threshold,
        degrade_after: file_cfg.degrade_after,
        recover_after: file_cfg.recover_after,
        saturation_ratio: file_cfg.saturation_ratio,
        max_rx_mbps: None,
    };

    let mut trackers: HashMap<String, Tracker> = HashMap::new();
    let mut last_states: HashMap<String, State> = HashMap::new();
    let probe_mgr = probe::ProbeManager::spawn(args.verbose, None);
    let mut hook_mgr = hook::HookManager::spawn(
        file_cfg.hooks.clone(),
        file_cfg.ignore_noisy_transitions,
        args.verbose,
        None,
    );

    let peer_ips: HashMap<String, Option<std::net::IpAddr>> = ifaces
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
            let bw = file_cfg
                .interfaces
                .get(&i.name)
                .and_then(|c| c.max_rx_mbps);
            (i.name.clone(), bw)
        })
        .collect();

    let interval = Duration::from_secs(interval_secs);
    let recent_traffic_ns = (file_cfg.recover_after.max(1) as u64)
        .saturating_mul(interval_secs)
        .saturating_mul(1_000_000_000);
    loop {
        if stopped.load(Ordering::Relaxed) {
            break;
        }
        let snap = stats::snapshot(backend.stats_map())?;
        let now_ns = stats::monotonic_ns();

        let mut rows: Vec<Row> = Vec::new();
        for iface in &ifaces {
            let entry = trackers
                .entry(iface.name.clone())
                .or_insert_with(|| Tracker::new(now_ns));
            let mut iface_loss_cfg = base_cfg.clone();
            iface_loss_cfg.max_rx_mbps = max_rx_map.get(&iface.name).copied().flatten();
            let report = entry.step(now_ns, &snap, iface.port, &iface_loss_cfg);

            let prev = last_states.insert(iface.name.clone(), report.state);
            if let Some(old) = prev {
                if old != report.state {
                    println!(
                        "wgmon: {} state {} -> {} (loss={:.2}%, rx={:.2}Mbps, pps={:.0})",
                        iface.name,
                        old.as_str(),
                        report.state.as_str(),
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
                    peer_ips.get(&iface.name).copied().flatten()
                );
            }

            if entry.is_degraded() && !entry.has_recent_traffic(now_ns, recent_traffic_ns) {
                if let Some(probe_cfg) = file_cfg.probe_for(&iface.name) {
                    let peer_ip = peer_ips.get(&iface.name).copied().flatten();
                    probe_mgr.maybe_trigger(&iface.name, iface.port, peer_ip, iface.mtu, probe_cfg);
                }
            }

            rows.push(Row {
                iface: iface.name.clone(),
                port: iface.port,
                report,
            });
        }

        hook_mgr.process_tick(&rows, &peer_ips, &max_rx_map);

        if let Err(e) = stats::gc_stale(backend.stats_map(), file_cfg.gc_secs) {
            if args.verbose {
                println!("wgmon: gc failed: {e}");
            }
        }

        let started = std::time::Instant::now();
        while !stopped.load(Ordering::Relaxed) && started.elapsed() < interval {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    println!("wgmon: daemon stopped");
    Ok(())
}
