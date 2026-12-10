//! Active probes triggered when a WireGuard interface enters `DEGRADED`.
//!
//! Probes run asynchronously on a dedicated worker thread so they never block
//! eBPF polling or table/JSON output.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::config::ProbeConfig;
use crate::wg;

const DEFAULT_MTU: u32 = 1420;
const MAX_STDERR_BYTES: usize = 8192;

/// Window / hysteresis parameters used to auto-size probes so bursts span
/// enough full windows to satisfy `recover_after` without straddling deadlocks.
#[derive(Debug, Clone, Copy)]
pub struct ProbeSizing {
    pub interval_secs: u64,
    pub min_packets: u64,
    pub recover_after: u32,
}

impl ProbeSizing {
    /// Compute `(count, interval_ms)` for a ping probe.
    /// If `count` is `Some(c)`, respects the explicit count and interval.
    /// If `count` is `None`, sizes the burst to cover `recover_after + 1` full
    /// windows with at least `min_packets` packets per window (clamping
    /// `interval_ms` down if needed to reach `min_packets` within one window).
    pub fn resolve_ping(&self, count: Option<u32>, interval_ms: u64) -> (u32, u64) {
        if let Some(c) = count {
            return (c, interval_ms);
        }
        let window_ms = self.interval_secs.max(1).saturating_mul(1000);
        let min_pkts = self.min_packets.max(1);
        // Ensure at least ~1.1x min_packets per window to absorb minor jitter.
        let target_per_window = min_pkts.saturating_add((min_pkts / 10).max(1));
        let max_interval_ms = (window_ms / target_per_window).max(1);
        let eff_interval_ms = interval_ms.min(max_interval_ms).max(1);
        let windows = (self.recover_after.max(1) as u64).saturating_add(1);
        let total_ms = windows.saturating_mul(window_ms);
        let by_duration = total_ms.div_ceil(eff_interval_ms);
        let by_packets = windows.saturating_mul(target_per_window);
        let eff_count = by_duration.max(by_packets).min(u32::MAX as u64) as u32;
        (eff_count.max(1), eff_interval_ms)
    }

    /// Compute duration for an iperf3 probe.
    /// If `duration_secs` is `None`, covers `recover_after + 1` windows.
    pub fn resolve_iperf_duration(&self, duration_secs: Option<u32>) -> u32 {
        if let Some(d) = duration_secs {
            return d;
        }
        let windows = (self.recover_after.max(1) as u64).saturating_add(1);
        windows
            .saturating_mul(self.interval_secs.max(1))
            .min(u32::MAX as u64) as u32
    }
}

#[derive(Debug, Clone)]
pub struct ProbeJob {
    pub iface: String,
    pub port: u16,
    pub peer_ip: Option<IpAddr>,
    pub mtu: u32,
    pub cfg: ProbeConfig,
    pub sizing: ProbeSizing,
}

pub struct ProbeManager {
    tx: mpsc::Sender<ProbeJob>,
    in_flight: Arc<Mutex<HashSet<String>>>,
    last_finished: Arc<Mutex<HashMap<String, Instant>>>,
    sizing: ProbeSizing,
}

impl ProbeManager {
    pub fn spawn(
        sizing: ProbeSizing,
        verbose: bool,
        status_sink: Option<Arc<Mutex<Option<String>>>>,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<ProbeJob>();
        let in_flight = Arc::new(Mutex::new(HashSet::new()));
        let last_finished = Arc::new(Mutex::new(HashMap::new()));

        let in_flight_w = Arc::clone(&in_flight);
        let last_finished_w = Arc::clone(&last_finished);

        std::thread::Builder::new()
            .name("wgmon-probe".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    let iface = job.iface.clone();
                    if verbose && status_sink.is_none() {
                        println!("wgmon: probe starting for {iface}: {:?}", job.cfg);
                    }
                    let msg = match execute_probe(&job) {
                        Ok(summary) => format!("probe {iface}: {summary}"),
                        Err(e) => format!("probe {iface} failed: {e}"),
                    };
                    if let Some(ref sink) = status_sink {
                        if let Ok(mut s) = sink.lock() {
                            *s = Some(msg);
                        }
                    } else {
                        println!("wgmon: {msg}");
                    }
                    if let Ok(mut map) = last_finished_w.lock() {
                        map.insert(iface.clone(), Instant::now());
                    }
                    if let Ok(mut set) = in_flight_w.lock() {
                        set.remove(&iface);
                    }
                }
            })
            .expect("failed to spawn probe worker thread");

        Self {
            tx,
            in_flight,
            last_finished,
            sizing,
        }
    }

    pub fn maybe_trigger(
        &self,
        iface: &str,
        port: u16,
        peer_ip: Option<IpAddr>,
        mtu: Option<u32>,
        cfg: &ProbeConfig,
    ) -> bool {
        self.trigger_inner(iface, port, peer_ip, mtu, cfg, false)
    }

    pub fn trigger_manual(
        &self,
        iface: &str,
        port: u16,
        peer_ip: Option<IpAddr>,
        mtu: Option<u32>,
        cfg: &ProbeConfig,
    ) -> bool {
        self.trigger_inner(iface, port, peer_ip, mtu, cfg, true)
    }

    fn trigger_inner(
        &self,
        iface: &str,
        port: u16,
        peer_ip: Option<IpAddr>,
        mtu: Option<u32>,
        cfg: &ProbeConfig,
        ignore_cooldown: bool,
    ) -> bool {
        let cooldown = Duration::from_secs(cfg.cooldown_secs());
        {
            let mut inflight = self.in_flight.lock().unwrap();
            if inflight.contains(iface) {
                return false;
            }
            if !ignore_cooldown {
                let last = self.last_finished.lock().unwrap();
                if let Some(prev) = last.get(iface) {
                    if prev.elapsed() < cooldown {
                        return false;
                    }
                }
            }
            inflight.insert(iface.to_string());
        }

        let job = ProbeJob {
            iface: iface.to_string(),
            port,
            peer_ip,
            mtu: mtu.unwrap_or(DEFAULT_MTU),
            cfg: cfg.clone(),
            sizing: self.sizing,
        };
        if self.tx.send(job).is_err() {
            self.in_flight.lock().unwrap().remove(iface);
            return false;
        }
        true
    }
}

fn execute_probe(job: &ProbeJob) -> Result<String> {
    match &job.cfg {
        ProbeConfig::Ping {
            count,
            interval_ms,
            timeout_ms,
            ..
        } => {
            let target = job
                .peer_ip
                .with_context(|| format!("no peer /32 or /128 IP found for {}", job.iface))?;
            let (eff_count, eff_interval_ms) = job.sizing.resolve_ping(*count, *interval_ms);
            raw_ping(
                &job.iface,
                target,
                job.mtu,
                eff_count,
                eff_interval_ms,
                *timeout_ms,
            )
        }
        ProbeConfig::Iperf3 {
            duration_secs,
            bitrate_mbps,
            extra_args,
            ..
        } => {
            let target = job
                .peer_ip
                .with_context(|| format!("no peer /32 or /128 IP found for {}", job.iface))?;
            let eff_duration = job.sizing.resolve_iperf_duration(*duration_secs);
            run_iperf3(&job.iface, target, eff_duration, *bitrate_mbps, extra_args)
        }
        ProbeConfig::Custom {
            command,
            timeout_secs,
            ..
        } => run_custom(job, command, *timeout_secs),
    }
}

pub fn ping_payload_len(mtu: u32, is_v6: bool) -> usize {
    let hdr = if is_v6 { 48 } else { 28 };
    (mtu as usize).saturating_sub(hdr).max(16)
}

pub fn format_iperf_target(iface: &str, ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) if is_v6_link_local(v6) => format!("{v6}%{iface}"),
        other => other.to_string(),
    }
}

fn is_v6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

pub fn expand_placeholders(
    cmd: &str,
    iface: &str,
    peer_ip: Option<IpAddr>,
    port: u16,
    mtu: u32,
) -> String {
    let ip_str = peer_ip.map(|ip| ip.to_string()).unwrap_or_default();
    cmd.replace("%i", iface)
        .replace("%I", &ip_str)
        .replace("%p", &port.to_string())
        .replace("%m", &mtu.to_string())
}

pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for &[hi, lo] in chunks {
        sum += u16::from_be_bytes([hi, lo]) as u32;
    }
    if let Some(&rem) = remainder.first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

struct FdGuard(i32);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

fn bind_to_device(fd: i32, iface: &str) -> Result<()> {
    let c_iface = CString::new(iface).context("interface name contains NUL")?;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_iface.as_ptr() as *const libc::c_void,
            (iface.len() + 1) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("SO_BINDTODEVICE({iface}) failed"));
    }
    Ok(())
}

fn raw_ping(
    iface: &str,
    target: IpAddr,
    mtu: u32,
    count: u32,
    interval_ms: u64,
    timeout_ms: u64,
) -> Result<String> {
    let is_v6 = target.is_ipv6();
    let (domain, proto) = if is_v6 {
        (libc::AF_INET6, libc::IPPROTO_ICMPV6)
    } else {
        (libc::AF_INET, libc::IPPROTO_ICMP)
    };
    let raw_fd = unsafe { libc::socket(domain, libc::SOCK_RAW, proto) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open raw ICMP socket");
    }
    let fd = FdGuard(raw_fd);
    bind_to_device(fd.0, iface)?;

    if is_v6 {
        let val: libc::c_int = libc::IPV6_PMTUDISC_DO;
        unsafe {
            libc::setsockopt(
                fd.0,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of_val(&val) as libc::socklen_t,
            );
        }
    } else {
        let val: libc::c_int = libc::IP_PMTUDISC_DO;
        unsafe {
            libc::setsockopt(
                fd.0,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of_val(&val) as libc::socklen_t,
            );
        }
    }

    let payload_len = ping_payload_len(mtu, is_v6);
    let pkt_len = 8 + payload_len;
    let ident = (std::process::id() & 0xffff) as u16;
    let scope_id = if is_v6 {
        wg::interface_index(iface).unwrap_or(0) as u32
    } else {
        0
    };

    let mut sent = 0u32;
    let mut recv_ok = 0u32;
    let mut expected_seqs: HashSet<u16> = HashSet::new();
    let interval = Duration::from_millis(interval_ms);
    let mut pkt = vec![0u8; pkt_len];
    for (i, b) in pkt[8..].iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }

    for seq in 1..=count {
        let seq16 = (seq & 0xffff) as u16;
        pkt[0] = if is_v6 { 128 } else { 8 }; // Echo Request
        pkt[1] = 0; // code
        pkt[2] = 0;
        pkt[3] = 0;
        pkt[4..6].copy_from_slice(&ident.to_be_bytes());
        pkt[6..8].copy_from_slice(&seq16.to_be_bytes());
        if !is_v6 {
            let csum = icmp_checksum(&pkt);
            pkt[2..4].copy_from_slice(&csum.to_be_bytes());
        }

        let rc = send_icmp(fd.0, target, scope_id, &pkt);
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            bail!("ICMP send failed on {iface} -> {target}: {err}");
        }
        sent += 1;
        expected_seqs.insert(seq16);

        // Drain any replies ready within this interval.
        recv_ok += drain_replies(fd.0, is_v6, ident, &mut expected_seqs, interval);
    }

    // Wait up to timeout_ms for trailing replies.
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while recv_ok < sent {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let n = drain_replies(
            fd.0,
            is_v6,
            ident,
            &mut expected_seqs,
            rem.min(Duration::from_millis(50)),
        );
        recv_ok += n;
    }

    Ok(format!(
        "ping {target} ({pkt_len}B/pkt): sent={sent} recv={recv_ok}"
    ))
}

fn send_icmp(fd: i32, target: IpAddr, scope_id: u32, pkt: &[u8]) -> isize {
    match target {
        IpAddr::V4(v4) => {
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.octets()),
            };
            unsafe {
                libc::sendto(
                    fd,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        IpAddr::V6(v6) => {
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_addr = libc::in6_addr {
                s6_addr: v6.octets(),
            };
            addr.sin6_scope_id = scope_id;
            unsafe {
                libc::sendto(
                    fd,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    }
}

fn drain_replies(
    fd: i32,
    is_v6: bool,
    ident: u16,
    expected_seqs: &mut HashSet<u16>,
    budget: Duration,
) -> u32 {
    let deadline = Instant::now() + budget;
    let mut count = 0u32;
    let mut buf = [0u8; 2048];
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = rem.as_millis().min(i32::MAX as u128) as libc::c_int;
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ready <= 0 {
            break;
        }
        let n = unsafe {
            libc::recvfrom(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if n <= 0 {
            break;
        }
        let pkt = &buf[..n as usize];
        // Linux IPv4 SOCK_RAW returns the IPv4 header; IPv6 SOCK_RAW strips the IPv6 header.
        let icmp = if is_v6 {
            pkt
        } else {
            if pkt.len() < 20 {
                continue;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 {
                continue;
            }
            &pkt[ihl..]
        };
        let expected_type = if is_v6 { 129 } else { 0 };
        if icmp.len() >= 8 && icmp[0] == expected_type {
            let rx_ident = u16::from_be_bytes([icmp[4], icmp[5]]);
            let rx_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            if rx_ident == ident && expected_seqs.remove(&rx_seq) {
                count += 1;
            }
        }
    }
    count
}

fn run_iperf3(
    iface: &str,
    peer_ip: IpAddr,
    duration_secs: u32,
    bitrate_mbps: Option<f64>,
    extra_args: &[String],
) -> Result<String> {
    let target = format_iperf_target(iface, peer_ip);
    let mut cmd = Command::new("iperf3");
    cmd.args([
        "--bind-dev",
        iface,
        "-c",
        &target,
        "-R",
        "-t",
        &duration_secs.to_string(),
    ]);
    if let Some(bw) = bitrate_mbps {
        cmd.args(["-b", &format!("{bw}M")]);
    }
    cmd.args(extra_args);
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    cmd.process_group(0);

    let child = cmd
        .spawn()
        .context("failed to spawn `iperf3` (is it in PATH?)")?;
    let timeout = Duration::from_secs(duration_secs as u64 + 10);
    let (status, stderr) = run_with_timeout(child, timeout)?;
    if !status.success() {
        if stderr.is_empty() {
            bail!("iperf3 exited with {status}");
        }
        bail!("iperf3 exited with {status}: {stderr}");
    }
    Ok(format!("iperf3 -c {target} -R ({duration_secs}s) ok"))
}

fn run_custom(job: &ProbeJob, template: &str, timeout_secs: u64) -> Result<String> {
    let expanded = expand_placeholders(template, &job.iface, job.peer_ip, job.port, job.mtu);
    let mut cmd = Command::new("sh");
    cmd.args(["-c", &expanded])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd.process_group(0);
    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn custom probe: {expanded}"))?;
    let (status, stderr) = run_with_timeout(child, Duration::from_secs(timeout_secs))?;
    if !status.success() {
        if stderr.is_empty() {
            bail!("custom probe `{expanded}` exited with {status}");
        }
        bail!("custom probe `{expanded}` exited with {status}: {stderr}");
    }
    Ok(format!("custom `{expanded}` ok"))
}

/// Wait for `child` (which should be spawned with `process_group(0)`) up to
/// `timeout`, draining its piped `stderr` on a background thread so a chatty
/// child never blocks on a full pipe. On timeout, kills the entire process
/// group so grandchild processes (e.g. commands spawned by `sh -c`) do not leak.
pub fn run_with_timeout(mut child: Child, timeout: Duration) -> Result<(ExitStatus, String)> {
    let stderr_handle = child.stderr.take().map(|mut stderr| {
        std::thread::spawn(move || {
            let mut captured = Vec::new();
            let mut buf = [0u8; 1024];
            while let Ok(n) = stderr.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if captured.len() < MAX_STDERR_BYTES {
                    let take = n.min(MAX_STDERR_BYTES - captured.len());
                    captured.extend_from_slice(&buf[..take]);
                }
            }
            String::from_utf8_lossy(&captured).trim().to_string()
        })
    });

    let pid = child.id();
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let stderr = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            return Ok((status, stderr));
        }
        if start.elapsed() >= timeout {
            // Kill the entire process group first, then the direct child as fallback.
            if pid > 0 && pid <= i32::MAX as u32 {
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            let stderr = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            if stderr.is_empty() {
                bail!("process timed out after {}s", timeout.as_secs());
            }
            bail!("process timed out after {}s: {stderr}", timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_payload_accounts_for_ip_and_icmp_headers() {
        assert_eq!(ping_payload_len(1420, false), 1392);
        assert_eq!(ping_payload_len(1420, true), 1372);
        assert_eq!(ping_payload_len(40, true), 16);
    }

    #[test]
    fn iperf_target_adds_zone_only_for_v6_link_local() {
        assert_eq!(
            format_iperf_target("wg42nbbug", "fe80::c0a8:8ecf".parse().unwrap()),
            "fe80::c0a8:8ecf%wg42nbbug"
        );
        assert_eq!(
            format_iperf_target("wg0", "fd00::1".parse().unwrap()),
            "fd00::1"
        );
        assert_eq!(
            format_iperf_target("wg0", "192.168.142.115".parse().unwrap()),
            "192.168.142.115"
        );
    }

    #[test]
    fn placeholder_expansion_replaces_all_tokens() {
        let out = expand_placeholders(
            "ping -I %i %I -s %m -p %p",
            "wg42nbbug",
            Some("fe80::1".parse().unwrap()),
            25890,
            1420,
        );
        assert_eq!(out, "ping -I wg42nbbug fe80::1 -s 1420 -p 25890");
    }

    #[test]
    fn icmp_checksum_matches_rfc1071_example() {
        // Echo request with zeroed checksum -> verify double-check yields 0.
        let mut pkt = [8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'a', b'b', b'c'];
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(icmp_checksum(&pkt), 0);
    }

    #[test]
    fn probe_sizing_covers_recover_after_plus_one_windows() {
        let sizing = ProbeSizing {
            interval_secs: 5,
            min_packets: 100,
            recover_after: 3,
        };
        // Default (None): 4 windows * 5s = 20s; at 40ms/pkt -> 500 packets (>= 110/window).
        let (count, interval_ms) = sizing.resolve_ping(None, 40);
        assert_eq!(interval_ms, 40);
        assert!(count >= 440, "expected >= 440 pings, got {count}");
        assert!((count as u64) * interval_ms >= 20_000);

        // Explicit count is respected.
        assert_eq!(sizing.resolve_ping(Some(50), 40), (50, 40));

        // High min_packets clamps interval_ms down so each window can reach min_packets.
        let high = ProbeSizing {
            interval_secs: 5,
            min_packets: 500,
            recover_after: 2,
        };
        let (c2, i2) = high.resolve_ping(None, 40);
        assert!(i2 <= 9, "expected interval_ms <= 9, got {i2}");
        assert!(c2 >= 1650, "expected >= 1650 pings, got {c2}");

        // iperf3 auto-duration covers recover_after + 1 windows.
        assert_eq!(sizing.resolve_iperf_duration(None), 20);
        assert_eq!(sizing.resolve_iperf_duration(Some(7)), 7);
    }

    #[test]
    fn run_with_timeout_captures_stderr_and_times_out_cleanly() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo boom >&2; exit 2"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        cmd.process_group(0);
        let child = cmd.spawn().unwrap();
        let (status, stderr) = run_with_timeout(child, Duration::from_secs(5)).unwrap();
        assert!(!status.success());
        assert_eq!(stderr, "boom");

        let mut slow = Command::new("sh");
        slow.args(["-c", "sleep 30"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        slow.process_group(0);
        let child = slow.spawn().unwrap();
        let err = run_with_timeout(child, Duration::from_millis(200)).unwrap_err();
        assert!(err.to_string().contains("timed out"));
    }
}
