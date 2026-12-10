//! Per-window loss estimation from the raw BPF counters.
//!
//! The eBPF program keeps, per (listen_port, receiver_index) session,
//! cumulative counters: packets received and the highest WireGuard
//! counter observed. For one observation window:
//!
//!   expected = max_counter_now - max_counter_then
//!   received = rx_packets_now - rx_packets_then
//!   loss     = 1 - received / expected
//!
//! Because `expected` is derived from the endpoints of the counter
//! range rather than from pairwise `counter == last + 1` checks,
//! packets reordered anywhere inside the window do not register as
//! losses. A new keypair session (rekey) shows up as a new
//! receiver_index and is baselined on its first appearance, so one
//! loss-free tick is skipped per rekey.

use std::collections::{HashMap, VecDeque};

use anyhow::{bail, Result};
use libbpf_rs::{Map, MapCore, MapFlags};

/// Map key layout; must match `struct stat_key` in src/bpf/types.h.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    pub port: u16,
    pub receiver_index: u32,
}

/// Aggregated (across CPUs) cumulative counters for one session.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sample {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub max_counter: u64,
    pub min_counter: u64,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
}

pub fn monotonic_ns() -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: clock_gettime with a valid out pointer cannot fail here.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    ts.tv_sec as u64 * 1_000_000_000u64 + ts.tv_nsec as u64
}

impl Key {
    pub fn to_bytes(self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0..2].copy_from_slice(&self.port.to_le_bytes());
        b[4..8].copy_from_slice(&self.receiver_index.to_le_bytes());
        b
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 8 {
            bail!("bad key size {}", bytes.len());
        }
        Ok(Key {
            port: u16::from_le_bytes([bytes[0], bytes[1]]),
            // struct stat_key is {u16 port, u16 pad, u32 receiver_index}:
            // port @0..2, pad @2..4, receiver_index @4..8.
            receiver_index: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }
}

/// `struct stat_val` is 6 x u64 = 48 bytes.
fn aggregate(values: &[Vec<u8>]) -> Result<Option<Sample>> {
    let mut out: Option<Sample> = None;
    for v in values {
        if v.len() != 48 {
            bail!("bad value size {}", v.len());
        }
        let rx = u64::from_le_bytes(v[0..8].try_into().unwrap());
        if rx == 0 {
            continue; // per-CPU slot never used by this session
        }
        let bytes = u64::from_le_bytes(v[8..16].try_into().unwrap());
        let max_counter = u64::from_le_bytes(v[16..24].try_into().unwrap());
        let min_counter = u64::from_le_bytes(v[24..32].try_into().unwrap());
        let first = u64::from_le_bytes(v[32..40].try_into().unwrap());
        let last = u64::from_le_bytes(v[40..48].try_into().unwrap());
        match &mut out {
            None => {
                out = Some(Sample {
                    rx_packets: rx,
                    rx_bytes: bytes,
                    max_counter,
                    min_counter,
                    first_seen_ns: first,
                    last_seen_ns: last,
                });
            }
            Some(s) => {
                s.rx_packets += rx;
                s.rx_bytes += bytes;
                s.max_counter = s.max_counter.max(max_counter);
                s.min_counter = s.min_counter.min(min_counter);
                s.first_seen_ns = if s.first_seen_ns == 0 {
                    first
                } else if first == 0 {
                    s.first_seen_ns
                } else {
                    s.first_seen_ns.min(first)
                };
                s.last_seen_ns = s.last_seen_ns.max(last);
            }
        }
    }
    Ok(out)
}

/// Read every session currently in the stats map, aggregated across CPUs.
pub fn snapshot(stats: &Map) -> Result<HashMap<Key, Sample>> {
    let mut out = HashMap::new();
    for key_bytes in stats.keys() {
        let key = Key::from_bytes(&key_bytes)?;
        let values = match stats.lookup_percpu(&key_bytes, MapFlags::ANY) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(e) => return Err(anyhow::anyhow!(e)),
        };
        if let Some(sample) = aggregate(&values)? {
            out.insert(key, sample);
        }
    }
    Ok(out)
}

/// Delete sessions silent for longer than `max_idle_secs`, reusing an existing snapshot.
pub fn gc_stale(
    stats: &Map,
    snap: &HashMap<Key, Sample>,
    now_ns: u64,
    max_idle_secs: u64,
) -> Result<usize> {
    if now_ns == 0 {
        return Ok(0);
    }
    let max_idle_ns = max_idle_secs.saturating_mul(1_000_000_000);
    let mut removed = 0;
    for (key, sample) in snap {
        if sample.last_seen_ns != 0 && now_ns.saturating_sub(sample.last_seen_ns) > max_idle_ns {
            stats
                .delete(&key.to_bytes())
                .map_err(|e| anyhow::anyhow!(e))?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle,
    Rekey,
    Insufficient,
    Ok,
    Saturated,
    Degraded,
}

impl State {
    pub fn as_str(&self) -> &'static str {
        match self {
            State::Idle => "IDLE",
            State::Rekey => "REKEY",
            State::Insufficient => "LOW",
            State::Ok => "OK",
            State::Saturated => "SATURATED",
            State::Degraded => "DEGRADED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub min_packets: u64,
    pub loss_threshold: f64,
    pub degrade_after: u32,
    pub recover_after: u32,
    pub saturation_ratio: f64,
    pub max_rx_mbps: Option<f64>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            min_packets: 100,
            loss_threshold: 0.05,
            degrade_after: 2,
            recover_after: 3,
            saturation_ratio: 0.85,
            max_rx_mbps: None,
        }
    }
}

/// Per-interface window state.
pub struct Tracker {
    prev: HashMap<u32, Sample>,
    history: VecDeque<(u64, u64)>, // (expected, received), newest at back
    bad_streak: u32,
    good_streak: u32,
    degraded: bool,
    last_report_ns: u64,
    last_sufficient_ns: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub state: State,
    pub degraded: bool,
    pub expected: u64,
    pub received: u64,
    pub lost: u64,
    pub loss: f64,
    pub roll_expected: u64,
    #[allow(dead_code)]
    pub roll_received: u64,
    pub roll_loss: f64,
    pub rate: f64,
    pub rx_mbps: f64,
    pub sessions: usize,
    pub loss_valid: bool,
    pub new_session: bool,
}

impl Tracker {
    pub fn new(now_ns: u64) -> Self {
        Self {
            prev: HashMap::new(),
            history: VecDeque::new(),
            bad_streak: 0,
            good_streak: 0,
            degraded: false,
            last_report_ns: now_ns,
            last_sufficient_ns: None,
        }
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    /// Returns `true` if a sufficient-traffic window (`expected >= min_packets`)
    /// was observed strictly within `max_age_ns` of `now_ns`.
    pub fn has_recent_traffic(&self, now_ns: u64, max_age_ns: u64) -> bool {
        self.last_sufficient_ns
            .is_some_and(|ts| now_ns.saturating_sub(ts) < max_age_ns)
    }

    /// Advance by one window using the latest snapshot for `port`.
    pub fn step(
        &mut self,
        now_ns: u64,
        sessions: &HashMap<Key, Sample>,
        port: u16,
        cfg: &Config,
    ) -> Report {
        let mut expected_total = 0u64;
        let mut received_total = 0u64;
        let mut rx_bytes_total = 0u64;
        let mut any_new = false;

        // Reject implausible per-window counter jumps (e.g. an unauthenticated
        // spoofed packet with counter = 2^60 on pre-decrypt hooks).
        const MAX_PLAUSIBLE_COUNTER_JUMP: u64 = 1_000_000_000;

        let mut next_prev: HashMap<u32, Sample> = HashMap::new();
        for (key, sample) in sessions {
            if key.port != port {
                continue;
            }
            next_prev.insert(key.receiver_index, *sample);
            match self.prev.get(&key.receiver_index) {
                Some(prev) => {
                    if sample.max_counter < prev.max_counter
                        || sample.rx_packets < prev.rx_packets
                        || sample.rx_bytes < prev.rx_bytes
                    {
                        // Counters moved backwards: the session was reaped
                        // and recreated (or the index was reused).
                        any_new = true;
                        continue;
                    }
                    let delta_expected = sample.max_counter - prev.max_counter;
                    if delta_expected > MAX_PLAUSIBLE_COUNTER_JUMP {
                        continue;
                    }
                    expected_total += delta_expected;
                    received_total += sample.rx_packets - prev.rx_packets;
                    rx_bytes_total += sample.rx_bytes - prev.rx_bytes;
                }
                None => {
                    // If this session started after our previous report and we
                    // saw counter 0, we know the full counter range (0..=max)
                    // and can account for it immediately without a blind REKEY window.
                    if self.last_report_ns != 0
                        && sample.first_seen_ns > self.last_report_ns
                        && sample.min_counter == 0
                        && sample.max_counter < MAX_PLAUSIBLE_COUNTER_JUMP
                    {
                        expected_total += sample.max_counter + 1;
                        received_total += sample.rx_packets;
                        rx_bytes_total += sample.rx_bytes;
                    } else {
                        any_new = true;
                    }
                }
            }
        }
        self.prev = next_prev;

        let elapsed = if self.last_report_ns != 0 {
            now_ns.saturating_sub(self.last_report_ns)
        } else {
            0
        };
        self.last_report_ns = now_ns;

        let loss = if expected_total > 0 {
            (1.0 - received_total as f64 / expected_total as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };

        if expected_total > 0 {
            self.history.push_back((expected_total, received_total));
            while self.history.len() > 12 {
                self.history.pop_front();
            }
        }
        let (roll_expected, roll_received) = self
            .history
            .iter()
            .fold((0u64, 0u64), |(e, r), &(ce, cr)| (e + ce, r + cr));
        let roll_loss = if roll_expected > 0 {
            (1.0 - roll_received as f64 / roll_expected as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };

        let seconds = elapsed as f64 / 1e9;
        let rate = if seconds > 0.0 {
            received_total as f64 / seconds
        } else {
            0.0
        };
        let rx_mbps = if seconds > 0.0 {
            (rx_bytes_total as f64 * 8.0) / (seconds * 1_000_000.0)
        } else {
            0.0
        };

        // Hysteresis: degrade after N consecutive bad windows, recover
        // after M consecutive good ones. A window with too few packets
        // never clears DEGRADED by itself (recovery-deadlock guard: tiny
        // keepalives show 0% loss even on a broken tunnel).
        // If max_rx_mbps is configured and rx_mbps reaches the saturation
        // threshold, loss is attributable to bandwidth policing rather than
        // link degradation.
        let sufficient = expected_total >= cfg.min_packets;
        if sufficient {
            self.last_sufficient_ns = Some(now_ns);
        }
        let saturated = sufficient
            && loss >= cfg.loss_threshold
            && cfg
                .max_rx_mbps
                .is_some_and(|cap| rx_mbps >= cap * cfg.saturation_ratio);
        if sufficient {
            if loss >= cfg.loss_threshold && !saturated {
                self.bad_streak += 1;
                self.good_streak = 0;
            } else {
                self.good_streak += 1;
                self.bad_streak = 0;
            }
        }
        if sufficient && self.bad_streak >= cfg.degrade_after {
            self.degraded = true;
        }
        if self.degraded && sufficient && self.good_streak >= cfg.recover_after {
            self.degraded = false;
        }

        let state = if expected_total == 0 && received_total == 0 {
            State::Idle
        } else if any_new && expected_total < cfg.min_packets {
            State::Rekey
        } else if self.degraded && !sufficient {
            // Stay DEGRADED until a full-size window proves recovery.
            State::Degraded
        } else if !sufficient {
            State::Insufficient
        } else if self.degraded {
            State::Degraded
        } else if saturated {
            State::Saturated
        } else {
            State::Ok
        };

        let sessions_for_port = sessions
            .iter()
            .filter(|(k, s)| k.port == port && s.last_seen_ns != 0)
            .count();

        Report {
            state,
            degraded: self.degraded,
            expected: expected_total,
            received: received_total,
            lost: expected_total.saturating_sub(received_total),
            loss,
            roll_expected,
            roll_received,
            roll_loss,
            rate,
            rx_mbps,
            sessions: sessions_for_port,
            loss_valid: expected_total > 0 && sufficient,
            new_session: any_new,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_roundtrip_matches_bpf_layout() {
        let key = Key {
            port: 51822,
            receiver_index: 0xdead_beef,
        };
        let bytes = key.to_bytes();
        // Layout: u16 port, u16 pad, u32 receiver_index.
        assert_eq!(&bytes[0..2], &51822u16.to_le_bytes());
        assert_eq!(&bytes[2..4], &[0, 0]);
        assert_eq!(&bytes[4..8], &0xdead_beef_u32.to_le_bytes());
        assert_eq!(Key::from_bytes(&bytes).unwrap(), key);
    }

    #[test]
    fn rekey_starts_new_baseline() {
        let now = 10_000_000_000u64; // 10 s
        let cfg = Config {
            min_packets: 10,
            ..Config::default()
        };
        let mut tracker = Tracker::new(0);

        // Session 1: 100 packets, counter 1..=100.
        let mut snap = HashMap::new();
        snap.insert(
            Key {
                port: 51822,
                receiver_index: 111,
            },
            Sample {
                rx_packets: 100,
                rx_bytes: 1000,
                max_counter: 100,
                min_counter: 1,
                first_seen_ns: now,
                last_seen_ns: now,
            },
        );
        let r = tracker.step(now, &snap, 51822, &cfg);
        assert!(r.new_session);
        assert_eq!(r.expected, 0); // baseline only

        // Next window: 20 more packets, no loss.
        snap.get_mut(&Key {
            port: 51822,
            receiver_index: 111,
        })
        .unwrap()
        .rx_packets = 120;
        snap.get_mut(&Key {
            port: 51822,
            receiver_index: 111,
        })
        .unwrap()
        .max_counter = 120;
        let r = tracker.step(now + 2_000_000_000, &snap, 51822, &cfg);
        assert_eq!(r.expected, 20);
        assert_eq!(r.received, 20);
        assert_eq!(r.loss, 0.0);

        // Rekey: new receiver_index, counter restarts at 0.
        snap.clear();
        snap.insert(
            Key {
                port: 51822,
                receiver_index: 222,
            },
            Sample {
                rx_packets: 5,
                rx_bytes: 50,
                max_counter: 5,
                min_counter: 1,
                first_seen_ns: now + 4_000_000_000,
                last_seen_ns: now + 4_000_000_000,
            },
        );
        let r = tracker.step(now + 4_000_000_000, &snap, 51822, &cfg);
        assert!(r.new_session);
        assert_eq!(r.state, State::Idle); // baselining the new session

        // Another 20 packets on the new session.
        snap.get_mut(&Key {
            port: 51822,
            receiver_index: 222,
        })
        .unwrap()
        .rx_packets = 25;
        snap.get_mut(&Key {
            port: 51822,
            receiver_index: 222,
        })
        .unwrap()
        .max_counter = 25;
        let r = tracker.step(now + 6_000_000_000, &snap, 51822, &cfg);
        assert_eq!(r.expected, 20);
        assert_eq!(r.received, 20);
    }

    #[test]
    fn reordering_is_loss_free() {
        let now = 10_000_000_000u64;
        let cfg = Config {
            min_packets: 10,
            ..Config::default()
        };
        let mut tracker = Tracker::new(0);
        let mut snap = HashMap::new();
        let key = Key {
            port: 51822,
            receiver_index: 7,
        };
        snap.insert(
            key,
            Sample {
                rx_packets: 50,
                rx_bytes: 0,
                max_counter: 50,
                min_counter: 1,
                first_seen_ns: now,
                last_seen_ns: now,
            },
        );
        tracker.step(now, &snap, 51822, &cfg);

        // Counters 51..=60 arrive reordered, plus a late 48 below the
        // previous max: 11 received, max delta 10. Loss clamps to 0.
        let s = snap.get_mut(&key).unwrap();
        s.rx_packets = 61;
        s.max_counter = 60;
        let r = tracker.step(now + 5_000_000_000, &snap, 51822, &cfg);
        assert_eq!(r.expected, 10);
        assert_eq!(r.received, 11);
        assert_eq!(r.loss, 0.0);
        assert_eq!(r.lost, 0);
    }

    #[test]
    fn true_loss_is_detected() {
        let now = 10_000_000_000u64;
        let cfg = Config {
            min_packets: 10,
            ..Config::default()
        };
        let mut tracker = Tracker::new(0);
        let key = Key {
            port: 51822,
            receiver_index: 9,
        };
        let mut snap = HashMap::new();
        snap.insert(
            key,
            Sample {
                rx_packets: 50,
                rx_bytes: 0,
                max_counter: 50,
                min_counter: 1,
                first_seen_ns: now,
                last_seen_ns: now,
            },
        );
        tracker.step(now, &snap, 51822, &cfg);

        // Counter jumps to 70 but only 15 packets arrive: 20 expected, 5 lost.
        let s = snap.get_mut(&key).unwrap();
        s.rx_packets = 65;
        s.max_counter = 70;
        let r = tracker.step(now + 5_000_000_000, &snap, 51822, &cfg);
        assert_eq!(r.expected, 20);
        assert_eq!(r.received, 15);
        assert_eq!(r.lost, 5);
        assert!((r.loss - 0.25).abs() < 1e-9);
    }

    #[test]
    fn bandwidth_saturation_is_not_degraded() {
        let now = 10_000_000_000u64;
        let cfg = Config {
            min_packets: 100,
            degrade_after: 2,
            recover_after: 2,
            max_rx_mbps: Some(8.0),
            saturation_ratio: 0.85,
            ..Config::default()
        };
        let mut tracker = Tracker::new(0);
        let key = Key {
            port: 51822,
            receiver_index: 1,
        };
        let mut snap = HashMap::new();
        snap.insert(
            key,
            Sample {
                rx_packets: 0,
                rx_bytes: 0,
                max_counter: 0,
                min_counter: 1,
                first_seen_ns: now,
                last_seen_ns: now,
            },
        );
        tracker.step(now, &snap, 51822, &cfg);

        // Over 5s, 4_875_000 bytes = 7.8 Mbps (>= 8.0 * 0.85 = 6.8 Mbps), with ~7.2% loss.
        let s = snap.get_mut(&key).unwrap();
        s.rx_packets = 3389;
        s.max_counter = 3653;
        s.rx_bytes = 4_875_000;
        let r = tracker.step(now + 5_000_000_000, &snap, 51822, &cfg);
        assert_eq!(r.state, State::Saturated);
        assert!((r.rx_mbps - 7.8).abs() < 0.01);

        // Second window: still saturated, never enters DEGRADED.
        let s = snap.get_mut(&key).unwrap();
        s.rx_packets += 3389;
        s.max_counter += 3653;
        s.rx_bytes += 4_875_000;
        let r = tracker.step(now + 10_000_000_000, &snap, 51822, &cfg);
        assert_eq!(r.state, State::Saturated);

        // Now loss at low bandwidth (1 Mbps < 6.8 Mbps) triggers DEGRADED after 2 windows.
        let mut t = now + 15_000_000_000;
        for _ in 0..2 {
            let s = snap.get_mut(&key).unwrap();
            s.rx_packets += 450;
            s.max_counter += 500;
            s.rx_bytes += 625_000; // 1.0 Mbps over 5s
            let r = tracker.step(t, &snap, 51822, &cfg);
            t += 5_000_000_000;
            if t == now + 25_000_000_000 {
                assert_eq!(r.state, State::Degraded);
            }
        }
    }

    #[test]
    fn recent_traffic_suppresses_need_for_probe_until_stale() {
        let now = 10_000_000_000u64;
        let window_ns = 5_000_000_000u64;
        let cfg = Config {
            min_packets: 100,
            degrade_after: 2,
            recover_after: 3,
            ..Config::default()
        };
        let recent_window_ns = cfg.recover_after.max(1) as u64 * window_ns; // 15 s
        let mut tracker = Tracker::new(0);
        let key = Key {
            port: 51822,
            receiver_index: 1,
        };
        let mut snap = HashMap::new();
        snap.insert(
            key,
            Sample {
                rx_packets: 0,
                rx_bytes: 0,
                max_counter: 0,
                min_counter: 1,
                first_seen_ns: now,
                last_seen_ns: now,
            },
        );
        tracker.step(now, &snap, 51822, &cfg);
        assert!(!tracker.has_recent_traffic(now, recent_window_ns));

        // Two bad windows with sufficient traffic -> DEGRADED, but traffic is recent.
        let mut t = now;
        for _ in 0..2 {
            t += window_ns;
            let s = snap.get_mut(&key).unwrap();
            s.rx_packets += 150;
            s.max_counter += 200;
            let r = tracker.step(t, &snap, 51822, &cfg);
            if t == now + 2 * window_ns {
                assert_eq!(r.state, State::Degraded);
            }
        }
        assert!(tracker.is_degraded());
        assert!(tracker.has_recent_traffic(t, recent_window_ns));

        // 2 windows of insufficient traffic (10s < 15s): still recent, no probe yet.
        for _ in 0..2 {
            t += window_ns;
            let s = snap.get_mut(&key).unwrap();
            s.rx_packets += 5;
            s.max_counter += 5;
            let r = tracker.step(t, &snap, 51822, &cfg);
            assert_eq!(r.state, State::Degraded);
            assert!(tracker.has_recent_traffic(t, recent_window_ns));
        }

        // 3rd window without sufficient traffic (15s elapsed) -> stale, probe needed.
        // Even if traffic drops to 0 (State::Idle), is_degraded() and report.degraded remain true.
        t += window_ns;
        let r = tracker.step(t, &snap, 51822, &cfg);
        assert_eq!(r.state, State::Idle);
        assert!(r.degraded);
        assert!(tracker.is_degraded());
        assert!(!tracker.has_recent_traffic(t, recent_window_ns));
    }

    fn encode_stat_val(s: Sample) -> Vec<u8> {
        let mut buf = Vec::with_capacity(48);
        buf.extend_from_slice(&s.rx_packets.to_le_bytes());
        buf.extend_from_slice(&s.rx_bytes.to_le_bytes());
        buf.extend_from_slice(&s.max_counter.to_le_bytes());
        buf.extend_from_slice(&s.min_counter.to_le_bytes());
        buf.extend_from_slice(&s.first_seen_ns.to_le_bytes());
        buf.extend_from_slice(&s.last_seen_ns.to_le_bytes());
        buf
    }

    #[test]
    fn aggregate_preserves_zero_min_counter_across_cpus() {
        let cpu0 = encode_stat_val(Sample {
            rx_packets: 10,
            rx_bytes: 1000,
            max_counter: 12,
            min_counter: 0,
            first_seen_ns: 100,
            last_seen_ns: 500,
        });
        let cpu1 = encode_stat_val(Sample {
            rx_packets: 5,
            rx_bytes: 500,
            max_counter: 14,
            min_counter: 3,
            first_seen_ns: 200,
            last_seen_ns: 600,
        });
        let cpu2_unused = encode_stat_val(Sample::default());

        let agg = aggregate(&[cpu1.clone(), cpu0.clone(), cpu2_unused])
            .unwrap()
            .unwrap();
        assert_eq!(agg.rx_packets, 15);
        assert_eq!(agg.rx_bytes, 1500);
        assert_eq!(agg.min_counter, 0);
        assert_eq!(agg.max_counter, 14);
        assert_eq!(agg.first_seen_ns, 100);
        assert_eq!(agg.last_seen_ns, 600);
    }

    #[test]
    fn rekey_with_counter_zero_eliminates_blind_window() {
        let now = 10_000_000_000u64;
        let cfg = Config {
            min_packets: 10,
            ..Config::default()
        };
        let mut tracker = Tracker::new(now);

        // Initial tick establishes last_report_ns.
        let mut snap = HashMap::new();
        tracker.step(now, &snap, 51822, &cfg);

        // New keypair starts after last_report_ns with min_counter == 0,
        // counters 0..=19 (20 expected), 18 received -> 10% loss accounted immediately.
        snap.insert(
            Key {
                port: 51822,
                receiver_index: 333,
            },
            Sample {
                rx_packets: 18,
                rx_bytes: 1800,
                max_counter: 19,
                min_counter: 0,
                first_seen_ns: now + 1_000_000_000,
                last_seen_ns: now + 4_000_000_000,
            },
        );
        let r = tracker.step(now + 5_000_000_000, &snap, 51822, &cfg);
        assert!(!r.new_session);
        assert_eq!(r.expected, 20);
        assert_eq!(r.received, 18);
        assert_eq!(r.lost, 2);
        assert!((r.loss - 0.10).abs() < 1e-9);
    }

    #[test]
    fn gc_reaped_session_does_not_produce_spurious_rekey() {
        let now = 10_000_000_000u64;
        let cfg = Config {
            min_packets: 100,
            ..Config::default()
        };
        let mut tracker = Tracker::new(0);
        let old_key = Key {
            port: 51822,
            receiver_index: 1,
        };
        let active_key = Key {
            port: 51822,
            receiver_index: 2,
        };
        let mut snap = HashMap::new();
        snap.insert(
            old_key,
            Sample {
                rx_packets: 10,
                rx_bytes: 100,
                max_counter: 10,
                min_counter: 1,
                first_seen_ns: now,
                last_seen_ns: now,
            },
        );
        snap.insert(
            active_key,
            Sample {
                rx_packets: 50,
                rx_bytes: 500,
                max_counter: 50,
                min_counter: 1,
                first_seen_ns: now,
                last_seen_ns: now,
            },
        );
        tracker.step(now, &snap, 51822, &cfg);

        // GC reaps old_key; active_key receives 5 keepalive packets (< min_packets).
        snap.remove(&old_key);
        let s = snap.get_mut(&active_key).unwrap();
        s.rx_packets += 5;
        s.max_counter += 5;
        let r = tracker.step(now + 5_000_000_000, &snap, 51822, &cfg);
        assert!(!r.new_session);
        assert_eq!(r.state, State::Insufficient);
    }

    #[test]
    fn implausible_counter_jump_is_ignored() {
        let now = 10_000_000_000u64;
        let cfg = Config {
            min_packets: 10,
            degrade_after: 1,
            ..Config::default()
        };
        let mut tracker = Tracker::new(0);
        let key = Key {
            port: 51822,
            receiver_index: 42,
        };
        let mut snap = HashMap::new();
        snap.insert(
            key,
            Sample {
                rx_packets: 100,
                rx_bytes: 1000,
                max_counter: 100,
                min_counter: 1,
                first_seen_ns: now,
                last_seen_ns: now,
            },
        );
        tracker.step(now, &snap, 51822, &cfg);

        // Spoofed packet jumps max_counter to 2^60.
        let s = snap.get_mut(&key).unwrap();
        s.rx_packets += 1;
        s.max_counter = 1u64 << 60;
        let r = tracker.step(now + 5_000_000_000, &snap, 51822, &cfg);
        assert_eq!(r.expected, 0);
        assert!(!r.degraded);
    }
}
