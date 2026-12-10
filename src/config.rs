//! YAML configuration (`/etc/wgmon.yaml` or `-c/--config <path>`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::Deserialize;

use crate::wg::WgIface;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/wgmon.yaml";

fn default_saturation_ratio() -> f64 {
    0.85
}

fn default_interval_secs() -> u64 {
    5
}

fn default_min_packets() -> u64 {
    100
}

fn default_loss_threshold() -> f64 {
    0.05
}

fn default_degrade_after() -> u32 {
    2
}

fn default_recover_after() -> u32 {
    3
}

fn default_gc_secs() -> u64 {
    600
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum HookBackend {
    #[default]
    Auto,
    Kprobe,
    Tc,
    Socket,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KprobeSym {
    #[default]
    Auto,
    ConsumeData,
    Receive,
}

fn default_ping_interval_ms() -> u64 {
    40
}

fn default_ping_timeout_ms() -> u64 {
    2000
}

fn default_custom_timeout_secs() -> u64 {
    15
}

fn default_cooldown_secs() -> u64 {
    60
}

fn default_hook_timeout_secs() -> u64 {
    10
}

fn default_true() -> bool {
    true
}

fn default_hook_events() -> Vec<HookEventKind> {
    vec![HookEventKind::Startup, HookEventKind::StateChange]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEventKind {
    Startup,
    StateChange,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum HookConfig {
    Shell {
        #[serde(default)]
        name: Option<String>,
        command: String,
        #[serde(default = "default_hook_timeout_secs")]
        timeout_secs: u64,
        #[serde(default = "default_hook_events")]
        events: Vec<HookEventKind>,
    },
    Template {
        #[serde(default)]
        name: Option<String>,
        /// Inline Jinja2-compatible template content.
        #[serde(default)]
        content: Option<String>,
        /// Optional path to an external Jinja2 template file (alternative to `content`).
        #[serde(default)]
        template: Option<PathBuf>,
        output: PathBuf,
        #[serde(default = "default_hook_events")]
        events: Vec<HookEventKind>,
    },
}

impl HookConfig {
    pub fn display_name(&self, idx: usize) -> String {
        let name = match self {
            HookConfig::Shell { name, .. } | HookConfig::Template { name, .. } => name.as_deref(),
        };
        match name {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => format!("hook[{idx}]"),
        }
    }

    pub fn handles(&self, kind: HookEventKind) -> bool {
        let events = match self {
            HookConfig::Shell { events, .. } | HookConfig::Template { events, .. } => events,
        };
        events.contains(&kind)
    }

    pub fn validate(&self, ctx: &str) -> Result<()> {
        match self {
            HookConfig::Shell {
                command,
                timeout_secs,
                ..
            } => {
                if command.trim().is_empty() {
                    bail!("{ctx}.command must not be empty");
                }
                if *timeout_secs == 0 {
                    bail!("{ctx}.timeout_secs must be > 0");
                }
            }
            HookConfig::Template {
                content,
                template,
                output,
                ..
            } => {
                if output.as_os_str().is_empty() {
                    bail!("{ctx}.output must not be empty");
                }
                let src = match (content, template) {
                    (Some(c), None) => c.clone(),
                    (None, Some(path)) => std::fs::read_to_string(path).with_context(|| {
                        format!("{ctx}: failed to read template {}", path.display())
                    })?,
                    (Some(_), Some(_)) => {
                        bail!("{ctx}: specify either `content` or `template`, not both");
                    }
                    (None, None) => {
                        bail!("{ctx}: template hook requires `content` (or `template` path)");
                    }
                };
                let mut env = minijinja::Environment::new();
                env.add_template("check", &src)
                    .with_context(|| format!("{ctx}: invalid Jinja2 template"))?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ProbeConfig {
    Ping {
        /// Number of pings to send. When omitted, auto-sized to cover
        /// `recover_after + 1` full windows with >= `min_packets` per window.
        #[serde(default)]
        count: Option<u32>,
        #[serde(default = "default_ping_interval_ms")]
        interval_ms: u64,
        #[serde(default = "default_ping_timeout_ms")]
        timeout_ms: u64,
        #[serde(default = "default_cooldown_secs")]
        cooldown_secs: u64,
    },
    Iperf3 {
        /// Probe duration in seconds. When omitted, auto-sized to cover
        /// `recover_after + 1` full windows.
        #[serde(default)]
        duration_secs: Option<u32>,
        #[serde(default)]
        bitrate_mbps: Option<f64>,
        #[serde(default)]
        extra_args: Vec<String>,
        #[serde(default = "default_cooldown_secs")]
        cooldown_secs: u64,
    },
    Custom {
        command: String,
        #[serde(default = "default_custom_timeout_secs")]
        timeout_secs: u64,
        #[serde(default = "default_cooldown_secs")]
        cooldown_secs: u64,
    },
}

impl ProbeConfig {
    pub fn cooldown_secs(&self) -> u64 {
        match self {
            ProbeConfig::Ping { cooldown_secs, .. }
            | ProbeConfig::Iperf3 { cooldown_secs, .. }
            | ProbeConfig::Custom { cooldown_secs, .. } => *cooldown_secs,
        }
    }

    pub fn validate(&self, ctx: &str) -> Result<()> {
        match self {
            ProbeConfig::Ping {
                count,
                interval_ms,
                timeout_ms,
                ..
            } => {
                if *count == Some(0) {
                    bail!("{ctx}.count must be > 0");
                }
                if *interval_ms == 0 {
                    bail!("{ctx}.interval_ms must be > 0");
                }
                if *timeout_ms == 0 {
                    bail!("{ctx}.timeout_ms must be > 0");
                }
            }
            ProbeConfig::Iperf3 {
                duration_secs,
                bitrate_mbps,
                ..
            } => {
                if *duration_secs == Some(0) {
                    bail!("{ctx}.duration_secs must be > 0");
                }
                if let Some(bw) = bitrate_mbps {
                    if !bw.is_finite() || *bw <= 0.0 {
                        bail!("{ctx}.bitrate_mbps must be > 0");
                    }
                }
            }
            ProbeConfig::Custom {
                command,
                timeout_secs,
                ..
            } => {
                if command.trim().is_empty() {
                    bail!("{ctx}.command must not be empty");
                }
                if *timeout_secs == 0 {
                    bail!("{ctx}.timeout_secs must be > 0");
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    /// Observation window in seconds (default: 5).
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,

    /// eBPF backend: auto | kprobe | tc | socket (default: auto).
    #[serde(default)]
    pub hook: HookBackend,

    /// WireGuard kprobe symbol: auto | consume_data | receive (default: auto).
    #[serde(default)]
    pub kprobe_symbol: KprobeSym,

    /// Physical interface(s) for tc / socket filter backends (empty = auto-detect).
    #[serde(default)]
    pub dev: Vec<String>,

    /// Only windows with at least this many expected packets are trusted (default: 100).
    #[serde(default = "default_min_packets")]
    pub min_packets: u64,

    /// Loss ratio above which a window counts as bad (default: 0.05).
    #[serde(default = "default_loss_threshold")]
    pub loss_threshold: f64,

    /// Consecutive bad windows before going DEGRADED (default: 2).
    #[serde(default = "default_degrade_after")]
    pub degrade_after: u32,

    /// Consecutive good windows before leaving DEGRADED (default: 3).
    #[serde(default = "default_recover_after")]
    pub recover_after: u32,

    /// Delete eBPF map entries idle for longer than this many seconds (default: 600).
    #[serde(default = "default_gc_secs")]
    pub gc_secs: u64,

    /// Fraction of `max_rx_mbps` at which packet loss is treated as bandwidth
    /// saturation rather than link degradation (default: 0.85).
    #[serde(default = "default_saturation_ratio")]
    pub saturation_ratio: f64,

    /// Default active probe used for DEGRADED interfaces without a per-interface override.
    pub default_probe: Option<ProbeConfig>,

    /// Suppress `state_change` hooks for `IDLE`/`LOW`/`REKEY` transitions
    /// (default: true). Only transitions between `OK`, `SATURATED`, and
    /// `DEGRADED` fire hooks.
    #[serde(default = "default_true")]
    pub ignore_noisy_transitions: bool,

    /// Per-interface metadata keyed by WireGuard interface name.
    pub interfaces: HashMap<String, IfaceConfig>,

    /// Ordered list of event hooks executed on startup and state changes.
    #[serde(default)]
    pub hooks: Vec<HookConfig>,
}

impl Default for FileConfig {
    fn default() -> Self {
        Self {
            interval_secs: default_interval_secs(),
            hook: HookBackend::Auto,
            kprobe_symbol: KprobeSym::Auto,
            dev: Vec::new(),
            min_packets: default_min_packets(),
            loss_threshold: default_loss_threshold(),
            degrade_after: default_degrade_after(),
            recover_after: default_recover_after(),
            gc_secs: default_gc_secs(),
            saturation_ratio: default_saturation_ratio(),
            default_probe: None,
            ignore_noisy_transitions: true,
            interfaces: HashMap::new(),
            hooks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IfaceConfig {
    /// Expected maximum ingress bandwidth in Mbps (e.g. remote peer's egress cap).
    pub max_rx_mbps: Option<f64>,

    /// Explicit peer private IP override for active probes.
    pub peer_ip: Option<IpAddr>,

    /// Per-interface active probe configuration.
    pub probe: Option<ProbeConfig>,
}

impl FileConfig {
    pub fn validate(&self) -> Result<()> {
        if self.interval_secs == 0 {
            bail!("config: interval_secs must be > 0");
        }
        if self.min_packets == 0 {
            bail!("config: min_packets must be > 0");
        }
        if self.degrade_after == 0 {
            bail!("config: degrade_after must be > 0");
        }
        if self.recover_after == 0 {
            bail!("config: recover_after must be > 0");
        }
        if self.gc_secs == 0 {
            bail!("config: gc_secs must be > 0");
        }
        if !self.loss_threshold.is_finite()
            || self.loss_threshold <= 0.0
            || self.loss_threshold > 1.0
        {
            bail!(
                "config: loss_threshold must be in (0.0, 1.0], got {}",
                self.loss_threshold
            );
        }
        if !self.saturation_ratio.is_finite()
            || self.saturation_ratio <= 0.0
            || self.saturation_ratio > 1.0
        {
            bail!(
                "config: saturation_ratio must be in (0.0, 1.0], got {}",
                self.saturation_ratio
            );
        }
        if let Some(ref p) = self.default_probe {
            p.validate("config: default_probe")?;
        }
        for (name, iface) in &self.interfaces {
            if let Some(bw) = iface.max_rx_mbps {
                if !bw.is_finite() || bw <= 0.0 {
                    bail!("config: interfaces.{name}.max_rx_mbps must be > 0, got {bw}");
                }
            }
            if let Some(ref p) = iface.probe {
                p.validate(&format!("config: interfaces.{name}.probe"))?;
            }
        }
        for (idx, hook) in self.hooks.iter().enumerate() {
            hook.validate(&format!("config: hooks[{idx}]"))?;
        }
        Ok(())
    }

    pub fn probe_for(&self, iface: &str) -> Option<&ProbeConfig> {
        self.interfaces
            .get(iface)
            .and_then(|c| c.probe.as_ref())
            .or(self.default_probe.as_ref())
    }
}

/// Load required YAML configuration from `explicit_path` or `DEFAULT_CONFIG_PATH`.
pub fn load_required(explicit_path: Option<&Path>) -> Result<FileConfig> {
    let path = explicit_path.unwrap_or_else(|| Path::new(DEFAULT_CONFIG_PATH));
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config {}", path.display()))?;
    let cfg: FileConfig = serde_yaml_ng::from_str(&raw)
        .with_context(|| format!("failed to parse YAML config {}", path.display()))?;
    cfg.validate()?;
    Ok(cfg)
}

/// Load optional YAML configuration: if `explicit_path` is `None` and
/// `DEFAULT_CONFIG_PATH` does not exist, returns `FileConfig::default()`.
/// If `explicit_path` is `Some` and missing, or if an existing file is invalid,
/// returns an error.
pub fn load_optional(explicit_path: Option<&Path>) -> Result<FileConfig> {
    let (path, required) = match explicit_path {
        Some(p) => (p, true),
        None => (Path::new(DEFAULT_CONFIG_PATH), false),
    };
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => {
            return Ok(FileConfig::default());
        }
        Err(e) => {
            return Err(e).with_context(|| format!("failed to read config {}", path.display()));
        }
    };
    let cfg: FileConfig = serde_yaml_ng::from_str(&raw)
        .with_context(|| format!("failed to parse YAML config {}", path.display()))?;
    cfg.validate()?;
    Ok(cfg)
}

/// Generate a commented sample `wgmon.yaml` using discovered WireGuard interfaces.
pub fn generate_sample(ifaces: &[WgIface]) -> String {
    let mut out = String::new();
    out.push_str("# wgmon daemon configuration (/etc/wgmon.yaml)\n");
    out.push_str(
        "# Used by `wgmon run`. Run `wgmon watch` for interactive TUI without config.\n\n",
    );
    out.push_str("# Observation window in seconds.\n");
    out.push_str("interval_secs: 5\n\n");
    out.push_str("# eBPF backend (auto | kprobe | tc | socket) and optional physical devices.\n");
    out.push_str("hook: auto\n");
    out.push_str("# dev: [eth0]\n\n");
    out.push_str("# Loss estimation & hysteresis tuning.\n");
    out.push_str("min_packets: 100\n");
    out.push_str("loss_threshold: 0.05\n");
    out.push_str("degrade_after: 2\n");
    out.push_str("recover_after: 3\n");
    out.push_str("gc_secs: 600\n\n");
    out.push_str("# Fraction of `max_rx_mbps` at which packet loss is treated as SATURATED\n");
    out.push_str("# (bandwidth-policed) rather than DEGRADED.\n");
    out.push_str("saturation_ratio: 0.85\n\n");
    out.push_str("# Suppress state_change hooks for IDLE / LOW / REKEY transitions.\n");
    out.push_str("ignore_noisy_transitions: true\n\n");

    out.push_str(
        "# Default active probe triggered when a link is DEGRADED and lacks recent traffic.\n",
    );
    out.push_str("# Omit `count` to auto-size the burst for (recover_after + 1) full windows.\n");
    out.push_str("default_probe:\n");
    out.push_str("  type: ping\n");
    out.push_str("  # count: 500\n");
    out.push_str("  interval_ms: 40\n");
    out.push_str("  timeout_ms: 2000\n");
    out.push_str("  cooldown_secs: 60\n\n");

    out.push_str("# Per-interface settings (max_rx_mbps, peer_ip override, custom probe).\n");
    out.push_str("interfaces:\n");
    if ifaces.is_empty() {
        out.push_str("  wg0:\n");
        out.push_str("    # max_rx_mbps: 100.0\n");
        out.push_str("    # peer_ip: 10.0.0.2\n");
        out.push_str("    # probe:\n");
        out.push_str("    #   type: iperf3\n");
        out.push_str("    #   duration_secs: 5\n");
        out.push_str("    #   bitrate_mbps: 50.0\n");
        out.push_str("    #   cooldown_secs: 60\n");
    } else {
        for iface in ifaces {
            let mtu_str = iface
                .mtu
                .map(|m| m.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let ip_str = iface
                .primary_ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "none (/32 or /128 not found in AllowedIPs)".to_string());
            out.push_str(&format!(
                "  {}: # port={} mtu={} inferred_peer_ip={}\n",
                iface.name, iface.port, mtu_str, ip_str
            ));
            out.push_str(
                "    # Expected max ingress bandwidth in Mbps (e.g. remote peer egress cap):\n",
            );
            out.push_str("    # max_rx_mbps: 8.0\n");
            if let Some(ip) = iface.primary_ip {
                out.push_str(&format!("    # peer_ip: {ip}\n"));
            } else {
                out.push_str("    # peer_ip: 192.168.142.115\n");
            }
            out.push_str("    # Optional per-interface probe override (ping | iperf3 | custom):\n");
            out.push_str("    # probe:\n");
            out.push_str("    #   type: iperf3\n");
            out.push_str("    #   duration_secs: 5\n");
            out.push_str("    #   cooldown_secs: 60\n");
        }
    }

    out.push_str("\n# Ordered event hooks executed on startup and state changes.\n");
    out.push_str("# Example (uncomment and adjust paths/commands as needed):\n");
    out.push_str("hooks: []\n");
    out.push_str("#  - name: bird-config\n");
    out.push_str("#    type: template\n");
    out.push_str("#    output: /etc/bird/wgmon-costs.conf\n");
    out.push_str("#    events: [startup, state_change]\n");
    out.push_str("#    content: |\n");
    out.push_str("#      # Auto-generated by wgmon ({{ event }})\n");
    out.push_str("#      {% for name, info in interfaces|items %}\n");
    out.push_str("#      define WG_{{ name|upper }}_COST = {% if info.state == \"DEGRADED\" %}1000{% else %}10{% endif %};\n");
    out.push_str("#      {% endfor %}\n");
    out.push_str("#  - name: bird-reload\n");
    out.push_str("#    type: shell\n");
    out.push_str("#    command: birdc configure\n");
    out.push_str("#    timeout_secs: 10\n");
    out.push_str("#    events: [startup, state_change]\n");

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_config_errors() {
        let err =
            load_required(Some(Path::new("/nonexistent/wgmon-test-missing.yaml"))).unwrap_err();
        assert!(err.to_string().contains("failed to read config"));
        let err_opt =
            load_optional(Some(Path::new("/nonexistent/wgmon-test-missing.yaml"))).unwrap_err();
        assert!(err_opt.to_string().contains("failed to read config"));
    }

    #[test]
    fn invalid_max_rx_mbps_rejected() {
        let cfg: FileConfig =
            serde_yaml_ng::from_str("interfaces:\n  wg0:\n    max_rx_mbps: 0\n").unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn valid_yaml_with_inline_template_parses() {
        let yaml = r#"
saturation_ratio: 0.9
interfaces:
  wg42pandatc:
    max_rx_mbps: 8.0
hooks:
  - name: bird
    type: template
    output: /tmp/bird.conf
    content: |
      {% for name, info in interfaces|items %}
      {{ name }}={{ info.state }}
      {% endfor %}
"#;
        let cfg: FileConfig = serde_yaml_ng::from_str(yaml).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.interfaces["wg42pandatc"].max_rx_mbps, Some(8.0));
        assert_eq!(cfg.hooks.len(), 1);
    }

    #[test]
    fn generated_sample_is_valid_yaml() {
        let ifaces = vec![WgIface {
            name: "wg42pandatc".to_string(),
            port: 21753,
            fwmark: 0,
            endpoints: vec![],
            primary_ip: Some("192.168.142.115".parse().unwrap()),
            mtu: Some(1420),
            has_peers: true,
        }];
        let sample = generate_sample(&ifaces);
        let parsed: FileConfig = serde_yaml_ng::from_str(&sample).unwrap();
        parsed.validate().unwrap();
        assert!(parsed.interfaces.contains_key("wg42pandatc"));
    }

    #[test]
    fn zero_hysteresis_and_threshold_values_rejected() {
        for yaml in [
            "interval_secs: 0\n",
            "min_packets: 0\n",
            "degrade_after: 0\n",
            "recover_after: 0\n",
            "gc_secs: 0\n",
        ] {
            let cfg: FileConfig = serde_yaml_ng::from_str(yaml).unwrap();
            assert!(cfg.validate().is_err(), "expected error for: {yaml}");
        }
    }

    #[test]
    fn unknown_yaml_fields_rejected() {
        let typo = "loss_treshold: 0.05\n";
        assert!(serde_yaml_ng::from_str::<FileConfig>(typo).is_err());

        let iface_typo = "interfaces:\n  wg0:\n    max_rx_mbp: 10.0\n";
        assert!(serde_yaml_ng::from_str::<FileConfig>(iface_typo).is_err());
    }
}
