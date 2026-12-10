//! WireGuard interface discovery via the `wg` utility.

use std::collections::HashSet;
use std::net::IpAddr;
use std::process::Command;

use anyhow::{bail, Context, Result};

#[derive(Debug, Clone)]
pub struct WgIface {
    pub name: String,
    pub port: u16,
    pub fwmark: u32,
    /// Peer endpoint IPs seen on this interface (for tc auto-detection).
    pub endpoints: Vec<String>,
    /// First `/32` IPv4 or `/128` IPv6 found in peer AllowedIPs.
    pub primary_ip: Option<IpAddr>,
    /// Interface MTU (queried from sysfs, e.g. 1420).
    pub mtu: Option<u32>,
    pub has_peers: bool,
}

fn run_wg(args: &[&str]) -> Result<String> {
    let out = Command::new("wg").args(args).output()?;
    if !out.status.success() {
        bail!(
            "`wg {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// All wg interfaces on this host, with their listen ports and peer
/// endpoints, parsed from `wg show all dump`.
pub fn discover() -> Result<Vec<WgIface>> {
    let dump = match run_wg(&["show", "all", "dump"]) {
        Ok(d) => d,
        Err(e) => bail!(
            "cannot run `wg show all dump` ({e}). Is WireGuard installed and the module loaded?"
        ),
    };
    let mut ifaces = parse_dump(&dump)?;
    for iface in &mut ifaces {
        iface.mtu = iface_mtu(&iface.name).ok();
    }
    Ok(ifaces)
}

/// Parse the stdout of `wg show all dump` into `WgIface` records.
pub fn parse_dump(dump: &str) -> Result<Vec<WgIface>> {
    let mut ifaces: Vec<WgIface> = Vec::new();
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for line in dump.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.len() {
            // interface header: name, privkey, pubkey, listenport, fwmark
            5 => {
                let port: u16 = f[3].parse().unwrap_or(0);
                let fwmark_str = f[4].trim();
                let fwmark: u32 = if let Some(hex) = fwmark_str
                    .strip_prefix("0x")
                    .or_else(|| fwmark_str.strip_prefix("0X"))
                {
                    u32::from_str_radix(hex, 16).unwrap_or(0)
                } else {
                    fwmark_str.parse().unwrap_or(0)
                };
                let name = f[0].to_string();
                index.insert(name.clone(), ifaces.len());
                ifaces.push(WgIface {
                    name,
                    port,
                    fwmark,
                    endpoints: Vec::new(),
                    primary_ip: None,
                    mtu: None,
                    has_peers: false,
                });
            }
            // peer line: name, pubkey, psk, endpoint, allowedips, handshake, rx, tx, keepalive
            9 => {
                if let Some(&i) = index.get(f[0]) {
                    ifaces[i].has_peers = true;
                    let endpoint = f[3];
                    if endpoint != "(none)" && !endpoint.is_empty() {
                        if let Some(ip) = endpoint_ip(endpoint) {
                            if !ifaces[i].endpoints.iter().any(|e| e == &ip) {
                                ifaces[i].endpoints.push(ip);
                            }
                        }
                    }
                    if ifaces[i].primary_ip.is_none() {
                        ifaces[i].primary_ip = first_host_ip(f[4]);
                    }
                }
            }
            _ => {}
        }
    }
    if ifaces.is_empty() {
        bail!("no WireGuard interfaces found (`wg show interfaces` is empty)");
    }
    for iface in &ifaces {
        if iface.port == 0 {
            eprintln!(
                "warning: {} has no explicit listen port; its traffic cannot be attributed",
                iface.name
            );
        }
    }
    ifaces.retain(|i| i.port != 0);
    if ifaces.is_empty() {
        bail!("no WireGuard interfaces with a usable listen port");
    }
    Ok(ifaces)
}

/// Host part of an `ip:port` or `[ipv6]:port` endpoint string.
pub fn endpoint_ip(endpoint: &str) -> Option<String> {
    if let Some(rest) = endpoint.strip_prefix('[') {
        let end = rest.find(']')?;
        Some(rest[..end].to_string())
    } else {
        let colon = endpoint.rfind(':')?;
        Some(endpoint[..colon].to_string())
    }
}

/// Outgoing physical device for `dst_ip`, via the routing table.
/// When `fwmark` is non-zero, uses policy routing matching WireGuard's socket mark.
pub fn route_device(dst_ip: &str, fwmark: u32) -> Result<String> {
    let mut cmd = Command::new("ip");
    cmd.args(["-o", "route", "get", dst_ip]);
    if fwmark != 0 {
        cmd.args(["mark", &format!("{fwmark:#x}")]);
    }
    let out = cmd.output()?;
    if !out.status.success() {
        bail!(
            "`ip route get {dst_ip}` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // format: "<dst> dev <name> src <ip> ..."
    let mut tokens = text.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == "dev" {
            if let Some(dev) = tokens.next() {
                let dev = dev.trim_end_matches('\\').to_string();
                if !dev.is_empty() {
                    return Ok(dev);
                }
            }
        }
    }
    bail!("could not determine outgoing device for {dst_ip}")
}

/// Physical devices to attach the tc / socket filter fallback to.
pub fn tc_devices(ifaces: &[WgIface], forced: &[String]) -> Result<Vec<String>> {
    let mut devices: Vec<String> = Vec::new();
    if !forced.is_empty() {
        let mut seen = HashSet::new();
        for d in forced {
            if seen.insert(d.clone()) {
                devices.push(d.clone());
            }
        }
        return Ok(devices);
    }
    let wg_names: HashSet<&str> = ifaces.iter().map(|i| i.name.as_str()).collect();
    for iface in ifaces {
        if iface.endpoints.is_empty() {
            continue;
        }
        for endpoint in &iface.endpoints {
            match route_device(endpoint, iface.fwmark) {
                Ok(dev) => {
                    // Do not bind to a WireGuard tunnel interface itself (it only carries
                    // decrypted inner packets, not outer WireGuard UDP packets).
                    if !dev.is_empty()
                        && !wg_names.contains(dev.as_str())
                        && !devices.contains(&dev)
                    {
                        devices.push(dev);
                    }
                }
                Err(e) => eprintln!("warning: cannot route {endpoint} ({e})"),
            }
        }
    }
    if devices.is_empty() {
        bail!("no physical device detected for the tc fallback; pass --dev <iface>");
    }
    devices.sort();
    devices.dedup();
    Ok(devices)
}

pub fn interface_index(name: &str) -> Result<i32> {
    let cname = std::ffi::CString::new(name).context("interface name contains NUL")?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        bail!("interface {name} not found");
    }
    Ok(idx as i32)
}

/// Extract the first `/32` IPv4 or `/128` IPv6 address from a comma-separated
/// WireGuard `allowedips` field.
pub fn first_host_ip(allowed_ips: &str) -> Option<IpAddr> {
    for raw in allowed_ips.split(',') {
        let cidr = raw.trim();
        if let Some((ip_str, prefix)) = cidr.split_once('/') {
            if let Ok(ip) = ip_str.trim().parse::<IpAddr>() {
                if matches!(
                    (ip, prefix.trim()),
                    (IpAddr::V4(_), "32") | (IpAddr::V6(_), "128")
                ) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Read interface MTU from `/sys/class/net/<name>/mtu`.
pub fn iface_mtu(name: &str) -> Result<u32> {
    let path = format!("/sys/class/net/{name}/mtu");
    let raw = std::fs::read_to_string(&path).with_context(|| format!("failed to read {path}"))?;
    let mtu = raw
        .trim()
        .parse::<u32>()
        .with_context(|| format!("invalid MTU in {path}: {:?}", raw.trim()))?;
    Ok(mtu)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_host_ip_selects_v6_or_v4_host_route() {
        assert_eq!(
            first_host_ip("fe80::c0a8:8ecf/128, 0.0.0.0/0, ::/0"),
            Some("fe80::c0a8:8ecf".parse().unwrap())
        );
        assert_eq!(
            first_host_ip("0.0.0.0/0, 192.168.142.115/32, ::/0"),
            Some("192.168.142.115".parse().unwrap())
        );
        assert_eq!(first_host_ip("10.0.0.0/24, fd00::/64"), None);
        assert_eq!(first_host_ip("(none)"), None);
    }

    #[test]
    fn endpoint_ip_parses_v4_and_bracketed_v6() {
        assert_eq!(
            endpoint_ip("203.0.113.10:51820").as_deref(),
            Some("203.0.113.10")
        );
        assert_eq!(
            endpoint_ip("[2001:db8::1]:51820").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(endpoint_ip("no-port"), None);
    }

    #[test]
    fn parse_dump_extracts_interfaces_fwmark_and_peers() {
        let dump = "\
wg0\tpriv\tpub\t51820\t0xca6c
wg0\tpeer1\t(none)\t[2001:db8::1]:51820\t10.0.0.2/32, 0.0.0.0/0\t0\t0\t0\toff
wg1\tpriv\tpub\t0\toff
";
        let ifaces = parse_dump(dump).unwrap();
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0].name, "wg0");
        assert_eq!(ifaces[0].port, 51820);
        assert_eq!(ifaces[0].fwmark, 0xca6c);
        assert_eq!(ifaces[0].endpoints, vec!["2001:db8::1"]);
        assert_eq!(ifaces[0].primary_ip, Some("10.0.0.2".parse().unwrap()));
        assert!(ifaces[0].has_peers);
    }
}
