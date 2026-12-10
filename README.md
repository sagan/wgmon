# wgmon

Passively measure the **ingress** packet-loss of WireGuard links with eBPF —
no peer cooperation is needed, and in `watch` mode no traffic is sent unless
triggered manually. In `run` daemon mode, `wgmon` can also run active recovery
probes and fire template/shell hooks (e.g. for BIRD / routing cost updates) on
state changes.

## How it works

Every WireGuard DATA packet carries a plaintext 64-bit monotonic counter
at byte offset 8 of the outer UDP payload (`[4B type=4][4B receiver_index]
[8B counter][encrypted payload]`). The receiving node alone can therefore
derive the exact number of packets the sender transmitted, by watching
which counters arrive.

* A small eBPF program records, per `(ListenPort, receiver_index)`
  session: the number of Type-4 packets received (requiring at least 32
  bytes of UDP payload: 16B header + 16B Poly1305 tag), normalized UDP
  payload bytes, and the min/max counter observed. State is kept in a
  per-CPU LRU hash map (`BPF_MAP_TYPE_LRU_PERCPU_HASH`), so the hot path
  needs no locks and resists map exhaustion.
* Userspace diffs the cumulative counters every `interval_secs` seconds:
  `expected = max_seq_now − max_seq_then`, `received = rx_now − rx_then`,
  `loss = 1 − received/expected`.

### Hook points

| backend | hook | needs |
|---|---|---|
| `kprobe` (preferred) | `wg_packet_consume_data()` (after header validation; fallback `wg_packet_receive()`) | kernel BTF for `struct sk_buff` (CO-RE); the WireGuard module loaded |
| `tc` | clsact ingress on a physical interface, matching the UDP destination port | `clsact` qdisc support (`sch_clsact`) |
| `socket` | `AF_PACKET` socket filter attached via `SO_ATTACH_BPF` | nothing (works on standard kernels and embedded routers like OpenWrt without extra modules or BTF) |

The listen port is used instead of `struct wg_device` to discover which
interface a packet belongs to, so no kernel-internal WireGuard structs are
required. Interface ↔ port translation comes from `wg show all dump`.

## States & edge cases

Each interface reports one of six states (plus a separate `degraded: bool`
flag so an `IDLE` window never hides an internally degraded tracker):

* **`OK`**: sufficient traffic (`expected >= min_packets`) and loss below
  `loss_threshold`.
* **`SATURATED`**: loss at or above `loss_threshold`, but `max_rx_mbps` is
  configured and `rx_mbps >= max_rx_mbps * saturation_ratio` (bandwidth
  policing rather than link degradation).
* **`DEGRADED`**: `degrade_after` consecutive bad (non-saturated) windows;
  stays `DEGRADED` until `recover_after` consecutive sufficient good windows.
* **`LOW`**: some traffic, but fewer than `min_packets` expected packets.
* **`REKEY`**: a new session appeared without counter 0 and traffic was below
  `min_packets`.
* **`IDLE`**: zero packets in the window.

Key edge cases:

* **Reordering vs. loss.** Using counter endpoints over a whole window
  absorbs any reordering *inside* the window; a packet that arrives late
  into the next window can make one window's ratio exceed 1 (clamped to
  0% loss), and the rolling figure across the last 12 windows smooths it
  out.
* **Rekeying (~every 120 s).** `receiver_index` changes and the counter
  restarts at 0. When a new session starts after the previous tick and
  counter 0 is observed, it is accounted for immediately
  (`expected = max_counter + 1`) without a blind `REKEY` window. Otherwise
  it is baselined on its first sighting. Old sessions are garbage collected
  after `gc_secs` of silence.
* **Recovery deadlock & active probes.** A window with fewer than
  `min_packets` expected packets (e.g. only BGP/WireGuard keepalives) never
  *clears* a `DEGRADED` state. In `wgmon run`, when an interface is
  `DEGRADED` and has had no sufficient traffic recently, `wgmon` triggers
  the configured active probe (`ping`, `iperf3`, or `custom`). When
  `count` (for `ping`) or `duration_secs` (for `iperf3`) is omitted,
  `wgmon` auto-sizes the burst to span `recover_after + 1` full windows
  with at least `min_packets` per window.

## Usage

```sh
# Generate a starter /etc/wgmon.yaml from discovered WireGuard interfaces
wgmon genconf > /etc/wgmon.yaml

# Interactive TUI / live table (default subcommand: `watch`)
wgmon
wgmon watch --interval 5

# One-shot measurement: baselines, waits one interval, prints JSON, and exits
# Note: one-shot mode reports a single window's raw loss, not multi-window hysteresis.
wgmon watch --interface wg_tokyo --once --format json

# Run the background daemon with active probes and event hooks (requires YAML config)
wgmon run -c /etc/wgmon.yaml

# Explicit backend overrides in watch mode
wgmon watch --hook tc --dev eth0
wgmon watch --hook socket --dev eth0
```

In interactive `watch` mode (TTY table), press `p` to trigger probes
manually, `h` to run hooks manually, or `q` to quit.

Requires root (`CAP_BPF`/`CAP_NET_ADMIN`) or an equivalent privilege
setup, and `clang` (≥ 8) + `libelf-dev`/`zlib1g-dev` at build time
(the `vendored` feature builds libbpf/libelf/zlib from source instead,
so only the autotools for the vendored elfutils build are required).

## Configuration (`/etc/wgmon.yaml`)

Run `wgmon genconf` to generate an annotated configuration file. Unknown
YAML keys are rejected at load time.

Top-level keys:

* `interval_secs` (default `5`): observation window in seconds.
* `hook` (default `auto`): `auto | kprobe | tc | socket`.
* `kprobe_symbol` (default `auto`): `auto | consume_data | receive`.
* `dev` (default `[]`): physical device(s) for `tc` / `socket` backends.
* `min_packets` (default `100`): minimum expected packets for a trusted window.
* `loss_threshold` (default `0.05`): loss ratio counted as a bad window.
* `degrade_after` (default `2`) / `recover_after` (default `3`):
  consecutive windows required to enter/leave `DEGRADED`.
* `gc_secs` (default `600`): drop map entries idle for longer.
* `saturation_ratio` (default `0.85`): fraction of `max_rx_mbps` treated as
  `SATURATED` instead of `DEGRADED`.
* `ignore_noisy_transitions` (default `true`): only fire `state_change`
  hooks on transitions between `OK`, `SATURATED`, and `DEGRADED`.
* `default_probe`: optional probe (`type: ping | iperf3 | custom`) applied
  to `DEGRADED` interfaces without a per-interface override.
* `interfaces.<name>`: per-interface `max_rx_mbps`, `peer_ip`, and `probe`.
* `hooks`: ordered list of `template` (Jinja2 via `minijinja`, written
  atomically when changed) and `shell` hooks.

### Hook context & environment variables

Template hooks receive:

* `event`: `"startup"`, `"state_change"`, or `"manual"`
* `timestamp`: Unix timestamp (seconds)
* `current`: `IfaceSnapshot` for the interface that changed (on `state_change`)
* `interfaces`: map of interface name → `IfaceSnapshot` (`iface`, `port`,
  `state`, `degraded`, `old_state`, `expected`, `received`, `lost`,
  `loss_pct`, `rolling_loss_pct`, `rate_pps`, `rx_mbps`, `max_rx_mbps`,
  `peer_ip`)

Shell hooks receive `WGMON_EVENT`, `WGMON_TIMESTAMP`, `WGMON_ALL_JSON`, and
on `state_change` also `WGMON_IFACE`, `WGMON_PORT`, `WGMON_NEW_STATE`,
`WGMON_OLD_STATE`, `WGMON_DEGRADED`, `WGMON_LOSS_PCT`,
`WGMON_ROLL_LOSS_PCT`, `WGMON_RX_PPS`, `WGMON_RX_MBPS`, `WGMON_EXPECTED`,
`WGMON_RECEIVED`, `WGMON_LOST`, and `WGMON_PEER_IP`.

## JSON output

`--format json` emits one NDJSON object per interface per window with
`ts_ms`, `window_secs`, `backend`, `iface`, `port`, `state`, `degraded`,
`expected`, `received`, `lost`, `loss_pct`, `rolling_loss_pct`, `rate_pps`,
`rx_mbps`, `sessions`, `loss_valid`, and `new_session`.

## Cross compilation

Static musl binaries are built with [cross](https://crates.io/crates/cross):

```sh
cargo install cross   # or download a release binary
./build.sh            # or individually:
cross build --release --target x86_64-unknown-linux-musl
cross build --release --target aarch64-unknown-linux-musl
cross +nightly build --release -Z build-std=std,core,alloc --target mipsel-unknown-linux-musl
```

* `Cross.toml` customizes the cross images: a pre-build installs clang
  and the autotools, and builds the musl compatibility libraries
  `argp-standalone`, `musl-fts` and `musl-obstack` for the target
  (musl does not provide `argp(3)`, `fts(3)` or obstack, but the
  vendored elfutils build requires them).
* `.cargo/config.toml` carries target-specific link flags needed to
  produce fully static binaries on aarch64 and mipsel.
* `mipsel-unknown-linux-musl` is a tier-3 target: the Rust toolchain
  ships no prebuilt std for it, so the binary is built from source with
  a nightly toolchain (build-std). All other targets use the stable
  toolchain with the prebuilt musl std.
* A fresh-tag release workflow (`.github/workflows/release.yml`) runs
  exactly these steps on GitHub Actions and publishes the resulting
  binaries to GitHub Releases.

## Design notes

* Three small BPF programs (`src/bpf/kprobe.bpf.c`, `src/bpf/tc.bpf.c`,
  `src/bpf/sock.bpf.c`) share one accounting routine (`common.h`) and one
  per-CPU LRU stats map (`BPF_MAP_TYPE_LRU_PERCPU_HASH`).
* If both kprobe symbols exist, `wg_packet_consume_data` is used
  (`skb->data` is already the WireGuard header). Otherwise
  `wg_packet_receive` is used with an 8-byte offset. The symbol can be
  pinned via `kprobe_symbol` in `wgmon.yaml`.
* `tc` filters are attached with a dedicated priority/handle and detached
  via `TcHook::detach()` on exit (handling both `SIGINT` and `SIGTERM`),
  leaving other tc/eBPF programs untouched.
