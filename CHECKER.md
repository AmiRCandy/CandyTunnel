# 🍬 CandyTunnel Checker

**Checker** answers one question between two servers: *which spoofed IPs from
my list actually work between these two machines — and how fast is each one?*

You upload the **same `checker` binary** and the **same IP list file** to both
machines. The two sides then walk the list **sequentially, in order, to the
end**. For every candidate IP, **both sides spoof that same IP** and try to
reach each other. Every IP that reaches gets a real CandyTunnel session and an
**iperf3 upload + download benchmark** through the tunnel. Unreachable or
failing IPs are recorded and the sweep continues — one bad IP never stops
the run.

> ⚠️ **EDUCATIONAL & RESEARCH USE ONLY**
> Same terms as CandyTunnel itself: use only on systems and networks you own
> or have explicit permission to operate. You are solely responsible for
> compliance with all applicable laws in your jurisdiction.

---

## Table of Contents

1. [How It Works](#how-it-works)
2. [Requirements](#requirements)
3. [Quick Start](#quick-start)
4. [The IP List File](#the-ip-list-file)
5. [Configuration](#configuration)
6. [CLI Reference](#cli-reference)
7. [Results: CSV, JSON and Summary](#results-csv-json-and-summary)
8. [Reading the Results](#reading-the-results)
9. [How Long Does a Sweep Take?](#how-long-does-a-sweep-take)
10. [Security Notes](#security-notes)
11. [Troubleshooting](#troubleshooting)
12. [Limitations](#limitations)
13. [Checker vs `--check` Mode](#checker-vs---check-mode)
14. [Building From Source](#building-from-source)

---

## How It Works

```
 Server machine                                   Client machine
 ──────────────                                   ──────────────
 checker server                                   checker client
 config/server.toml                               config/client.toml
 ips.txt (identical)                              ips.txt (identical)

        │◄── TCP control channel (real IPs, port 51999) ──►│
        │     HMAC-SHA256 auth with pre_shared_key          │
        │     lock-step: "try IP X now" / "ready" / ...    │
        │                                                   │
 For each candidate IP X in ips.txt, in order:              │
        │                                                   │
        │   1. PROBE                                        │
        │◄── Syn    src=X (spoofed)  dst=server real IP ───│
        │─── SynAck src=X (spoofed)  dst=client real IP ──►│
        │      success = spoofed path works BOTH ways       │
        │                                                   │
        │   2. If probe succeeded: real 1-tunnel session    │
        │      (TUN up on both sides, spoof = X)            │
        │                                                   │
        │   3. iperf3 through the tunnel                    │
        │      server: iperf3 -s -1 -B <server TUN IP>      │
        │      client: iperf3 -c <server TUN IP>   (upload) │
        │      client: iperf3 -c <server TUN IP> -R (down)  │
        │                                                   │
        │   4. Teardown, append result row, next IP         │
```

Step by step, per candidate IP `X`:

1. **Both sides** set `spoofed_ip = X`, `spoofed_ip_pool = [X]` and
   `peer_spoofed_ip = X` (the values in your config files are overridden).
2. **Probe.** The client sends a CandyPacket `Syn` with source spoofed as `X`
   to the server's real IP; the server checker replies `SynAck` with source
   spoofed as `X` to the client's real IP. A received `SynAck` therefore
   proves the spoofed path in **both** directions. Probe latency is recorded.
   The client retries up to `--probe-retries` times (default 3), waiting
   `--probe-timeout-ms` per attempt (default 3000 ms).
3. **Benchmark.** If the probe succeeds, both sides bring up a real
   1-tunnel CandyTunnel session (TUN included) with spoof `X` and run iperf3
   through it: **upload first, then download** (`-R`), each against a fresh
   one-off `iperf3 -s -1` bound only to the server's TUN IP. Each direction
   runs `--iperf-time` seconds (default 10).
4. **Record & continue.** The session is torn down, the result row is
   appended to the CSV and flushed immediately (progress survives a crash),
   and the loop moves to the next IP until the list is finished.

The two sides stay in lock-step over a **TCP control channel on their real
IPs** (`--control-port`, default `51999`), authenticated with HMAC-SHA256 over
the config `pre_shared_key`. The client drives the sweep; the server follows.

---

## Requirements

On **both** machines:

| Requirement | Notes |
|---|---|
| Linux | Same platform support as CandyTunnel |
| Root, or `CAP_NET_RAW` + `CAP_NET_ADMIN` | Raw sockets + TUN, same as normal client/server |
| `iperf3` installed | `apt install iperf3` — checker verifies it exists at startup and errors clearly if missing (override path with `--iperf-bin`) |
| The `checker` binary | Same build on both sides |
| The IP list file | **Identical** file on both sides (mismatched lists are rejected at handshake time) |
| Normal CandyTunnel config | `config/server.toml` on the server, `config/client.toml` on the client — same `pre_shared_key`, transport, ports and TUN IPs as a normal deployment |
| Control port reachable | TCP `--control-port` (default 51999) from client real IP → server real IP; firewall it to your peer where possible |

Also make sure the **normal CandyTunnel client/server (and `--check` mode) are
not running** on either machine while checker runs — they would fight over
the raw sockets and the TUN interface name.

---

## Quick Start

### 1. Prepare the IP list (identical on both machines)

```text
# ips.txt — one IPv4 (or CIDR) per line, # comments allowed
8.8.8.8
1.1.1.1
203.0.113.0/29
```

### 2. Upload to both machines

Copy to each machine: the `checker` binary, `ips.txt`, and that machine's
config (`config/server.toml` / `config/client.toml`). Install iperf3:

```bash
sudo apt install iperf3
chmod +x checker
```

### 3. Start the server side first

```bash
sudo ./checker server --config config/server.toml --ips ips.txt
```

It waits for the client to connect (`--accept-timeout-secs`, default 600;
`0` = wait forever).

### 4. Start the client side

```bash
sudo ./checker client --config config/client.toml --ips ips.txt \
    --out checker_results.csv --json checker_results.json
```

The client connects, authenticates, and drives the sweep. Watch the log:
each IP is probed, benchmarked if reachable, and recorded. When the list is
finished, the client prints a summary with the top IPs ranked by
`min(upload, download)`, and both sides exit.

### 5. Use the winning IP

Put the best IP from the results into your normal configs as `spoofed_ip`
(and `peer_spoofed_ip` on the opposite side), then run CandyTunnel normally.

---

## The IP List File

- One **IPv4 address or CIDR** per line.
- Blank lines and `#` comment lines are ignored.
- Duplicates are removed, preserving first-seen order.
- Invalid lines are **reported** (count and examples in the log), never
  silently dropped.
- CIDR lines expand to all addresses in the range, capped at **4096
  addresses per line** (`MAX_CIDR_EXPANSION`); a larger CIDR is rejected as
  invalid. Example: `203.0.113.0/29` expands to 8 addresses.
- Total candidates after expansion/dedup are capped at **65536**
  (`MAX_CANDIDATES`); the list is truncated with a warning beyond that.
- The file must be **identical on both machines**. The handshake compares the
  lists and rejects the run if they differ — this also means the server only
  ever tries IPs present in its own uploaded list.

---

## Configuration

Checker uses your normal CandyTunnel configs — there is no separate checker
config file.

What must match / be correct, exactly as in a normal deployment:

- `pre_shared_key` — identical on both sides (also authenticates the control
  channel).
- `real_ip` / `peer_real_ip` — each side's real address and the peer's.
- `uplink_protocol` / `downlink_protocol`, `data_port`, `icmp_id` and other
  transport settings — identical on both sides.
- TUN settings (`tun_name`, `tun_ip`, `tun_peer_ip`, `tun_netmask`,
  `tun_mtu`) — mirror images, as usual.
- Mux/FEC, XOR and DPI-obfuscation settings are honoured, including for
  probe packets (see [Limitations](#limitations)).

What checker overrides per candidate (so their config values don't matter
for the sweep):

- `spoofed_ip`, `spoofed_ip_pool`, `peer_spoofed_ip` → the candidate IP.
- Tunnel count → always **1 tunnel** per candidate session.

Checker deliberately does **not** apply auto-tuning: it can flip mux settings
based on local performance mode, and the two sides must agree on wire framing
exactly as configured.

---

## CLI Reference

```
checker <COMMAND>

Commands:
  server  Run the checker server side (start this first)
  client  Run the checker client side (drives the sweep, writes results)
```

### `checker server`

| Flag | Default | Description |
|---|---|---|
| `-c, --config <CONFIG>` | `config/server.toml` | Path to the server TOML configuration file |
| `--ips <IPS>` | `ips.txt` | IP list file; must be identical to the client's list |
| `--control-port <PORT>` | `51999` | TCP port for the control channel (real IPs) |
| `--control-bind <IP>` | `real_ip` from config | Bind address for the control channel |
| `--iperf-port <PORT>` | `5201` | iperf3 port inside the tunnel |
| `--iperf-bin <PATH>` | `iperf3` | Path to the iperf3 binary |
| `--allow-any-control-peer` | off | Accept the control connection from any source IP instead of only `peer_real_ip` (HMAC auth still applies) |
| `--accept-timeout-secs <SECS>` | `600` | Seconds to wait for the client to connect (`0` = forever) |
| `-l, --log-level <LEVEL>` | config value | Override log level (`debug`, `info`, `warn`, …) |

### `checker client`

| Flag | Default | Description |
|---|---|---|
| `-c, --config <CONFIG>` | `config/client.toml` | Path to the client TOML configuration file |
| `--ips <IPS>` | `ips.txt` | IP list file; must be identical to the server's list |
| `--out <OUT>` | `checker_results.csv` | CSV results file (written incrementally) |
| `--json <JSON>` | — | Also write results as a JSON array to this file |
| `--control-port <PORT>` | `51999` | TCP port for the control channel (real IPs) |
| `--control-host <IP>` | `peer_real_ip` from config | Checker server address |
| `--iperf-port <PORT>` | `5201` | iperf3 port inside the tunnel |
| `--iperf-bin <PATH>` | `iperf3` | Path to the iperf3 binary |
| `--iperf-time <SECS>` | `10` | Seconds per iperf3 direction (upload, then download) |
| `--probe-timeout-ms <MS>` | `3000` | Probe timeout per attempt in milliseconds |
| `--probe-retries <N>` | `3` | Probe attempts per IP before marking it unreachable |
| `--connect-timeout-secs <SECS>` | `60` | Seconds to keep retrying the control connection |
| `-l, --log-level <LEVEL>` | config value | Override log level (`debug`, `info`, `warn`, …) |

Run `checker server --help` or `checker client --help` for the same reference
from the binary itself.

**Exit codes:** `0` if the sweep loop completed (even if some IPs were
unreachable); non-zero on setup/control failure (bad config, missing iperf3,
auth failure, mismatched IP lists, control connection lost, …).

---

## Results: CSV, JSON and Summary

### CSV (`--out`, default `checker_results.csv`)

Written incrementally — one row appended and flushed as each IP finishes, in
list order:

```csv
ip,status,latency_ms,upload_mbps,download_mbps,error
8.8.8.8,ok,23.41,412.55,388.10,
1.1.1.1,unreachable,,,,
203.0.113.1,partial,31.02,150.00,,download: iperf3 error: ...
```

| Column | Meaning |
|---|---|
| `ip` | Candidate spoof IP |
| `status` | `ok` · `partial` · `iperf_failed` · `unreachable` · `error` (see below) |
| `latency_ms` | Probe round-trip latency (empty if unreachable) |
| `upload_mbps` | iperf3 upload throughput, client → server through the tunnel |
| `download_mbps` | iperf3 download throughput, server → client (`-R`) |
| `error` | Failure detail for non-`ok` rows (CSV-escaped) |

### JSON (`--json <file>`, optional)

The same results as a JSON array, written at the end of the run — handy for
scripting (e.g. picking the best IP automatically).

### Console summary

The client finishes with total / reachable / benchmarked counts and the top
IPs ranked by **`min(upload, download)`** — the ranking that matters for a
tunnel you will actually use in both directions.

### Status values

| Status | Meaning |
|---|---|
| `ok` | Probe succeeded, both iperf3 directions measured |
| `partial` | Probe succeeded, exactly one iperf3 direction measured (see `error`) |
| `iperf_failed` | Probe succeeded but both iperf3 directions failed (see `error`) |
| `unreachable` | No probe reply after all retries — spoofed path blocked in at least one direction |
| `error` | Something else went wrong for this IP (see `error`); sweep continued |

---

## Reading the Results

- **`ok` IPs are your usable spoof IPs** for this pair of servers, with this
  transport and config. Prefer high `min(upload, download)`, then low
  `latency_ms`.
- **`unreachable` does not mean the IP is "bad" in general** — it means the
  spoofed path between *these two machines* (their providers, filters and
  routing) did not carry it in both directions. The same IP may work between
  a different pair.
- **`partial` / `iperf_failed`** usually means the probe path works but the
  full tunnel session or iperf3 had trouble — check the `error` column, TUN
  settings and MTU before discarding the IP.
- Results are specific to the **transport protocol** in the config. If you
  change `uplink_protocol` / `downlink_protocol` (e.g. UDP → ICMP), re-run
  the sweep; a different set of IPs may pass.
- Throughput is measured with a **single tunnel** and a single iperf3 stream
  per direction. Normal CandyTunnel with `tunnel_count > 1` can go faster;
  treat checker numbers as a comparison between IPs, not a ceiling.

---

## How Long Does a Sweep Take?

Roughly, per IP:

- **Unreachable:** `--probe-retries × --probe-timeout-ms`
  (default 3 × 3 s = **~9 s**).
- **Reachable:** probe + session setup/teardown + `2 × --iperf-time`
  (default **~21–23 s**).

So a 100-IP list where 10 IPs work takes about
`90 × 9 s + 10 × 22 s ≈ 17 minutes` with defaults. To sweep faster:

- `--probe-timeout-ms 1000 --probe-retries 2` → ~2 s per unreachable IP
  (risk: slow paths may be marked unreachable).
- `--iperf-time 5` → halves benchmark time (noisier numbers).
- First do a fast probe-only pass with a short list of favourites, then a
  full run on the survivors.

---

## Security Notes

- The control channel runs over **real IPs** and is authenticated with
  **HMAC-SHA256 over the config `pre_shared_key`** (challenge/nonce). Keep
  the key secret and identical on both sides, as usual.
- By default the server only accepts the control connection from
  `peer_real_ip`. `--allow-any-control-peer` relaxes the source check (auth
  still applies) — use it only when the client's source address is
  unpredictable (e.g. NAT), and firewall `--control-port` to your peer where
  possible.
- The server only ever tries IPs present in **its own** uploaded list, and
  mismatched lists are rejected at handshake — a client cannot make the
  server spoof arbitrary addresses.
- The iperf3 server is **one-off** (`-s -1`, exits after one test) and bound
  **only to the server TUN IP**, never to a public interface.
- If the control connection drops mid-run, the server tears down any session
  and exits cleanly; restart it to run again. Results already written to the
  client CSV are kept.

---

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `iperf3 ... not found` at startup | Install iperf3 on that machine (`apt install iperf3`) or pass `--iperf-bin /path/to/iperf3` |
| Client cannot connect to control channel | Server not started yet (start it first), wrong `--control-port`, firewall blocking TCP 51999, or `peer_real_ip` wrong — try `--control-host <server real IP>` and check with `--log-level debug` |
| Server rejects the connection | Source IP is not `peer_real_ip` (NAT in between?) — use `--allow-any-control-peer` on the server and/or `--control-bind` if the server must listen on a different address |
| Auth failure | `pre_shared_key` differs between the two configs |
| IP lists rejected as mismatched | The two `ips.txt` files are not identical — copy the same file to both machines (watch out for editor line-ending changes) |
| Every IP `unreachable` | Providers on one/both sides filter spoofed source IPs (common), wrong `data_port`/transport mismatch between configs, or the normal client/server is still running and eating packets. Sanity-check with one IP you know works in a normal deployment |
| Probe works, iperf3 fails (`iperf_failed`) | TUN IPs/netmask mismatch, MTU too high for the path, iperf3 port clash inside the tunnel (`--iperf-port`), or iperf3 version mismatch — read the `error` column |
| `Permission denied` / raw socket or TUN errors | Run with `sudo`, or grant `CAP_NET_RAW` + `CAP_NET_ADMIN` |
| QUIC config rejected | Checker does not support QUIC transport — use udp/icmp/proto58/tcp/ipip/gre for the sweep |
| Sweep seems stuck on one IP | Every wait has a timeout; check both logs with `--log-level debug`. A dead control connection makes the server exit; the client reports the error and stops |

---

## Limitations

- **No QUIC.** Checker rejects QUIC transport with a clear error (same as
  the older `--check` sweep). Sweep with another transport.
- **Same candidate IP on both sides.** Each round both machines spoof the
  same IP `X`. Checker does not test asymmetric pairs (client spoofs `X`,
  server spoofs `Y`) — if you need a specific pair, test each IP and combine
  the winners manually in your normal config.
- **Sequential by design.** One IP at a time, so results are clean and the
  two sides never desync — but large lists take a while (see timing above).
- **Single tunnel, single iperf3 stream** per direction; numbers are for
  comparing IPs, not maximum achievable throughput.
- Mux/FEC, XOR and DPI settings from the config **are** honoured, including
  probe framing. (The older `--check` sweep always sends plain probe packets,
  so it silently fails when the receiver expects mux frames; checker does
  not have that bug.)
- IPv4 only, like the rest of CandyTunnel.

---

## Checker vs `--check` Mode

CandyTunnel also has the older built-in check sweep
(`candy-tunnel --check --check-ips ips.txt`, client side only, normal server
on the other end). Prefer **checker** when you can upload a binary to both
machines:

| | `--check` mode | `checker` binary |
|---|---|---|
| Runs on | Client only (normal server opposite) | **Both** machines |
| Direction tested | Client spoof → server reply | **Both sides spoof the same candidate** |
| Order | Parallel (64 workers) | Sequential, in list order |
| Measures | Latency only | Latency **+ iperf3 upload/download** |
| Mux/FEC configs | Probe framing mismatch (silent failures) | Honoured correctly |
| Output | `ip latency` / `ip timeout` text file | CSV + optional JSON + ranked summary |

Use `--check` for a quick latency-only scan when you cannot run anything
extra on the server; use **checker** to find and benchmark IPs you will
actually deploy.

---

## Building From Source

```bash
cargo build --release --bins
# binaries land in target/release/:
#   checker        ← this tool
#   candy-tunnel   ← unified client/server
#   client, server
```

Copy `target/release/checker` to both machines. Tests:

```bash
cargo test
```

---

*Part of [CandyTunnel](README.md) — see the main README for the tunnel
itself, configuration reference and transport details.*
