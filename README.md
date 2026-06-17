# CandyTunnel

> **⚠️ EDUCATIONAL PURPOSES ONLY**
> This software is provided for educational, research, and authorised security-testing purposes only.
> You are solely responsible for compliance with all applicable laws in your jurisdiction.
> Unauthorised use of IP spoofing may be illegal and unethical. The authors assume no liability for misuse.

---

**CandyTunnel** is a high-performance, bidirectional IP-spoofing tunnel designed for use in heavily censored networks.
Both the client and server forge source IPs and exchange tunnel data inside spoofed packets, making traffic analysis and censorship-based blocking significantly harder.

---

## Table of Contents

1. [Highlights](#highlights)
2. [How It Works](#how-it-works)
3. [Prerequisites](#prerequisites)
4. [Build](#build)
5. [Quick Start](#quick-start)
6. [Configuration Reference](#configuration-reference)
7. [Performance Tuning](#performance-tuning)
8. [Security & Encryption](#security--encryption)
9. [Operational Notes](#operational-notes)
10. [Manager Script](#manager-script)
11. [License](#license)

---

## Highlights

| Feature | Description |
|---------|-------------|
| **Mutual IP spoofing** | Both client and server forge source IPs — blends into legitimate traffic |
| **Spoofed IP rotation** | Per-session pool of source IPs for stronger evasion |
| **Multiple transports** | UDP · ICMP · Proto58 · TCP · QUIC · IPIP · **GRE** |
| **Multiplexing** | Batches multiple packets per wire frame — drastically reduces syscall overhead |
| **XOR FEC** | Forward Error Correction recovers lost packets without retransmission |
| **ChaCha20 encryption** | Optional per-frame stream-cipher obfuscation (3–8 GB/s, hardware-accelerated) |
| **Parallel tunnels** | Configurable number of independent tunnel streams for higher throughput |
| **Auto-tuning** | Detects CPU cores, RAM and NIC speed to set optimal runtime parameters |
| **mimalloc allocator** | High-performance multi-threaded memory allocator |
| **TUN + port forwarding** | Kernel-level IP tunnel with TCP/UDP port filters and iptables NAT |
| **Pre-shared key auth** | HMAC-SHA256 packet authentication |
| **Beautiful logging** | Coloured, structured, aligned log output with startup banner |

---

## How It Works

```
┌─────────────────────────────────────────────────────────────────┐
│  Application (any TCP/UDP/ICMP traffic)                         │
└────────────────────┬────────────────────────────────────────────┘
                     │  route traffic to tun_peer_ip:forward_ports
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  TUN interface  (candy0)                                        │
│  iptables NAT redirects forward_ports → tun_peer_ip            │
└────────────────────┬────────────────────────────────────────────┘
                     │  CandyPacket  [magic|ver|kind|tunnel_id|seq|payload]
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  [Optional] ChaCha20 encrypt  →  [Optional] Mux/FEC frame      │
└────────────────────┬────────────────────────────────────────────┘
                     │
                     ▼
     Raw IPv4  src=spoofed_client_ip  dst=real_server_ip
     ══════════════  censored network  ══════════════════
     Raw IPv4  src=real_server_ip
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Server:  demux by tunnel_id  →  decrypt  →  deliver to TUN    │
└────────────────────┬────────────────────────────────────────────┘
                     │
                     ▼
     Raw IPv4  src=spoofed_server_ip  dst=real_client_ip
     ══════════════  censored network  ══════════════════
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────┐
│  Application receives response                                  │
└─────────────────────────────────────────────────────────────────┘
```

Control packets (SYN / SYN-ACK / Heartbeat / FIN) use the same transport as
data packets. With `icmp`, payloads are carried inside ICMP Echo Request/Reply
to blend with regular ping traffic. With `quic`, everything rides a single
QUIC stream over spoofed UDP (via *quiche*). With `proto58`, payloads are sent
as bare IPv4 packets with protocol field 58 and no L4 header. With `ipip`,
payloads are encapsulated using **IP-in-IP** (IPv4 protocol 4) — the outer
header carries the spoofed source IP, and the inner payload is the CandyPacket.
With `gre`, a minimal 4-byte **GRE header** (RFC 2784, flags=0, proto=0x0800)
is prepended to the payload and the outer packet uses IPv4 protocol 47 —
making the stream appear identical to a real GRE VPN to any DPI device.

---

## Prerequisites

| Requirement | Details |
|-------------|---------|
| **OS** | Linux (raw socket support required) |
| **Privileges** | `CAP_NET_RAW` + `CAP_NET_ADMIN`, or root |
| **Rust** | 1.75+ (edition 2021) |
| **Build tools** | `cargo`, `gcc` / `clang` (for C libraries) |

---

## Build

### Standard build
```bash
cargo build --release
```

### Maximum performance (native CPU instructions — not portable)
```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release
```
This enables AVX2 / AVX-512 / NEON for the ChaCha20 cipher, XOR FEC, and checksum computation.

### Artifacts
```
target/release/candy-tunnel   ← unified binary (client + server)
target/release/client         ← client-only binary
target/release/server         ← server-only binary
```

---

## Quick Start

### Server

```bash
sudo ./target/release/candy-tunnel --config config/server.toml
```

For QUIC, generate a TLS certificate/key first:
```bash
openssl req -x509 -newkey rsa:2048 -keyout config/quic_key.pem \
    -out config/quic_cert.pem -days 365 -nodes -subj "/CN=CandyTunnel"
```

### Client

```bash
sudo ./target/release/candy-tunnel --config config/client.toml
```

The client creates a TUN interface (`tun_name`, default `candy0`) and installs
iptables NAT rules for `forward_ports`. Traffic routed to `tun_peer_ip` on
those ports is forwarded through the tunnel.

### Log levels

Control verbosity with `--log-level` or the `log_level` config key:

| Level | Use |
|-------|-----|
| `error` | Failures only |
| `warn` | Warnings + errors |
| `info` | **Default** — startup, tunnel events, stats |
| `debug` | Detailed per-packet flow |
| `trace` | Full wire-level dump (very verbose) |

### Spoofed IP Check Mode

Measures latency for a list of candidate spoofed source IPs.

**Server** (allow any source for the sweep):
```bash
sudo ./target/release/candy-tunnel --config config/server.toml --check-allow-any
```

**Client**:
```bash
sudo ./target/release/candy-tunnel --config config/client.toml \
    --check --check-ips spoof_list.txt --check-out latency.txt
```

Output (`latency.txt`):
```
1.2.3.4 23
5.6.7.8 timeout
```

---

## Configuration Reference

Both `config/client.toml` and `config/server.toml` share the same schema.

### IP Addressing

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `role` | both | — | `"client"` or `"server"` (unified binary only) |
| `real_ip` | both | — | Physical IPv4 address of this node |
| `peer_real_ip` | both | — | Physical IPv4 address of the remote node |
| `spoofed_ip` | both | — | Fake source IP placed in outgoing packets |
| `peer_spoofed_ip` | both | — | Fake source IP expected from the peer |
| `spoofed_ip_pool` | both | `[]` | Pool of source IPs to rotate each session |

### Transport

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `uplink_protocol` | both | `"udp"` | Transport for outbound packets: `udp` · `icmp` · `proto58` · `tcp` · `quic` · `ipip` · `gre` |
| `downlink_protocol` | both | `"udp"` | Transport for inbound packets |
| `data_port` | both | — | UDP/TCP destination port (must match both sides) |
| `shuffle_data_port` | both | `false` | Randomise data port per packet (UDP/TCP only) |
| `shuffle_port_min` | both | `49152` | Lower bound of shuffle port range |
| `shuffle_port_max` | both | `65535` | Upper bound of shuffle port range |
| `icmp_id` | both | — | ICMP echo identifier (must match both sides) |
| `random_icmp_id` | both | `false` | Randomise ICMP echo identifier per packet |

### Multiplexing & FEC

Applies to UDP / ICMP / Proto58 only (not TCP or QUIC).

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `enable_multiplex` | both | `true` | Batch multiple packets per wire frame |
| `multiplex_flush_ms` | both | `1` | Max wait before flushing a partial batch (ms) |
| `multiplex_max_payload` | both | `1380` | Max wire-frame payload size (bytes) |
| `enable_fec` | both | `false` | XOR Forward Error Correction |
| `fec_group_size` | both | `4` | Data frames per parity frame (≥ 2) |

> Multiplexing and FEC are supported on UDP, ICMP, Proto58, and **IPIP**. Not available for TCP or QUIC.

### Transport Comparison

| Protocol | IP proto | L4 header | Mux/FEC | Notes |
|----------|----------|-----------|---------|-------|
| `udp` | 17 | UDP (8 B) | ✅ | Most compatible |
| `icmp` | 1 | ICMP Echo (8 B) | ✅ | Blends with ping traffic |
| `proto58` | 58 | none | ✅ | Raw IPv6-neighbour-discovery camouflage |
| `tcp` | 6 | TCP (20 B) | ❌ | Looks like HTTP/HTTPS traffic |
| `ipip` | **4** | **none** | ✅ | RFC 2003 IP-in-IP — looks like a real tunnel |
| `gre` | **47** | GRE (4 B) | ✅ | RFC 2784 — indistinguishable from real GRE/VPN |
| `quic` | 17 | UDP+QUIC | ❌ | Full QUIC stream, TLS 1.3 |

### QUIC

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `quic_server_name` | both | `"CandyTunnel"` | TLS SNI used by the client |
| `quic_cert` | server | `"config/quic_cert.pem"` | TLS certificate path |
| `quic_key` | server | `"config/quic_key.pem"` | TLS private key path |
| `quic_alpn` | both | `"h3"` | ALPN label |
| `quic_idle_timeout_ms` | both | `30000` | Idle connection timeout (ms) |
| `quic_max_data` | both | `134217728` | Connection-level flow-control window (128 MB) |
| `quic_max_stream_data` | both | `16777216` | Per-stream flow-control window (16 MB) |
| `quic_max_streams_bidi` | both | `256` | Max concurrent bidirectional streams |

### DPI Bypass Obfuscation

All four settings are independent — mix and match as needed. **Both sides must have the same settings.**

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `packet_padding` | both | `false` | Append 1–`packet_padding_max` random bytes after every frame. Breaks packet-length fingerprinting. Receiver strips automatically. |
| `packet_padding_max` | both | `64` | Upper bound on random padding (bytes, 1–255) |
| `ttl_jitter` | both | `false` | Randomise IPv4 TTL from `{64, 128, 255}` — realistic OS values. Fixed TTL=64 is a raw-socket fingerprint. |
| `fake_tls_header` | both | `false` | Prefix every **TCP** payload with a 5-byte fake TLS Application Data record (`\x17\x03\x03<len>`). Shallow DPI sees TLS. |
| `random_dscp` | both | `false` | Set a random plausible DSCP value `{0x00, 0x28, 0x10}` in the IPv4 ToS field instead of always 0. |

### Encryption

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `enable_xor` | both | `false` | Enable **ChaCha20** stream-cipher on all wire frames |
| `xor_key` | both | *(uses `pre_shared_key`)* | Encryption key string (SHA-256 hashed). Defaults to `pre_shared_key` when empty |

> **Both sides must have identical `enable_xor` and `xor_key` settings.**

### Security

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `pre_shared_key` | both | — | HMAC-SHA256 packet authentication key |
| `allowed_peers` | both | `[]` | Additional trusted peer IPs beyond `peer_real_ip` |

### Performance

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `perf_mode` | both | `"throughput"` | `throughput` · `latency` · `balanced` |
| `auto_tune` | both | `true` | Auto-detect CPU/RAM/NIC and override runtime settings |
| `tunnel_count` | both | `4` | Parallel tunnel streams (overridden by `auto_tune`) |
| `mtu` | both | `1380` | Max payload bytes per packet |
| `channel_capacity` | both | `8192` | Per-tunnel async channel capacity |
| `io_channel_capacity` | both | `16384` | Raw I/O and mux queue capacity |
| `runtime_worker_threads` | both | `0` (auto) | Tokio worker threads |

### TUN Interface

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `tun_name` | both | `"candy0"` | TUN interface name |
| `tun_ip` | both | — | Local TUN IPv4 address |
| `tun_peer_ip` | both | — | Peer TUN IPv4 address |
| `tun_netmask` | both | `255.255.255.252` | TUN netmask (`/30` point-to-point) |
| `tun_mtu` | both | *(equals `mtu`)* | TUN MTU (clamped to `mtu`) |
| `interface` | both | `"eth0"` | Physical NIC name for raw socket binding |
| `forward_ports` | client | `[]` | TCP/UDP ports to forward (empty = all) |
| `forward_port` | client | `0` | Legacy single-port setting |

### Logging

| Field | Side | Default | Description |
|-------|------|---------|-------------|
| `log_level` | both | `"info"` | `trace` · `debug` · `info` · `warn` · `error` |

---

## Performance Tuning

CandyTunnel ships with several performance optimisations active by default.

### Auto-Tune (enabled by default)

With `auto_tune = true` the runtime detects your hardware and automatically
configures:

| Parameter | Throughput mode | Latency mode |
|-----------|----------------|--------------|
| Worker threads | All cores | ≤ 4 cores |
| Tunnel count | `cores × 2` + NIC boost (cap 64) | `cores / 2` |
| Channel capacity | `8192 × RAM multiplier` | `2048 × RAM multiplier` |
| I/O channel | `2 × channel_capacity` | `2 × channel_capacity` |
| Mux enabled | yes — 1 ms flush | no |

NIC speed tiers add extra tunnels: +1 at 1 Gbps, +2 at 2 Gbps, +3 at 5 Gbps, +4 at 10 Gbps.

### Manual tips

- **`perf_mode = "throughput"`** — maximises raw bandwidth (bulk file transfer)
- **`perf_mode = "latency"`** — minimises round-trip time (gaming, VoIP) — disables mux
- **`perf_mode = "balanced"`** — good all-round default
- **`mtu`** — tune to your path MTU (`tracepath <peer>` helps); 1380 is safe for most links
- **`spoofed_ip_pool`** — 3–5 addresses distribute traffic and resist rate-limiting
- **Build with `target-cpu=native`** — enables AVX2/NEON SIMD for ChaCha20 and FEC

### Internal performance features

| Optimisation | Description |
|---|---|
| **mimalloc** | Global high-throughput allocator; 2–4× faster than glibc under concurrent multi-threaded load |
| **ArcSwap tunnel pool** | Lock-free read path — single atomic pointer load per forwarded packet (replaces `RwLock`) |
| **Dedicated TUN I/O threads** | Separate reader/writer threads per TUN device; no `spawn_blocking` per packet |
| **4 MB socket buffers** | `SO_SNDBUF` / `SO_RCVBUF` set to 4 MiB on every raw socket to absorb 1 Gbps+ bursts |
| **Atomic IP ID counter** | Replaces `rand::random()` per packet with a wrapping `AtomicU16` (~10× faster) |
| **ChaCha20 stream cipher** | 3–8 GB/s (vs ~700 MB/s for the previous SHA-256 CTR design) |
| **DF bit cleared** | Avoids silent black-holes when path MTU < configured MTU |
| **Raised QUIC windows** | 128 MB connection / 16 MB stream windows prevent flow-control throttling on fast links |
| **Raised default capacities** | `channel_capacity` 8192, `io_channel_capacity` 16384 (was 4096 each) |

---

## Security & Encryption

### Pre-shared key authentication

Set `pre_shared_key` to the same value on both sides. Packets from unknown
peers are silently dropped.

### ChaCha20 wire encryption

Enable with `enable_xor = true` in **both** configs:

```toml
enable_xor = true
# xor_key = ""   # leave empty to reuse pre_shared_key automatically
```

**Wire format** (when enabled):
```
[ nonce : 12 bytes ][ ChaCha20-encrypted payload : N bytes ]
```

- A fresh random 12-byte nonce is generated per frame — identical payloads always produce different ciphertext
- The key is derived from `xor_key` (or `pre_shared_key`) via SHA-256
- Provides **confidentiality and DPI evasion**; HMAC authentication still protects integrity
- ~3–8 GB/s throughput — negligible overhead even at 10 Gbps line rate

> ⚠️ Both sides must have identical `enable_xor` and `xor_key`. A mismatch causes all packets to silently fail decoding.

### Privilege minimisation

```bash
# Grant only the required capabilities instead of running as root:
sudo setcap cap_net_raw,cap_net_admin+ep ./target/release/candy-tunnel
```

### Spoofed IP selection

- Choose IPs you are **authorised** to emulate (e.g. CDN edge nodes, public DNS resolvers)
- Use `spoofed_ip_pool` with 3–5 addresses to distribute traffic patterns
- Be aware that BCP 38 ingress filtering can drop spoofed sources at some ISPs

---

## Operational Notes

- Client and server must agree on: `uplink_protocol` / `downlink_protocol`, `data_port` (UDP/TCP), `icmp_id` (ICMP), `pre_shared_key`, `enable_xor`, `xor_key`
- `tun_ip` and `tun_peer_ip` must be **swapped** between client and server
- QUIC requires **both** `uplink_protocol = "quic"` and `downlink_protocol = "quic"`
- Multiplexing and FEC apply to UDP / ICMP / Proto58 / **IPIP** — not TCP or QUIC
- The tunnel forwards **IPv4 only**; IPv6 packets are dropped at the TUN
- `shuffle_data_port` and QUIC cannot be used together
- `forward_ports = []` (empty) forwards all TCP/UDP ports arriving at the TUN

---

---

## Manager Script

`scripts/candy-manager.sh` is a fully-featured, interactive Bash management tool.  
It downloads the binary from GitHub Releases, creates per-instance config files,
registers systemd services, and lets you start/stop/monitor every instance.

### One-line setup (first time)

```bash
sudo bash scripts/candy-manager.sh setup
```

The wizard will:
1. Download the latest `CandyTunnel-linux-x86_64` binary from GitHub Releases  
2. Walk you through all tunnel settings  
3. **Ask whether to enable IP spoofing** — if you say *no*, `spoofed_ip` / `peer_spoofed_ip` are automatically set to the real IPs so the tunnel operates without forging any source address  
4. Write a fully-commented TOML config to `/etc/candytunnel/<name>.toml`  
5. Create and enable a `candytunnel@<name>.service` systemd unit  
6. Optionally start the service immediately  

### All commands

```
sudo candy-manager.sh setup                   # First-time guided setup
sudo candy-manager.sh download                # (Re-)download latest binary
sudo candy-manager.sh update                  # Update binary, restart services
sudo candy-manager.sh configure               # Add another instance

sudo candy-manager.sh start   <name>          # Start instance
sudo candy-manager.sh stop    <name>          # Stop instance
sudo candy-manager.sh restart <name>          # Restart instance
sudo candy-manager.sh enable  <name>          # Auto-start on boot
sudo candy-manager.sh disable <name>          # Disable auto-start
sudo candy-manager.sh remove  <name>          # Stop + delete instance

sudo candy-manager.sh status                  # Dashboard of all instances
sudo candy-manager.sh list                    # List instance names
sudo candy-manager.sh logs    <name> [N]      # Last N log lines (default 50)
sudo candy-manager.sh follow  <name>          # Live log tail

sudo candy-manager.sh gen-quic-cert           # Generate TLS cert for QUIC
sudo candy-manager.sh uninstall               # Remove all services + binary
```

### Paths

| Path | Purpose |
|------|---------|
| `/opt/candytunnel/candy-tunnel` | Installed binary |
| `/etc/candytunnel/<name>.toml` | Instance config |
| `/etc/systemd/system/candytunnel@.service` | Systemd template unit |
| `/usr/local/bin/candy-tunnel` | Symlink for direct CLI use |

### Spoofing vs No-Spoofing

When the wizard asks *"Enable IP spoofing?"*:

| Answer | Behaviour |
|--------|-----------|
| **Yes** | You provide fake source IPs; both client and server forge their source address in every packet — strong DPI evasion |
| **No** | `spoofed_ip` is set equal to `real_ip`, `peer_spoofed_ip` equal to `peer_real_ip` — tunnel works with real addresses, simpler but easier to fingerprint |

> ⚠️ Both sides **must** use the same spoofing mode. If the server expects a spoofed source but the client sends its real IP, packets will be dropped.

### Requirements

- Linux with systemd  
- `curl`, `ip`, `iptables`  
- `CAP_NET_RAW` + `CAP_NET_ADMIN` (root / sudo)  

---

## License

MIT — see [LICENSE](LICENSE)
