# CandyTunnel

> **EDUCATIONAL PURPOSES ONLY**
> This software is provided for educational, research, and authorized security testing purposes only. You are responsible for compliance with all applicable laws and regulations. Unauthorized use of IP spoofing may be illegal and unethical. The authors assume no liability for misuse.

CandyTunnel is a bidirectional IP spoofing tunnel for heavily censored networks. Both sides forge source IPs and exchange tunnel data over spoofed packets, making traffic analysis and blocking harder.

## Highlights

- Mutual IP spoofing (client and server)
- Spoofed IP pools (rotate per session)
- Data channel: UDP, ICMP, proto58 (IPv4 protocol 58), TCP, or QUIC
- Control channel: ICMP Echo Request/Reply or QUIC stream
- Multiplexing + XOR FEC for UDP/ICMP/proto58
- TUN device with port-based forwarding
- Whitelist enforcement (drop unknown sources)
- Multiple parallel tunnels

## Prerequisites

- Linux with raw socket support
- Capabilities: `CAP_NET_RAW` and `CAP_NET_ADMIN` (or root)
- Rust 1.70+ (edition 2021)

## Build

```bash
cargo build --release
```

Artifacts:
- `target/release/candy-tunnel` (unified)
- `target/release/client`
- `target/release/server`

## Quick Start

### Server

```bash
sudo ./target/release/candy-tunnel --config config/server.toml
```

For QUIC, generate a TLS certificate/key and set `quic_cert` and `quic_key`
(defaults are `config/quic_cert.pem` and `config/quic_key.pem`).

Dev run:

```bash
sudo cargo run --bin candy-tunnel -- --config config/server.toml
```

### Client

```bash
sudo ./target/release/candy-tunnel --config config/client.toml
```

The client creates a TUN interface (`tun_name`). Route traffic to
`tun_peer_ip:forward_ports` to forward it through the tunnel. If
`forward_ports` is empty, all TCP/UDP ports are forwarded for traffic already
routed to the TUN. Non-TCP/UDP protocols are always accepted and forwarded.

Ensure the server is listening on each forwarded port (bind to `0.0.0.0` or
`tun_ip`). On Linux, the client installs iptables NAT rules for
`forward_ports` so inbound TCP/UDP traffic to the client is redirected to
`tun_peer_ip` while preserving the destination port.

### Spoofed IP Check Mode

Runs a latency sweep for a list of spoofed source IPs using your configured
uplink/downlink protocol (UDP/ICMP/TCP/proto58; QUIC not supported).

Server (allow any source IP for the check):

```bash
sudo cargo run --bin server -- --config config/server.toml --check-allow-any
```

Client (check mode):

```bash
sudo cargo run --bin client -- --config config/client.toml --check --check-ips spoof_list.txt --check-out latency.txt
```

Output format:

```
1.2.3.4 23
5.6.7.8 timeout
```

## How It Works

```
[Application]
     │  IP (TCP/UDP/ICMP/...) → tun_peer_ip:forward_ports
     ▼
[TUN Interface – candy0]
     │  CandyTunnel data
     ▼
[Raw IPv4 – src=spoofed_client_ip  dst=real_server_ip]
─── censored network ──────────────────────────────────
[Tunnel Manager – server demultiplexes by tunnel_id]
     │  IP
     ▼
[Server OS Network Stack]
     │
     ▼
[Raw IPv4 – src=spoofed_server_ip  dst=real_client_ip]
─── censored network ──────────────────────────────────
[Application receives response]
```

Control packets (SYN/ACK/Heartbeat) follow the configured transport. With
`icmp`, packets are carried inside ICMP Echo Request/Reply to blend with ping
traffic. With `quic`, control and data are framed inside a single QUIC stream
over spoofed UDP (quiche). With `proto58`, payloads are sent as raw IPv4
packets with protocol 58 and no L4 header.

## Configuration

Use `config/client.toml` and `config/server.toml` as starting points.

| Field | Where | Description |
|-------|-------|-------------|
| `role` | both | `client` or `server` when using `candy-tunnel` |
| `real_ip` | both | Local IPv4 address |
| `peer_real_ip` | both | Peer IPv4 address |
| `spoofed_ip` | both | Fake source IP for outgoing packets |
| `peer_spoofed_ip` | both | Fake source IP expected from peer |
| `spoofed_ip_pool` | both | Optional pool of source IPs to rotate |
| `uplink_protocol` | both | Transport for outbound packets (`udp`, `icmp`, `proto58`, `tcp`, `quic`) |
| `downlink_protocol` | both | Transport for inbound packets (`udp`, `icmp`, `proto58`, `tcp`, `quic`) |
| `protocol` | both | Legacy single transport setting |
| `data_port` | both | UDP/TCP data port (must match with UDP/TCP) |
| `shuffle_data_port` | both | Randomize data port per packet (UDP/TCP only) |
| `shuffle_port_min` | both | Min port used when shuffle enabled |
| `shuffle_port_max` | both | Max port used when shuffle enabled |
| `enable_multiplex` | both | Enable multiplexing for UDP/ICMP/proto58 |
| `multiplex_flush_ms` | both | Max wait before flushing a mux batch (ms) |
| `multiplex_max_payload` | both | Max UDP/ICMP payload for mux frames (bytes) |
| `enable_fec` | both | Enable XOR FEC for UDP/ICMP/proto58 |
| `fec_group_size` | both | Data frames per parity frame (>=2) |
| `icmp_id` | both | ICMP echo identifier (must match for ICMP) |
| `random_icmp_id` | both | Randomize ICMP echo identifier per packet |
| `quic_server_name` | both | QUIC SNI/server name used by client |
| `quic_cert` | both | QUIC certificate PEM path (server only) |
| `quic_key` | both | QUIC private key PEM path (server only) |
| `quic_alpn` | both | QUIC ALPN label (default `h3`) |
| `quic_idle_timeout_ms` | both | QUIC idle timeout (ms) |
| `quic_max_data` | both | QUIC max connection data (bytes) |
| `quic_max_stream_data` | both | QUIC max stream data per stream (bytes) |
| `quic_max_streams_bidi` | both | QUIC max bidirectional streams |
| `perf_mode` | both | `throughput`, `latency`, or `balanced` |
| `auto_tune` | both | Enable auto tuning (default `false`) |
| `pre_shared_key` | both | Packet authentication key |
| `log_level` | both | `trace`, `debug`, `info`, `warn`, `error` |
| `allowed_peers` | both | Extra IPs to whitelist |
| `interface` | both | Network interface name (e.g. `eth0`) |
| `tun_name` | both | TUN interface name (default `candy0`) |
| `tun_ip` | both | Local TUN IPv4 address |
| `tun_peer_ip` | both | Peer TUN IPv4 address |
| `tun_netmask` | both | TUN netmask (default `255.255.255.252`) |
| `tun_mtu` | both | TUN MTU (clamped to `mtu`) |
| `channel_capacity` | both | Per-tunnel channel capacity (default `4096`) |
| `io_channel_capacity` | both | Raw I/O and mux queue capacity (default `4096`) |
| `runtime_worker_threads` | both | Tokio worker threads (0 = auto) |
| `forward_ports` | client | TCP/UDP destination port list (empty = all) |
| `forward_port` | client | Legacy single port (used if `forward_ports` empty) |
| `tunnel_count` | both | Parallel tunnels (default `4`) |
| `mtu` | both | Max payload bytes per packet (default `1380`) |

## Operational Notes

- Client and server must match `uplink_protocol`/`downlink_protocol`, `data_port`
  (for UDP/TCP), `icmp_id` (for ICMP), and `pre_shared_key`.
- QUIC requires `uplink_protocol = "quic"` and `downlink_protocol = "quic"`.
- Multiplexing/FEC apply only to UDP/ICMP/proto58 (not TCP or QUIC).
- `tun_ip` and `tun_peer_ip` must be swapped between client and server.
- The tunnel forwards IPv4 only; IPv6 is dropped.

## Security Considerations

- Minimize privileges: prefer `CAP_NET_RAW` and `CAP_NET_ADMIN` over full root.
- Protect credentials: keep `pre_shared_key` secret and rotate it.
- Choose spoofed IPs carefully: use routable addresses that you are authorized
  to emulate; CDN or public DNS IPs help blend traffic patterns.
- Be aware of ingress filtering (BCP 38) which can block spoofed sources.
- Ensure you have authorization before using this tool.

## Performance Tips

- Increase `tunnel_count` for higher parallelism.
- Tune `mtu` to your path MTU (`tracepath` helps).
- Increase `channel_capacity` to absorb bursts.
- Use a `spoofed_ip_pool` of 3 to 5 addresses to spread traffic patterns.

## License

MIT
