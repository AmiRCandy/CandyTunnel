# CandyTunnel

> **⚠️ EDUCATIONAL PURPOSES ONLY**
> This software is provided for educational, research, and authorized security testing purposes only. Users are responsible for ensuring compliance with all applicable laws and regulations in their jurisdiction. Unauthorized use of IP spoofing may be illegal and unethical. The authors assume no liability for misuse of this software.

**CandyTunnel** is a bidirectional IP spoofing tunnel designed for use in heavily censored networks. Both the client and server forge their source IP addresses, making traffic analysis and blocking significantly harder.

## Features

| Feature | Description |
|---------|-------------|
| Mutual IP spoofing | Both client and server use fake source addresses |
| Spoofed-IP pools | Rotate source addresses per session for better evasion |
| Data channel | Spoofed UDP, ICMP, or QUIC per direction, configurable independently |
| Control channel | Spoofed ICMP Echo Request/Reply (looks like ping traffic) |
| Multiplexing + FEC | Optional UDP/ICMP batching and XOR parity recovery |
| TUN device + port forwarding | Kernel-level IP tunnel with port-based forwarding (TCP/UDP filter) |
| Whitelist validation | Packets from unknown IPs are silently dropped |
| Multiple tunnels | Configurable number of parallel independent tunnels |
| Pre-shared key | Optional PSK for packet authentication |

## Prerequisites

- **Operating System**: Linux (requires raw socket support)
- **Permissions**: `CAP_NET_RAW` and `CAP_NET_ADMIN` (or root access)
- **Compiler**: Rust 1.70 or later (edition 2021)

## Building from Source

Build the project using Cargo:

```bash
cargo build --release
```

The compiled binaries will be available at:
- Unified: `target/release/candy-tunnel`
- Client: `target/release/client`
- Server: `target/release/server`

## Usage

### Running the Server

Start the server with the configuration file:

```bash
sudo ./target/release/candy-tunnel --config config/server.toml
```

If you use `quic` transport, generate a TLS certificate/key and point
`quic_cert`/`quic_key` to the PEM files (defaults: `config/quic_cert.pem`
and `config/quic_key.pem`).

Or during development:

```bash
sudo cargo run --bin candy-tunnel -- --config config/server.toml
```

### Running the Client

Start the client with the configuration file:

```bash
sudo ./target/release/candy-tunnel --config config/client.toml
```
The client creates a TUN interface (see `tun_name`). Send traffic to the
server-side TUN address (`tun_peer_ip`) and chosen `forward_ports` to have it
forwarded through the tunnel. If no ports are configured, all TCP/UDP ports are
forwarded for traffic already routed to the TUN. Non-TCP/UDP protocols are
always accepted and forwarded.
Ensure the server is listening on each forwarded port (bind to `0.0.0.0` or `tun_ip`).
On Linux, the client automatically installs iptables NAT rules for
`forward_ports` so that inbound TCP/UDP traffic to the client is redirected to
`tun_peer_ip` while preserving the destination port.

### Spoofed IP Check Mode

The client can run a latency sweep over a list of spoofed source IPs. It uses
the configured uplink/downlink protocol (UDP/ICMP/TCP; QUIC is not supported).
The
server must allow any source IPs during the check so it can respond to the
spoofed addresses.

Server (allow any source IP for the check):

```bash
sudo cargo run --bin server -- --config config/server.toml --check-allow-any
```

Client (check mode):

```bash
sudo cargo run --bin client -- --config config/client.toml --check --check-ips spoof_list.txt --check-out latency.txt
```

Output format (`latency.txt`):

```
1.2.3.4 23
5.6.7.8 timeout
```

## Configuration

| Field | Where | Description |
|-------|-------|-------------|
| `role` | both | `client` or `server` when using `candy-tunnel` |
| `real_ip` | both | Your machine's actual IPv4 address |
| `peer_real_ip` | both | The peer's actual IPv4 address |
| `spoofed_ip` | both | The fake source IP for outgoing packets |
| `peer_spoofed_ip` | both | The fake source IP the peer uses |
| `spoofed_ip_pool` | both | Optional pool of source IPs to rotate |
| `uplink_protocol` | both | Transport used for packets sent by this node (`udp`, `icmp`, `proto58`, `tcp`, or `quic`) |
| `downlink_protocol` | both | Transport used for packets received by this node (`udp`, `icmp`, `proto58`, `tcp`, or `quic`) |
| `protocol` | both | Legacy single transport setting; if present, applies to both directions |
| `data_port` | both | UDP/TCP port for the data channel (must match when using UDP/TCP) |
| `shuffle_data_port` | both | Randomize data port per packet (UDP/TCP only) |
| `shuffle_port_min` | both | Minimum UDP/TCP port used when shuffle is enabled |
| `shuffle_port_max` | both | Maximum UDP/TCP port used when shuffle is enabled |
| `enable_multiplex` | both | Enable multiplexing for UDP/ICMP (default `false`) |
| `multiplex_flush_ms` | both | Max wait before flushing a mux batch (ms) |
| `multiplex_max_payload` | both | Max UDP/ICMP payload size for mux frames (bytes) |
| `enable_fec` | both | Enable XOR FEC for UDP/ICMP (default `false`) |
| `fec_group_size` | both | Data frames per parity frame (>=2) |
| `icmp_id` | both | ICMP echo identifier (must match when using ICMP) |
| `random_icmp_id` | both | Randomize ICMP echo identifier per packet (disables ICMP id filtering) |
| `quic_server_name` | both | QUIC SNI/server name used by client (must match server cert) |
| `quic_cert` | both | QUIC certificate PEM path (server only) |
| `quic_key` | both | QUIC private key PEM path (server only) |
| `quic_alpn` | both | QUIC ALPN label (default `h3`) |
| `quic_idle_timeout_ms` | both | QUIC idle timeout in milliseconds |
| `quic_max_data` | both | QUIC max connection data (bytes) |
| `quic_max_stream_data` | both | QUIC max stream data per stream (bytes) |
| `quic_max_streams_bidi` | both | QUIC max bidirectional streams |
| `perf_mode` | both | Performance mode: `throughput`, `latency`, or `balanced` |
| `auto_tune` | both | Enable auto tuning based on CPU/RAM/NIC (default `false`) |
| `pre_shared_key` | both | Secret for packet authentication (must match) |
| `log_level` | both | Logging level (`trace`, `debug`, `info`, `warn`, `error`) |
| `allowed_peers` | both | Extra IPs to whitelist |
| `interface` | both | Network interface (e.g. `eth0`) |
| `tun_name` | both | TUN interface name (default `candy0`) |
| `tun_ip` | both | Local TUN IPv4 address |
| `tun_peer_ip` | both | Peer TUN IPv4 address |
| `tun_netmask` | both | TUN netmask (default `255.255.255.252`) |
| `tun_mtu` | both | TUN MTU (clamped to `mtu`) |
| `channel_capacity` | both | Per-tunnel channel capacity (default `4096`) |
| `io_channel_capacity` | both | Raw I/O and mux queue capacity (default `4096`) |
| `runtime_worker_threads` | both | Tokio worker threads (0 = auto) |
| `forward_ports` | client | TCP/UDP destination port list (empty = all) |
| `forward_port` | client | Legacy single port (used only if `forward_ports` empty) |
| `tunnel_count` | both | Number of parallel tunnels (default `4`) |
| `mtu` | both | Max payload bytes per packet (default `1380`) |

**Note**: Both client and server configurations must match on critical fields like `uplink_protocol`/`downlink_protocol`, `data_port`, `icmp_id`, and `pre_shared_key` for the tunnel to work properly. For asymmetric setups, each side's uplink must match the peer's downlink.
**Note**: QUIC requires `uplink_protocol = "quic"` and `downlink_protocol = "quic"` on both client and server.
**Note**: Multiplexing/FEC are applied only for UDP/ICMP transports (not TCP or QUIC).
**Note**: `tun_ip` and `tun_peer_ip` must be swapped between client and server.
**Note**: The TUN tunnel forwards IPv4 packets only (IPv6 is dropped).

Refer to `config/client.toml` and `config/server.toml` for complete configuration examples.

## How It Works

```
[Application]
     │  IP (TCP/UDP/ICMP/...) → tun_peer_ip:forward_ports
     ▼
[TUN Interface – candy0]
     │  CandyTunnel data
     ▼
[Raw UDP – src=spoofed_client_ip  dst=real_server_ip]
─── censored network ──────────────────────────────────
[Tunnel Manager – server demultiplexes by tunnel_id]
     │  IP
     ▼
[Server OS Network Stack]
     │
     ▼
[Raw UDP – src=spoofed_server_ip  dst=real_client_ip]
─── censored network ──────────────────────────────────
[Application receives response]
```

**Control Channel**: Control packets (SYN, ACK, NACK, Heartbeat) follow the node's configured uplink/downlink transport selection. When `icmp` is used, packets are carried inside ICMP Echo Request/Reply messages to blend with ordinary ping traffic. When `quic` is used, control and data packets are framed and carried inside a single QUIC stream on spoofed UDP (using Cloudflare quiche).

## Security Considerations

- **Minimize privileges**: Use `CAP_NET_RAW` capability instead of running as full root when possible
- **Protect credentials**: Keep `pre_shared_key` secret and rotate it regularly
- **Choose spoofed IPs carefully**: Use globally routable addresses that are not yours; CDN or public DNS addresses help blend traffic patterns
- **Be aware of limitations**: Ingress filtering (BCP 38) on upstream routers may block packets with spoofed source addresses
- **Legal compliance**: Ensure you have authorization to use this tool in your network environment

## Performance Tips

- Increase `tunnel_count` for higher parallelism on fast links.
- Tune `mtu` to match path MTU (`tracepath` helps).
- Increase `channel_capacity` to absorb bursts under high load.
- Use a `spoofed_ip_pool` of 3–5 addresses to distribute traffic patterns.

## License

MIT
