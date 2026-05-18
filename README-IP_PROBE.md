# IP Probe

Small client/server utilities to probe IPv4 reachability from a list of hosts.

Purpose
- Measure whether target IPv4 addresses are reachable by sending UDP and ICMP probes
- Reply logic is handled by the server component which can send spoofed replies back to a client IP

Source
- Client: src/bin/ip_probe_client.rs
- Server: src/bin/ip_probe_server.rs
- Probe helper: src/probe.rs

Build
- Build the project (all binaries):

```
cargo build --release
```

Run
- ip_probe_server

Start the server that listens for incoming probes and replies to the configured client IP.

Example:

```
cargo run --bin ip_probe_server -- --client 203.0.113.5 --port 33434 --out received_ip.txt --icmp-id 4660
```

- ip_probe_client

The client reads a file containing IPv4 addresses (one per line), sends UDP and ICMP probes sourced from each target IP to the real server, and logs IPs that are observed alive.

Example:

```
cargo run --bin ip_probe_client -- --ips ips.txt --server 203.0.113.5 --port 33434 --out alive_ips.txt --workers 64 --icmp-id 4660
```

Flags (client)
- `--ips`: File containing IPv4 addresses, one per line (required)
- `--server`: Real server IPv4 address to target (required)
- `--port`: Port both sides listen on (UDP/ICMP target port) (required)
- `--workers`: Number of concurrent workers (default: 64)
- `--out`: Output file for alive IPs (default: both_path_alive_ip.txt)
- `--icmp-id`: ICMP identifier to use (default: 4660)

Flags (server)
- `--client`: Real client IPv4 address to target when replying (required)
- `--port`: Port both sides listen on (UDP/ICMP target port) (required)
- `--workers`: Number of concurrent workers (default: 64)
- `--out`: Output file for received IPs (default: recived_ip.txt)
- `--icmp-id`: ICMP identifier to match (default: 4660)

Input/output
- `ips.txt`: input for the client; one IPv4 per line.
- `alive_ips.txt` / `received_ip.txt`: append-only output files created by the binaries.

Notes and safety
- These utilities craft packets with chosen source IPv4 addresses. Use them only on networks and hosts you own or are authorized to test.
- The project contains other config files in the `config/` directory for related components; the `ip_probe` binaries accept CLI flags (see above) rather than those config files.

If you want, I can link this README from the main [README.md](README.md).
