use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_channel as mpsc;
use clap::Parser;

use CandyTunnel::raw_socket::{OutPacket, RawSender};
use CandyTunnel::probe::ProbeReceiver;

#[derive(Parser, Debug)]
struct Args {
    /// File with IP list (one IPv4 per line)
    #[arg(short, long)]
    ips: String,

    /// Real server IPv4 address to target
    #[arg(short, long)]
    server: String,

    /// Port both sides listen on (UDP/ICMP target port)
    #[arg(short, long)]
    port: u16,

    /// Number of concurrent workers
    #[arg(short, long, default_value = "64")]
    workers: usize,

    /// Output file for alive IPs
    #[arg(short, long, default_value = "both_path_alive_ip.txt")]
    out: String,

    /// ICMP identifier to use
    #[arg(long, default_value = "4660")]
    icmp_id: u16,
}

fn main() -> Result<()> {
    smol::block_on(async_main())
}

async fn async_main() -> Result<()> {
    let args = Args::parse();

    let server_ip: Ipv4Addr = args.server.parse()?;
    let listen_port = args.port;
    let icmp_id = args.icmp_id;

    // Read IPs
    let content = std::fs::read_to_string(&args.ips)?;
    let mut ips: Vec<Ipv4Addr> = Vec::new();
    for line in content.lines() {
        if let Ok(ip) = line.trim().parse() { ips.push(ip); }
    }

    let sender = RawSender::spawn()?;

    // Receiver for UDP/ICMP probes
    let mut recv = ProbeReceiver::spawn(listen_port, icmp_id)?;

    let alive_map: Arc<async_lock::Mutex<HashMap<Ipv4Addr, HashSet<String>>>> = Arc::new(async_lock::Mutex::new(HashMap::new()));

    // Background task to collect incoming probe events
    {
        let alive_map = alive_map.clone();
        smol::spawn(async move {
            loop {
                if let Some(evt) = recv.recv().await {
                    let mut m = alive_map.lock().await;
                    let entry = m.entry(evt.src_ip).or_insert_with(HashSet::new);
                    entry.insert(evt.proto);
                } else {
                    break;
                }
            }
        })
        .detach();
    }

    // Token bucket for concurrency
    let (tok_tx, tok_rx) = mpsc::bounded(args.workers);
    for _ in 0..args.workers { tok_tx.try_send(()).ok(); }
    let tok_tx = Arc::new(tok_tx);

    // Completion channel to wait for all spawned tasks
    let total = ips.len();
    let (done_tx, done_rx) = mpsc::bounded(total.max(1));

    for ip in ips {
        let tok_rx = tok_rx.clone();
        let tok_tx = tok_tx.clone();
        let sender = sender.clone();
        let server_ip = server_ip.clone();
        let alive_map = alive_map.clone();
        let out_path = args.out.clone();
        let done_tx = done_tx.clone();
        smol::spawn(async move {
            // acquire token
            let _ = tok_rx.recv().await;

            // log sends for debugging
            let _ = OpenOptions::new().create(true).append(true).open("ip_probe_sent.txt").and_then(|mut f| {
                let _ = writeln!(f, "SEND UDP {} -> {}", ip, server_ip);
                Ok(())
            });

            // send UDP probe
            let _ = sender.send(OutPacket::Udp {
                src_ip: ip,
                dst_ip: server_ip,
                src_port: 65000,
                dst_port: listen_port,
                payload: bytes::Bytes::from("probe"),
            }).await;

            let _ = OpenOptions::new().create(true).append(true).open("ip_probe_sent.txt").and_then(|mut f| {
                let _ = writeln!(f, "SEND ICMP {} -> {}", ip, server_ip);
                Ok(())
            });

            // send ICMP probe
            let _ = sender.send(OutPacket::Icmp {
                src_ip: ip,
                dst_ip: server_ip,
                id: icmp_id,
                seq: 0,
                payload: bytes::Bytes::from("probe"),
            }).await;

            // wait up to 2s for a response
            let mut found = false;
            for _ in 0..20 {
                smol::Timer::after(Duration::from_millis(100)).await;
                let m = alive_map.lock().await;
                if let Some(set) = m.get(&ip) {
                    // write to file
                    if !set.is_empty() {
                        let mut file = OpenOptions::new().create(true).append(true).open(&out_path).unwrap();
                        let prots: Vec<String> = set.iter().cloned().collect();
                        let line = format!("{} - {} - -\n", ip, prots.join(","));
                        let _ = file.write_all(line.as_bytes());
                        found = true;
                    }
                    break;
                }
            }

            // release token
            let _ = tok_tx.send(()).await;
            if !found {
                // nothing
            }
            // signal completion for this IP
            let _ = done_tx.send(()).await;
        })
        .detach();
    }

    // Wait for all IP tasks to complete
    for _ in 0..total {
        let _ = done_rx.recv().await;
    }

    Ok(())
}
