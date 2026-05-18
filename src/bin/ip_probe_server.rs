use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_channel as mpsc;
use clap::Parser;

use CandyTunnel::raw_socket::RawSender;
use CandyTunnel::probe::ProbeReceiver;
use CandyTunnel::raw_socket::OutPacket;

#[derive(Parser, Debug)]
struct Args {
    /// Real client IPv4 address to target when replying
    #[arg(short, long)]
    client: String,

    /// Port both sides listen on (UDP/ICMP target port)
    #[arg(short, long)]
    port: u16,

    /// Number of concurrent workers
    #[arg(short, long, default_value = "64")]
    workers: usize,

    /// Output file for received IPs
    #[arg(short, long, default_value = "recived_ip.txt")]
    out: String,

    /// ICMP identifier to match
    #[arg(long, default_value = "4660")]
    icmp_id: u16,
}

fn main() -> Result<()> {
    smol::block_on(async_main())
}

async fn async_main() -> Result<()> {
    let args = Args::parse();

    let client_ip: Ipv4Addr = args.client.parse()?;
    let listen_port = args.port;
    let icmp_id = args.icmp_id;

    let sender = RawSender::spawn()?;
    let mut recv = ProbeReceiver::spawn(listen_port, icmp_id)?;

    let saved: Arc<async_lock::Mutex<HashMap<Ipv4Addr, HashSet<String>>>> = Arc::new(async_lock::Mutex::new(HashMap::new()));

    // token bucket
    let (tok_tx, tok_rx) = mpsc::bounded(args.workers);
    for _ in 0..args.workers { tok_tx.try_send(()).ok(); }
    let tok_tx = Arc::new(tok_tx);

    loop {
        if let Some(evt) = recv.recv().await {
            let mut m = saved.lock().await;
            let entry = m.entry(evt.src_ip).or_insert_with(HashSet::new);
            let mut is_new = false;
            if entry.insert(evt.proto.clone()) {
                is_new = true;
            }
            // write to file (append current protocols)
            let prots: Vec<String> = entry.iter().cloned().collect();
            let mut file = OpenOptions::new().create(true).append(true).open(&args.out)?;
            let line = format!("{} - {}\n", evt.src_ip, prots.join(","));
            let _ = file.write_all(line.as_bytes());

            if is_new {
                // spawn tasks to reply using this src_ip
                let tok_rx = tok_rx.clone();
                let tok_tx = tok_tx.clone();
                let sender = sender.clone();
                let client_ip = client_ip.clone();
                let out_path = args.out.clone();
                let src_ip = evt.src_ip;
                smol::spawn(async move {
                    let _ = tok_rx.recv().await;

                    // send UDP spoofed to client
                    let _ = sender.send(OutPacket::Udp {
                        src_ip,
                        dst_ip: client_ip,
                        src_port: 65000,
                        dst_port: listen_port,
                        payload: bytes::Bytes::from("probe-reply"),
                    }).await;

                    // send ICMP reply
                    let _ = sender.send(OutPacket::Icmp {
                        src_ip,
                        dst_ip: client_ip,
                        id: icmp_id,
                        seq: 0,
                        payload: bytes::Bytes::from("probe-reply"),
                    }).await;

                    let _ = tok_tx.send(()).await;
                })
                .detach();
            }
        } else {
            break;
        }
    }

    Ok(())
}
