use std::net::Ipv4Addr;
use std::os::unix::io::RawFd;

use anyhow::{Context, Result};
use async_channel as mpsc;

#[derive(Debug, Clone)]
pub struct ProbeEvent {
    pub src_ip: Ipv4Addr,
    pub proto:  String,
}

pub struct ProbeReceiver {
    rx: mpsc::Receiver<ProbeEvent>,
}

impl ProbeReceiver {
    /// Spawn background threads that listen for UDP and ICMP packets destined
    /// to `listen_port`. `icmp_id` filters ICMP echo packets by identifier.
    pub fn spawn(listen_port: u16, icmp_id: u16) -> Result<Self> {
        let (tx, rx): (mpsc::Sender<ProbeEvent>, mpsc::Receiver<ProbeEvent>) = mpsc::bounded(4096);

        // UDP listener
        {
            let tx2 = tx.clone();
            let port = listen_port;
            std::thread::Builder::new()
                .name("probe-udp-recv".into())
                .spawn(move || {
                    if let Ok(fd) = create_raw_recv_socket(libc::IPPROTO_UDP as libc::c_int) {
                        let mut buf = vec![0u8; 65535];
                        loop {
                            match raw_recvfrom(fd, &mut buf) {
                                Ok((n, src_ip)) => {
                                    let data = &buf[..n];
                                    if data.len() < 20 + 8 { continue; }
                                    let ihl = ((data[0] & 0x0f) as usize) * 4;
                                    if data.len() < ihl + 8 { continue; }
                                    let udp_data = &data[ihl..];
                                    let dst_port = u16::from_be_bytes([udp_data[2], udp_data[3]]);
                                    if dst_port != port { continue; }
                                    let _ = tx2.send_blocking(ProbeEvent { src_ip, proto: "UDP".into() });
                                }
                                Err(_) => continue,
                            }
                        }
                    }
                })
                .context("spawn probe udp thread")?;
        }

        // ICMP listener
        {
            let tx2 = tx.clone();
            let id = icmp_id;
            std::thread::Builder::new()
                .name("probe-icmp-recv".into())
                .spawn(move || {
                    if let Ok(fd) = create_raw_recv_socket(libc::IPPROTO_ICMP as libc::c_int) {
                        let mut buf = vec![0u8; 65535];
                        loop {
                            match raw_recvfrom(fd, &mut buf) {
                                Ok((n, src_ip)) => {
                                    let data = &buf[..n];
                                    if data.len() < 20 + 8 { continue; }
                                    let ihl = ((data[0] & 0x0f) as usize) * 4;
                                    if data.len() < ihl + 8 { continue; }
                                    let icmp_data = &data[ihl..];
                                    let icmp_type = icmp_data[0];
                                    if icmp_type != 8 && icmp_type != 0 { continue; }
                                    let recv_id = u16::from_be_bytes([icmp_data[4], icmp_data[5]]);
                                    if recv_id != id { continue; }
                                    let _ = tx2.send_blocking(ProbeEvent { src_ip, proto: "ICMP".into() });
                                }
                                Err(_) => continue,
                            }
                        }
                    }
                })
                .context("spawn probe icmp thread")?;
        }

        Ok(Self { rx })
    }

    pub async fn recv(&mut self) -> Option<ProbeEvent> {
        self.rx.recv().await.ok()
    }
}

fn create_raw_recv_socket(proto: libc::c_int) -> Result<RawFd> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, proto) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("socket(AF_INET, SOCK_RAW, …) failed – CAP_NET_RAW required");
    }
    Ok(fd)
}

fn raw_recvfrom(fd: RawFd, buf: &mut [u8]) -> Result<(usize, Ipv4Addr)> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut addrlen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            &mut addr as *mut libc::sockaddr_in as *mut libc::sockaddr,
            &mut addrlen,
        )
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error()).context("recvfrom failed");
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    Ok((n as usize, ip))
}
