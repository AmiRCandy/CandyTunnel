//! Classic BPF (`SO_ATTACH_FILTER`) programs for raw receive sockets.
//!
//! The kernel delivers every packet of a given IP protocol to a raw socket.
//! Attaching a filter drops unrelated traffic before it reaches userspace.

use std::os::unix::io::RawFd;

use anyhow::{Context, Result};

use crate::config::TunnelProtocol;

/// Linux `sock_filter` instruction.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Linux `sock_fprog`.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;
const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MSH: u16 = 0xa0;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_AND: u16 = 0x50;

const RET_ACCEPT: u32 = 0xffff;
const RET_DROP: u32 = 0;

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter { code, jt: 0, jf: 0, k }
}
fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Description of the traffic a receive socket should keep.
#[derive(Debug, Clone)]
pub struct BpfSpec {
    pub protocol: TunnelProtocol,
    pub data_port: u16,
    pub port_range: Option<(u16, u16)>,
    pub icmp_id: Option<u16>,
    pub peer_ips: Vec<u32>,
}

/// Build a classic BPF program for `spec`.
///
/// The program is intentionally conservative: if it cannot express a match
/// (for example a huge peer list) it still filters by protocol and port.
pub fn build_filter(spec: &BpfSpec) -> Vec<SockFilter> {
    let mut p = Vec::new();
    let ip_proto = match spec.protocol {
        TunnelProtocol::Udp | TunnelProtocol::Quic => 17u32,
        TunnelProtocol::Tcp => 6,
        TunnelProtocol::Icmp => 1,
        TunnelProtocol::Proto58 => 58,
        TunnelProtocol::Ipip => 4,
        TunnelProtocol::Gre => 47,
    };

    // Drop if IP protocol != expected. Offset 9 is the protocol field.
    p.push(stmt(BPF_LD | BPF_B | BPF_ABS, 9));
    p.push(jump(BPF_JMP | BPF_JEQ | BPF_K, ip_proto, 0, 0)); // patched later
    let proto_jne = p.len() - 1;

    // Optional peer IPv4 source filter (offset 12). If the allow-list does not
    // fit, omit the IP match so the kernel cannot drop a configured peer that
    // userspace would have accepted.
    let mut peer_fail_jumps = Vec::new();
    let peers: Vec<u32> = if spec.peer_ips.len() > 8 {
        Vec::new()
    } else {
        spec.peer_ips.clone()
    };
    if !peers.is_empty() {
        p.push(stmt(BPF_LD | BPF_W | BPF_ABS, 12));
        for (i, ip) in peers.iter().enumerate() {
            let last = i + 1 == peers.len();
            if last {
                p.push(jump(BPF_JMP | BPF_JEQ | BPF_K, *ip, 0, 0));
                peer_fail_jumps.push(p.len() - 1);
            } else {
                // If equal, skip remaining peer compares.
                p.push(jump(BPF_JMP | BPF_JEQ | BPF_K, *ip, (peers.len() - i - 1) as u8, 0));
            }
        }
    }

    match spec.protocol {
        TunnelProtocol::Udp | TunnelProtocol::Tcp | TunnelProtocol::Quic => {
            // X = 4 * IHL
            p.push(stmt(BPF_LDX | BPF_B | BPF_MSH, 0));
            // A = dest port (UDP/TCP dest is at L4 offset 2)
            p.push(stmt(BPF_LD | BPF_H | BPF_IND, 2));
            if let Some((min, max)) = spec.port_range {
                // if port < min drop; if port > max drop
                p.push(jump(BPF_JMP | BPF_JGE | BPF_K, min as u32, 0, 0));
                let jge_min = p.len() - 1;
                p.push(jump(BPF_JMP | BPF_JGE | BPF_K, (max as u32).saturating_add(1), 0, 0));
                let jge_max = p.len() - 1;
                // accept
                let accept_at = p.len();
                p.push(stmt(BPF_RET | BPF_K, RET_ACCEPT));
                let drop_at = p.len();
                p.push(stmt(BPF_RET | BPF_K, RET_DROP));
                // jge min: true -> next, false -> drop
                p[jge_min].jt = 0;
                p[jge_min].jf = (drop_at - jge_min - 1) as u8;
                // jge max+1: true -> drop, false -> accept
                p[jge_max].jt = (drop_at - jge_max - 1) as u8;
                p[jge_max].jf = (accept_at - jge_max - 1) as u8;
                patch_drop_jumps(&mut p, proto_jne, &peer_fail_jumps, drop_at);
                return p;
            } else {
                p.push(jump(BPF_JMP | BPF_JEQ | BPF_K, spec.data_port as u32, 0, 0));
                let port_jne = p.len() - 1;
                let accept_at = p.len();
                p.push(stmt(BPF_RET | BPF_K, RET_ACCEPT));
                let drop_at = p.len();
                p.push(stmt(BPF_RET | BPF_K, RET_DROP));
                p[port_jne].jt = (accept_at - port_jne - 1) as u8;
                p[port_jne].jf = (drop_at - port_jne - 1) as u8;
                patch_drop_jumps(&mut p, proto_jne, &peer_fail_jumps, drop_at);
                return p;
            }
        }
        TunnelProtocol::Icmp => {
            if let Some(id) = spec.icmp_id {
                p.push(stmt(BPF_LDX | BPF_B | BPF_MSH, 0));
                // ICMP id is at L4 offset 4
                p.push(stmt(BPF_LD | BPF_H | BPF_IND, 4));
                p.push(jump(BPF_JMP | BPF_JEQ | BPF_K, id as u32, 0, 0));
                let id_jne = p.len() - 1;
                let accept_at = p.len();
                p.push(stmt(BPF_RET | BPF_K, RET_ACCEPT));
                let drop_at = p.len();
                p.push(stmt(BPF_RET | BPF_K, RET_DROP));
                p[id_jne].jt = (accept_at - id_jne - 1) as u8;
                p[id_jne].jf = (drop_at - id_jne - 1) as u8;
                patch_drop_jumps(&mut p, proto_jne, &peer_fail_jumps, drop_at);
                return p;
            }
        }
        _ => {}
    }

    let accept_at = p.len();
    p.push(stmt(BPF_RET | BPF_K, RET_ACCEPT));
    let drop_at = p.len();
    p.push(stmt(BPF_RET | BPF_K, RET_DROP));
    let _ = accept_at;
    patch_drop_jumps(&mut p, proto_jne, &peer_fail_jumps, drop_at);
    p
}

fn patch_drop_jumps(p: &mut [SockFilter], proto_jne: usize, peer_fails: &[usize], drop_at: usize) {
    // proto JEQ: jt=0 means fall through on match; jf goes to drop
    p[proto_jne].jt = 0;
    p[proto_jne].jf = (drop_at - proto_jne - 1) as u8;
    for &idx in peer_fails {
        p[idx].jt = 0;
        p[idx].jf = (drop_at - idx - 1) as u8;
    }
}

/// Attach a classic BPF program to `fd`. Failure is non-fatal for callers.
pub fn attach_filter(fd: RawFd, spec: &BpfSpec) -> Result<usize> {
    let prog = build_filter(spec);
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &fprog as *const _ as *const libc::c_void,
            std::mem::size_of::<SockFprog>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error()).context("SO_ATTACH_FILTER");
    }
    Ok(prog.len())
}

/// Interpret a filter against a raw IPv4 packet (for unit tests).
pub fn simulate(prog: &[SockFilter], pkt: &[u8]) -> bool {
    let mut pc = 0usize;
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut steps = 0;
    while pc < prog.len() && steps < 256 {
        steps += 1;
        let ins = prog[pc];
        match ins.code {
            c if c == (BPF_LD | BPF_B | BPF_ABS) => {
                let off = ins.k as usize;
                if off >= pkt.len() {
                    return false;
                }
                a = pkt[off] as u32;
                pc += 1;
            }
            c if c == (BPF_LD | BPF_H | BPF_ABS) => {
                let off = ins.k as usize;
                if off + 1 >= pkt.len() {
                    return false;
                }
                a = u16::from_be_bytes([pkt[off], pkt[off + 1]]) as u32;
                pc += 1;
            }
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                let off = ins.k as usize;
                if off + 3 >= pkt.len() {
                    return false;
                }
                a = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
                pc += 1;
            }
            c if c == (BPF_LDX | BPF_B | BPF_MSH) => {
                let off = ins.k as usize;
                if off >= pkt.len() {
                    return false;
                }
                x = ((pkt[off] & 0x0f) as u32) * 4;
                pc += 1;
            }
            c if c == (BPF_LD | BPF_H | BPF_IND) => {
                let off = (x + ins.k) as usize;
                if off + 1 >= pkt.len() {
                    return false;
                }
                a = u16::from_be_bytes([pkt[off], pkt[off + 1]]) as u32;
                pc += 1;
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                pc += 1 + if a == ins.k { ins.jt as usize } else { ins.jf as usize };
            }
            c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                pc += 1 + if a >= ins.k { ins.jt as usize } else { ins.jf as usize };
            }
            c if c == (BPF_RET | BPF_K) => {
                return ins.k != 0;
            }
            c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                a &= ins.k;
                pc += 1;
            }
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_udp(src: [u8; 4], dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    #[test]
    fn udp_port_filter_accepts_and_drops() {
        let spec = BpfSpec {
            protocol: TunnelProtocol::Udp,
            data_port: 51820,
            port_range: None,
            icmp_id: None,
            peer_ips: vec![],
        };
        let prog = build_filter(&spec);
        assert!(prog.len() >= 4);
        assert!(simulate(&prog, &ipv4_udp([1, 2, 3, 4], 51820)));
        assert!(!simulate(&prog, &ipv4_udp([1, 2, 3, 4], 9)));
        let mut tcp = ipv4_udp([1, 2, 3, 4], 51820);
        tcp[9] = 6;
        assert!(!simulate(&prog, &tcp));
    }

    #[test]
    fn udp_peer_and_port_range() {
        let spec = BpfSpec {
            protocol: TunnelProtocol::Udp,
            data_port: 0,
            port_range: Some((49152, 65535)),
            icmp_id: None,
            peer_ips: vec![u32::from_be_bytes([8, 8, 4, 4])],
        };
        let prog = build_filter(&spec);
        assert!(simulate(&prog, &ipv4_udp([8, 8, 4, 4], 50000)));
        assert!(!simulate(&prog, &ipv4_udp([1, 1, 1, 1], 50000)));
        assert!(!simulate(&prog, &ipv4_udp([8, 8, 4, 4], 80)));
    }

    #[test]
    fn oversized_peer_list_does_not_drop_unlisted_kernel_match() {
        let spec = BpfSpec {
            protocol: TunnelProtocol::Udp,
            data_port: 51820,
            port_range: None,
            icmp_id: None,
            peer_ips: (1..12).map(|i| u32::from_be_bytes([10, 0, 0, i])).collect(),
        };
        let prog = build_filter(&spec);
        // Ninth peer must still reach userspace when the list cannot be encoded.
        assert!(simulate(&prog, &ipv4_udp([10, 0, 0, 9], 51820)));
    }

    #[test]
    fn gre_protocol_only() {
        let spec = BpfSpec {
            protocol: TunnelProtocol::Gre,
            data_port: 0,
            port_range: None,
            icmp_id: None,
            peer_ips: vec![],
        };
        let prog = build_filter(&spec);
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45;
        pkt[9] = 47;
        assert!(simulate(&prog, &pkt));
        pkt[9] = 17;
        assert!(!simulate(&prog, &pkt));
    }
}
