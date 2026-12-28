//! Optional KCP-style selective-repeat ARQ for unreliable transports.
//!
//! Enabled with `enable_arq = true`. Off by default so existing configs keep
//! the v4.1 wire format. Both peers must enable ARQ together.
//!
//! Wire header (16 bytes, big-endian):
//! ```text
//! [magic:2=0xCA52][ver:1][flags:1][seq:4][ack:4][sack:4]
//! ```
//! `ack` is the next sequence number expected by the sender of this packet
//! (cumulative). `sack` is a 32-bit bitmap of subsequently received packets.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};

/// Magic identifying an ARQ frame (`0xCA52`).
pub const ARQ_MAGIC: u16 = 0xCA52;
pub const ARQ_VERSION: u8 = 1;
pub const ARQ_HEADER_LEN: usize = 16;

pub const FLAG_DATA: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x02;

/// Default send/receive window (packets).
pub const DEFAULT_WINDOW: u32 = 64;
/// Fast-retransmit threshold (duplicate ACK count).
pub const FAST_RETX_THRESH: u32 = 3;

#[derive(Debug, Clone)]
pub struct ArqConfig {
    pub window: u32,
    pub rto: Duration,
    pub max_retries: u32,
}

impl Default for ArqConfig {
    fn default() -> Self {
        Self {
            window: DEFAULT_WINDOW,
            rto: Duration::from_millis(200),
            max_retries: 12,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ArqHeader {
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub sack: u32,
}

impl ArqHeader {
    pub fn encode_into(&self, buf: &mut BytesMut) {
        buf.put_u16(ARQ_MAGIC);
        buf.put_u8(ARQ_VERSION);
        buf.put_u8(self.flags);
        buf.put_u32(self.seq);
        buf.put_u32(self.ack);
        buf.put_u32(self.sack);
    }

    pub fn decode(data: &[u8]) -> Option<(Self, usize)> {
        if data.len() < ARQ_HEADER_LEN {
            return None;
        }
        let magic = u16::from_be_bytes([data[0], data[1]]);
        if magic != ARQ_MAGIC {
            return None;
        }
        if data[2] != ARQ_VERSION {
            return None;
        }
        Some((
            Self {
                flags: data[3],
                seq: u32::from_be_bytes(data[4..8].try_into().ok()?),
                ack: u32::from_be_bytes(data[8..12].try_into().ok()?),
                sack: u32::from_be_bytes(data[12..16].try_into().ok()?),
            },
            ARQ_HEADER_LEN,
        ))
    }
}

/// Wrap an inner payload as an ARQ DATA frame.
pub fn wrap_data(seq: u32, ack: u32, sack: u32, payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(ARQ_HEADER_LEN + payload.len());
    ArqHeader { flags: FLAG_DATA, seq, ack, sack }.encode_into(&mut buf);
    buf.extend_from_slice(payload);
    buf.freeze()
}

/// Build a pure ACK frame (no payload).
pub fn wrap_ack(ack: u32, sack: u32) -> Bytes {
    let mut buf = BytesMut::with_capacity(ARQ_HEADER_LEN);
    ArqHeader { flags: FLAG_ACK, seq: 0, ack, sack }.encode_into(&mut buf);
    buf.freeze()
}

pub fn is_arq_frame(data: &[u8]) -> bool {
    data.len() >= 2 && u16::from_be_bytes([data[0], data[1]]) == ARQ_MAGIC
}

struct SendSlot {
    payload: Bytes,
    sent_at: Instant,
    retries: u32,
    fast_acks: u32,
}

/// One bidirectional ARQ session (one per tunnel direction pair).
pub struct ArqSession {
    cfg: ArqConfig,
    send_next: u32,
    send_una: u32,
    send_buf: HashMap<u32, SendSlot>,
    recv_next: u32,
    recv_buf: HashMap<u32, Bytes>,
    srtt: Option<f64>,
    rttvar: f64,
    dup_acks: u32,
    last_ack: u32,
    gap_since: Option<Instant>,
}

impl ArqSession {
    pub fn new(cfg: ArqConfig) -> Self {
        Self {
            cfg,
            send_next: 1,
            send_una: 1,
            send_buf: HashMap::new(),
            recv_next: 1,
            recv_buf: HashMap::new(),
            srtt: None,
            rttvar: 0.0,
            dup_acks: 0,
            last_ack: 0,
            gap_since: None,
        }
    }

    fn reset(&mut self) {
        self.send_next = 1;
        self.send_una = 1;
        self.send_buf.clear();
        self.recv_next = 1;
        self.recv_buf.clear();
        self.dup_acks = 0;
        self.last_ack = 0;
        self.gap_since = None;
    }

    pub fn can_send(&self) -> bool {
        self.send_next.wrapping_sub(self.send_una) < self.cfg.window
    }

    pub fn window(&self) -> u32 {
        self.cfg.window
    }

    fn current_ack(&self) -> u32 {
        self.recv_next
    }

    fn current_sack(&self) -> u32 {
        let mut bits = 0u32;
        for i in 0..32 {
            let seq = self.recv_next.wrapping_add(i);
            if self.recv_buf.contains_key(&seq) {
                bits |= 1 << i;
            }
        }
        bits
    }

    /// Queue a payload for reliable send. Returns the wire frame, or `None`
    /// if the send window is full.
    pub fn send_data(&mut self, payload: Bytes) -> Option<Bytes> {
        if !self.can_send() {
            return None;
        }
        let seq = self.send_next;
        self.send_next = self.send_next.wrapping_add(1);
        let frame = wrap_data(seq, self.current_ack(), self.current_sack(), &payload);
        self.send_buf.insert(seq, SendSlot {
            payload,
            sent_at: Instant::now(),
            retries: 0,
            fast_acks: 0,
        });
        Some(frame)
    }

    /// Process an incoming ARQ frame.
    ///
    /// Returns `(delivered payloads, optional ACK/retransmit frames to emit)`.
    pub fn on_receive(&mut self, frame: &[u8]) -> (Vec<Bytes>, Vec<Bytes>) {
        let Some((hdr, off)) = ArqHeader::decode(frame) else {
            return (Vec::new(), Vec::new());
        };
        let mut outbound = Vec::new();

        // Apply ACK / SACK to our send buffer.
        if hdr.flags & (FLAG_ACK | FLAG_DATA) != 0 {
            self.apply_ack(hdr.ack, hdr.sack, &mut outbound);
        }

        let mut delivered = Vec::new();
        if hdr.flags & FLAG_DATA != 0 {
            let payload = Bytes::copy_from_slice(&frame[off..]);
            delivered = self.accept_data(hdr.seq, payload);
            outbound.push(wrap_ack(self.current_ack(), self.current_sack()));
        }
        (delivered, outbound)
    }

    fn apply_ack(&mut self, ack: u32, sack: u32, outbound: &mut Vec<Bytes>) {
        if ack == self.last_ack {
            self.dup_acks = self.dup_acks.saturating_add(1);
        } else {
            self.dup_acks = 0;
            self.last_ack = ack;
        }

        let mut newly = Vec::new();
        let keys: Vec<u32> = self.send_buf.keys().copied().collect();
        for seq in keys {
            let acked = seq_before(seq, ack) || sack_contains(ack, sack, seq);
            if acked {
                if let Some(slot) = self.send_buf.remove(&seq) {
                    self.sample_rtt(slot.sent_at);
                    newly.push(seq);
                }
            }
        }
        if seq_before(self.send_una, ack) || ack == self.send_una {
            // Advance una over contiguous acked prefix.
            while !self.send_buf.contains_key(&self.send_una) && self.send_una != self.send_next {
                if seq_before(self.send_una, self.send_next) {
                    self.send_una = self.send_una.wrapping_add(1);
                } else {
                    break;
                }
            }
            if seq_before(self.send_una, ack) {
                self.send_una = ack;
            }
        }

        // Fast retransmit: duplicate ACKs or a SACK that proves a hole at una.
        let una = self.send_una;
        let sack_hole = sack != 0 && self.send_buf.contains_key(&una);
        if self.dup_acks >= FAST_RETX_THRESH || sack_hole {
            if let Some(slot) = self.send_buf.get_mut(&una) {
                slot.fast_acks = slot.fast_acks.saturating_add(1);
                if sack_hole || slot.fast_acks >= FAST_RETX_THRESH {
                    slot.fast_acks = 0;
                    if let Some(frame) = self.retransmit(una) {
                        outbound.push(frame);
                    }
                }
            }
            if self.dup_acks >= FAST_RETX_THRESH {
                self.dup_acks = 0;
            }
        }
        let _ = newly;
    }

    fn accept_data(&mut self, seq: u32, payload: Bytes) -> Vec<Bytes> {
        // A restarted peer begins again at sequence 1. A SYN at seq 1 after we
        // have already advanced means the old session is gone.
        if seq == 1 && self.recv_next > 1 && payload_is_syn(&payload) {
            log::info!("ARQ peer restarted; resetting session");
            self.reset();
        }
        let mut delivered = Vec::new();
        if seq == self.recv_next {
            self.gap_since = None;
            delivered.push(payload);
            self.recv_next = self.recv_next.wrapping_add(1);
            while let Some(buf) = self.recv_buf.remove(&self.recv_next) {
                delivered.push(buf);
                self.recv_next = self.recv_next.wrapping_add(1);
            }
        } else if seq_before(self.recv_next, seq)
            && seq.wrapping_sub(self.recv_next) < self.cfg.window
        {
            self.recv_buf.entry(seq).or_insert(payload);
            if self.gap_since.is_none() {
                self.gap_since = Some(Instant::now());
            }
        }
        // Older duplicates are ignored.
        delivered
    }

    /// If a hole stays open past the retry budget, skip it so later frames can drain.
    fn skip_stale_gap(&mut self) -> Vec<Bytes> {
        let Some(since) = self.gap_since else { return Vec::new(); };
        let budget = self.rto().saturating_mul(self.cfg.max_retries.max(1));
        if since.elapsed() < budget {
            return Vec::new();
        }
        log::warn!("ARQ receive gap at seq {} expired; skipping", self.recv_next);
        self.recv_next = self.recv_next.wrapping_add(1);
        self.gap_since = None;
        let mut delivered = Vec::new();
        while let Some(buf) = self.recv_buf.remove(&self.recv_next) {
            delivered.push(buf);
            self.recv_next = self.recv_next.wrapping_add(1);
        }
        if !self.recv_buf.is_empty() {
            self.gap_since = Some(Instant::now());
        }
        delivered
    }

    fn retransmit(&mut self, seq: u32) -> Option<Bytes> {
        let ack = self.recv_next;
        let sack = self.current_sack();
        let slot = self.send_buf.get_mut(&seq)?;
        if slot.retries >= self.cfg.max_retries {
            log::warn!("ARQ seq {seq} exceeded retry budget; dropping");
            self.send_buf.remove(&seq);
            if self.send_una == seq {
                self.send_una = self.send_una.wrapping_add(1);
            }
            return None;
        }
        slot.retries += 1;
        slot.sent_at = Instant::now();
        Some(wrap_data(seq, ack, sack, &slot.payload))
    }

    /// Collect frames whose RTO has expired.
    pub fn take_timeouts(&mut self) -> Vec<Bytes> {
        let now = Instant::now();
        let rto = self.rto();
        let seqs: Vec<u32> = self
            .send_buf
            .iter()
            .filter(|(_, s)| now.duration_since(s.sent_at) >= rto)
            .map(|(k, _)| *k)
            .collect();
        let mut out = Vec::new();
        for seq in seqs {
            if let Some(frame) = self.retransmit(seq) {
                out.push(frame);
            }
        }
        out
    }

    pub fn rto(&self) -> Duration {
        if let Some(srtt) = self.srtt {
            let ms = (srtt + 4.0 * self.rttvar).clamp(30.0, 2000.0);
            Duration::from_millis(ms as u64)
        } else {
            self.cfg.rto
        }
    }

    fn sample_rtt(&mut self, sent_at: Instant) {
        let sample = sent_at.elapsed().as_secs_f64() * 1000.0;
        match self.srtt {
            None => {
                self.srtt = Some(sample);
                self.rttvar = sample / 2.0;
            }
            Some(srtt) => {
                let err = (sample - srtt).abs();
                self.rttvar = 0.75 * self.rttvar + 0.25 * err;
                self.srtt = Some(0.875 * srtt + 0.125 * sample);
            }
        }
    }

    pub fn in_flight(&self) -> usize {
        self.send_buf.len()
    }
}

fn payload_is_syn(payload: &[u8]) -> bool {
    payload.len() >= 6
        && payload[0..4] == crate::packet::MAGIC.to_be_bytes()
        && payload[5] == crate::packet::PacketKind::Syn as u8
}

fn seq_before(a: u32, b: u32) -> bool {
    let d = b.wrapping_sub(a);
    d != 0 && d < (1u32 << 31)
}

fn sack_contains(ack: u32, sack: u32, seq: u32) -> bool {
    if !seq_before(ack.wrapping_sub(1), seq) && seq != ack {
        // seq >= ack
    }
    let dist = seq.wrapping_sub(ack);
    if dist < 32 {
        (sack & (1 << dist)) != 0
    } else {
        false
    }
}

/// Shared ARQ runtime used by the live send/receive path.
pub struct ArqRuntime {
    pub session: std::sync::Mutex<ArqSession>,
    emit: std::sync::Mutex<Option<AckEmit>>,
}

struct AckEmit {
    sender: crate::raw_socket::RawSender,
    addr: crate::tunnel::PeerAddr,
    protocol: crate::config::TunnelProtocol,
}

impl ArqRuntime {
    pub fn new(cfg: ArqConfig) -> Self {
        Self {
            session: std::sync::Mutex::new(ArqSession::new(cfg)),
            emit: std::sync::Mutex::new(None),
        }
    }

    pub fn attach_emit(
        &self,
        sender: crate::raw_socket::RawSender,
        addr: crate::tunnel::PeerAddr,
        protocol: crate::config::TunnelProtocol,
    ) {
        *self.emit.lock().unwrap() = Some(AckEmit { sender, addr, protocol });
    }

    pub fn emit_frames(&self, frames: Vec<Bytes>) {
        let guard = self.emit.lock().unwrap();
        let Some(emit) = guard.as_ref() else { return; };
        for payload in frames {
            if let Ok(out) = crate::transport::RawTransport::build_out(
                emit.protocol,
                &emit.addr,
                payload,
                0,
                0,
                0,
            ) {
                let _ = emit.sender.send_blocking(out);
            }
        }
    }

    pub fn wrap_outgoing(&self, payload: Bytes) -> Bytes {
        // Stay inside ARQ framing. If the window is full, wait briefly for ACKs
        // instead of emitting an unframed payload that would skip ordering.
        for _ in 0..200 {
            {
                let mut s = self.session.lock().unwrap();
                if let Some(frame) = s.send_data(payload.clone()) {
                    return frame;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        log::warn!("ARQ send window stayed full; dropping payload");
        // Empty frame is ignored by the receiver rather than delivered out of order.
        wrap_ack(0, 0)
    }

    /// Returns inner payloads to decode and ACK/retx frames to emit.
    pub fn unwrap_incoming(&self, payload: &[u8]) -> (Vec<Bytes>, Vec<Bytes>) {
        if !is_arq_frame(payload) {
            return (vec![Bytes::copy_from_slice(payload)], Vec::new());
        }
        let mut s = self.session.lock().unwrap();
        let (mut delivered, replies) = s.on_receive(payload);
        delivered.extend(s.skip_stale_gap());
        (delivered, replies)
    }

    pub fn timeouts(&self) -> Vec<Bytes> {
        self.session.lock().unwrap().take_timeouts()
    }
}

/// Drive a pair of sessions over a simulated channel (used by tests).
#[cfg(test)]
pub fn pipe_once(a: &mut ArqSession, b: &mut ArqSession, frame: Bytes, drop: bool) -> Vec<Bytes> {
    if drop {
        return Vec::new();
    }
    let (delivered, replies) = b.on_receive(&frame);
    for r in replies {
        let (_d2, more) = a.on_receive(&r);
        for m in more {
            let _ = b.on_receive(&m);
        }
    }
    delivered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = ArqHeader { flags: FLAG_DATA, seq: 9, ack: 4, sack: 0b1011 };
        let mut buf = BytesMut::new();
        h.encode_into(&mut buf);
        let (d, n) = ArqHeader::decode(&buf).unwrap();
        assert_eq!(n, ARQ_HEADER_LEN);
        assert_eq!(d.seq, 9);
        assert_eq!(d.ack, 4);
        assert_eq!(d.sack, 0b1011);
    }

    #[test]
    fn in_order_delivery() {
        let mut a = ArqSession::new(ArqConfig::default());
        let mut b = ArqSession::new(ArqConfig::default());
        let f = a.send_data(Bytes::from_static(b"one")).unwrap();
        let got = pipe_once(&mut a, &mut b, f, false);
        assert_eq!(got, vec![Bytes::from_static(b"one")]);
        assert_eq!(a.in_flight(), 0);
    }

    #[test]
    fn loss_then_retransmit() {
        let mut a = ArqSession::new(ArqConfig { rto: Duration::from_millis(5), ..Default::default() });
        let mut b = ArqSession::new(ArqConfig::default());
        let f = a.send_data(Bytes::from_static(b"lost")).unwrap();
        let got = pipe_once(&mut a, &mut b, f, true);
        assert!(got.is_empty());
        std::thread::sleep(Duration::from_millis(8));
        let retx = a.take_timeouts();
        assert_eq!(retx.len(), 1);
        let got = pipe_once(&mut a, &mut b, retx[0].clone(), false);
        assert_eq!(got, vec![Bytes::from_static(b"lost")]);
    }

    #[test]
    fn reorder_and_duplicate() {
        let mut a = ArqSession::new(ArqConfig::default());
        let mut b = ArqSession::new(ArqConfig::default());
        let f1 = a.send_data(Bytes::from_static(b"a")).unwrap();
        let f2 = a.send_data(Bytes::from_static(b"b")).unwrap();
        // Deliver second first.
        let (d, acks) = b.on_receive(&f2);
        assert!(d.is_empty());
        for ack in acks {
            let _ = a.on_receive(&ack);
        }
        let (d, acks) = b.on_receive(&f1);
        assert_eq!(d, vec![Bytes::from_static(b"a"), Bytes::from_static(b"b")]);
        for ack in acks {
            let _ = a.on_receive(&ack);
        }
        // Duplicate of f1 must not re-deliver.
        let (d, _) = b.on_receive(&f1);
        assert!(d.is_empty());
    }

    #[test]
    fn restarted_peer_syn_resets_session() {
        let mut b = ArqSession::new(ArqConfig::default());
        let syn = crate::packet::CandyPacket::new_syn(1, 1).encode();
        let first = wrap_data(1, 1, 0, &syn);
        let (d, _) = b.on_receive(&first);
        assert_eq!(d.len(), 1);
        assert_eq!(b.recv_next, 2);
        let again = wrap_data(1, 1, 0, &syn);
        let (d, _) = b.on_receive(&again);
        assert_eq!(d.len(), 1, "restarted SYN at seq 1 must be delivered");
    }

    #[test]
    fn fast_retransmit_on_sack_gap() {
        let mut a = ArqSession::new(ArqConfig::default());
        let mut b = ArqSession::new(ArqConfig::default());
        let f1 = a.send_data(Bytes::from_static(b"a")).unwrap();
        let f2 = a.send_data(Bytes::from_static(b"b")).unwrap();
        let f3 = a.send_data(Bytes::from_static(b"c")).unwrap();
        // Drop f1, deliver f2 and f3 so SACKs report the hole.
        let _ = f1;
        for f in [f2, f3] {
            let (_d, acks) = b.on_receive(&f);
            for ack in acks {
                let (_d2, retx) = a.on_receive(&ack);
                for r in retx {
                    let (d, _) = b.on_receive(&r);
                    // eventually f1 is recovered
                    let _ = d;
                }
            }
        }
        // Force timeout path as well if fast retx did not fire yet.
        if b.recv_next == 1 {
            std::thread::sleep(Duration::from_millis(1));
            for r in a.take_timeouts() {
                let (d, _) = b.on_receive(&r);
                let _ = d;
            }
        }
        assert!(b.recv_next >= 2, "missing packet should be recovered");
        assert_eq!(b.recv_buf.len() + (b.recv_next as usize - 1), 3);
    }
}
