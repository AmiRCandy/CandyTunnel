//! Multiplexing and FEC layer for UDP/ICMP transports.
//!
//! This layer batches multiple CandyPacket payloads into a single wire frame
//! (multiplexing) and optionally adds XOR parity frames (FEC). It is not used
//! for QUIC.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use async_channel as mpsc;
use futures_lite::future;

use crate::packet::CandyPacket;
use crate::raw_socket::RawSender;
use crate::tunnel::PeerAddr;

const MAGIC: u8 = 0xCB;
const VERSION: u8 = 1;
const FLAG_PARITY: u8 = 0x01;
const FLAG_MUX: u8 = 0x02;
const HEADER_LEN: usize = 1 + 1 + 1 + 4 + 1 + 1; // magic + ver + flags + group_id + group_size + index

static OBSERVED_LOSS_PPM: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Latest receive-side FEC loss estimate in parts per million.
pub fn observed_loss_ppm() -> u32 {
    OBSERVED_LOSS_PPM.load(std::sync::atomic::Ordering::Relaxed)
}

#[derive(Debug, Clone)]
pub struct MuxFecConfig {
    pub enable_multiplex: bool,
    pub multiplex_flush_ms: u64,
    pub multiplex_max_payload: usize,
    pub enable_fec: bool,
    pub fec_group_size: u8,
    /// When true, flush as soon as the inbound queue is drained (no idle wait).
    pub mux_immediate: bool,
    /// Adapt group size to measured receive loss.
    pub fec_adaptive: bool,
    /// Emit parity for a partial group after this many ms (0 = only when full).
    pub fec_parity_flush_ms: u64,
}

impl MuxFecConfig {
    pub fn is_enabled(&self) -> bool {
        self.enable_multiplex || self.enable_fec
    }

    pub fn validate(&self) -> Result<()> {
        if self.enable_fec && self.fec_group_size < 2 {
            bail!("fec_group_size must be >= 2");
        }
        if self.multiplex_max_payload < 64 {
            bail!("multiplex_max_payload too small");
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct DataFrame {
    group_id: u32,
    group_size: u8,
    index: u8,
    packets: Vec<Bytes>,
    raw: Bytes,
}

#[derive(Debug)]
pub(crate) struct ParityFrame {
    group_id: u32,
    group_size: u8,
    lengths: Vec<u16>,
    parity: Bytes,
}

#[derive(Debug)]
pub(crate) enum WireFrame {
    Data(DataFrame),
    Parity(ParityFrame),
}

pub struct FecDecoder {
    groups: HashMap<u32, GroupState>,
    max_groups: usize,
    /// Frames already handed to the upper layer, keyed by (group_id, index).
    delivered: HashMap<(u32, u8), Instant>,
    /// Exponentially weighted missing-frame ratio in parts-per-million.
    loss_ppm: u32,
    seen_frames: u64,
    missing_frames: u64,
}

struct GroupState {
    group_size: u8,
    data: Vec<Option<Bytes>>,
    lengths: Option<Vec<u16>>,
    parity: Option<Bytes>,
    created: Instant,
    delivered_idx: Vec<bool>,
}

impl FecDecoder {
    pub fn new() -> Self {
        Self {
            groups: HashMap::new(),
            max_groups: 128,
            delivered: HashMap::new(),
            loss_ppm: 0,
            seen_frames: 0,
            missing_frames: 0,
        }
    }

    /// Measured loss ratio in `[0.0, 1.0]`.
    pub fn loss_ratio(&self) -> f64 {
        (self.loss_ppm as f64) / 1_000_000.0
    }

    pub fn loss_ppm(&self) -> u32 {
        self.loss_ppm
    }

    /// True if this data frame was already delivered (original or recovered).
    pub fn already_delivered(&self, group_id: u32, index: u8) -> bool {
        self.delivered.contains_key(&(group_id, index))
    }

    pub fn mark_delivered(&mut self, group_id: u32, index: u8) {
        self.delivered.insert((group_id, index), Instant::now());
        if let Some(g) = self.groups.get_mut(&group_id) {
            if (index as usize) < g.delivered_idx.len() {
                g.delivered_idx[index as usize] = true;
            }
        }
    }

    fn note_seen(&mut self) {
        self.seen_frames = self.seen_frames.saturating_add(1);
        self.recompute_loss();
    }

    fn note_missing(&mut self) {
        self.missing_frames = self.missing_frames.saturating_add(1);
        self.recompute_loss();
    }

    fn recompute_loss(&mut self) {
        let total = self.seen_frames + self.missing_frames;
        if total == 0 {
            self.loss_ppm = 0;
            return;
        }
        let instant = ((self.missing_frames as u128) * 1_000_000 / (total as u128)) as u32;
        // EWMA with alpha ≈ 1/8
        self.loss_ppm = (self.loss_ppm.saturating_mul(7) + instant) / 8;
        OBSERVED_LOSS_PPM.store(self.loss_ppm, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn on_data(&mut self, frame: &DataFrame) -> Vec<Bytes> {
        self.note_seen();
        let group = self.groups.entry(frame.group_id).or_insert_with(|| GroupState {
            group_size: frame.group_size.max(1),
            data: vec![None; frame.group_size.max(1) as usize],
            lengths: None,
            parity: None,
            created: Instant::now(),
            delivered_idx: vec![false; frame.group_size.max(1) as usize],
        });

        if frame.group_size != group.group_size {
            self.groups.remove(&frame.group_id);
            return Vec::new();
        }

        if (frame.index as usize) < group.data.len() {
            group.data[frame.index as usize] = Some(frame.raw.clone());
        }

        self.try_recover(frame.group_id)
    }

    pub(crate) fn on_parity(&mut self, frame: &ParityFrame) -> Vec<Bytes> {
        let group = self.groups.entry(frame.group_id).or_insert_with(|| GroupState {
            group_size: frame.group_size.max(1),
            data: vec![None; frame.group_size.max(1) as usize],
            lengths: Some(frame.lengths.clone()),
            parity: Some(frame.parity.clone()),
            created: Instant::now(),
            delivered_idx: vec![false; frame.group_size.max(1) as usize],
        });

        if frame.group_size != group.group_size {
            self.groups.remove(&frame.group_id);
            return Vec::new();
        }

        group.lengths = Some(frame.lengths.clone());
        group.parity = Some(frame.parity.clone());

        self.try_recover(frame.group_id)
    }

    fn try_recover(&mut self, group_id: u32) -> Vec<Bytes> {
        let Some(group) = self.groups.get(&group_id) else { return Vec::new(); };
        let Some(lengths) = &group.lengths else { return Vec::new(); };
        let Some(parity) = &group.parity else { return Vec::new(); };

        let mut missing = None;
        for (idx, item) in group.data.iter().enumerate() {
            if item.is_none() {
                if missing.is_some() {
                    return Vec::new();
                }
                missing = Some(idx);
            }
        }

        let Some(missing_idx) = missing else { return Vec::new(); };
        let max_len = lengths.iter().copied().max().unwrap_or(0) as usize;
        if max_len == 0 {
            self.groups.remove(&group_id);
            return Vec::new();
        }

        let mut buf = vec![0u8; max_len];
        buf[..parity.len()].copy_from_slice(parity);

        for (idx, item) in group.data.iter().enumerate() {
            if idx == missing_idx {
                continue;
            }
            let Some(frame) = item else { continue; };
            for (i, b) in frame.iter().enumerate() {
                buf[i] ^= b;
            }
        }

        let missing_len = lengths[missing_idx] as usize;
        if missing_len > buf.len() {
            return Vec::new();
        }
        let recovered = Bytes::copy_from_slice(&buf[..missing_len]);
        if let Ok(WireFrame::Data(df)) = decode_payload(recovered.clone()) {
            if self.already_delivered(df.group_id, df.index) {
                self.groups.remove(&group_id);
                return Vec::new();
            }
            self.mark_delivered(df.group_id, df.index);
        }
        self.note_missing();
        self.groups.remove(&group_id);
        vec![recovered]
    }

    pub fn prune(&mut self, max_age: Duration) {
        let now = Instant::now();
        self.groups.retain(|_, g| now.duration_since(g.created) < max_age);
        self.delivered.retain(|_, t| now.duration_since(*t) < max_age);
        if self.groups.len() > self.max_groups {
            let keys: Vec<u32> = self.groups.keys().take(self.groups.len() / 2).copied().collect();
            for k in keys {
                self.groups.remove(&k);
            }
        }
    }
}

/// Pick an FEC group size from measured loss. Higher loss → more parity.
pub fn adaptive_group_size(base: u8, loss_ratio: f64) -> u8 {
    let base = base.max(2);
    if loss_ratio >= 0.08 {
        2
    } else if loss_ratio >= 0.03 {
        3.min(base)
    } else if loss_ratio >= 0.01 {
        4.min(base).max(2)
    } else {
        base
    }
}

pub fn encode_data_frame(
    packets: &[Bytes],
    group_id: u32,
    group_size: u8,
    index: u8,
) -> Result<Bytes> {
    let mut payload_len = 1; // count
    for p in packets {
        if p.len() > u16::MAX as usize {
            bail!("packet too large for mux frame");
        }
        payload_len += 2 + p.len();
    }

    let mut buf = BytesMut::with_capacity(HEADER_LEN + payload_len);
    buf.put_u8(MAGIC);
    buf.put_u8(VERSION);
    buf.put_u8(FLAG_MUX);
    buf.put_u32(group_id);
    buf.put_u8(group_size);
    buf.put_u8(index);

    buf.put_u8(packets.len() as u8);
    for p in packets {
        buf.put_u16(p.len() as u16);
        buf.extend_from_slice(p);
    }

    Ok(buf.freeze())
}

pub fn encode_parity_frame(
    group_id: u32,
    group_size: u8,
    frames: &[Bytes],
) -> Result<Bytes> {
    if frames.is_empty() {
        bail!("parity needs at least one frame");
    }
    if frames.len() != group_size as usize {
        bail!("parity frames length mismatch");
    }

    let mut lengths = Vec::with_capacity(frames.len());
    let mut max_len = 0usize;
    for f in frames {
        if f.len() > u16::MAX as usize {
            bail!("frame too large for parity");
        }
        lengths.push(f.len() as u16);
        max_len = max_len.max(f.len());
    }

    let mut parity = vec![0u8; max_len];
    for f in frames {
        for (i, b) in f.iter().enumerate() {
            parity[i] ^= b;
        }
    }

    let mut buf = BytesMut::with_capacity(HEADER_LEN + 1 + lengths.len() * 2 + parity.len());
    buf.put_u8(MAGIC);
    buf.put_u8(VERSION);
    buf.put_u8(FLAG_MUX | FLAG_PARITY);
    buf.put_u32(group_id);
    buf.put_u8(group_size);
    buf.put_u8(0xFF);

    buf.put_u8(group_size);
    for l in lengths {
        buf.put_u16(l);
    }
    buf.extend_from_slice(&parity);

    Ok(buf.freeze())
}

pub(crate) fn decode_payload(payload: Bytes) -> Result<WireFrame> {
    if payload.len() < HEADER_LEN + 1 {
        bail!("mux frame too short");
    }
    let mut buf = payload.clone();
    let magic = buf.get_u8();
    if magic != MAGIC {
        bail!("mux frame bad magic");
    }
    let version = buf.get_u8();
    if version != VERSION {
        bail!("mux frame bad version");
    }
    let flags = buf.get_u8();
    let group_id = buf.get_u32();
    let group_size = buf.get_u8();
    let index = buf.get_u8();
    let count = buf.get_u8() as usize;

    if flags & FLAG_PARITY != 0 {
        if count != group_size as usize {
            bail!("parity count mismatch");
        }
        let mut lengths = Vec::with_capacity(count);
        for _ in 0..count {
            if buf.remaining() < 2 {
                bail!("parity lengths truncated");
            }
            lengths.push(buf.get_u16());
        }
        let parity = buf.copy_to_bytes(buf.remaining());
        return Ok(WireFrame::Parity(ParityFrame {
            group_id,
            group_size,
            lengths,
            parity,
        }));
    }

    let mut packets = Vec::with_capacity(count);
    for _ in 0..count {
        if buf.remaining() < 2 {
            bail!("mux length truncated");
        }
        let len = buf.get_u16() as usize;
        if buf.remaining() < len {
            bail!("mux payload truncated");
        }
        packets.push(buf.copy_to_bytes(len));
    }

    Ok(WireFrame::Data(DataFrame {
        group_id,
        group_size,
        index,
        packets,
        raw: payload,
    }))
}

pub(crate) fn decode_packets_from_frame(frame: WireFrame, mut fec: Option<&mut FecDecoder>) -> Result<Vec<CandyPacket>> {
    let mut out = Vec::new();
    match frame {
        WireFrame::Data(df) => {
            let skip = fec
                .as_ref()
                .map(|f| f.already_delivered(df.group_id, df.index))
                .unwrap_or(false);
            if !skip {
                for p in &df.packets {
                    out.push(CandyPacket::decode(p.clone())?);
                }
                if let Some(fec_state) = fec.as_deref_mut() {
                    fec_state.mark_delivered(df.group_id, df.index);
                }
            }

            if let Some(fec_state) = fec {
                let recovered = fec_state.on_data(&df);
                if !recovered.is_empty() {
                    log::debug!("fec recovered frames count={}", recovered.len());
                }
                for raw in recovered {
                    let recovered_frame = decode_payload(raw)?;
                    if let WireFrame::Data(df2) = recovered_frame {
                        for p in df2.packets {
                            out.push(CandyPacket::decode(p)?);
                        }
                    }
                }
                fec_state.prune(Duration::from_secs(5));
            }
        }
        WireFrame::Parity(pf) => {
            if let Some(fec_state) = fec {
                let recovered = fec_state.on_parity(&pf);
                if !recovered.is_empty() {
                    log::debug!("fec recovered frames count={}", recovered.len());
                }
                for raw in recovered {
                    let recovered_frame = decode_payload(raw)?;
                    if let WireFrame::Data(df2) = recovered_frame {
                        for p in df2.packets {
                            out.push(CandyPacket::decode(p)?);
                        }
                    }
                }
                fec_state.prune(Duration::from_secs(5));
            }
        }
    }
    Ok(out)
}

// Intentionally no public size helper; keep framing internal.

#[derive(Clone)]
pub struct MuxFecSender {
    tx: mpsc::Sender<Bytes>,
}

impl MuxFecSender {
    pub fn spawn(
        cfg: MuxFecConfig,
        sender: RawSender,
        addr: PeerAddr,
        protocol: crate::config::TunnelProtocol,
        capacity: usize,
    ) -> Result<Self> {
        cfg.validate()?;
        log::debug!(
            "mux_fec spawn enable_mux={} enable_fec={} group={} max_payload={} proto={:?}",
            cfg.enable_multiplex,
            cfg.enable_fec,
            cfg.fec_group_size,
            cfg.multiplex_max_payload,
            protocol
        );
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::bounded(cap);
        let mut encoder = Encoder::new(cfg, sender, addr, protocol);

        tokio::spawn(async move {
            encoder.run(rx).await;
        })
        ;

        Ok(Self { tx })
    }

    pub async fn send(&self, pkt: CandyPacket) -> Result<()> {
        self.tx
            .send(pkt.encode())
            .await
            .map_err(|_| anyhow!("mux sender closed"))
    }
}

struct Encoder {
    cfg: MuxFecConfig,
    sender: RawSender,
    addr: PeerAddr,
    protocol: crate::config::TunnelProtocol,
    batch: Vec<Bytes>,
    batch_size: usize,
    group_id: u32,
    group_frames: Vec<Bytes>,
    icmp_seq: u16,
    active_group_size: u8,
}

impl Encoder {
    fn new(cfg: MuxFecConfig, sender: RawSender, addr: PeerAddr, protocol: crate::config::TunnelProtocol) -> Self {
        let active_group_size = cfg.fec_group_size.max(2);
        Self {
            cfg,
            sender,
            addr,
            protocol,
            batch: Vec::new(),
            batch_size: 0,
            group_id: rand::random(),
            group_frames: Vec::new(),
            icmp_seq: rand::random(),
            active_group_size,
        }
    }

    async fn run(&mut self, rx: mpsc::Receiver<Bytes>) {
        let flush_ms = self.cfg.multiplex_flush_ms;
        let parity_ms = self.cfg.fec_parity_flush_ms;
        loop {
            if self.batch.is_empty() && self.group_frames.is_empty() {
                match rx.recv().await {
                    Ok(pkt) => {
                        self.push_packet(pkt).await;
                        self.drain_queued(&rx).await;
                        if self.cfg.mux_immediate || flush_ms == 0 {
                            let _ = self.flush_batch().await;
                        }
                    }
                    Err(_) => break,
                }
                continue;
            }

            // Immediate mode: only batch packets that are already queued.
            if self.cfg.mux_immediate || flush_ms == 0 {
                if !self.batch.is_empty() {
                    self.drain_queued(&rx).await;
                    let _ = self.flush_batch().await;
                }
                if self.should_flush_partial_parity() {
                    let _ = self.flush_partial_parity().await;
                }
                if self.batch.is_empty() {
                    // Wait for the next packet, or a short parity timer.
                    if self.cfg.enable_fec && parity_ms > 0 && !self.group_frames.is_empty() {
                        let recv_fut = async {
                            match rx.recv().await {
                                Ok(pkt) => RecvEvent::Packet(pkt),
                                Err(_) => RecvEvent::Closed,
                            }
                        };
                        let timeout_fut = async {
                            tokio::time::sleep(Duration::from_millis(parity_ms)).await;
                            RecvEvent::Timeout
                        };
                        match future::race(recv_fut, timeout_fut).await {
                            RecvEvent::Packet(pkt) => {
                                self.push_packet(pkt).await;
                                self.drain_queued(&rx).await;
                                let _ = self.flush_batch().await;
                            }
                            RecvEvent::Timeout => {
                                let _ = self.flush_partial_parity().await;
                            }
                            RecvEvent::Closed => break,
                        }
                    } else {
                        match rx.recv().await {
                            Ok(pkt) => {
                                self.push_packet(pkt).await;
                                self.drain_queued(&rx).await;
                                let _ = self.flush_batch().await;
                            }
                            Err(_) => break,
                        }
                    }
                }
                continue;
            }

            let recv_fut = async {
                match rx.recv().await {
                    Ok(pkt) => RecvEvent::Packet(pkt),
                    Err(_) => RecvEvent::Closed,
                }
            };
            let wait_ms = if self.batch.is_empty() && parity_ms > 0 {
                parity_ms
            } else {
                flush_ms.max(1)
            };
            let timeout_fut = async {
                tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                RecvEvent::Timeout
            };

            match future::race(recv_fut, timeout_fut).await {
                RecvEvent::Packet(pkt) => self.push_packet(pkt).await,
                RecvEvent::Timeout => {
                    let _ = self.flush_batch().await;
                    if self.cfg.fec_parity_flush_ms > 0 {
                        let _ = self.flush_partial_parity().await;
                    }
                }
                RecvEvent::Closed => break,
            }
        }

        let _ = self.flush_batch().await;
        let _ = self.flush_partial_parity().await;
    }

    async fn drain_queued(&mut self, rx: &mpsc::Receiver<Bytes>) {
        while let Ok(pkt) = rx.try_recv() {
            self.push_packet(pkt).await;
        }
    }

    fn should_flush_partial_parity(&self) -> bool {
        self.cfg.enable_fec
            && self.cfg.fec_parity_flush_ms == 0
            && false
    }

    async fn flush_partial_parity(&mut self) -> Result<()> {
        if !self.cfg.enable_fec || self.group_frames.is_empty() {
            return Ok(());
        }
        if self.group_frames.len() == 1 && self.cfg.fec_group_size > 1 {
            // A single leftover frame cannot form classic XOR parity with
            // group_size>=2 unless we emit a 1-frame group. Do that so a
            // lost singleton can still be recovered from parity alone? XOR
            // of one frame is the frame itself, which is useful.
        }
        // Data frames in this group were encoded with the configured group size.
        // A partial parity must use that same size or the decoder drops the group.
        let group_size = self.active_group_size.max(2);
        if self.group_frames.len() != group_size as usize {
            // Pad with empty frames so the parity group size matches the data headers.
            while self.group_frames.len() < group_size as usize {
                let index = self.group_frames.len() as u8;
                let pad = encode_data_frame(&[], self.group_id, group_size, index)?;
                self.send_wire(pad.clone()).await?;
                self.group_frames.push(pad);
            }
        }
        let parity = encode_parity_frame(self.group_id, group_size, &self.group_frames)?;
        self.send_wire(parity).await?;
        self.group_frames.clear();
        self.group_id = self.group_id.wrapping_add(1);
        Ok(())
    }

    async fn push_packet(&mut self, pkt: Bytes) {
        if !self.cfg.enable_multiplex {
            let _ = self.send_frame(vec![pkt]).await;
            return;
        }

        let projected = estimate_mux_size_with_packet(&self.batch, &pkt);
        if projected > self.cfg.multiplex_max_payload && !self.batch.is_empty() {
            let _ = self.flush_batch().await;
        }

        self.batch_size = estimate_mux_size_with_packet(&self.batch, &pkt);
        self.batch.push(pkt);

        if self.batch_size >= self.cfg.multiplex_max_payload {
            let _ = self.flush_batch().await;
        }
    }

    async fn flush_batch(&mut self) -> Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }

        let packets = std::mem::take(&mut self.batch);
        self.batch_size = 0;
        self.send_frame(packets).await
    }

    async fn send_frame(&mut self, packets: Vec<Bytes>) -> Result<()> {
        let mut group_size = if self.cfg.enable_fec { self.cfg.fec_group_size.max(2) } else { 1 };
        if self.cfg.enable_fec && self.cfg.fec_adaptive && self.group_frames.is_empty() {
            let loss = (observed_loss_ppm() as f64) / 1_000_000.0;
            group_size = adaptive_group_size(group_size, loss);
            self.active_group_size = group_size;
        } else if self.cfg.enable_fec && !self.group_frames.is_empty() {
            group_size = self.active_group_size.max(2);
        }
        let index = self.group_frames.len() as u8;
        log::trace!(
            "mux_fec send_frame group_id={} index={} packets={} fec={}",
            self.group_id,
            index,
            packets.len(),
            self.cfg.enable_fec
        );
        let frame = encode_data_frame(&packets, self.group_id, group_size, index)?;
        self.send_wire(frame.clone()).await?;

        if self.cfg.enable_fec {
            self.group_frames.push(frame);
            if self.group_frames.len() == group_size as usize {
                let parity = encode_parity_frame(self.group_id, group_size, &self.group_frames)?;
                self.send_wire(parity).await?;
                self.group_frames.clear();
                self.group_id = self.group_id.wrapping_add(1);
            }
        }

        Ok(())
    }

    async fn send_wire(&mut self, payload: Bytes) -> Result<()> {
        let seq = self.icmp_seq;
        self.icmp_seq = self.icmp_seq.wrapping_add(1);
        let out = crate::transport::RawTransport::build_out(
            self.protocol,
            &self.addr,
            payload,
            seq,
            seq as u32,
            0,
        )?;
        self.sender.send(out).await
    }
}

enum RecvEvent {
    Packet(Bytes),
    Timeout,
    Closed,
}

fn estimate_mux_size_with_packet(existing: &[Bytes], next: &Bytes) -> usize {
    let mut size = HEADER_LEN + 1;
    for p in existing {
        size += 2 + p.len();
    }
    size += 2 + next.len();
    size
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::CandyPacket;

    fn sample_frame(group_id: u32, group_size: u8, index: u8, payload: &[u8]) -> Bytes {
        let pkt = CandyPacket::new_data(1, index as u32, Bytes::copy_from_slice(payload));
        encode_data_frame(&[pkt.encode()], group_id, group_size, index).unwrap()
    }

    #[test]
    fn recovers_single_loss() {
        let g = 7u32;
        let f0 = sample_frame(g, 3, 0, b"aaa");
        let f1 = sample_frame(g, 3, 1, b"bbb");
        let f2 = sample_frame(g, 3, 2, b"ccc");
        let parity = encode_parity_frame(g, 3, &[f0.clone(), f1.clone(), f2.clone()]).unwrap();

        let mut dec = FecDecoder::new();
        let d0 = match decode_payload(f0.clone()).unwrap() {
            WireFrame::Data(d) => d,
            _ => panic!("data"),
        };
        let d2 = match decode_payload(f2.clone()).unwrap() {
            WireFrame::Data(d) => d,
            _ => panic!("data"),
        };
        let p = match decode_payload(parity).unwrap() {
            WireFrame::Parity(p) => p,
            _ => panic!("parity"),
        };
        assert!(dec.on_data(&d0).is_empty());
        assert!(dec.on_data(&d2).is_empty());
        let rec = dec.on_parity(&p);
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0], f1);
    }

    #[test]
    fn recovered_frame_is_not_delivered_twice() {
        let g = 9u32;
        let f0 = sample_frame(g, 2, 0, b"x");
        let f1 = sample_frame(g, 2, 1, b"y");
        let parity = encode_parity_frame(g, 2, &[f0.clone(), f1.clone()]).unwrap();

        let mut fec = FecDecoder::new();
        // Receive f0, then parity (recovers f1), then late f1.
        let pkts = decode_packets_from_frame(decode_payload(f0).unwrap(), Some(&mut fec)).unwrap();
        assert_eq!(pkts.len(), 1);
        let pkts = decode_packets_from_frame(decode_payload(parity).unwrap(), Some(&mut fec)).unwrap();
        assert_eq!(pkts.len(), 1);
        assert_eq!(&pkts[0].payload[..], b"y");
        let pkts = decode_packets_from_frame(decode_payload(f1).unwrap(), Some(&mut fec)).unwrap();
        assert!(pkts.is_empty(), "late original must be deduped");
    }

    #[test]
    fn partial_group_parity_recovers() {
        let g = 11u32;
        let f0 = sample_frame(g, 2, 0, b"p0");
        let f1 = sample_frame(g, 2, 1, b"p1");
        // Partial flush uses actual count as group_size.
        let parity = encode_parity_frame(g, 2, &[f0.clone(), f1.clone()]).unwrap();
        let mut fec = FecDecoder::new();
        let _ = decode_packets_from_frame(decode_payload(f0).unwrap(), Some(&mut fec)).unwrap();
        let pkts = decode_packets_from_frame(decode_payload(parity).unwrap(), Some(&mut fec)).unwrap();
        assert_eq!(pkts.len(), 1);
        assert_eq!(&pkts[0].payload[..], b"p1");
    }

    #[test]
    fn adaptive_group_size_shrinks_with_loss() {
        assert_eq!(adaptive_group_size(8, 0.0), 8);
        assert_eq!(adaptive_group_size(8, 0.02), 4);
        assert_eq!(adaptive_group_size(8, 0.05), 3);
        assert_eq!(adaptive_group_size(8, 0.10), 2);
    }
}
