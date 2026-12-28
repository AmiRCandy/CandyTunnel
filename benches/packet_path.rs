use CandyTunnel::crypto::{CryptoMode, FrameCrypto};
use CandyTunnel::packet::CandyPacket;
use CandyTunnel::raw_socket::build_udp_packet;
use CandyTunnel::xor::XorCipher;
use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use std::net::Ipv4Addr;

fn packet_path(c: &mut Criterion) {
    let payload = Bytes::from(vec![0x5au8; 1200]);
    let pkt = CandyPacket::new_data(1, 1, payload);
    let encoded = pkt.encode();
    let xor = XorCipher::new("bench-key");
    let aead = FrameCrypto::from_mode(CryptoMode::Aead, "bench-key");
    let xor_frame = xor.encrypt(&encoded);
    let aead_frame = aead.encrypt(&encoded);

    c.bench_function("packet_encode_1200", |b| {
        b.iter(|| black_box(pkt.encode()));
    });
    c.bench_function("packet_decode_1200", |b| {
        b.iter(|| black_box(CandyPacket::decode(encoded.clone()).unwrap()));
    });
    c.bench_function("chacha20_encrypt_1214", |b| {
        b.iter(|| black_box(xor.encrypt(&encoded)));
    });
    c.bench_function("chacha20_decrypt_1214", |b| {
        b.iter(|| black_box(xor.decrypt(xor_frame.clone()).unwrap()));
    });
    c.bench_function("aead_encrypt_1200", |b| {
        b.iter(|| black_box(aead.encrypt(&encoded)));
    });
    c.bench_function("aead_decrypt_1200", |b| {
        b.iter(|| black_box(aead.decrypt(aead_frame.clone()).unwrap()));
    });
    c.bench_function("build_udp_packet_1200", |b| {
        b.iter(|| {
            black_box(build_udp_packet(
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(2, 2, 2, 2),
                51820,
                51820,
                &encoded,
            ))
        });
    });
    c.bench_function("encode_encrypt_build_udp", |b| {
        b.iter(|| {
            let e = pkt.encode();
            let ciph = xor.encrypt(&e);
            black_box(build_udp_packet(
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(2, 2, 2, 2),
                51820,
                51820,
                &ciph,
            ))
        });
    });
}

criterion_group!(benches, packet_path);
criterion_main!(benches);
