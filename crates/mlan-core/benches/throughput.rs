//! Throughput benchmarks of the data path, with a memory copy of the
//! same sizes as the baseline. Run them with `cargo bench` — see
//! `docs/BENCHMARKS.md`.

use std::hint::black_box;
use std::time::Instant;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use mlan_core::crypto::derive_session_keys;
use mlan_core::session::{Role, Session};

/// The payload sizes the benchmarks run: a small control-ish frame,
/// a common interactive one, and a full-MTU one.
const SIZES: [usize; 3] = [64, 512, 1400];

/// Build the two ends of one session: the initiator seals and the
/// responder opens, the way two peers do.
fn session_pair() -> (Session, Session) {
    let x25519_shared = [0x11u8; 32];
    let kem_shared = [0x22u8; 32];
    let transcript = [0x33u8; 64];
    let (keys, _) = derive_session_keys(x25519_shared, kem_shared, &transcript);
    let initiator = Session::new(keys.clone(), Role::Initiator, [0u8; 32], Instant::now());
    let responder = Session::new(keys, Role::Responder, [0u8; 32], Instant::now());
    (initiator, responder)
}

/// The raw memory-copy baseline: the same bytes moved, no protocol.
fn bench_copy(c: &mut Criterion) {
    let mut group = c.benchmark_group("memcpy");
    for size in SIZES {
        let source = vec![0x5au8; size];
        let mut sink = vec![0u8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &source, |b, source| {
            b.iter(|| {
                sink.copy_from_slice(black_box(source));
                black_box(&sink);
            });
        });
    }
    group.finish();
}

/// One seal step of a unicast frame: the packet the underlay sends.
fn bench_seal(c: &mut Criterion) {
    let mut group = c.benchmark_group("seal");
    for size in SIZES {
        let payload = vec![0x5au8; size];
        let vnet = None;
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &payload, |b, payload| {
            b.iter_batched(
                || session_pair().0,
                |mut session| black_box(session.seal_frame(0x0800, black_box(payload), vnet)),
                criterion::BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

/// One open step of a sealed packet: the in-place decrypt and the
/// parse of the plaintext it leaves, without the reconstruction of
/// the full frame.
fn bench_open(c: &mut Criterion) {
    let mut group = c.benchmark_group("open");
    for size in SIZES {
        let payload = vec![0x5au8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &payload, |b, payload| {
            b.iter_batched(
                || {
                    let (mut initiator, responder) = session_pair();
                    let packet = initiator.seal_frame(0x0800, payload, None);
                    (responder, packet)
                },
                |(mut responder, mut packet)| {
                    black_box(
                        responder
                            .open_packet(
                                black_box(&mut packet),
                                |view: mlan_core::frame::DecompressedView<'_>| {
                                    (view.ethertype, view.payload.len(), view.vnet)
                                },
                            )
                            .is_some(),
                    )
                },
                criterion::BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_copy, bench_seal, bench_open);
criterion_main!(benches);
