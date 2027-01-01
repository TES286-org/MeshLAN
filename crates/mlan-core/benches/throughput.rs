//! Throughput benchmarks of the data path, with a memory copy of the
//! same sizes as the baseline. Run them with `cargo bench` — see
//! `docs/BENCHMARKS.md`.

use std::hint::black_box;
use std::time::Instant;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use mlan_core::burst;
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
                |mut session| black_box(session.seal_frame(0x0800, black_box(payload), vnet).0),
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
                    let packet = initiator.seal_frame(0x0800, payload, None).0;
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

/// The reordering the open path pays for: a burst of sealed packets
/// opened through one session after a fixed shuffle. A real underlay
/// hands the receiver such bursts when two paths of an ECMP group or a
/// jittering queue cross the counters, and each packet that lands below
/// the highest costs the attempts of the candidates before its own.
fn bench_open_reordered(c: &mut Criterion) {
    /// The packet count of one burst: a full forward window, so the
    /// pattern keeps its shape for the whole burst.
    const COUNT: usize = 64;
    /// The payload size of one packet of the burst.
    const SIZE: usize = 512;

    /// Seal `COUNT` packets of one burst with the initiator.
    fn sealed_burst(initiator: &mut Session) -> Vec<Vec<u8>> {
        let payload = [0x5au8; SIZE];
        (0..COUNT)
            .map(|_| initiator.seal_frame(0x0800, &payload, None).0)
            .collect()
    }

    /// The arrival order of the counters: each block of eight travels
    /// reversed, the depth two paths of equal cost produce when they
    /// alternate between them.
    fn reversed_blocks(order: &mut [Vec<u8>]) {
        for block in order.chunks_mut(8) {
            block.reverse();
        }
    }

    /// A deterministic shuffle of each block of sixteen: the arrival
    /// order of a queue that reorders within a bounded window.
    fn shuffled_blocks(order: &mut [Vec<u8>]) {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for block in order.chunks_mut(16) {
            for i in (1..block.len()).rev() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let bound = u64::try_from(i + 1).expect("a block fits a u64");
                let pick = usize::try_from(state % bound).expect("the pick fits a usize");
                block.swap(i, pick);
            }
        }
    }

    let mut group = c.benchmark_group("open_reordered");
    group.throughput(Throughput::Elements(COUNT as u64));
    for (name, shuffle) in [
        ("eight reversed", reversed_blocks as fn(&mut [Vec<u8>])),
        ("sixteen shuffled", shuffled_blocks),
    ] {
        group.bench_function(name, |b| {
            b.iter_batched(
                || {
                    let (mut initiator, responder) = session_pair();
                    let mut order = sealed_burst(&mut initiator);
                    shuffle(&mut order);
                    (responder, order)
                },
                |(mut responder, order)| {
                    for mut packet in order {
                        black_box(
                            responder
                                .open_packet(
                                    black_box(&mut packet),
                                    |view: mlan_core::frame::DecompressedView<'_>| {
                                        (view.ethertype, view.payload.len(), view.vnet)
                                    },
                                )
                                .is_some(),
                        );
                    }
                    black_box(&responder);
                },
                criterion::BatchSize::LargeInput,
            );
        });
    }
    group.finish();
}

/// The burst path of a giant packet: the sender wraps one sealed
/// packet into the segmented form, and the receiver walks the merged
/// datagram and stores every chunk the way the reassembly does. The
/// sizes follow the giant traffic a 1500-byte underlay carries: a
/// 60 KB frame — the ping size the kernel tests use — and the largest
/// sealed packet the giant overlay MTU serves at that underlay MTU.
fn bench_burst(c: &mut Criterion) {
    /// The wire budget of an IPv4 underlay of 1500 bytes.
    const STRIDE: u16 = 1472;
    /// Frame payload sizes: 60 KB and the largest one the giant cap holds.
    const SIZES: [usize; 2] = [60_000, 60_966];

    let key = mlan_core::crypto::SegmentKey::new(&[0x42u8; 32]);
    let mut group = c.benchmark_group("burst");
    for size in SIZES {
        let payload = vec![0x5au8; size];
        let (mut initiator, _) = session_pair();
        let sealed = initiator.seal_frame(0x0800, &payload, None).0;
        let layout = burst::layout(sealed.len(), STRIDE, burst::ParityProfile::Adaptive)
            .expect("the benchmark size bursts");
        group.throughput(Throughput::Bytes(sealed.len() as u64));

        // The sender: one sealed packet in, the whole burst out.
        group.bench_with_input(
            BenchmarkId::new("build", sealed.len()),
            &sealed,
            |b, sealed| {
                b.iter(|| {
                    black_box(burst::build(
                        black_box(&key),
                        black_box(sealed),
                        STRIDE,
                        7,
                        burst::ParityProfile::Adaptive,
                    ))
                });
            },
        );

        // The receiver: one merged datagram in, every chunk stored the
        // way the reassembly stores it — a copy per chunk into the
        // padded sealed packet buffer.
        let burst = burst::build(&key, &sealed, STRIDE, 7, burst::ParityProfile::Adaptive)
            .expect("the burst builds");
        let chunk_len = layout.chunk_len();
        let padded_len = layout.data_count * chunk_len;
        group.bench_with_input(
            BenchmarkId::new("absorb", sealed.len()),
            &burst,
            |b, burst| {
                b.iter(|| {
                    let mut buffer = vec![0u8; padded_len];
                    let mut present = 0u64;
                    black_box(burst::absorb_run(
                        black_box(burst),
                        black_box(&key),
                        None,
                        |_, index, chunk| {
                            // The parity chunks hold no place in the
                            // sealed packet; the reassembly keeps them
                            // aside, which the count mirrors.
                            if usize::from(index) >= layout.data_count {
                                return;
                            }
                            let offset = usize::from(index) * chunk_len;
                            buffer[offset..offset + chunk.len()].copy_from_slice(chunk);
                            present |= 1 << index;
                        },
                    ));
                    black_box((buffer, present));
                });
            },
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_copy,
    bench_seal,
    bench_open,
    bench_open_reordered,
    bench_burst
);
criterion_main!(benches);
