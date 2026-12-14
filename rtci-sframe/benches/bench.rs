use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use rtci_sframe::{CipherSuite, SFrameContext};

const KEY_128: &[u8] = &[0x11; 16];
const KEY_256: &[u8] = &[0x22; 32];
const METADATA: &[u8] = b"rtci-sframe-bench-meta";

fn bench_sframe(c: &mut Criterion) {
    let mut g = c.benchmark_group("SFRAME");

    let suites: [(&str, CipherSuite, &[u8]); 2] = [
        ("AES-128-GCM", CipherSuite::Aes128GcmSha256_128, KEY_128),
        ("AES-256-GCM", CipherSuite::Aes256GcmSha512_128, KEY_256),
    ];
    let sizes: [(&str, usize); 4] = [
        ("160B", 160),
        ("1200B", 1_200),
        ("16KiB", 16 * 1024),
        ("64KiB", 64 * 1024),
    ];

    for (suite_name, suite, key) in suites {
        for (size_label, size) in sizes {
            let mut ctx =
                SFrameContext::with_default_provider(suite).expect("default crypto provider");
            ctx.add_send_key(1, key).expect("add send key");
            let plaintext = vec![0xA5u8; size];
            let mut out = Vec::with_capacity(size + ctx.max_overhead());

            g.throughput(Throughput::Bytes(size as u64));
            g.bench_function(format!("Encrypt/{suite_name}/{size_label}"), |b| {
                b.iter(|| {
                    out.clear();
                    ctx.encrypt_into(1, METADATA, black_box(&plaintext), &mut out)
                        .expect("sframe encrypt");
                    black_box(out.len());
                });
            });

            let mut enc =
                SFrameContext::with_default_provider(suite).expect("default crypto provider");
            enc.add_send_key(1, key).expect("add send key");
            let mut dec =
                SFrameContext::with_default_provider(suite).expect("default crypto provider");
            dec.add_recv_key(1, key).expect("add recv key");
            let mut dec_out = Vec::with_capacity(size);

            g.throughput(Throughput::Bytes(size as u64));
            g.bench_function(format!("Decrypt/{suite_name}/{size_label}"), |b| {
                b.iter_batched(
                    || {
                        enc.encrypt(1, METADATA, &plaintext)
                            .expect("sframe encrypt")
                    },
                    |ct| {
                        dec_out.clear();
                        dec.decrypt_into(METADATA, black_box(&ct), &mut dec_out)
                            .expect("sframe decrypt");
                        black_box(dec_out.len());
                    },
                    BatchSize::SmallInput,
                );
            });
        }
    }

    g.finish();
}

criterion_group!(benches, bench_sframe);
criterion_main!(benches);
