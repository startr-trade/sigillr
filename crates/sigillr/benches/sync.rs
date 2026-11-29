//! `sync_clone_throughput` (FTR-008 Performance budget): `sigillr sync` against a loopback
//! instance serving loose objects.
//!
//! Measures a first clone of N identities (`SIGILLR_BENCH_IDENTITIES`, default 10 000), an
//! incremental sync of 100 new commits, `LocalCopy::check` on the copy, the copy's disk use and
//! file count, and the process's peak resident memory. Budgets: first clone under 30 s,
//! incremental under 2 s, check under 10 s (on 10^5 commits), peak memory under 256 MiB.
//!
//! Run with `cargo bench -p sigillr --bench sync` (outside the compile lock: it is long).

use std::path::Path;
use std::time::{Duration, Instant};

use sigillr::sync::{SYNC_PARALLEL, SyncOptions};
use sigillr_store::clone::LocalCopy;
use sigillr_store::{AllowedSigners, Registry, Signer};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use time::OffsetDateTime;
use url::Url;

fn disk_use(dir: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                stack.push(e.path());
            } else {
                files += 1;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    bytes += m.blocks() * 512;
                }
                #[cfg(not(unix))]
                {
                    bytes += m.len();
                }
            }
        }
    }
    (bytes, files)
}

fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
}

fn secs(d: Duration) -> String {
    format!("{:.2} s", d.as_secs_f64())
}

fn main() {
    let n: usize = std::env::var("SIGILLR_BENCH_IDENTITIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async move {
        // housekeeping off: a `git gc` racing the clone would pack some objects and not others,
        // so every run serves the same loose objects (the Performance budget's setting)
        let mut tr = TempRegistry::new();
        tr.close();
        let mut cfg = tr.config().clone();
        cfg.gc_every = 0;
        let reg = Registry::open(&cfg).expect("open");
        let now = OffsetDateTime::now_utc();
        let t = Instant::now();
        for i in 1..=n {
            reg
                .register(register_request(i, now), now)
                .expect("register");
        }
        eprintln!("setup: {n} registrations in {}", secs(t.elapsed()));
        let app = sigillr_api::registry_git::router(reg.reader().clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            // as the service's listener does: without TCP_NODELAY each response's body waits
            // for the delayed ACK of its headers (about 40 ms a request)
            use axum::serve::ListenerExt as _;
            let listener = listener.tap_io(|tcp| {
                let _ = tcp.set_nodelay(true);
            });
            let _ = axum::serve(listener, app).await;
        });
        let signer = Signer::load(tr.signing_key_path()).expect("signer");
        let trusted = AllowedSigners::service(signer.public_key());
        let work = tempfile::tempdir().expect("tempdir");
        let opts = SyncOptions {
            upstream: Url::parse(&format!("http://{addr}/registry.git")).expect("url"),
            clone: work.path().join("copy.git"),
            trusted: trusted.clone(),
            instance: sigillr_testkit::TEST_ORIGIN.to_owned(),
            connect_to: None,
            ca_file: None,
            timeout: Duration::from_secs(3600),
            connect_timeout: Duration::from_secs(5),
            max_bytes: 16 << 30,
            max_objects: u32::MAX,
            parallel: SYNC_PARALLEL,
        };

        let t = Instant::now();
        let first = sigillr::sync::sync(&opts).await.expect("first clone");
        let first_t = t.elapsed();
        println!(
            "sync_clone_throughput/first_clone identities={n} commits={} objects={} bytes={} time={} (budget 30 s at 10^4)",
            first.new_commits,
            first.objects,
            first.bytes,
            secs(first_t)
        );

        for i in n + 1..=n + 100 {
            reg
                .register(register_request(i, now), now)
                .expect("register");
        }
        let t = Instant::now();
        let inc = sigillr::sync::sync(&opts).await.expect("incremental");
        println!(
            "sync_clone_throughput/incremental_100 commits={} objects={} bytes={} time={} (budget 2 s)",
            inc.new_commits,
            inc.objects,
            inc.bytes,
            secs(t.elapsed())
        );

        let copy = LocalCopy::open_or_init(&opts.clone).expect("copy");
        let t = Instant::now();
        copy.check(&trusted, &opts.instance, inc.head).expect("check");
        let check_t = t.elapsed();
        println!(
            "sync_clone_throughput/copy_check commits={} time={} (budget 10 s at 10^5 commits; {:.1} s scaled)",
            first.new_commits + inc.new_commits,
            secs(check_t),
            check_t.as_secs_f64() * 100_000.0 / (first.new_commits + inc.new_commits) as f64
        );

        let (bytes, files) = disk_use(&opts.clone);
        println!(
            "sync_clone_throughput/disk identities={} bytes={bytes} ({:.1} MiB) files={files} per_10k_identities={:.1} MiB",
            n + 100,
            bytes as f64 / f64::from(1 << 20),
            bytes as f64 / f64::from(1 << 20) * 10_000.0 / (n + 100) as f64
        );
        match peak_rss_kib() {
            Some(k) => println!(
                "sync_clone_throughput/peak_rss {:.1} MiB (budget 256 MiB; includes the upstream and its registry in this process)",
                k as f64 / 1024.0
            ),
            None => println!("sync_clone_throughput/peak_rss unavailable"),
        }
    });
}
