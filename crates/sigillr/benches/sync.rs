//! `sync_clone_throughput` (FTR-008 Performance budget): `sigillr sync` against a loopback
//! instance serving loose objects, or (`SIGILLR_BENCH_PACKED=1`, DEF-044) packs.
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

/// DEF-044: the process's and its control group's counters at one point of the run, one line,
/// so a slow or large step shows whether it read the disk, waited on it or grew in memory.
fn counters(at: &str) {
    fn field(text: &str, key: &str) -> String {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .map(|v| v.trim().trim_end_matches("kB").trim().to_owned())
            .unwrap_or_else(|| "-".to_owned())
    }
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let io = read("/proc/self/io");
    let st = read("/proc/self/status");
    // the control group's memory and CPU, from cgroup v2 or (as on the OKE nodes) v1
    let v1 = std::path::Path::new("/sys/fs/cgroup/memory/memory.stat").exists();
    let (mem, cpu, peak, limit) = if v1 {
        (
            read("/sys/fs/cgroup/memory/memory.stat"),
            read("/sys/fs/cgroup/cpu,cpuacct/cpu.stat"),
            read("/sys/fs/cgroup/memory/memory.max_usage_in_bytes"),
            read("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
        )
    } else {
        (
            read("/sys/fs/cgroup/memory.stat"),
            read("/sys/fs/cgroup/cpu.stat"),
            read("/sys/fs/cgroup/memory.peak"),
            read("/sys/fs/cgroup/memory.max"),
        )
    };
    let fld = |t: &str, k: &str| field(t, &format!("{k} "));
    let (anon, file, refault, throttled) = if v1 {
        (
            "total_rss",
            "total_cache",
            "workingset_refault_file",
            "throttled_time",
        )
    } else {
        ("anon", "file", "workingset_refault_file", "throttled_usec")
    };
    eprintln!(
        "counters at={at} read_bytes={} write_bytes={} rchar={} vm_rss_kib={} rss_anon_kib={} \
         rss_file_kib={} vm_hwm_kib={} threads={} cg_anon={} cg_file={} cg_pgmajfault={} \
         cg_refault_file={} cg_memory_peak={} cg_memory_limit={} cg_nr_throttled={} cg_throttled={}",
        field(&io, "read_bytes:"),
        field(&io, "write_bytes:"),
        field(&io, "rchar:"),
        field(&st, "VmRSS:"),
        field(&st, "RssAnon:"),
        field(&st, "RssFile:"),
        field(&st, "VmHWM:"),
        field(&st, "Threads:"),
        fld(&mem, anon),
        fld(&mem, file),
        fld(&mem, if v1 { "total_pgmajfault" } else { "pgmajfault" }),
        fld(&mem, refault),
        peak.trim(),
        limit.trim(),
        fld(&cpu, "nr_throttled"),
        fld(&cpu, throttled),
    );
}

/// DEF-044 T9: resident KiB of the process's mappings by kind, from `/proc/self/smaps`: the
/// heap and anonymous maps, the copy's packs, the quarantine's, the upstream's, other files.
fn mapped() -> String {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap_or_default();
    let (mut anon, mut copy, mut incoming, mut upstream, mut other) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut kind = 0u8;
    // the kernel's page size (64 KiB on some ARM kernels): resident memory is counted in pages
    let page = smaps
        .lines()
        .find_map(|l| l.strip_prefix("KernelPageSize:"))
        .map(|v| v.trim().trim_end_matches("kB").trim().to_owned())
        .unwrap_or_default();
    // anonymous memory backed by transparent huge pages
    let huge: u64 = smaps
        .lines()
        .filter_map(|l| l.strip_prefix("AnonHugePages:"))
        .filter_map(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        .sum();
    for line in smaps.lines() {
        if let Some(kib) = line.strip_prefix("Rss:") {
            let k: u64 = kib
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap_or(0);
            match kind {
                0 => anon += k,
                1 => incoming += k,
                2 => copy += k,
                3 => upstream += k,
                _ => other += k,
            }
        } else if line
            .split_whitespace()
            .next()
            .is_some_and(|f| f.contains('-'))
            && line.split_whitespace().nth(1).is_some_and(|p| p.len() == 4)
        {
            let path = line.split_whitespace().nth(5).unwrap_or("");
            kind = if path.is_empty() || path.starts_with('[') {
                0
            } else if path.contains("sigillr-incoming") {
                1
            } else if path.contains("copy.git") {
                2
            } else if path.contains("/objects/") {
                3
            } else {
                4
            };
        }
    }
    format!(
        "map_anon={anon} map_incoming={incoming} map_copy={copy} map_upstream={upstream} map_other={other} page_kib={page} anon_huge_kib={huge}"
    )
}

fn secs(d: Duration) -> String {
    format!("{:.2} s", d.as_secs_f64())
}

fn main() {
    // as the service's binary does first (DEF-044 T9)
    let thp_off = sigillr_store::memory::no_transparent_huge_pages();
    eprintln!("transparent huge pages off: {thp_off}");
    let n: usize = std::env::var("SIGILLR_BENCH_IDENTITIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    // DEF-044: SIGILLR_BENCH_TRACE=sigillr::sync=debug prints the time of each sync step
    if let Ok(filter) = std::env::var("SIGILLR_BENCH_TRACE") {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_writer(std::io::stderr)
            .init();
        // and the resident memory every 2 s (`SIGILLR_BENCH_SAMPLE_MS`), to place the peak
        // within the steps
        let every = std::env::var("SIGILLR_BENCH_SAMPLE_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2000u64);
        std::thread::spawn(move || {
            loop {
                let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
                let get = |k: &str| {
                    st.lines()
                        .find_map(|l| l.strip_prefix(k))
                        .map(|v| v.trim().to_owned())
                        .unwrap_or_default()
                };
                eprintln!(
                    "rss t={:.1} VmRSS={} RssAnon={} Threads={} {}",
                    time::OffsetDateTime::now_utc().unix_timestamp_nanos() as f64 / 1e9,
                    get("VmRSS:"),
                    get("RssAnon:"),
                    get("Threads:"),
                    mapped()
                );
                std::thread::sleep(Duration::from_millis(every));
            }
        });
    }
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
        // DEF-044: SIGILLR_BENCH_PACKED=1 packs the upstream after the setup and again before the
        // incremental sync, as the service's housekeeping does, so the copy receives packs
        let packed = std::env::var("SIGILLR_BENCH_PACKED").is_ok_and(|v| v == "1");
        if packed {
            cfg.pack = sigillr_store::PackPolicy {
                grace: Duration::ZERO,
                merge_min_age: Duration::ZERO,
                ..sigillr_store::PackPolicy::default()
            };
        }
        let reg = Registry::open(&cfg).expect("open");
        let now = OffsetDateTime::now_utc();
        let t = Instant::now();
        for i in 1..=n {
            reg
                .register(register_request(i, now), now)
                .expect("register");
        }
        eprintln!("setup: {n} registrations in {}", secs(t.elapsed()));
        if packed {
            let t = Instant::now();
            let r = reg.housekeep().expect("pack the upstream");
            eprintln!("upstream packed in {}: {r:?}", secs(t.elapsed()));
        }
        counters("setup");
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
            full_check: false,
            full_check_every: Duration::from_secs(24 * 3600),
        };

        let t = Instant::now();
        let first = sigillr::sync::sync(&opts).await.expect("first clone");
        let first_t = t.elapsed();
        counters("first_clone");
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
        if packed {
            let r = reg.housekeep().expect("pack the upstream");
            eprintln!("upstream packed again: {r:?}");
        }
        counters("registered_100");
        let t = Instant::now();
        let inc = sigillr::sync::sync(&opts).await.expect("incremental");
        counters("incremental");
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
        counters("copy_check");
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
