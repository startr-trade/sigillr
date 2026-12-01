//! Fills a bench registry for the packing benchmarks (FTR-025):
//! `fill_registry <dir> <n> [--merge-cap <objects>] [--plain]`.
//!
//! Registers `n` identities in `<dir>/registry.git`, packs it, and records the head in
//! `<dir>/bench-registry.json`; `SIGILLR_BENCH_REGISTRY=<dir>` then points a bench at it.
//! `--merge-cap` fills in equal chunks of about that many objects, one pack each, with that
//! merge cap, so that the `pack` bench's merge at the shipped cap has packs to merge: the
//! measurement fills use the cap the bench uses for `n` (`BenchRegistry::merge_cap_for`,
//! 100,000 at 10^6). `--plain` writes no deltas. Without them the fill packs with the shipped
//! cap.

use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use sigillr_store::PackPolicy;
use sigillr_testkit::BenchRegistry;

const USAGE: &str = "usage: fill_registry <dir> <n> [--merge-cap <objects>] [--plain]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(dir), Some(n)) = (args.first(), args.get(1)) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let Ok(n) = n.parse::<usize>() else {
        eprintln!("fill_registry: <n> must be a number of identities, not {n:?}");
        return ExitCode::from(2);
    };
    let mut cap = PackPolicy::default().merge_max_objects;
    let mut deltas = true;
    let mut rest = args[2..].iter();
    while let Some(a) = rest.next() {
        match a.as_str() {
            "--merge-cap" => match rest.next().and_then(|v| v.parse::<u64>().ok()) {
                Some(v) if v > 0 => cap = v,
                _ => {
                    eprintln!("fill_registry: --merge-cap needs a number of objects\n{USAGE}");
                    return ExitCode::from(2);
                }
            },
            "--plain" => deltas = false,
            other => {
                eprintln!("fill_registry: unknown argument {other:?}\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let started = Instant::now();
    let filled = BenchRegistry::fill_with(Path::new(dir), n, cap, deltas);
    println!(
        "filled {} identities in {:.1} s (merge cap {cap}, deltas {deltas}); head {}",
        filled.identities,
        started.elapsed().as_secs_f64(),
        filled.head
    );
    ExitCode::SUCCESS
}
