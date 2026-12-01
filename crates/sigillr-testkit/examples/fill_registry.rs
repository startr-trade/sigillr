//! Fills a bench registry for the packing benchmarks (FTR-025): `fill_registry <dir> <n>`.
//!
//! Registers `n` identities in `<dir>/registry.git`, packs it, and records the head in
//! `<dir>/bench-registry.json`; `SIGILLR_BENCH_REGISTRY=<dir>` then points a bench at it.

use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use sigillr_testkit::BenchRegistry;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, n] = args.as_slice() else {
        eprintln!("usage: fill_registry <dir> <n>");
        return ExitCode::from(2);
    };
    let Ok(n) = n.parse::<usize>() else {
        eprintln!("fill_registry: <n> must be a number of identities, not {n:?}");
        return ExitCode::from(2);
    };
    let started = Instant::now();
    let filled = BenchRegistry::fill(Path::new(dir), n);
    println!(
        "filled {} identities in {:.1} s; head {}",
        filled.identities,
        started.elapsed().as_secs_f64(),
        filled.head
    );
    ExitCode::SUCCESS
}
