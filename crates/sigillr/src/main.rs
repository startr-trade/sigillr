//! The `sigillr` binary: everything is in the library, see [`sigillr::cli`].

fn main() -> std::process::ExitCode {
    // before the heap grows: huge pages would make a sparse heap resident in 2 MiB blocks
    // (DEF-044 T9)
    sigillr_store::memory::no_transparent_huge_pages();
    sigillr::cli::run()
}
