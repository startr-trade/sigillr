//! Embeds `migrations/*.sql` (in file-name order) and their schema hash: the hex SHA-256 of
//! the files' bytes concatenated in that order.

use std::fmt::Write as _;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

fn main() {
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"))
        .join("migrations");
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("read migrations/")
        .map(|e| e.expect("migrations entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "sql"))
        .collect();
    files.sort();
    let mut hash = Sha256::new();
    let mut list = String::from("&[\n");
    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
        hash.update(std::fs::read(f).expect("read a migration"));
        let name = f.file_name().expect("file name").to_string_lossy();
        writeln!(
            list,
            "    ({name:?}, include_str!({:?})),",
            f.display().to_string()
        )
        .expect("write");
    }
    list.push(']');
    let hex: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("out dir"));
    std::fs::write(out.join("migrations.rs"), list).expect("write migrations.rs");
    println!("cargo:rustc-env=SIGILLR_INDEX_SCHEMA_HASH={hex}");
}
