//! Embeds `migrations/*.sql` as `MIGRATIONS` (MNT-004): the same files, named and checksummed by
//! sqlx 0.9's rules, so the in-house runner continues sqlx's `_sqlx_migrations` table.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=migrations");
    let dir = Path::new(&std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
        .join("migrations");
    let mut found: Vec<(i64, String, String, bool)> = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("read migrations/") {
        let path = entry.expect("a migrations/ entry").path();
        let Some(file) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = file.strip_suffix(".sql") else {
            continue;
        };
        if stem.ends_with(".up") || stem.ends_with(".down") {
            panic!("migration {file}: reversible migrations are not supported");
        }
        let Some((version, rest)) = stem.split_once('_') else {
            panic!("migration {file}: no `_` after the version");
        };
        let version: i64 = version
            .parse()
            .unwrap_or_else(|_| panic!("migration {file}: the version is not an integer"));
        if found.iter().any(|(v, ..)| *v == version) {
            panic!("migration {file}: version {version} appears twice");
        }
        let sql = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("migration {file}: cannot read it: {e}"));
        let no_tx = sql.starts_with("-- no-transaction");
        let abs = path
            .canonicalize()
            .unwrap_or_else(|e| panic!("migration {file}: {e}"));
        found.push((
            version,
            rest.replace('_', " "),
            abs.to_str().expect("a UTF-8 path").to_owned(),
            no_tx,
        ));
    }
    found.sort_by_key(|(v, ..)| *v);
    let mut out = String::from("&[\n");
    for (version, description, path, no_tx) in &found {
        out.push_str(&format!(
            "    Migration {{ version: {version}, description: {description:?}, sql: include_str!({path:?}), no_tx: {no_tx} }},\n"
        ));
    }
    out.push(']');
    let dest = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("private_migrations.rs");
    std::fs::write(dest, out).expect("write private_migrations.rs");
}
