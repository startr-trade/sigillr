//! The private store never depends on the registry store (FEAT-014, crate rule): no private-store
//! code can reach the registry writer, so grants and tokens cannot be written to git.

mod archtest {
    use sigillr_archtest::read;

    /// The dependency tables of a manifest that ship in the crate: normal and build, including
    /// target-specific ones. Dev-dependencies are test-only and allowed.
    fn shipped_deps(manifest: &toml::Table) -> Vec<String> {
        let mut out = Vec::new();
        let mut collect = |t: &toml::Table| {
            for section in ["dependencies", "build-dependencies", "build_dependencies"] {
                if let Some(deps) = t.get(section).and_then(|d| d.as_table()) {
                    for (name, spec) in deps {
                        out.push(name.clone());
                        if let Some(pkg) = spec.get("package").and_then(|p| p.as_str()) {
                            out.push(pkg.to_owned());
                        }
                    }
                }
            }
        };
        collect(manifest);
        if let Some(targets) = manifest.get("target").and_then(|t| t.as_table()) {
            for cfg in targets.values().filter_map(|c| c.as_table()) {
                collect(cfg);
            }
        }
        out
    }

    #[test]
    fn private_store_never_depends_on_store() {
        let manifest: toml::Table = read("crates/sigillr-private/Cargo.toml")
            .parse()
            .expect("sigillr-private's Cargo.toml parses");
        let deps = shipped_deps(&manifest);
        assert!(
            deps.iter().any(|d| d == "sigillr-model"),
            "sigillr-private depends on sigillr-model (sanity check of the parse): {deps:?}"
        );
        assert!(
            !deps.iter().any(|d| d == "sigillr-store"),
            "sigillr-private must never have a normal or build dependency on sigillr-store: {deps:?}"
        );
    }

    #[test]
    fn private_store_never_depends_on_store_catches_a_store_dependency() {
        let bad: toml::Table = "[dependencies]\nsigillr-store = { workspace = true }\n\
             [target.'cfg(unix)'.build-dependencies]\nx = { package = \"sigillr-store\" }\n"
            .parse()
            .expect("parses");
        let deps = shipped_deps(&bad);
        assert_eq!(deps.iter().filter(|d| *d == "sigillr-store").count(), 2);
        let ok: toml::Table = "[dev-dependencies]\nsigillr-store = { workspace = true }\n"
            .parse()
            .expect("parses");
        assert!(shipped_deps(&ok).is_empty());
    }
}
