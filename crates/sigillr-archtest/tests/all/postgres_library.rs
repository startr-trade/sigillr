//! MNT-004: PostgreSQL is reached through tokio-postgres (sigillr-pg), never sqlx; TLS to it is
//! verified or absent, never unverified; and each shipped deploy source sets its database TLS as
//! intended (off by default, verified TLS turned on by configuration or one module variable).

mod archtest {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use sigillr_archtest::{lock_file, read, read_path, repo_root, workspace_manifest};

    /// Every regular file under `rel` (relative to the repository), recursively, with `ext`.
    fn files(rel: &str, ext: Option<&str>) -> Vec<PathBuf> {
        fn walk(dir: &Path, ext: Option<&str>, out: &mut Vec<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                let name = e.file_name();
                let name = name.to_string_lossy();
                if p.is_dir() {
                    if name != "target" && !name.starts_with('.') {
                        walk(&p, ext, out);
                    }
                } else if ext.is_none_or(|x| p.extension().is_some_and(|e| e == x)) {
                    out.push(p);
                }
            }
        }
        let mut out = Vec::new();
        walk(&repo_root().join(rel), ext, &mut out);
        out.sort();
        out
    }

    fn rel(p: &Path) -> String {
        p.strip_prefix(repo_root())
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/")
    }

    /// `text` with every whitespace character removed, for layout-independent checks.
    fn squeezed(text: &str) -> String {
        text.chars().filter(|c| !c.is_whitespace()).collect()
    }

    /// The names of every `needs PostgreSQL` test in `crates/` (the fn within three lines of the
    /// attribute), as T1's fixture was made.
    fn pg_tests() -> BTreeSet<String> {
        let marker = ["#[ignore = \"needs PostgreSQL: ", "make test-pg\"]"].concat();
        let mut out = BTreeSet::new();
        for f in files("crates", Some("rs")) {
            let text = std::fs::read_to_string(&f).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            for (i, l) in lines.iter().enumerate() {
                if l.trim() != marker {
                    continue;
                }
                for next in lines.iter().skip(i + 1).take(3) {
                    if let Some(at) = next.find("fn ") {
                        let name: String = next[at + 3..]
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        out.insert(name);
                        break;
                    }
                }
            }
        }
        out
    }

    /// Every dependency name (and `package` rename) in every dependency table of `t`.
    fn dependency_names(t: &toml::Table, out: &mut Vec<String>) {
        for (key, value) in t {
            let Some(table) = value.as_table() else {
                continue;
            };
            if key.ends_with("dependencies") {
                for (name, spec) in table {
                    out.push(name.clone());
                    if let Some(pkg) = spec.get("package").and_then(|p| p.as_str()) {
                        out.push(pkg.to_owned());
                    }
                }
            } else {
                dependency_names(table, out);
            }
        }
    }

    /// R-3: every PostgreSQL test recorded when the move started still exists; the lock file
    /// holds no sqlx package; the index and the private store depend on sigillr-pg.
    #[test]
    fn index_and_private_store_tests_pass_on_tokio_postgres() {
        let now = pg_tests();
        let recorded = read("crates/sigillr-archtest/tests/all/fixtures/pg-tests.txt");
        let gone: Vec<&str> = recorded
            .lines()
            .filter(|n| !n.is_empty() && !now.contains(*n))
            .collect();
        assert!(
            gone.is_empty(),
            "PostgreSQL tests no longer present: {gone:?}"
        );

        let lock = read_path(&lock_file());
        for pkg in [
            "sqlx",
            "sqlx-core",
            "sqlx-postgres",
            "sqlx-macros",
            "sqlx-macros-core",
        ] {
            assert!(
                !lock.contains(&format!("name = \"{pkg}\"\n")),
                "Cargo.lock still holds {pkg}"
            );
        }

        for krate in ["sigillr-index", "sigillr-private"] {
            let manifest: toml::Table = read(&format!("crates/{krate}/Cargo.toml"))
                .parse()
                .expect("the manifest parses");
            let deps = manifest
                .get("dependencies")
                .and_then(|d| d.as_table())
                .expect("a [dependencies] table");
            assert!(
                deps.contains_key("sigillr-pg"),
                "{krate} depends on sigillr-pg"
            );
        }
    }

    /// R-3: no manifest of the workspace names sqlx, in any dependency table.
    #[test]
    fn no_crate_depends_on_sqlx() {
        let mut manifests = vec![workspace_manifest()];
        manifests.extend(
            files("crates", Some("toml"))
                .into_iter()
                .filter(|p| p.file_name().is_some_and(|n| n == "Cargo.toml")),
        );
        assert!(manifests.len() > 10, "the crates were found: {manifests:?}");
        for m in manifests {
            let t: toml::Table = std::fs::read_to_string(&m)
                .expect("read")
                .parse()
                .expect("the manifest parses");
            let mut names = Vec::new();
            dependency_names(&t, &mut names);
            assert!(
                !names.iter().any(|n| n == "sqlx" || n.starts_with("sqlx-")),
                "{} names sqlx: {names:?}",
                rel(&m)
            );
        }
    }

    /// R-2: nothing in `crates/` builds an unverified TLS path, except two files that verify
    /// otherwise and never reach PostgreSQL; and nothing in deploy/ or scripts/ asks a database
    /// for an unverified sslmode.
    #[test]
    fn no_unverified_postgres_tls() {
        let banned = [
            ["SslMode::", "Prefer"].concat(),
            ["dangerous", "()"].concat(),
            ["ServerCert", "Verifier"].concat(),
            ["NoServer", "Auth"].concat(),
        ];
        // Each allowed file with why it may build its own verifier.
        let allowed = [
            (
                "crates/sigillr/src/cmd/healthcheck.rs",
                "the container healthcheck reaches its own loopback listener",
            ),
            (
                "crates/sigillr-client/src/pin.rs",
                "FTR-004's certificate pinning verifies against pinned keys",
            ),
        ];
        for f in files("crates", Some("rs")) {
            let path = rel(&f);
            let text = std::fs::read_to_string(&f).unwrap_or_default();
            let found: Vec<&String> = banned
                .iter()
                .filter(|b| text.contains(b.as_str()))
                .collect();
            match allowed.iter().find(|(p, _)| *p == path) {
                Some((_, why)) => {
                    for pg in ["tokio_postgres", "sigillr_pg"] {
                        assert!(
                            !text.contains(pg),
                            "{path} may build its own verifier only because {why}; it must not reach PostgreSQL ({pg})"
                        );
                    }
                }
                None => assert!(found.is_empty(), "{path} names {found:?}"),
            }
        }
        for dir in ["deploy", "scripts"] {
            for f in files(dir, None) {
                let text = std::fs::read_to_string(&f).unwrap_or_default();
                for mode in ["sslmode=prefer", "sslmode=require"] {
                    assert!(!text.contains(mode), "{} asks for {mode}", rel(&f));
                }
            }
        }
    }

    /// Whether `text` sets `<db>`'s TLS row to verify-full, in any of the shipped syntaxes.
    fn sets_verify_full(squeezed_text: &str, db: &str) -> bool {
        let key = format!("SIGILLR_{db}_DATABASE_TLS");
        [
            format!("{key}=\"verify-full\""),
            format!("{key}:\"verify-full\""),
            format!("{key}=verify-full"),
            format!("{key}:verify-full"),
        ]
        .iter()
        .any(|form| squeezed_text.contains(form.as_str()))
    }

    /// R-1/R-2: the shipped in-cluster and local sources set both TLS rows off; ConfigMap sigillr
    /// sets neither TLS nor CA rows (the default, off, holds); and no shipped source sets a CA
    /// file row unless it also sets that database's TLS to verify-full.
    #[test]
    fn in_cluster_deploys_set_database_tls_off() {
        for (file, forms) in [
            (
                "deploy/quickstart/compose.yaml",
                [
                    "SIGILLR_INDEX_DATABASE_TLS:\"off\"",
                    "SIGILLR_PRIVATE_DATABASE_TLS:\"off\"",
                ],
            ),
            (
                "scripts/image-smoke.sh",
                [
                    "-eSIGILLR_INDEX_DATABASE_TLS=off",
                    "-eSIGILLR_PRIVATE_DATABASE_TLS=off",
                ],
            ),
            (
                "scripts/conformance/run.sh",
                [
                    "-eSIGILLR_INDEX_DATABASE_TLS=off",
                    "-eSIGILLR_PRIVATE_DATABASE_TLS=off",
                ],
            ),
            (
                "deploy/sigillr.env.example",
                [
                    "SIGILLR_INDEX_DATABASE_TLS=off",
                    "SIGILLR_PRIVATE_DATABASE_TLS=off",
                ],
            ),
            (
                "deploy/tofu/modules/sigillr/main.tf",
                [
                    "SIGILLR_INDEX_DATABASE_TLS=\"off\"",
                    "SIGILLR_PRIVATE_DATABASE_TLS=\"off\"",
                ],
            ),
        ] {
            let text = squeezed(&read(file));
            for form in forms {
                assert!(text.contains(form), "{file} sets {form}");
            }
        }

        let configmap = read("deploy/k8s/configmap.yaml");
        for line in configmap
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
        {
            assert!(
                !line.contains("_DATABASE_TLS") && !line.contains("_DATABASE_CA_FILE"),
                "ConfigMap sigillr sets a database TLS row: {line}"
            );
        }

        let mut sources = files("deploy", None);
        sources.extend(files("scripts", None));
        for f in sources {
            let text = std::fs::read_to_string(&f).unwrap_or_default();
            let flat = squeezed(&text);
            for db in ["INDEX", "PRIVATE"] {
                let key = format!("SIGILLR_{db}_DATABASE_CA_FILE");
                let sets_ca = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.starts_with('#'))
                    .any(|l| {
                        l.find(&key).is_some_and(|at| {
                            let rest = l[at + key.len()..].trim_start_matches(['"', ' ']);
                            rest.starts_with(':') || rest.starts_with('=')
                        })
                    });
                if sets_ca {
                    assert!(
                        sets_verify_full(&flat, db),
                        "{} sets {key} without SIGILLR_{db}_DATABASE_TLS = verify-full",
                        rel(&f)
                    );
                }
            }
        }
    }

    /// R-1: the OpenTofu module turns verified TLS on with one variable: `database_tls`
    /// ("off" by default, validated), the CA ConfigMap required with verify-full and verify-full
    /// refused with dev_postgres (preconditions, as OpenTofu 1.8 validations see one variable),
    /// the four rows it then sets, and the CA ConfigMap mounted by the Deployment and the Job.
    #[test]
    fn tofu_module_turns_database_tls_on_with_one_variable() {
        let vars = squeezed(&read("deploy/tofu/modules/sigillr/variables.tf"));
        for want in [
            "variable\"database_tls\"{",
            "default=\"off\"",
            "contains([\"off\",\"verify-full\"],var.database_tls)",
            "variable\"database_ca_configmap\"{",
        ] {
            assert!(vars.contains(want), "variables.tf has {want}");
        }

        let main = squeezed(&read("deploy/tofu/modules/sigillr/main.tf"));
        for want in [
            "database_tls_rows=var.database_tls==\"verify-full\"?{",
            "SIGILLR_INDEX_DATABASE_TLS=\"verify-full\"",
            "SIGILLR_INDEX_DATABASE_CA_FILE=\"/run/sigillr-db-ca/ca.crt\"",
            "SIGILLR_PRIVATE_DATABASE_TLS=\"verify-full\"",
            "SIGILLR_PRIVATE_DATABASE_CA_FILE=\"/run/sigillr-db-ca/ca.crt\"",
            "local.database_tls_rows)",
            "condition=var.database_tls!=\"verify-full\"||length(trimspace(var.database_ca_configmap))>0",
            "condition=!(var.database_tls==\"verify-full\"&&var.dev_postgres)",
            "name:${local.database_ca_configmap}",
        ] {
            assert!(main.contains(want), "the module's main.tf has {want}");
        }
        assert_eq!(
            main.matches("precondition{").count(),
            3,
            "the two cross-variable rules and DEF-062's extra_settings rule are preconditions"
        );

        for manifest in ["deploy/k8s/deployment.yaml", "deploy/k8s/migrate-job.yaml"] {
            let text = read(manifest);
            assert!(
                text.contains("name: sigillr-db-ca"),
                "{manifest} mounts the CA ConfigMap"
            );
            assert!(
                text.contains("mountPath: /run/sigillr-db-ca"),
                "{manifest} mounts it at /run/sigillr-db-ca"
            );
        }

        let example = squeezed(&read("deploy/tofu/envs/example/main.tf"));
        assert!(
            example.contains("database_tls=var.database_tls"),
            "envs/example passes it"
        );
        let example_vars = squeezed(&read("deploy/tofu/envs/example/variables.tf"));
        assert!(
            example_vars.contains("variable\"database_tls\"{")
                && example_vars.contains("default=\"verify-full\""),
            "envs/example turns verified TLS on"
        );
        let kind = squeezed(&read("deploy/tofu/envs/kind/main.tf"));
        assert!(
            kind.contains("dev_postgres=true") && !kind.contains("database_tls"),
            "envs/kind keeps dev_postgres and the default"
        );
    }
}
