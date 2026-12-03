//! FEAT-037: what keeps the permanence notice in front of every publication as screens are
//! added. Every form marked `data-publishes` carries the one-line reminder (R-3), and no code in
//! the account or web crates writes the registry except through the publishing gate
//! (`sigillr-account/src/publish.rs`) or a service-initiated commit (R-1).

mod archtest {
    use std::path::{Path, PathBuf};

    use sigillr_archtest::repo_root;

    const LINE_INCLUDE: &str = "{% include \"partials/permanence_line.html\" %}";
    /// The full notice with its checkbox; a form that always shows it needs no line (FTR-020).
    const NOTICE_INCLUDE: &str = "{% include \"partials/permanence_notice.html\" %}";

    /// Whether a form body shows the reminder: the line, or the full notice on a line of its
    /// own (so not inside an `{% if %}`).
    fn carries_reminder(body: &str) -> bool {
        body.contains(LINE_INCLUDE) || body.lines().any(|l| l.trim() == NOTICE_INCLUDE)
    }

    /// The files under `dir` (repository-relative) with extension `ext`, recursively, as
    /// `/`-separated repository-relative paths, sorted.
    fn files(dir: &str, ext: &str) -> Vec<(String, String)> {
        fn walk(root: &Path, at: &Path, ext: &str, out: &mut Vec<(String, String)>) {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(at)
                .unwrap_or_else(|e| panic!("cannot list {}: {e}", at.display()))
                .map(|e| e.expect("dir entry").path())
                .collect();
            entries.sort();
            for p in entries {
                if p.is_dir() {
                    walk(root, &p, ext, out);
                } else if p.extension().and_then(|x| x.to_str()) == Some(ext) {
                    let rel = p
                        .strip_prefix(root)
                        .expect("under root")
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    let text = std::fs::read_to_string(&p)
                        .unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()));
                    out.push((rel, text));
                }
            }
        }
        let root = repo_root();
        let mut out = Vec::new();
        let start = dir
            .split('/')
            .fold(root.clone(), |acc, part| acc.join(part));
        walk(&root, &start, ext, &mut out);
        out
    }

    /// Every `<form …>` opening tag in `html` with the text up to its `</form>`.
    fn forms(html: &str) -> Vec<(&str, &str)> {
        let mut out = Vec::new();
        let mut rest = html;
        while let Some(at) = rest.find("<form") {
            let from = &rest[at..];
            let tag_end = from.find('>').map_or(from.len(), |i| i + 1);
            let body_end = from.find("</form>").unwrap_or(from.len());
            out.push((&from[..tag_end], &from[..body_end]));
            rest = &from[tag_end.min(from.len())..];
        }
        out
    }

    #[test]
    fn publishing_templates_carry_permanence_line() {
        let mut marked = Vec::new();
        let mut missing = Vec::new();
        for (path, html) in files("crates/sigillr-web/templates", "html") {
            for (tag, body) in forms(&html) {
                if tag.contains("data-publishes") {
                    marked.push(path.clone());
                    if !carries_reminder(body) {
                        missing.push(format!("{path}: {tag}"));
                    }
                }
            }
        }
        assert!(
            missing.is_empty(),
            "forms marked data-publishes without {LINE_INCLUDE}:\n{}",
            missing.join("\n")
        );
        // the reminder check itself
        assert!(carries_reminder(&format!(
            "<form>\n{NOTICE_INCLUDE}\n<button>"
        )));
        assert!(!carries_reminder(&format!(
            "<form>\n{{% if let Some(notice) = notice %}}{NOTICE_INCLUDE}{{% endif %}}\n"
        )));
        // The publishing screens of today are marked (a sanity check of the scan).
        for t in ["signup.html", "me.html", "recover.html"] {
            assert!(
                marked
                    .iter()
                    .any(|p| p.ends_with(&format!("templates/{t}"))),
                "{t} has no form marked data-publishes: {marked:?}"
            );
        }
    }

    /// Calls that write the registry.
    const WRITES: &[&str] = &[
        "commit_and_index(",
        "registry.commit(",
        "registry.register(",
        "Registry::commit(",
        "Registry::register(",
        ".revoke_key(",
    ];

    /// `(file, function)` pairs allowed to write: the gate, the writer's own wrapper, and the
    /// service-initiated commits that carry nothing the person entered (CA revocation, recovery
    /// finalise and lapse, and a recovery cancel by a current key), plus the lifecycle writes listed
    /// below with their reasons. `None`: the whole file.
    const ALLOWED: &[(&str, Option<&str>)] = &[
        ("crates/sigillr-account/src/publish.rs", None),
        (
            "crates/sigillr-account/src/lib.rs",
            Some("commit_and_index"),
        ),
        (
            "crates/sigillr-account/src/ca_revocation.rs",
            Some("revoke_locked"),
        ),
        (
            "crates/sigillr-account/src/recovery.rs",
            Some("finalise_locked"),
        ),
        ("crates/sigillr-account/src/recovery.rs", Some("cancel")),
        // confirm: renews the binding end of keys already published, adding no entered value
        ("crates/sigillr-account/src/binding.rs", Some("confirm")),
        // cancel and complete of a disable: the person's own acknowledged request, adding no value
        (
            "crates/sigillr-account/src/disable.rs",
            Some("cancel_committed"),
        ),
        (
            "crates/sigillr-account/src/disable.rs",
            Some("complete_public"),
        ),
        // test-only: revokes keys through the store directly to check the plan
        (
            "crates/sigillr-account/src/disable.rs",
            Some("plan_complete_revokes_every_key_in_one_change"),
        ),
        // a domain proof's renewal or lapse by the service (FTR-030): re-publishes the domain the
        // organisation already published through the gate, or removes it; adds no entered value
        (
            "crates/sigillr-account/src/domain_proof.rs",
            Some("service_commit"),
        ),
        // park and unpark: move an identity's published directory; unpark checks the notice itself
        ("crates/sigillr-account/src/park.rs", Some("park_one")),
        ("crates/sigillr-account/src/park.rs", Some("unpark")),
        // a recovery of a parked identity: checks the acknowledged notice (`notice::require`) first
        (
            "crates/sigillr-account/src/recovery.rs",
            Some("commit_pending_parked"),
        ),
    ];

    /// The name of the last function declared at or before line `upto` of `lines`.
    fn enclosing_fn(lines: &[&str], upto: usize) -> Option<String> {
        lines[..=upto].iter().rev().find_map(|l| {
            let t = l.trim_start();
            let t = t.strip_prefix("pub(crate) ").unwrap_or(t);
            let t = t.strip_prefix("pub ").unwrap_or(t);
            let t = t.strip_prefix("async ").unwrap_or(t);
            let name = t.strip_prefix("fn ")?;
            Some(
                name.chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect(),
            )
        })
    }

    #[test]
    fn publishing_goes_through_notice_gate() {
        let mut found = Vec::new();
        let mut refused = Vec::new();
        for dir in ["crates/sigillr-account/src", "crates/sigillr-web/src"] {
            for (path, src) in files(dir, "rs") {
                let lines: Vec<&str> = src.lines().collect();
                for (i, line) in lines.iter().enumerate() {
                    let t = line.trim_start();
                    if t.starts_with("//") || !WRITES.iter().any(|w| line.contains(w)) {
                        continue;
                    }
                    let f = enclosing_fn(&lines, i);
                    found.push(format!("{path}:{}", i + 1));
                    let ok = ALLOWED.iter().any(|(file, func)| {
                        *file == path && func.is_none_or(|n| f.as_deref() == Some(n))
                    });
                    if !ok {
                        refused.push(format!(
                            "{path}:{} in fn {}: {}",
                            i + 1,
                            f.as_deref().unwrap_or("?"),
                            t
                        ));
                    }
                }
            }
        }
        assert!(
            refused.is_empty(),
            "registry writes outside the publishing gate (sigillr_account::publish):\n{}",
            refused.join("\n")
        );
        // The scan sees the gate's own writes (a sanity check of the patterns).
        assert!(
            found
                .iter()
                .any(|f| f.starts_with("crates/sigillr-account/src/publish.rs:")),
            "no registry write found in publish.rs: {found:?}"
        );
    }
}
