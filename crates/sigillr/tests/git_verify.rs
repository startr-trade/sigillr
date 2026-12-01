//! FTR-005: plain git checks signed commits against the registry, through `sigillr allowed-signers`
//! and `sigillr verify-commit`. Needs `git` and `ssh-keygen` and no database: the registry is served
//! as a mirror (FTR-002's `SnapshotSource`); see `support/git_fixture.rs`.

mod support;

use std::path::Path;

use sigillr_model::By;
use support::git_fixture::{GitFixture, INSTANCE, entry_lines, now, tools};
use time::Duration;

const ED: &[&str] = &["-t", "ed25519"];

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn stderr(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// R-1: alice has two SSH signing keys, bob one, and each an X.509 login key. The export of both has
/// exactly the three SSH entries in the documented form and an empty revocation file, and git verifies
/// alice's commit as signed by `alice@sigillr.test`.
#[test]
fn git_verifies_commit_with_exported_signers() {
    if !tools() {
        return;
    }
    let mut f = GitFixture::new(now() - Duration::hours(3));
    f.register("alice");
    f.register("bob");
    let a1 = f.keygen("a1", ED);
    let a2 = f.keygen("a2", &["-t", "ecdsa", "-b", "256"]);
    let b1 = f.keygen("b1", ED);
    f.bind("alice", &a1);
    f.bind("alice", &a2);
    f.bind("bob", &b1);
    let server = f.serve();

    let out = f.home().join("allowed");
    let o = f.export(&server.url, &["alice", "BOB"], &out);
    assert!(o.status.success(), "{}", stderr(&o));
    let text = read(&out);
    let entries = entry_lines(&text);
    assert_eq!(entries.len(), 3, "{text}");
    for (who, k) in [("alice", &a1), ("alice", &a2), ("bob", &b1)] {
        let line = format!("{who}@sigillr.test namespaces=\"git\" {}", k.public);
        assert!(entries.contains(&line.as_str()), "{line} in {text}");
    }
    assert!(text.starts_with(&format!("# sigillr allowed-signers for {INSTANCE}\n")));
    assert!(
        text.contains("\n# alice (active, self-asserted)\n"),
        "{text}"
    );
    let revoked = f.home().join("allowed.revoked");
    assert_eq!(read(&revoked), "");
    assert!(
        stderr(&o).contains("wrote 3 entries for 2 identities (0 listed revoked, 2 skipped)"),
        "{}",
        stderr(&o)
    );

    let repo = f.repo("r", "sha1");
    let c = f.commit(&repo, Some(&a2), now() - Duration::hours(1), "by alice");
    let (code, err) = f.verify(&repo, &c, &out, Some(&revoked));
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("Good \"git\" signature for alice@sigillr.test"),
        "{err}"
    );
}

/// R-2: keys revoked at T as `user` and as `identity_disabled` end at T (git passes a commit dated
/// T-1h and fails one dated T+1h); a key revoked at T as `key_compromise` ends at T and is listed in
/// the revocation file, so git fails both its commits.
#[test]
fn signature_after_revocation_fails() {
    if !tools() {
        return;
    }
    let t = now() - Duration::minutes(10);
    let mut f = GitFixture::new(t - Duration::hours(3));
    for u in ["alice", "carol", "dave"] {
        f.register(u);
    }
    let ka = f.keygen("ka", ED);
    let kc = f.keygen("kc", ED);
    let kd = f.keygen("kd", ED);
    f.bind("alice", &ka);
    f.bind("carol", &kc);
    f.bind("dave", &kd);
    f.revoke("alice", &ka, By::User, "user", t);
    f.revoke("carol", &kc, By::Service, "identity_disabled", t);
    f.revoke("dave", &kd, By::User, "key_compromise", t);
    let server = f.serve();

    let out = f.home().join("allowed");
    let o = f.export(&server.url, &["alice", "carol", "dave"], &out);
    assert!(o.status.success(), "{}", stderr(&o));
    let revoked = f.home().join("allowed.revoked");
    assert_eq!(read(&revoked), format!("{}\n", kd.public));
    let text = read(&out);
    let stamp = {
        let t = t.to_offset(time::UtcOffset::UTC);
        format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        )
    };
    for k in [&ka, &kc, &kd] {
        assert!(
            text.contains(&format!("valid-before=\"{stamp}\" {}", k.public)),
            "{text}"
        );
    }

    let repo = f.repo("r", "sha1");
    for (k, ok_before) in [(&ka, true), (&kc, true), (&kd, false)] {
        let before = f.commit(&repo, Some(k), t - Duration::hours(1), "before");
        let after = f.commit(&repo, Some(k), t + Duration::hours(1), "after");
        let (code, err) = f.verify(&repo, &before, &out, Some(&revoked));
        assert_eq!(code == 0, ok_before, "before T: {err}");
        let (code, err) = f.verify(&repo, &after, &out, Some(&revoked));
        assert_ne!(code, 0, "after T: {err}");
    }
}

/// FTR-022 T17 with T13: a parked identity's SSH key is exported from its tombstone, public key
/// included, ending at its binding end T and not listed revoked; git passes alice's commit dated
/// T-1h and fails one dated T+1h.
#[test]
fn export_lists_parked_identity_key_with_its_end() {
    if !tools() {
        return;
    }
    let t = now() - Duration::minutes(10);
    let mut f = GitFixture::new(t - Duration::hours(3));
    f.register("alice");
    let ka = f.keygen("ka", ED);
    f.bind("alice", &ka);
    f.park("alice", t, t + Duration::minutes(1));
    let server = f.serve();

    let out = f.home().join("allowed");
    let o = f.export(&server.url, &["alice"], &out);
    assert!(o.status.success(), "{}", stderr(&o));
    let revoked = f.home().join("allowed.revoked");
    assert_eq!(read(&revoked), "");
    let text = read(&out);
    assert!(
        text.contains("\n# alice (parked, self-asserted)\n"),
        "{text}"
    );
    let t = t.to_offset(time::UtcOffset::UTC);
    let stamp = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    assert!(
        text.contains(&format!("valid-before=\"{stamp}\" {}", ka.public)),
        "{text}"
    );

    let repo = f.repo("r", "sha1");
    let before = f.commit(&repo, Some(&ka), t - Duration::hours(1), "before");
    let after = f.commit(&repo, Some(&ka), t + Duration::hours(1), "after");
    let (code, err) = f.verify(&repo, &before, &out, Some(&revoked));
    assert_eq!(code, 0, "before T: {err}");
    let (code, err) = f.verify(&repo, &after, &out, Some(&revoked));
    assert_ne!(code, 0, "after T: {err}");
}

/// A key revoked as `key_compromise` at T: with both settings git fails commits dated T-1h and T+1h;
/// with only the allowed-signers file T-1h passes (so the revocation file refuses it); git's message
/// for the listed key is `Could not verify signature.`; a configured but missing revocation file only
/// makes git warn, and T-1h passes.
#[test]
fn git_refuses_every_commit_of_compromised_key() {
    if !tools() {
        return;
    }
    let t = now() - Duration::minutes(10);
    let mut f = GitFixture::new(t - Duration::hours(3));
    f.register("alice");
    let k = f.keygen("k", ED);
    f.bind("alice", &k);
    f.revoke("alice", &k, By::User, "key_compromise", t);
    let server = f.serve();
    let out = f.home().join("allowed");
    let o = f.export(&server.url, &["alice"], &out);
    assert!(o.status.success(), "{}", stderr(&o));
    let text = read(&out);
    assert!(
        text.contains(&format!(
            "# revoked {}: key_compromise; listed in the revocation file\n",
            k.fingerprint
        )),
        "{text}"
    );
    let revoked = f.home().join("allowed.revoked");

    let repo = f.repo("r", "sha1");
    let before = f.commit(&repo, Some(&k), t - Duration::hours(1), "before");
    let after = f.commit(&repo, Some(&k), t + Duration::hours(1), "after");
    let (code, err) = f.verify(&repo, &before, &out, Some(&revoked));
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("Could not verify signature."), "{err}");
    assert!(!err.contains("Good \"git\" signature for alice"), "{err}");
    let (code, err) = f.verify(&repo, &after, &out, Some(&revoked));
    assert_ne!(code, 0, "{err}");

    let (code, err) = f.verify(&repo, &before, &out, None);
    assert_eq!(code, 0, "without the revocation file: {err}");

    let missing = f.home().join("missing.revoked");
    let (code, err) = f.verify(&repo, &before, &out, Some(&missing));
    assert_eq!(code, 0, "a missing revocation file only warns: {err}");
    assert!(err.contains("not found"), "{err}");
}

/// The documented limit: git checks `valid-before` against the committer date, which the signer
/// chooses. A key revoked as `user` at T signs, after T, a commit dated T-1h: git passes it.
#[test]
fn backdated_commit_after_user_revocation_passes_git() {
    if !tools() {
        return;
    }
    let t = now() - Duration::minutes(10);
    let mut f = GitFixture::new(t - Duration::hours(3));
    f.register("alice");
    let k = f.keygen("k", ED);
    f.bind("alice", &k);
    f.revoke("alice", &k, By::User, "user", t);
    let server = f.serve();
    let out = f.home().join("allowed");
    let o = f.export(&server.url, &["alice"], &out);
    assert!(o.status.success(), "{}", stderr(&o));
    let revoked = f.home().join("allowed.revoked");

    // Signed now, after the revocation, but dated before it.
    let repo = f.repo("r", "sha1");
    let c = f.commit(&repo, Some(&k), t - Duration::hours(1), "backdated");
    let (code, err) = f.verify(&repo, &c, &out, Some(&revoked));
    assert_eq!(code, 0, "git judges by the committer date: {err}");

    // verify-commit judges now by default, which cannot be backdated.
    let o = f
        .sigillr(&repo)
        .args([
            "verify-commit",
            "--instance",
            INSTANCE,
            "--mirror",
            &server.url,
            &c,
        ])
        .output()
        .expect("sigillr");
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
}

/// An unknown user_id is exit 1 naming it, and the existing files stay byte for byte.
#[test]
fn export_refuses_unknown_user_id_and_writes_nothing() {
    if !tools() {
        return;
    }
    let mut f = GitFixture::new(now() - Duration::hours(3));
    f.register("alice");
    let server = f.serve();
    let out = f.home().join("allowed");
    let revoked = f.home().join("allowed.revoked");
    std::fs::write(&out, "old signers\n").unwrap();
    std::fs::write(&revoked, "old revoked\n").unwrap();
    let o = f.export(&server.url, &["alice", "nobody", "zed-typo"], &out);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.contains("nobody") && err.contains("zed-typo"), "{err}");
    assert_eq!(read(&out), "old signers\n");
    assert_eq!(read(&revoked), "old revoked\n");
}

/// A mirror that does not answer is exit 3, and the existing files stay byte for byte.
#[test]
fn registry_unreachable_leaves_files_unchanged() {
    if !tools() {
        return;
    }
    let f = GitFixture::new(now());
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let out = f.home().join("allowed");
    let revoked = f.home().join("allowed.revoked");
    std::fs::write(&out, "old signers\n").unwrap();
    std::fs::write(&revoked, "old revoked\n").unwrap();
    let o = f.export(&closed, &["alice"], &out);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).starts_with("error: "), "{}", stderr(&o));
    assert_eq!(read(&out), "old signers\n");
    assert_eq!(read(&revoked), "old revoked\n");
}

/// Configuration and usage errors: no instance anywhere is exit 78 naming the three ways to set it;
/// an insecure mirror URL is 78; `-o -` without `--revocations` is 2; a users file of comments only is
/// 2; a missing users file is 4.
#[test]
fn no_instance_configured_exits_78() {
    if !tools() {
        return;
    }
    let f = GitFixture::new(now());
    let o = f
        .sigillr(f.home())
        .args(["allowed-signers", "--user", "alice", "-o", "x"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(78), "{}", stderr(&o));
    let err = stderr(&o);
    for way in ["--instance", "SIGILLR_CLIENT_INSTANCE", "sigillr.instance"] {
        assert!(err.contains(way), "{way} in {err}");
    }

    let o = f
        .sigillr(f.home())
        .args([
            "allowed-signers",
            "--instance",
            INSTANCE,
            "--mirror",
            "http://example.test",
        ])
        .args(["--user", "alice", "-o", "x"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(78), "{}", stderr(&o));

    let o = f
        .sigillr(f.home())
        .args([
            "allowed-signers",
            "--instance",
            INSTANCE,
            "--user",
            "alice",
            "-o",
            "-",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));

    let users = f.home().join("users");
    std::fs::write(&users, "# maintainers\n\n   \n# none yet\n").unwrap();
    let o = f
        .sigillr(f.home())
        .args(["allowed-signers", "--instance", INSTANCE, "--users-file"])
        .arg(&users)
        .args(["-o", "x"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));

    let o = f
        .sigillr(f.home())
        .args(["allowed-signers", "--instance", INSTANCE, "--users-file"])
        .arg(f.home().join("no-such-file"))
        .args(["-o", "x"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(4), "{}", stderr(&o));
    assert!(!f.home().join("x").exists());
}

/// `sigillr verify-commit <rev> --instance … --mirror <url> [extra]`, run in `repo`.
fn verify_commit(
    f: &GitFixture,
    repo: &Path,
    url: &str,
    rev: &str,
    extra: &[&str],
) -> std::process::Output {
    f.sigillr(repo)
        .args([
            "verify-commit",
            rev,
            "--instance",
            INSTANCE,
            "--mirror",
            url,
        ])
        .args(extra)
        .output()
        .expect("sigillr")
}

fn stdout(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// A listener that counts connections and closes each at once.
struct Counter {
    url: String,
    count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

fn counter() -> Counter {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = count.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(s);
        }
    });
    Counter { url, count }
}

/// Writes `raw` as a commit object with `git hash-object` and returns its id.
fn write_commit(f: &GitFixture, repo: &Path, raw: &[u8]) -> String {
    use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool_input};
    let mut c = std::process::Command::new("git");
    support::git_fixture::isolate(&mut c, f.home())
        .current_dir(repo)
        .args(["hash-object", "-t", "commit", "-w", "--stdin"]);
    let out = support::git_fixture::succeeded(
        run_tool_input(&mut c, raw, TOOL_TIMEOUT),
        "git hash-object",
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// `id`'s object with its message changed and its signature kept.
fn tampered(f: &GitFixture, repo: &Path, id: &str) -> String {
    let raw = f.git(repo, &["cat-file", "commit", id]).stdout;
    let text = String::from_utf8(raw).unwrap();
    let (head, msg) = text.split_once("\n\n").unwrap();
    write_commit(f, repo, format!("{head}\n\n{msg}amended\n").as_bytes())
}

/// R-3: on alice's commit, verify-commit exits 0 and prints her user_id, the key's status, how it was
/// judged, the registry commit the answer was read at and `verified`; `--json` gives the same values.
#[test]
fn verify_commit_reports_identity_and_status() {
    if !tools() {
        return;
    }
    let mut f = GitFixture::new(now() - Duration::hours(3));
    f.register("alice");
    let k = f.keygen("k", ED);
    f.bind("alice", &k);
    let head = f.tr.registry().head().to_string();
    let server = f.serve();
    let repo = f.repo("r", "sha1");
    let c = f.commit(&repo, Some(&k), now() - Duration::hours(1), "by alice");

    let started = std::time::Instant::now();
    let o = verify_commit(&f, &repo, &server.url, "HEAD", &[]);
    eprintln!("verify-commit took {:?}", started.elapsed());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let text = stdout(&o);
    for want in [
        format!("commit     {c}\n"),
        "signature  ssh, valid\n".to_owned(),
        format!("key        {} (ssh-ed25519)\n", k.fingerprint),
        "user_id    alice\n".to_owned(),
        format!("instance   {INSTANCE}\n"),
        "status     active (at the commit date ".to_owned(),
        "judged     now\n".to_owned(),
        "proofing   self-asserted\n".to_owned(),
        format!("registry   {head} read "),
        format!("source     mirror {} synced ", server.url),
        "result     verified\n".to_owned(),
    ] {
        assert!(text.contains(&want), "{want:?} in\n{text}");
    }

    let o = verify_commit(&f, &repo, &server.url, &c, &["--json"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).expect("one JSON object");
    assert_eq!(v["commit"], c.as_str());
    assert_eq!(v["user_id"], "alice");
    assert_eq!(v["status"], "active");
    assert_eq!(v["status_at_commit"], "active");
    assert_eq!(v["judged"], "now");
    assert_eq!(v["registry_commit"], head.as_str());
    assert_eq!(v["key"], k.fingerprint.to_string());
    assert_eq!(v["algorithm"], "ssh-ed25519");
    assert_eq!(v["signature"]["kind"], "ssh");
    assert_eq!(v["signature"]["valid"], true);
    assert_eq!(v["source"], "mirror");
    assert_eq!(v["mirror"]["stale"], false);
    assert_eq!(v["listed_revoked"], false);
    assert_eq!(v["result"], "verified");
    assert_eq!(v["reason"], serde_json::Value::Null);
}

/// R-4: unsigned, unbound, revoked as `user` (by default; valid at the commit date before the
/// revocation), revoked as `key_compromise` (in both modes, with the record and the warning) and a
/// tampered payload each exit non-zero.
#[test]
fn verify_commit_unbound_key_exits_nonzero() {
    if !tools() {
        return;
    }
    let t = now() - Duration::minutes(10);
    let mut f = GitFixture::new(t - Duration::hours(3));
    f.register("alice");
    f.register("dave");
    let user = f.keygen("user", ED);
    let comp = f.keygen("comp", ED);
    let stranger = f.keygen("stranger", ED);
    f.bind("alice", &user);
    f.bind("dave", &comp);
    f.revoke("alice", &user, By::User, "user", t);
    f.revoke("dave", &comp, By::User, "key_compromise", t);
    let server = f.serve();
    let repo = f.repo("r", "sha1");
    let before = t - Duration::hours(1);

    let unsigned = f.commit(&repo, None, before, "unsigned");
    let o = verify_commit(&f, &repo, &server.url, &unsigned, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(stdout(&o).contains("result     unsigned"), "{}", stdout(&o));
    assert!(
        stderr(&o).starts_with("error: unsigned: "),
        "{}",
        stderr(&o)
    );

    let c = f.commit(&repo, Some(&stranger), before, "stranger");
    let o = verify_commit(&f, &repo, &server.url, &c, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(
        stdout(&o).contains("not bound to any identity"),
        "{}",
        stdout(&o)
    );

    let c = f.commit(&repo, Some(&user), before, "user");
    let o = verify_commit(&f, &repo, &server.url, &c, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(
        stdout(&o).contains("result     not_valid: revoked at "),
        "{}",
        stdout(&o)
    );
    let o = verify_commit(&f, &repo, &server.url, &c, &["--at-commit-date"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(
        stdout(&o).contains("judged     at the commit date\n"),
        "{}",
        stdout(&o)
    );

    let c = f.commit(&repo, Some(&comp), before, "compromised");
    for extra in [&[][..], &["--at-commit-date"][..]] {
        let o = verify_commit(&f, &repo, &server.url, &c, extra);
        assert_eq!(o.status.code(), Some(1), "{extra:?}: {}", stderr(&o));
        let text = stdout(&o);
        assert!(
            text.contains("revoked    dave's key, at ") && text.contains("reason key_compromise\n"),
            "{text}"
        );
        assert!(
            text.contains("warning    the key's revocation (key_compromise) means no signature made with it can be trusted, whatever its date\n"),
            "{text}"
        );
    }

    let good = f.commit(&repo, Some(&comp), before, "to tamper");
    let bad = tampered(&f, &repo, &good);
    let o = verify_commit(&f, &repo, &server.url, &bad, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(
        stdout(&o).contains("result     bad_signature"),
        "{}",
        stdout(&o)
    );
}

/// A bad signature and a GPG signature are refused without any lookup: the mirror URL is a listener
/// that counts connections, and it sees none.
#[test]
fn verify_commit_makes_no_lookup_for_bad_or_unsupported_signature() {
    if !tools() {
        return;
    }
    let mut f = GitFixture::new(now() - Duration::hours(3));
    f.register("alice");
    let k = f.keygen("k", ED);
    f.bind("alice", &k);
    let repo = f.repo("r", "sha1");
    let good = f.commit(&repo, Some(&k), now() - Duration::hours(1), "signed");
    let bad = tampered(&f, &repo, &good);

    let unsigned = f.commit(&repo, None, now() - Duration::hours(1), "plain");
    let raw = String::from_utf8(f.git(&repo, &["cat-file", "commit", &unsigned]).stdout).unwrap();
    let (head, msg) = raw.split_once("\n\n").unwrap();
    let pgp = write_commit(
        &f,
        &repo,
        format!(
            "{head}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEE\n -----END PGP SIGNATURE-----\n\n{msg}"
        )
        .as_bytes(),
    );

    let c = counter();
    let o = verify_commit(&f, &repo, &c.url, &bad, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(
        stdout(&o).contains("result     bad_signature"),
        "{}",
        stdout(&o)
    );
    let o = verify_commit(&f, &repo, &c.url, &pgp, &[]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let text = stdout(&o);
    assert!(
        text.contains("result     unsupported_signature: only SSH signatures are checked"),
        "{text}"
    );
    assert!(text.contains("signature  pgp, not checked\n"), "{text}");
    assert_eq!(c.count.load(std::sync::atomic::Ordering::SeqCst), 0);

    // The counter does count: a good signature makes a lookup (it then fails, exit 3).
    let o = verify_commit(&f, &repo, &c.url, &good, &[]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(c.count.load(std::sync::atomic::Ordering::SeqCst) > 0);
}

/// `--json` prints the object for a failing result (an unsigned commit has every field null but
/// `commit`, `committer_time`, `judged`, `result` and `reason`); a registry that does not answer is
/// exit 3 with nothing on stdout.
#[test]
fn verify_commit_json_for_failing_results() {
    if !tools() {
        return;
    }
    let mut f = GitFixture::new(now() - Duration::hours(3));
    f.register("alice");
    let k = f.keygen("k", ED);
    f.bind("alice", &k);
    let server = f.serve();
    let repo = f.repo("r", "sha1");
    let unsigned = f.commit(&repo, None, now() - Duration::hours(1), "plain");
    let o = verify_commit(&f, &repo, &server.url, &unsigned, &["--json"]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).expect("one JSON object");
    let obj = v.as_object().unwrap();
    for (name, value) in obj {
        let set =
            ["commit", "committer_time", "judged", "result", "reason"].contains(&name.as_str());
        assert_eq!(!value.is_null(), set, "{name}: {value}");
    }
    assert_eq!(v["result"], "unsigned");
    assert_eq!(v["commit"], unsigned.as_str());

    let signed = f.commit(&repo, Some(&k), now() - Duration::hours(1), "signed");
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let o = verify_commit(&f, &repo, &closed, &signed, &["--json"]);
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(o.stdout.is_empty(), "{}", stdout(&o));
    assert!(stderr(&o).starts_with("error: "), "{}", stderr(&o));
}

/// An annotated tag is peeled to its commit, and a SHA-256 repository's signed commit verifies.
#[test]
fn verify_commit_peels_tag_and_reads_sha256_repository() {
    if !tools() {
        return;
    }
    let mut f = GitFixture::new(now() - Duration::hours(3));
    f.register("alice");
    let k = f.keygen("k", ED);
    f.bind("alice", &k);
    let server = f.serve();

    let repo = f.repo("r", "sha1");
    let c = f.commit(&repo, Some(&k), now() - Duration::hours(1), "tagged");
    f.git(&repo, &["tag", "-a", "v1", "-m", "v1", &c]);
    let o = verify_commit(&f, &repo, &server.url, "v1", &[]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(
        stdout(&o).contains(&format!("commit     {c}\n")),
        "{}",
        stdout(&o)
    );

    let repo = f.repo("r256", "sha256");
    let c = f.commit(&repo, Some(&k), now() - Duration::hours(1), "sha256");
    assert_eq!(c.len(), 64);
    let o = f
        .sigillr(f.home())
        .args(["verify-commit", "--repo"])
        .arg(&repo)
        .args(["--instance", INSTANCE, "--mirror", &server.url, "HEAD"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains("result     verified"), "{}", stdout(&o));
}

/// R-5: one registry, with a compromised key, served online (`IndexSource` over PostgreSQL) and as a
/// mirror (`SnapshotSource`). With the online server stopped and a listener counting connections on
/// its port, the export through `--mirror` equals the online export byte for byte in both files with
/// no connection, and `verify-commit --json` gives the same object but for `source` and `mirror`.
#[test]
#[ignore = "needs PostgreSQL: make test-pg"]
fn allowed_signers_from_mirror_offline() {
    use secrecy::SecretString;
    use sigillr_index::{Index, IndexConfig};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    if !tools() {
        return;
    }
    let t = now() - Duration::minutes(10);
    let mut f = GitFixture::new(t - Duration::hours(3));
    f.register("alice");
    f.register("dave");
    let ka = f.keygen("ka", ED);
    let kd = f.keygen("kd", ED);
    f.bind("alice", &ka);
    f.bind("dave", &kd);
    f.revoke("dave", &kd, By::User, "key_compromise", t);
    let reader = f.tr.registry().reader().clone();

    // The online service: the index in PostgreSQL, its connections driven by their own runtime.
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let db = sigillr_testkit::pg::TestDb::new();
    let ix = rt
        .block_on(Index::connect(IndexConfig::new(
            SecretString::from(db.url()),
            db.tls(),
        )))
        .expect("connect");
    rt.block_on(ix.ensure(&reader, f.tr.registry().head()))
        .expect("ensure");
    let online = sigillr_api::testing::LookupServer::start(sigillr_api::ApiState::new(
        Arc::new(sigillr_api::IndexSource::new(
            ix,
            reader.clone(),
            std::time::Duration::from_secs(2),
        )),
        reader.clone(),
        Arc::new(sigillr_api::health::AlwaysReady),
    ));
    let online_url = online.url.clone();

    let repo = f.repo("r", "sha1");
    let c = f.commit(&repo, Some(&ka), t - Duration::hours(1), "by alice");
    let export = |dir: &str, registry: &[&str]| {
        let d = f.home().join(dir);
        std::fs::create_dir_all(&d).unwrap();
        let out = d.join("allowed");
        let o = f
            .sigillr(f.home())
            .args(["allowed-signers", "--instance", INSTANCE])
            .args(registry)
            .args(["--user", "alice", "--user", "dave", "-o"])
            .arg(&out)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", stderr(&o));
        (read(&out), read(&d.join("allowed.revoked")))
    };
    let verify_json = |registry: &[&str]| {
        let o = f
            .sigillr(&repo)
            .args(["verify-commit", &c, "--json", "--instance", INSTANCE])
            .args(registry)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        serde_json::from_slice::<serde_json::Value>(&o.stdout).expect("JSON")
    };
    let on_files = export("online", &["--online", &online_url]);
    let on_json = verify_json(&["--online", &online_url]);
    assert_eq!(on_files.1, format!("{}\n", kd.public));
    assert_eq!(on_json["source"], "online");

    // The online server stops; a listener counting connections takes its port.
    drop(online);
    let port_listener = std::net::TcpListener::bind(online_url.trim_start_matches("http://"))
        .expect("the online port again");
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for s in port_listener.incoming() {
            seen.fetch_add(1, Ordering::SeqCst);
            drop(s);
        }
    });

    // The mirror, judged at the online answer's own time, so the two answers can be compared whole.
    let checked_at = time::OffsetDateTime::parse(
        on_json["checked_at"].as_str().expect("checked_at"),
        &time::format_description::well_known::Rfc3339,
    )
    .expect("rfc3339");
    let mirror = f.serve_at(checked_at, checked_at);
    let mi_files = export(
        "mirror",
        &["--online", &online_url, "--mirror", &mirror.url],
    );
    let mi_json = verify_json(&["--online", &online_url, "--mirror", &mirror.url]);
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "the online port was contacted"
    );
    assert_eq!(mi_files.0, on_files.0, "allowed-signers file");
    assert_eq!(mi_files.1, on_files.1, "revocation file");
    assert_eq!(mi_json["source"], "mirror");
    assert!(mi_json["mirror"].is_object(), "{mi_json}");
    let strip = |mut v: serde_json::Value| {
        let o = v.as_object_mut().unwrap();
        o.remove("source");
        o.remove("mirror");
        v
    };
    assert_eq!(strip(mi_json), strip(on_json));
    drop(rt);
}
