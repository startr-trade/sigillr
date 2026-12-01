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
