//! FTR-005 with FEAT-030: the codes a holder's revocation writes decide the revocation file. A key
//! revoked as no longer used (`user`) ends at its revocation and is not listed; one revoked as
//! compromised (`key_compromise`) is listed; a key revoked as `user` and later marked compromised is
//! listed on the next export. The records are written as FEAT-030 writes them (see
//! `support/git_fixture.rs`). Needs `git` and `ssh-keygen`.

mod support;

use std::path::Path;

use support::git_fixture::{GitFixture, now, tools};
use time::Duration;

const ED: &[&str] = &["-t", "ed25519"];

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn export(f: &GitFixture, url: &str, users: &[&str]) -> (std::path::PathBuf, String, String) {
    let out = f.home().join("allowed");
    let o = f.export(url, users, &out);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let revoked = f.home().join("allowed.revoked");
    let text = read(&revoked);
    (out, read(&f.home().join("allowed")), text)
}

/// A holder revokes one key as no longer used and another as compromised: the first is not in the
/// revocation file (its commits before the revocation still verify), the second is.
#[test]
fn user_revocation_through_feat030_is_not_listed() {
    if !tools() {
        return;
    }
    let t = now() - Duration::minutes(10);
    let mut f = GitFixture::new(t - Duration::hours(3));
    f.register("alice");
    let unused = f.keygen("unused", ED);
    let lost = f.keygen("lost", ED);
    f.bind("alice", &unused);
    f.bind("alice", &lost);
    f.revoke_as_holder("alice", &unused, "user", t);
    f.revoke_as_holder("alice", &lost, "key_compromise", t);
    let server = f.serve();
    let (out, signers, revoked) = export(&f, &server.url, &["alice"]);
    assert_eq!(revoked, format!("{}\n", lost.public));
    assert!(
        signers.contains(&format!(
            "# revoked {}: key_compromise; listed in the revocation file\n",
            lost.fingerprint
        )),
        "{signers}"
    );
    assert!(!signers.contains(&format!("# revoked {}:", unused.fingerprint)));

    let repo = f.repo("r", "sha1");
    let revoked_path = f.home().join("allowed.revoked");
    let c = f.commit(&repo, Some(&unused), t - Duration::hours(1), "unused key");
    let (code, err) = f.verify(&repo, &c, &out, Some(&revoked_path));
    assert_eq!(code, 0, "{err}");
    let c = f.commit(&repo, Some(&lost), t - Duration::hours(1), "lost key");
    let (code, err) = f.verify(&repo, &c, &out, Some(&revoked_path));
    assert_ne!(code, 0, "{err}");
}

/// A key revoked as `user` and later marked compromised is listed on the next export, and git then
/// fails the commit it signed before the revocation.
#[test]
fn revoked_key_marked_compromised_is_listed() {
    if !tools() {
        return;
    }
    let t = now() - Duration::minutes(20);
    let mut f = GitFixture::new(t - Duration::hours(3));
    f.register("alice");
    let k = f.keygen("k", ED);
    f.bind("alice", &k);
    f.revoke_as_holder("alice", &k, "user", t);
    let repo = f.repo("r", "sha1");
    let c = f.commit(&repo, Some(&k), t - Duration::hours(1), "before");
    let revoked_path = f.home().join("allowed.revoked");

    let server = f.serve();
    let (out, _, revoked) = export(&f, &server.url, &["alice"]);
    assert_eq!(revoked, "");
    let (code, err) = f.verify(&repo, &c, &out, Some(&revoked_path));
    assert_eq!(code, 0, "{err}");
    drop(server);

    f.mark_compromised("alice", &k, t + Duration::minutes(5));
    let server = f.serve();
    let (out, signers, revoked) = export(&f, &server.url, &["alice"]);
    assert_eq!(revoked, format!("{}\n", k.public));
    assert!(
        signers.contains("key_compromise; listed in the revocation file"),
        "{signers}"
    );
    let (code, err) = f.verify(&repo, &c, &out, Some(&revoked_path));
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("Could not verify signature."), "{err}");
}
