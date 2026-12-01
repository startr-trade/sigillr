//! FTR-005: reading signed commits with the real `git` and checking their SSH signatures in-process.
//! Needs `git` and `ssh-keygen`; a missing tool skips the test with a line naming it.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sigillr::git::commit::{ObjectFormat, read_commit, split_signature};
use sigillr::git::signature::verify_ssh;
use sigillr_model::Fingerprint;
use ssh_key::PublicKey;

fn have(tool: &str, arg: &str) -> bool {
    let ok = Command::new(tool)
        .arg(arg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !ok {
        eprintln!("skipped: {tool} is not on PATH");
    }
    ok
}

fn tools() -> bool {
    have("git", "--version") && have("ssh-keygen", "-?")
}

fn run(cmd: &mut Command) -> Vec<u8> {
    let out = cmd.output().expect("spawn");
    assert!(
        out.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// A git command isolated from the person's own configuration.
fn git(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir);
    c
}

fn keygen(dir: &Path, name: &str, kind: &[&str]) -> PathBuf {
    let path = dir.join(name);
    run(Command::new("ssh-keygen")
        .args(["-q", "-N", "", "-C", "", "-f"])
        .arg(&path)
        .args(kind));
    path
}

/// A repository whose commits are signed with `key`.
fn repo(dir: &Path, format: &str, key: &Path) -> PathBuf {
    let r = dir.join(format!("repo-{format}"));
    std::fs::create_dir_all(&r).unwrap();
    run(git(&r).args(["init", "-q", &format!("--object-format={format}")]));
    for (k, v) in [
        ("user.name", "t"),
        ("user.email", "t@example.invalid"),
        ("gpg.format", "ssh"),
    ] {
        run(git(&r).args(["config", k, v]));
    }
    run(git(&r).args(["config", "user.signingkey"]).arg(key));
    r
}

fn signed_commit(r: &Path, msg: &str) {
    std::fs::write(r.join("f"), msg).unwrap();
    run(git(r).args(["add", "f"]));
    run(git(r)
        .env("GIT_COMMITTER_DATE", "2026-11-20T08:00:00Z")
        .env("GIT_AUTHOR_DATE", "2026-11-20T08:00:00Z")
        .args(["commit", "-q", "-S", "-m", msg]));
}

fn fp_of_file(pub_path: &Path) -> String {
    let text = std::fs::read_to_string(pub_path).unwrap();
    let k = PublicKey::from_openssh(text.trim()).unwrap();
    Fingerprint::of_ssh_blob(&PublicKey::new(k.key_data().clone(), "").to_bytes().unwrap())
        .to_string()
}

/// The commit object with the signature header and its continuation lines dropped, line by line.
fn without_signature(raw: &[u8], header: &str) -> Vec<u8> {
    let text = String::from_utf8(raw.to_vec()).unwrap();
    let mut out = String::new();
    let mut skipping = false;
    let mut in_headers = true;
    for line in text.split_inclusive('\n') {
        if in_headers && line == "\n" {
            in_headers = false;
        }
        if in_headers && line.starts_with(&format!("{header} ")) {
            skipping = true;
            continue;
        }
        if skipping && line.starts_with(' ') {
            continue;
        }
        skipping = false;
        out.push_str(line);
    }
    out.into_bytes()
}

#[test]
fn split_signature_matches_git() {
    if !tools() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let key = keygen(tmp.path(), "k", &["-t", "ed25519"]);
    for (format, header, of) in [
        ("sha1", "gpgsig", ObjectFormat::Sha1),
        ("sha256", "gpgsig-sha256", ObjectFormat::Sha256),
    ] {
        let r = repo(tmp.path(), format, &key);
        signed_commit(&r, "first");
        let raw = run(git(&r).args(["cat-file", "commit", "HEAD"]));
        let commit = read_commit(&r, "HEAD").unwrap();
        let sig = commit.signature.clone().expect("signed");
        assert_eq!(commit.payload, without_signature(&raw, header), "{format}");
        assert_eq!(
            split_signature(&raw, of),
            (Some(sig.clone()), commit.payload.clone())
        );

        // ssh-keygen accepts the split signature over the payload.
        let sig_path = tmp.path().join(format!("{format}.sig"));
        std::fs::write(&sig_path, &sig).unwrap();
        let mut child = Command::new("ssh-keygen")
            .args(["-Y", "check-novalidate", "-n", "git", "-s"])
            .arg(&sig_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write as _;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&commit.payload)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{format}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            verify_ssh(&sig, &commit.payload).unwrap().fingerprint,
            fp_of_file(&tmp.path().join("k.pub"))
        );
    }
}

#[test]
fn verify_ssh_accepts_every_bindable_algorithm() {
    if !tools() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    for (name, kind, algorithm) in [
        ("ed", &["-t", "ed25519"][..], "ssh-ed25519"),
        (
            "p256",
            &["-t", "ecdsa", "-b", "256"][..],
            "ecdsa-sha2-nistp256",
        ),
        (
            "p384",
            &["-t", "ecdsa", "-b", "384"][..],
            "ecdsa-sha2-nistp384",
        ),
        (
            "p521",
            &["-t", "ecdsa", "-b", "521"][..],
            "ecdsa-sha2-nistp521",
        ),
        ("rsa", &["-t", "rsa", "-b", "3072"][..], "ssh-rsa"),
    ] {
        let key = keygen(tmp.path(), name, kind);
        let r = repo(&tmp.path().join(name.to_owned() + "-r"), "sha1", &key);
        signed_commit(&r, name);
        let commit = read_commit(&r, "HEAD").unwrap();
        let signer = verify_ssh(commit.signature.as_deref().unwrap(), &commit.payload)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(signer.algorithm, algorithm, "{name}");
        assert_eq!(
            signer.fingerprint,
            fp_of_file(&tmp.path().join(format!("{name}.pub"))),
            "{name}"
        );
    }
}
