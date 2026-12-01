//! FTR-005: reading signed commits with the real `git` and checking their SSH signatures in-process.
//! Needs `git` and `ssh-keygen`; a missing tool skips the test with a line naming it.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sigillr::git::commit::{ObjectFormat, read_commit, split_signature};
use sigillr::git::signature::verify_ssh;
use sigillr_model::Fingerprint;
use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool, run_tool_input};
use ssh_key::PublicKey;

fn have(tool: &str, arg: &str) -> bool {
    let mut c = Command::new(tool);
    c.arg(arg);
    let ok = run_tool(&mut c, TOOL_TIMEOUT).is_ok();
    if !ok {
        eprintln!("skipped: {tool} is not on PATH");
    }
    ok
}

fn tools() -> bool {
    have("git", "--version") && have("ssh-keygen", "-?")
}

fn succeeded(out: std::io::Result<Output>, what: &str) -> Vec<u8> {
    let out = out.unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(
        out.status.success(),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// `git <args>` in `dir`, isolated from the person's own configuration, with `env` set.
fn git_env(dir: &Path, env: &[(&str, &str)], args: &[&OsStr]) -> Vec<u8> {
    let mut c = Command::new("git");
    c.current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", dir.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir)
        .envs(env.iter().copied())
        .args(args);
    succeeded(run_tool(&mut c, TOOL_TIMEOUT), "git")
}

fn git(dir: &Path, args: &[&str]) -> Vec<u8> {
    let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    git_env(dir, &[], &args)
}

fn keygen(dir: &Path, name: &str, kind: &[&str]) -> PathBuf {
    let path = dir.join(name);
    let mut c = Command::new("ssh-keygen");
    c.args(["-q", "-N", "", "-C", "", "-f"])
        .arg(&path)
        .args(kind);
    succeeded(run_tool(&mut c, TOOL_TIMEOUT), "ssh-keygen");
    path
}

/// A repository whose commits are signed with `key`.
fn repo(dir: &Path, format: &str, key: &Path) -> PathBuf {
    let r = dir.join(format!("repo-{format}"));
    std::fs::create_dir_all(&r).unwrap();
    git(&r, &["init", "-q", &format!("--object-format={format}")]);
    for (k, v) in [
        ("user.name", "t"),
        ("user.email", "t@example.invalid"),
        ("gpg.format", "ssh"),
    ] {
        git(&r, &["config", k, v]);
    }
    git_env(
        &r,
        &[],
        &[
            OsStr::new("config"),
            OsStr::new("user.signingkey"),
            key.as_os_str(),
        ],
    );
    r
}

fn signed_commit(r: &Path, msg: &str) {
    std::fs::write(r.join("f"), msg).unwrap();
    git(r, &["add", "f"]);
    let date = "2026-11-20T08:00:00Z";
    let args: Vec<&OsStr> = ["commit", "-q", "-S", "-m", msg]
        .iter()
        .map(OsStr::new)
        .collect();
    git_env(
        r,
        &[("GIT_COMMITTER_DATE", date), ("GIT_AUTHOR_DATE", date)],
        &args,
    );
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
        let raw = git(&r, &["cat-file", "commit", "HEAD"]);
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
        let mut c = Command::new("ssh-keygen");
        c.args(["-Y", "check-novalidate", "-n", "git", "-s"])
            .arg(&sig_path);
        let out = run_tool_input(&mut c, &commit.payload, TOOL_TIMEOUT).expect("ssh-keygen");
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
