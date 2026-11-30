//! SSH signing keys made and signed by the real `ssh-keygen` parse and verify with
//! `parse_ssh` and `verify_ssh` (FEAT-041 T9, R-1). Heavy tier only (ignored by default); it
//! skips, saying why, where `ssh-keygen` is missing or lacks `-Y sign` (OpenSSH before 8.0).

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use data_encoding::BASE64_NOPAD;
use sigillr_account::signing_keys::ssh::{NAMESPACE, parse_ssh, verify_ssh};
use sigillr_account::signing_keys::{KeyError, KeyPolicy};

const POLICY: KeyPolicy = KeyPolicy {
    min_rsa_bits: 3072,
    max_key_bytes: 65536,
    max_sig_bytes: 8192,
};

const MESSAGE: &str = "sigillr-bind-v1\ninstance: https://sigillr.example\nuser: u-interop\nkind: ssh\n\
id: 00000000-0000-4000-8000-000000000009\nnonce: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n\
issued: 2026-11-22T10:00:00Z\nexpires: 2026-11-22T10:10:00Z\n";

/// Runs `ssh-keygen`; `None` when it is not installed.
fn ssh_keygen(args: &[&str]) -> Option<Output> {
    match run_tool(Command::new("ssh-keygen").args(args), TOOL_TIMEOUT) {
        Ok(out) => Some(out),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => panic!("cannot run ssh-keygen: {e}"),
    }
}

/// A fresh directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        let dir =
            std::env::temp_dir().join(format!("sigillr-keys-interop-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path(p: &Path) -> &str {
    p.to_str().expect("utf-8 temp path")
}

#[test]
fn interop_ssh_keygen_signatures_verify() {
    let dir = TempDir::new();
    let msg = dir.0.join("sigillr-challenge.txt");
    std::fs::write(&msg, MESSAGE).expect("write message");

    for (name, args, bits) in [
        ("ed25519", &["-t", "ed25519"][..], None),
        ("ecdsa256", &["-t", "ecdsa", "-b", "256"][..], None),
        ("ecdsa384", &["-t", "ecdsa", "-b", "384"][..], None),
        ("ecdsa521", &["-t", "ecdsa", "-b", "521"][..], None),
        ("rsa3072", &["-t", "rsa", "-b", "3072"][..], Some(3072)),
    ] {
        let key = dir.0.join(name);
        let mut gen_args = vec![
            "-q",
            "-N",
            "",
            "-C",
            "someone@example.org",
            "-f",
            path(&key),
        ];
        gen_args.extend_from_slice(args);
        let Some(out) = ssh_keygen(&gen_args) else {
            eprintln!("skipped: ssh-keygen is not installed");
            return;
        };
        assert!(
            out.status.success(),
            "{name}: ssh-keygen -t failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out = ssh_keygen(&["-Y", "sign", "-f", path(&key), "-n", NAMESPACE, path(&msg)])
            .expect("ssh-keygen");
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if err.contains("illegal option")
                || err.contains("unknown option")
                || err.contains("usage:")
            {
                eprintln!("skipped: this ssh-keygen lacks -Y sign");
                return;
            }
            panic!("{name}: ssh-keygen -Y sign failed: {err}");
        }
        let sig_path = dir.0.join("sigillr-challenge.txt.sig");
        let sig = std::fs::read_to_string(&sig_path).expect("read signature");
        std::fs::remove_file(&sig_path).expect("remove signature");
        let public = std::fs::read_to_string(key.with_extension("pub")).expect("read public key");

        let parsed = parse_ssh(&public, &POLICY).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(parsed.bits, bits, "{name}");
        assert!(
            !parsed.openssh.contains("example.org"),
            "{name}: comment must be stripped"
        );

        let out = ssh_keygen(&["-l", "-E", "sha256", "-f", path(&key.with_extension("pub"))])
            .expect("ssh-keygen");
        let listed = String::from_utf8_lossy(&out.stdout);
        let ours = format!(
            "SHA256:{}",
            BASE64_NOPAD.encode(parsed.fingerprint.as_bytes())
        );
        assert!(
            listed.contains(&ours),
            "{name}: ssh-keygen lists {listed}, sigillr computes {ours}"
        );

        verify_ssh(&parsed, MESSAGE, &sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let tampered = MESSAGE.replace("u-interop", "u-other");
        assert_eq!(
            verify_ssh(&parsed, &tampered, &sig),
            Err(KeyError::SignatureInvalid),
            "{name}"
        );
    }
}
