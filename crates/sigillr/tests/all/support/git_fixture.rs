//! The git fixture of FTR-005's tests: SSH keys made by `ssh-keygen`, bound as FEAT-041 binds them,
//! in a temporary registry served as a mirror (FTR-002's `SnapshotSource` behind `LookupServer`, so no
//! PostgreSQL), signed commits made by the real `git`, and the built `sigillr` binary run against it.
//! A missing `git` or `ssh-keygen` skips the test with a line naming the tool.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use sigillr_account::signing_keys::DEFAULT_KEY_POLICY;
use sigillr_account::signing_keys::bind::{BoundKeyInput, plan_bind};
use sigillr_account::signing_keys::challenge::Uuid;
use sigillr_account::signing_keys::ssh::parse_ssh;
use sigillr_api::testing::LookupServer;
use sigillr_api::{ApiState, SnapshotSource};
use sigillr_model::{By, Fingerprint, FixedClock, Kind, Pseudonym, UserId};
use sigillr_store::Register;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use time::OffsetDateTime;

/// The instance origin of `TempRegistry`, and the host part of every principal.
pub const INSTANCE: &str = "https://sigillr.test";
const UPSTREAM: &str = "https://sigillr.test/registry.git";

/// True when `git` and `ssh-keygen` are on PATH; prints their versions to the test log, or the
/// missing tool's name.
pub fn tools() -> bool {
    for (tool, arg) in [("git", "--version"), ("ssh", "-V"), ("ssh-keygen", "-?")] {
        let mut c = Command::new(tool);
        c.arg(arg);
        match run_tool(&mut c, TOOL_TIMEOUT) {
            Ok(o) if tool != "ssh-keygen" => eprintln!(
                "{tool}: {}{}",
                String::from_utf8_lossy(&o.stdout).trim(),
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Ok(_) => {}
            Err(_) if tool == "ssh" => {}
            Err(_) => {
                eprintln!("skipped: {tool} is not on PATH");
                return false;
            }
        }
    }
    true
}

/// Whole seconds, so times round-trip through RFC 3339 and git's dates unchanged.
pub fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

/// `YYYY-MM-DDTHH:MM:SSZ`, as `GIT_COMMITTER_DATE` takes it.
pub fn git_date(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339")
}

pub fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("a user_id")
}

/// A key pair made by `ssh-keygen`.
#[derive(Debug, Clone)]
pub struct SshKey {
    /// The private key file (`user.signingkey`).
    pub path: PathBuf,
    /// `<algorithm> <base64>`, no comment.
    pub public: String,
    /// The registry's fingerprint of it.
    pub fingerprint: Fingerprint,
}

/// Keeps the person's own git configuration and the client's variables out of `c`.
pub fn isolate<'a>(c: &'a mut Command, home: &Path) -> &'a mut Command {
    c.env("GIT_CONFIG_GLOBAL", home.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", home)
        .env_remove("SIGILLR_CLIENT_INSTANCE")
        .env_remove("SIGILLR_CLIENT_ONLINE")
        .env_remove("SIGILLR_CLIENT_MIRROR")
}

/// The output of a run that must succeed.
pub fn succeeded(out: std::io::Result<Output>, what: &str) -> Output {
    let out = out.unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(
        out.status.success(),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// One test's world: a temporary directory, a registry with identities and bound SSH keys, and a
/// time `t0` before which everything was registered and bound.
pub struct GitFixture {
    pub dir: tempfile::TempDir,
    pub tr: TempRegistry,
    /// When identities were registered and keys bound.
    pub t0: OffsetDateTime,
    logins: std::collections::HashMap<String, Fingerprint>,
}

impl GitFixture {
    /// Registration and binding happen at `t0`.
    pub fn new(t0: OffsetDateTime) -> GitFixture {
        GitFixture {
            dir: tempfile::tempdir().expect("tempdir"),
            tr: TempRegistry::new(),
            t0,
            logins: std::collections::HashMap::new(),
        }
    }

    pub fn home(&self) -> &Path {
        self.dir.path()
    }

    /// Registers `user` with an X.509 login key; returns that key's fingerprint.
    pub fn register(&mut self, user: &str) -> Fingerprint {
        let key = new_key(Alg::P256, self.t0);
        let fp = key.fingerprint;
        self.tr
            .registry()
            .register(
                Register {
                    user_id: uid(user),
                    kind: Kind::Person,
                    pseudonym: Some(Pseudonym::from_registry(user).expect("pseudonym")),
                    tags: Vec::new(),
                    key,
                    notice_version: None,
                    binding_until: None,
                },
                self.t0,
            )
            .expect("register");
        self.logins.insert(user.to_owned(), fp);
        fp
    }

    /// A new key pair: `kind` as `ssh-keygen` takes it (`["-t", "ed25519"]`).
    pub fn keygen(&self, name: &str, kind: &[&str]) -> SshKey {
        let path = self.home().join(name);
        let mut c = Command::new("ssh-keygen");
        c.args(["-q", "-N", "", "-C", "", "-f"])
            .arg(&path)
            .args(kind);
        succeeded(run_tool(&mut c, TOOL_TIMEOUT), "ssh-keygen");
        let line = std::fs::read_to_string(path.with_extension("pub")).expect("public key");
        let parsed = parse_ssh(line.trim(), &DEFAULT_KEY_POLICY).expect("parse_ssh");
        SshKey {
            path,
            public: parsed.openssh.clone(),
            fingerprint: parsed.fingerprint,
        }
    }

    /// Binds `key` to `user` as FEAT-041 does (`plan_bind` with `parse_ssh`'s output), at `t0`.
    pub fn bind(&self, user: &str, key: &SshKey) {
        let parsed = parse_ssh(&key.public, &DEFAULT_KEY_POLICY).expect("parse_ssh");
        let input = BoundKeyInput::Ssh(parsed);
        let login = self.logins[user];
        let t0 = self.t0;
        self.tr
            .registry()
            .commit(&uid(user), t0, move |e| {
                let seen = e.ops().last().map(|o| o.seq);
                plan_bind(e, seen, &login, &input, Uuid::nil(), t0, 20)
            })
            .expect("bind");
    }

    /// Parks `user` at `at` as FTR-022's park job does: every key `lapsed`, its binding ending at
    /// `end`; the tombstone keeps each key's public key (FTR-022 T17).
    pub fn park(&self, user: &str, end: OffsetDateTime, at: OffsetDateTime) {
        self.tr
            .registry()
            .commit(&uid(user), at, move |ed| {
                let r = ed.identity().cloned().expect("identity");
                let keys = ed
                    .keys()
                    .map(|k| sigillr_model::ParkedKey {
                        fingerprint: k.fingerprint,
                        key_type: k.key_type,
                        usage: k.usage,
                        algorithm: k.algorithm.clone(),
                        public_key: k.public_key.clone(),
                        not_before: k.not_before,
                        not_after: k.not_after,
                        binding_until: Some(end),
                        issuer: k.issuer.clone(),
                        status: sigillr_model::EffectiveKeyStatus::Lapsed,
                        revoked: None,
                    })
                    .collect();
                ed.park(sigillr_model::ParkedRecord {
                    user_id: r.user_id,
                    kind: r.kind,
                    proofing: r.proofing,
                    parked_at: at,
                    no_valid_key_since: end,
                    parked_from: ed.snapshot().commit,
                    last_op: sigillr_model::OpSeq::FIRST,
                    keys,
                })
                .map(|_| ())
            })
            .expect("park");
    }

    /// Revokes `key` of `user` at `at` with the literal `reason`.
    pub fn revoke(&self, user: &str, key: &SshKey, by: By, reason: &str, at: OffsetDateTime) {
        self.tr
            .registry()
            .revoke_key(&uid(user), &key.fingerprint, by, reason, None, at)
            .expect("revoke");
    }

    /// A holder's revoke as FEAT-030 writes it: a `revoke` op `by: user` whose detail holds the
    /// holder's code (`user` or `key_compromise`) and the login key that authorised it. FEAT-030's
    /// `apply_user_revoke` is `revoke_in`, the body of `Registry::revoke_key`
    /// (`revoke_in_matches_registry_revoke_key`), so this writes the same records.
    pub fn revoke_as_holder(&self, user: &str, key: &SshKey, reason: &str, at: OffsetDateTime) {
        let login = self.logins[user];
        self.tr
            .registry()
            .revoke_key(
                &uid(user),
                &key.fingerprint,
                By::User,
                reason,
                Some(&login),
                at,
            )
            .expect("revoke");
    }

    /// A holder's later mark of a key revoked as `user` as compromised, as FEAT-030's `apply_mark`
    /// writes it: a `mark_compromised` op (`reason: key_compromise`, `authorised_by`, `revoke_op`)
    /// and the key record's `revoked.reason` rewritten; the revocation's time, author and op stay.
    pub fn mark_compromised(&self, user: &str, key: &SshKey, at: OffsetDateTime) {
        let login = self.logins[user];
        let fp = key.fingerprint;
        self.tr
            .registry()
            .commit(&uid(user), at, move |e| {
                let mut k = e.key(&fp).cloned().expect("the key");
                let r = k.revoked.as_mut().expect("revoked");
                assert_eq!(r.reason, "user", "only a key revoked as user is marked");
                let mut detail = sigillr_model::Mapping::new();
                detail.insert("reason", "key_compromise");
                detail.insert("authorised_by", login.to_string());
                detail.insert("revoke_op", u64::from(r.op.get()));
                "key_compromise".clone_into(&mut r.reason);
                e.push_op(
                    sigillr_model::OpKind::new_static("mark_compromised"),
                    By::User,
                    Some(fp),
                    detail,
                )?;
                e.put_key(k)
            })
            .expect("mark");
    }

    /// The registry at its head, served as a mirror synced `synced_at`, judged at `clock`.
    pub fn serve_at(&self, clock: OffsetDateTime, synced_at: OffsetDateTime) -> LookupServer {
        let reader = self.tr.registry().reader().clone();
        LookupServer::start(ApiState::new(
            Arc::new(SnapshotSource::for_tests(
                reader.clone(),
                FixedClock::new(clock),
                UPSTREAM,
                synced_at,
            )),
            reader,
            Arc::new(sigillr_api::health::AlwaysReady),
        ))
    }

    /// The registry served as a fresh mirror, judged now.
    pub fn serve(&self) -> LookupServer {
        self.serve_at(now(), now())
    }

    /// A git repository (`format` is `sha1` or `sha256`) signing with SSH keys.
    pub fn repo(&self, name: &str, format: &str) -> PathBuf {
        let r = self.home().join(name);
        std::fs::create_dir_all(&r).expect("repo dir");
        self.git(&r, &["init", "-q", &format!("--object-format={format}")]);
        for (k, v) in [
            ("user.name", "t"),
            ("user.email", "t@example.invalid"),
            ("gpg.format", "ssh"),
        ] {
            self.git(&r, &["config", k, v]);
        }
        r
    }

    pub fn git(&self, repo: &Path, args: &[&str]) -> Output {
        let mut c = Command::new("git");
        isolate(&mut c, self.home()).current_dir(repo).args(args);
        succeeded(run_tool(&mut c, TOOL_TIMEOUT), "git")
    }

    /// A commit dated `at` (author and committer), signed with `key` (unsigned when `None`);
    /// returns its id.
    pub fn commit(
        &self,
        repo: &Path,
        key: Option<&SshKey>,
        at: OffsetDateTime,
        msg: &str,
    ) -> String {
        std::fs::write(repo.join("f"), msg).expect("write");
        self.git(repo, &["add", "f"]);
        let date = git_date(at);
        let mut c = Command::new("git");
        isolate(&mut c, self.home())
            .current_dir(repo)
            .env("GIT_COMMITTER_DATE", &date)
            .env("GIT_AUTHOR_DATE", &date);
        match key {
            Some(k) => {
                c.arg("-c")
                    .arg(format!("user.signingkey={}", k.path.display()))
                    .args(["commit", "-q", "-S", "-m", msg]);
            }
            None => {
                c.args(["commit", "-q", "--no-gpg-sign", "-m", msg]);
            }
        }
        succeeded(run_tool(&mut c, TOOL_TIMEOUT), "git commit");
        let out = self.git(repo, &["rev-parse", "HEAD"]);
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// `git verify-commit <id>` with the allowed-signers file and, when given, the revocation file
    /// set, as the guide sets them; returns the exit code and stderr.
    pub fn verify(
        &self,
        repo: &Path,
        id: &str,
        signers: &Path,
        revoked: Option<&Path>,
    ) -> (i32, String) {
        let mut c = Command::new("git");
        isolate(&mut c, self.home())
            .current_dir(repo)
            .arg("-c")
            .arg(format!("gpg.ssh.allowedSignersFile={}", signers.display()));
        if let Some(r) = revoked {
            c.arg("-c")
                .arg(format!("gpg.ssh.revocationFile={}", r.display()));
        }
        c.args(["verify-commit", id]);
        let out = run_tool(&mut c, TOOL_TIMEOUT).expect("git verify-commit");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// The built binary, isolated, run in `cwd`.
    pub fn sigillr(&self, cwd: &Path) -> Command {
        let mut c = Command::new(sigillr_testkit::bin_exe(
            "sigillr",
            env!("CARGO_BIN_EXE_sigillr"),
        ));
        isolate(&mut c, self.home()).current_dir(cwd);
        c
    }

    /// `sigillr allowed-signers --instance … --mirror <url> --user <u>… -o <out>`.
    pub fn export(&self, url: &str, users: &[&str], out: &Path) -> Output {
        let mut c = self.sigillr(self.home());
        c.args([
            "allowed-signers",
            "--instance",
            INSTANCE,
            "--mirror",
            url,
            "-o",
        ])
        .arg(out);
        for u in users {
            c.args(["--user", u]);
        }
        c.output().expect("sigillr")
    }
}

/// The lines of an allowed-signers file that are entries (not comments).
pub fn entry_lines(text: &str) -> Vec<&str> {
    text.lines().filter(|l| !l.starts_with('#')).collect()
}
