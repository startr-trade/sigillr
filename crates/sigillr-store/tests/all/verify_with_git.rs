//! The store's commit and op signatures verify with the stock tools: `git verify-commit` and
//! `ssh-keygen -Y verify`. Needs git >= 2.34 and ssh-keygen on PATH; fails, naming them, if not.

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool, run_tool_input};
use std::path::Path;
use std::process::Command;

use sigillr_store::layout;
use sigillr_store::sign::{AllowedSigners, OP_NAMESPACE, PRINCIPAL, Signer};

fn tool(name: &str) {
    // the error says whether the tool is missing or did not finish in time (a hang)
    if let Err(e) = run_tool(
        Command::new(name).arg(if name == "git" { "--version" } else { "-?" }),
        TOOL_TIMEOUT,
    ) {
        panic!("commits_verify_with_git_cli needs `{name}` on PATH: {e}");
    }
}

fn service_signer(dir: &Path) -> Signer {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8 ^ 0x5a;
    }
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let key = ssh_key::PrivateKey::from(kp);
    let path = dir.join("service_ed25519");
    std::fs::write(
        &path,
        key.to_openssh(ssh_key::LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    Signer::load(&path).unwrap()
}

/// Builds a signed commit the way the store does, from the store's own `sign` module.
fn signed_commit(
    repo: &gix::Repository,
    signer: &Signer,
    files: &[(&str, &[u8])],
) -> gix::ObjectId {
    let mut editor = repo
        .edit_tree(gix::ObjectId::empty_tree(gix::hash::Kind::Sha1))
        .unwrap();
    for (path, bytes) in files {
        let blob = repo.write_blob(bytes).unwrap().detach();
        editor
            .upsert(*path, gix::objs::tree::EntryKind::Blob, blob)
            .unwrap();
    }
    let tree = editor.write().unwrap().detach();
    let who = gix::actor::Signature {
        name: "sigillr".into(),
        email: "registry@sigillr.test".into(),
        time: gix::date::Time::new(1_795_000_000, 0),
    };
    let mut commit = gix::objs::Commit {
        tree,
        parents: Default::default(),
        author: who.clone(),
        committer: who,
        encoding: None,
        message: "init sigillr\n".into(),
        extra_headers: Vec::new(),
    };
    signer.commit(&mut commit).unwrap();
    repo.write_object(&commit).unwrap().detach()
}

#[test]
fn commits_verify_with_git_cli() {
    tool("git");
    tool("ssh-keygen");
    let dir = tempfile::tempdir().unwrap();
    let signer = service_signer(dir.path());
    let signers = AllowedSigners::service(signer.public_key()).to_file();
    let repo_path = dir.path().join("registry.git");
    let repo = gix::init_bare(&repo_path).unwrap();

    let op = b"format: sigillr.op/v1\nseq: 1\nop: bind\n";
    let op_sig = signer.op(op).unwrap();
    let id = signed_commit(
        &repo,
        &signer,
        &[
            (layout::ALLOWED_SIGNERS, signers.as_bytes()),
            ("identities/2b/d8/alice/ops/000001.yaml", op),
            ("identities/2b/d8/alice/ops/000001.yaml.sig", &op_sig),
        ],
    );

    let signers_file = dir.path().join("allowed_signers");
    std::fs::write(&signers_file, &signers).unwrap();
    let out = run_tool(
        Command::new("git")
            .arg("-C")
            .arg(&repo_path)
            .arg("-c")
            .arg(format!(
                "gpg.ssh.allowedSignersFile={}",
                signers_file.display()
            ))
            .args(["verify-commit", "--raw", &id.to_string()]),
        TOOL_TIMEOUT,
    )
    .unwrap();
    assert!(
        out.status.success(),
        "git verify-commit refused: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let op_file = dir.path().join("000001.yaml");
    let sig_file = dir.path().join("000001.yaml.sig");
    std::fs::write(&op_file, op).unwrap();
    std::fs::write(&sig_file, &op_sig).unwrap();
    let out = run_tool_input(
        Command::new("ssh-keygen")
            .args(["-Y", "verify", "-n", OP_NAMESPACE, "-I", PRINCIPAL, "-f"])
            .arg(&signers_file)
            .arg("-s")
            .arg(&sig_file),
        &std::fs::read(&op_file).unwrap(),
        TOOL_TIMEOUT,
    )
    .unwrap();
    assert!(
        out.status.success(),
        "ssh-keygen -Y verify refused: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // a tampered op does not verify
    std::fs::write(&op_file, b"format: sigillr.op/v1\nseq: 2\n").unwrap();
    let out = run_tool_input(
        Command::new("ssh-keygen")
            .args(["-Y", "verify", "-n", OP_NAMESPACE, "-I", PRINCIPAL, "-f"])
            .arg(&signers_file)
            .arg("-s")
            .arg(&sig_file),
        &std::fs::read(&op_file).unwrap(),
        TOOL_TIMEOUT,
    )
    .unwrap();
    assert!(!out.status.success());
}

/// The same, on commits a `Registry` made: the root and a registration.
#[test]
fn registry_commits_verify_with_git_cli() {
    tool("git");
    let tr = sigillr_testkit::TempRegistry::new();
    let now = time::OffsetDateTime::now_utc();
    sigillr_testkit::fixtures::register_n(tr.registry(), 1, now);
    let signers_file = tr.scratch("allowed_signers");
    let trusted =
        AllowedSigners::service(Signer::load(tr.signing_key_path()).unwrap().public_key());
    std::fs::write(&signers_file, trusted.to_file()).unwrap();
    for c in [tr.root(), tr.registry().head()] {
        let out = run_tool(
            Command::new("git")
                .arg("-C")
                .arg(tr.path())
                .arg("-c")
                .arg(format!(
                    "gpg.ssh.allowedSignersFile={}",
                    signers_file.display()
                ))
                .args(["verify-commit", &c.to_string()]),
            TOOL_TIMEOUT,
        )
        .unwrap();
        assert!(
            out.status.success(),
            "git verify-commit refused {c}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// FTR-025 R-2: 300 registrations packed with deltas in two passes, the second merging both
/// packs: `git fsck --full --strict` and `git verify-pack` accept the result. Skipped, with a
/// message, when no git CLI is installed.
#[test]
fn delta_pack_passes_git_fsck() {
    use sigillr_store::{PackPolicy, Registry};
    use sigillr_testkit::TempRegistry;
    use sigillr_testkit::fixtures::register_request;
    use std::time::Duration;

    let have_git = run_tool(Command::new("git").arg("--version"), TOOL_TIMEOUT)
        .is_ok_and(|o| o.status.success());
    if !have_git {
        println!("skipped delta_pack_passes_git_fsck: the git CLI is not installed");
        return;
    }
    let now = time::OffsetDateTime::from_unix_timestamp(1_795_000_000).unwrap();
    let mut tr = TempRegistry::new();
    tr.close();
    let mut cfg = tr.config().clone();
    cfg.pack = PackPolicy {
        grace: Duration::ZERO,
        merge_min_age: Duration::ZERO,
        ..PackPolicy::default()
    };
    // syncs off (DEF-055): git checks the pack, not durability
    let reg = Registry::open(&cfg).unwrap().without_fsync();
    for i in 1..=150 {
        reg.register(register_request(i, now), now).unwrap();
    }
    let first = reg.housekeep().unwrap();
    assert!(first.deltas > 0, "{first:?}");
    for i in 151..=300 {
        reg.register(register_request(i, now), now).unwrap();
    }
    let second = reg.housekeep().unwrap();
    assert!(second.merged >= 2, "the second pass merges: {second:?}");
    assert!(second.deltas > 0, "{second:?}");
    let git = |args: &[&str]| {
        let out = run_tool(
            Command::new("git").arg("-C").arg(tr.path()).args(args),
            TOOL_TIMEOUT,
        )
        .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["fsck", "--full", "--strict", "--no-dangling"]);
    let mut idx: Vec<_> = std::fs::read_dir(tr.path().join("objects/pack"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "idx"))
        .collect();
    idx.sort();
    assert!(!idx.is_empty());
    for i in idx {
        git(&["verify-pack", i.to_str().unwrap()]);
    }
}
