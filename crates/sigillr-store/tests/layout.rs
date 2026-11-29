//! FTR-015: the registry's two levels of hash buckets, and the refusal of another layout scheme.

use sigillr_model::{CommitId, OpSeq, UserId};
use sigillr_store::sign::Signer;
use sigillr_store::{Registry, StoreError, layout};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::tamper;
use time::OffsetDateTime;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-11-29 10:00:00 UTC);

fn register(
    reg: &Registry,
    i: usize,
    name: &str,
) -> (UserId, sigillr_model::Fingerprint, CommitId) {
    let user_id = UserId::from_registry(name).unwrap();
    let req = sigillr_store::Register {
        user_id: user_id.clone(),
        ..register_request(i, NOW)
    };
    let fp = req.key.fingerprint;
    let c = reg.register(req, NOW).unwrap();
    (user_id, fp, c.commit)
}

/// The bytes of the blob at `path` in `commit`, read with gix directly (not through the store).
fn blob(tr: &TempRegistry, commit: CommitId, path: &str) -> Vec<u8> {
    let id = tamper::blob_at(tr.path(), commit, path);
    let repo = gix::open(tr.path()).unwrap();
    repo.find_object(id).unwrap().data.clone()
}

#[test]
fn registered_identity_is_found_under_two_bucket_levels() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let root = reg.head();
    let (alice, fp, c1) = register(reg, 1, "alice");

    // SHA-256("alice") = 2bd806c9...: the identity is under identities/2b/d8/alice/
    let hex = fp.hex();
    let fp_path = format!(
        "fingerprints/{}/{}/{}",
        &hex[..2],
        &hex[2..4],
        fp.file_name()
    );
    for path in [
        "identities/2b/d8/alice/identity.yaml".to_owned(),
        format!("identities/2b/d8/alice/keys/{}.yaml", fp.file_name()),
        "identities/2b/d8/alice/ops/000001.yaml".to_owned(),
        "identities/2b/d8/alice/ops/000001.yaml.sig".to_owned(),
        fp_path.clone(),
    ] {
        tamper::blob_at(tr.path(), c1, &path);
    }
    assert_eq!(blob(&tr, c1, &fp_path), b"alice\n".to_vec());
    assert_eq!(
        layout::op_file(&alice, OpSeq::FIRST),
        "identities/2b/d8/alice/ops/000001.yaml"
    );
    assert_eq!(
        blob(&tr, c1, layout::FORMAT),
        layout::format_file(sigillr_testkit::TEST_ORIGIN).into_bytes()
    );
    assert!(
        String::from_utf8(blob(&tr, c1, layout::FORMAT))
            .unwrap()
            .contains("\nlayout: C\n")
    );

    let reader = reg.reader();
    assert_eq!(
        reader.snapshot(c1).unwrap().user_ids().unwrap(),
        vec![alice.clone()]
    );
    assert_eq!(
        reader.changed_identities(root, c1).unwrap(),
        vec![alice.clone()]
    );
    assert_eq!(
        reader.snapshot(c1).unwrap().owner_of(&fp).unwrap(),
        Some(alice.clone())
    );

    // a second identity: the walkers see both, and the diff only the new one
    let (bob, _, c2) = register(reg, 2, "bob");
    let mut both = reader.snapshot(c2).unwrap().user_ids().unwrap();
    both.sort_by(|x, y| x.as_str().cmp(y.as_str()));
    assert_eq!(both, vec![alice.clone(), bob.clone()]);
    assert_eq!(
        reader.changed_identities(c1, c2).unwrap(),
        vec![bob.clone()]
    );
    assert_eq!(
        reader.changed_identities(root, c2).unwrap(),
        vec![alice, bob]
    );
    assert!(reader.changed_identities(c2, c2).unwrap().is_empty());
}

#[test]
fn reader_refuses_registry_of_other_layout_scheme() {
    let mut tr = TempRegistry::new();
    let root = tr.root();
    tr.close();

    // a commit signed by the service key whose format file names scheme B, as a development
    // build before FTR-015 wrote it
    let old = format!(
        "{}\nlayout: B\norigin: {}\n",
        layout::FORMAT_VERSION,
        sigillr_testkit::TEST_ORIGIN
    );
    let repo = gix::open(tr.path()).unwrap();
    let parent = repo.find_commit(root.object_id()).unwrap();
    let who = parent.committer().unwrap().to_owned().unwrap();
    let base: gix::objs::Tree = parent.tree().unwrap().decode().unwrap().into();
    let mut editor = gix::objs::tree::Editor::new(base, &repo.objects, gix::hash::Kind::Sha1);
    let id = repo.write_blob(old.as_bytes()).unwrap().detach();
    editor
        .upsert(
            layout::FORMAT.split('/'),
            gix::objs::tree::EntryKind::Blob,
            id,
        )
        .unwrap();
    let tree = editor
        .write(|t| repo.write_object(t).map(|id| id.detach()))
        .unwrap();
    let mut commit = gix::objs::Commit {
        tree,
        parents: vec![root.object_id()].into(),
        author: who.clone(),
        committer: who,
        encoding: None,
        message: "scheme B\n".into(),
        extra_headers: Vec::new(),
    };
    Signer::load(tr.signing_key_path())
        .unwrap()
        .commit(&mut commit)
        .unwrap();
    let head = CommitId::new(repo.write_object(&commit).unwrap().detach());
    tamper::rewind_main(tr.path(), head);

    let check = |r: Result<(), StoreError>| match r {
        Err(e @ StoreError::LayoutMismatch { .. }) => {
            let StoreError::LayoutMismatch { found, expected } = &e else {
                unreachable!()
            };
            assert_eq!((found.as_str(), *expected), ("B", "C"));
            let msg = e.to_string();
            assert!(msg.contains("`B`") && msg.contains("`C`"), "{msg}");
        }
        other => panic!("expected LayoutMismatch, got {other:?}"),
    };
    // the store refuses to open it, and a reader refuses its format
    check(tr.reopen());
    let trusted = sigillr_store::sign::AllowedSigners::service(
        Signer::load(tr.signing_key_path()).unwrap().public_key(),
    );
    let reader = sigillr_store::Reader::open(tr.path(), &trusted).unwrap();
    let h = reader.head().unwrap();
    assert_eq!(h, head);
    check(reader.snapshot(h).unwrap().format().map(|_| ()));
}
