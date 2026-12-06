//! Forged history for the sync tests (FTR-008): commits written straight into a registry's
//! repository, unsigned, signed by a foreign key, or signed siblings of the head, and the ref
//! moved under the service's feet. Also a loopback upstream serving `/registry.git`.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sigillr_model::CommitId;
use sigillr_store::Signer;

/// Opens a bare repository the way the store does.
pub fn open(repo: &Path) -> gix::Repository {
    gix::open_opts(repo, gix::open::Options::isolated()).expect("open the repository")
}

/// A commit whose tree is `parent`'s tree and whose parent is `parent`, signed by `signer`
/// (unsigned when `None`). Written loose; no ref moves.
pub fn commit_on(
    repo: &Path,
    parent: CommitId,
    signer: Option<&Signer>,
    message: &str,
) -> CommitId {
    let r = open(repo);
    let p = r.find_commit(parent.object_id()).expect("parent");
    let who = p
        .committer()
        .expect("committer")
        .to_owned()
        .expect("signature");
    let mut commit = gix::objs::Commit {
        tree: p.tree_id().expect("tree").detach(),
        parents: vec![parent.object_id()].into(),
        author: who.clone(),
        committer: who,
        encoding: None,
        message: message.into(),
        extra_headers: Vec::new(),
    };
    if let Some(s) = signer {
        s.commit(&mut commit).expect("sign");
    }
    CommitId::new(r.write_object(&commit).expect("write").detach())
}

/// A commit on `parent` whose tree is `parent`'s with `files` (path, bytes) added or replaced,
/// signed by `signer` (unsigned when `None`). Written loose; no ref moves (DEF-008's forged
/// restore notices).
pub fn commit_with_files(
    repo: &Path,
    parent: CommitId,
    files: &[(String, Vec<u8>)],
    signer: Option<&Signer>,
    message: &str,
) -> CommitId {
    let r = open(repo);
    let p = r.find_commit(parent.object_id()).expect("parent");
    let who = p
        .committer()
        .expect("committer")
        .to_owned()
        .expect("signature");
    let base: gix::objs::Tree = p.tree().expect("tree").decode().expect("decode").into();
    let mut editor = gix::objs::tree::Editor::new(base, &r.objects, gix::hash::Kind::Sha1);
    for (path, bytes) in files {
        let id = r.write_blob(bytes).expect("blob").detach();
        editor
            .upsert(path.split('/'), gix::objs::tree::EntryKind::Blob, id)
            .expect("upsert");
    }
    let tree = editor
        .write(|t| r.write_object(t).map(|id| id.detach()))
        .expect("tree");
    let mut commit = gix::objs::Commit {
        tree,
        parents: vec![parent.object_id()].into(),
        author: who.clone(),
        committer: who,
        encoding: None,
        message: message.into(),
        extra_headers: Vec::new(),
    };
    if let Some(s) = signer {
        s.commit(&mut commit).expect("sign");
    }
    CommitId::new(r.write_object(&commit).expect("write").detach())
}

/// The first parent of `id`.
pub fn parent_of(repo: &Path, id: CommitId) -> CommitId {
    let r = open(repo);
    let c = r.find_commit(id.object_id()).expect("commit");
    CommitId::new(c.parent_ids().next().expect("a parent").detach())
}

/// Points `refs/heads/main` at `id` by writing the ref file (as an attacker on the upstream's
/// disk would).
pub fn set_main(repo: &Path, id: CommitId) {
    std::fs::write(repo.join("refs/heads/main"), format!("{id}\n")).expect("write the ref");
}

/// The id of the blob at `path` in the tree of `at`.
pub fn blob_at(repo: &Path, at: CommitId, path: &str) -> gix::ObjectId {
    let r = open(repo);
    let tree = r
        .find_commit(at.object_id())
        .expect("commit")
        .tree()
        .expect("tree");
    tree.lookup_entry_by_path(path)
        .expect("lookup")
        .expect("entry")
        .object_id()
}

/// The loose file of `id` under `repo`.
pub fn loose_path(repo: &Path, id: &gix::ObjectId) -> PathBuf {
    let hex = id.to_hex().to_string();
    repo.join("objects").join(&hex[..2]).join(&hex[2..])
}

/// The zlib bytes of a loose blob holding `data` (made in a scratch repository).
pub fn loose_blob(data: &[u8]) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("tempdir");
    let r = gix::init_bare(dir.path()).expect("init");
    let id = r.write_blob(data).expect("write").detach();
    std::fs::read(loose_path(dir.path(), &id)).expect("read")
}

/// Every file under `dir`, relative, `/`-separated on every platform (DEF-044: the pack-kept
/// copy's checks name `pack/…`), and sorted.
pub fn files_under(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, d: &Path, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(d) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                out.push(
                    p.strip_prefix(base)
                        .expect("under")
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

/// An upstream on 127.0.0.1 serving `router`, counting requests.
pub struct Served {
    /// The listening address.
    pub addr: SocketAddr,
    /// Requests seen.
    pub requests: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl Served {
    /// Serves `app` on a fresh loopback port.
    pub async fn start(app: axum::Router) -> Served {
        let requests = Arc::new(AtomicU64::new(0));
        let counter = requests.clone();
        let app = app.layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    next.run(req).await
                }
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Served {
            addr,
            requests,
            task,
        }
    }

    /// The clone address.
    pub fn url(&self) -> String {
        format!("http://{}/registry.git", self.addr)
    }

    /// Requests seen so far.
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.task.abort();
    }
}
