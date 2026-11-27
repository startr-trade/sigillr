//! [`Registry`]: the only writer of the registry repository.
//!
//! One writer per repository, enforced by an exclusive lock on `<path>/sigillr.lock`; inside the
//! process, writes are serialised by a mutex. Every commit is signed with the service key and
//! moves `refs/heads/main` by compare-and-swap only: there is no reset, force, amend or delete.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use gix::ObjectId;
use gix::refs::Target;
use gix::refs::transaction::{Change, LogChange, PreviousValue, RefEdit, RefLog};
use sigillr_model::names;
use sigillr_model::{
    Bound, By, CommitId, Fingerprint, IdentityRecord, Issuer, KeyRecord, KeyStatus, KeyType,
    KeyUsage, Kind, Mapping, OpKind, Pseudonym, Revocation, UserId,
};
use time::OffsetDateTime;

use crate::edit::Edit;
use crate::error::{StoreError, git};
use crate::housekeeping::Housekeeping;
use crate::layout;
use crate::reader::{MAIN, Reader};
use crate::sign::{AllowedSigners, SignError, Signer};

/// The lock file a writer holds, inside the repository directory.
pub const LOCK_FILE: &str = "sigillr.lock";
/// The last verified commit, a local file inside the repository directory (never in git).
pub const VERIFIED_MARKER: &str = "sigillr-verified";

/// Where the registry is and how it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryConfig {
    /// The bare repository directory (`SIGILLR_REGISTRY_PATH`).
    pub path: PathBuf,
    /// The OpenSSH Ed25519 private key file (`SIGILLR_REGISTRY_SIGNING_KEY_FILE`).
    pub signing_key: PathBuf,
    /// An allowed-signers file of keys also trusted, for rotation; default none.
    pub extra_signers: Option<PathBuf>,
    /// This instance's `SIGILLR_PUBLIC_ORIGIN`; `init` records it and `open` checks it.
    pub origin: String,
    /// The committer host (the host of `SIGILLR_PUBLIC_ORIGIN`).
    pub committer_host: String,
    /// Housekeeping runs every this many commits (`SIGILLR_REGISTRY_GC_EVERY`).
    pub gc_every: u32,
}

/// A registration request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    /// The new user_id.
    pub user_id: UserId,
    /// Person or organisation.
    pub kind: Kind,
    /// The pseudonym, if any.
    pub pseudonym: Option<Pseudonym>,
    /// Tags (FEAT-047's rules).
    pub tags: Vec<String>,
    /// The first key.
    pub key: NewKey,
    /// The publication notice the user acknowledged (FEAT-037): pushes op 1 `acknowledge`.
    pub notice_version: Option<u32>,
}

/// A key to bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKey {
    /// Its fingerprint.
    pub fingerprint: Fingerprint,
    /// The public key (PEM SPKI for X.509).
    pub public_key: String,
    /// `ecdsa-p256`, `ed25519`, …
    pub algorithm: String,
    /// X.509, SSH or OpenPGP.
    pub key_type: KeyType,
    /// Login or signing.
    pub usage: KeyUsage,
    /// Start of validity.
    pub not_before: OffsetDateTime,
    /// End of validity, if any.
    pub not_after: Option<OffsetDateTime>,
    /// The certificate's issuer.
    pub issuer: Issuer,
    /// OpenPGP signing subkeys.
    pub subkeys: Vec<Fingerprint>,
}

/// What a commit did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    /// The new head.
    pub commit: CommitId,
    /// The head it replaced (its only parent).
    pub parent: CommitId,
    /// The identities it changed.
    pub changed: Vec<UserId>,
}

struct WriteState {
    /// The last head this registry verified or wrote.
    head: CommitId,
}

/// The registry writer. `Send + Sync`; writes are serialised inside.
pub struct Registry {
    cfg: RegistryConfig,
    reader: Reader,
    signer: Signer,
    write: Mutex<WriteState>,
    head: RwLock<CommitId>,
    housekeeping: Housekeeping,
    metrics: sigillr_telemetry::Metrics,
    _lock: File,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("path", &self.cfg.path)
            .field("head", &self.head())
            .finish_non_exhaustive()
    }
}

fn load_signer(path: &Path) -> Result<Signer, StoreError> {
    Signer::load(path).map_err(|e| match e {
        SignError::Io(e) => StoreError::Io(e),
        _ => StoreError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "signing key must be an OpenSSH Ed25519 key",
        )),
    })
}

fn trusted_signers(cfg: &RegistryConfig, signer: &Signer) -> Result<AllowedSigners, StoreError> {
    let mut trusted = AllowedSigners::service(signer.public_key());
    if let Some(extra) = &cfg.extra_signers {
        trusted.extend(AllowedSigners::read(extra)?);
    }
    Ok(trusted)
}

fn signature(cfg: &RegistryConfig, now: OffsetDateTime) -> gix::actor::Signature {
    gix::actor::Signature {
        name: "sigillr".into(),
        email: format!("registry@{}", cfg.committer_host).into(),
        time: gix::date::Time::new(now.unix_timestamp(), 0),
    }
}

/// The one place `refs/heads/main` is moved: a compare-and-swap with a reflog entry.
fn move_main(
    repo: &gix::Repository,
    who: &gix::actor::Signature,
    expected: PreviousValue,
    new: ObjectId,
    message: &str,
) -> Result<(), StoreError> {
    let edit = RefEdit {
        change: Change::Update {
            log: LogChange {
                mode: RefLog::AndReference,
                force_create_reflog: true,
                message: message.into(),
            },
            expected,
            new: Target::Object(new),
        },
        name: MAIN.try_into().map_err(git)?,
        deref: false,
    };
    let mut time = gix::date::parse::TimeBuf::default();
    repo.edit_references_as([edit], Some(who.to_ref(&mut time)))
        .map_err(git)?;
    Ok(())
}

fn write_marker(path: &Path, head: CommitId) -> Result<(), StoreError> {
    let tmp = path.join(format!("{VERIFIED_MARKER}.tmp"));
    {
        let mut f = File::create(&tmp)?;
        io::Write::write_all(&mut f, format!("{head}\n").as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path.join(VERIFIED_MARKER))?;
    sync_dir(path);
    Ok(())
}

fn read_marker(path: &Path) -> Option<CommitId> {
    std::fs::read_to_string(path.join(VERIFIED_MARKER))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// fsync a directory, on Unix only (elsewhere it is not supported).
fn sync_dir(_dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(_dir) {
        let _ = d.sync_all();
    }
}

/// fsync the loose object file of `id`, if the object is loose.
fn sync_object(objects: &Path, id: &gix::oid) {
    let hex = id.to_hex().to_string();
    let dir = objects.join(&hex[..2]);
    if let Ok(f) = File::open(dir.join(&hex[2..])) {
        let _ = f.sync_all();
        sync_dir(&dir);
    }
}

fn message(kinds: &[OpKind], user_id: &UserId) -> String {
    let head = kinds.last().map_or("edit", |k| k.as_str());
    let mut m = format!("{head} {user_id}\n\n");
    for k in kinds {
        m.push_str(&format!("Sigillr-Op: {k}\nSigillr-User: {user_id}\n"));
    }
    m
}

impl Registry {
    /// Creates the registry in an empty or missing directory: a bare repository whose `main`
    /// holds one signed root commit (README, `.sigillr/format`, `.sigillr/allowed_signers`).
    pub fn init(cfg: &RegistryConfig) -> Result<CommitId, StoreError> {
        if cfg.path.exists() && std::fs::read_dir(&cfg.path)?.next().is_some() {
            return Err(StoreError::AlreadyInitialised);
        }
        let signer = load_signer(&cfg.signing_key)?;
        std::fs::create_dir_all(&cfg.path)?;
        gix::init_bare(&cfg.path).map_err(git)?;
        std::fs::write(cfg.path.join("HEAD"), format!("ref: {MAIN}\n"))?;
        // keep a reflog of main in this bare repository: every entry is a fast-forward (R-4)
        let config = cfg.path.join("config");
        let mut text = std::fs::read_to_string(&config)?;
        text.push_str("[core]\n\tlogAllRefUpdates = true\n");
        std::fs::write(&config, text)?;
        let repo = gix::open_opts(&cfg.path, gix::open::Options::isolated()).map_err(git)?;

        let signers = AllowedSigners::service(signer.public_key()).to_file();
        let files: [(&str, Vec<u8>); 3] = [
            (layout::README, layout::readme(&cfg.origin).into_bytes()),
            (
                layout::FORMAT,
                layout::format_file(&cfg.origin).into_bytes(),
            ),
            (layout::ALLOWED_SIGNERS, signers.into_bytes()),
        ];
        let mut editor = repo
            .edit_tree(ObjectId::empty_tree(gix::hash::Kind::Sha1))
            .map_err(git)?;
        let objects = cfg.path.join("objects");
        for (path, bytes) in &files {
            let id = repo.write_blob(bytes).map_err(git)?.detach();
            sync_object(&objects, &id);
            editor
                .upsert(*path, gix::objs::tree::EntryKind::Blob, id)
                .map_err(git)?;
        }
        let tree = editor.write().map_err(git)?.detach();
        sync_object(&objects, &tree);
        let tree_obj = repo.find_tree(tree).map_err(git)?;
        if let Some(e) = tree_obj.lookup_entry_by_path(".sigillr").map_err(git)? {
            sync_object(&objects, &e.object_id());
        }
        let now = OffsetDateTime::now_utc();
        let who = signature(cfg, now);
        let mut commit = gix::objs::Commit {
            tree,
            parents: Default::default(),
            author: who.clone(),
            committer: who.clone(),
            encoding: None,
            message: "init registry\n\nSigillr-Op: init\n".into(),
            extra_headers: Vec::new(),
        };
        signer
            .commit(&mut commit)
            .map_err(|e| StoreError::Git(e.to_string()))?;
        let id = repo.write_object(&commit).map_err(git)?.detach();
        sync_object(&objects, &id);
        move_main(
            &repo,
            &who,
            PreviousValue::MustNotExist,
            id,
            "sigillr: init",
        )?;
        sync_ref(&cfg.path);
        let root = CommitId::new(id);
        write_marker(&cfg.path, root)?;
        Ok(root)
    }

    /// Opens the registry for writing: takes the lock, checks `.sigillr/format` and the
    /// instance origin, and verifies the chain from the last verified commit to head (R-3).
    pub fn open(cfg: &RegistryConfig) -> Result<Registry, StoreError> {
        if !cfg.path.join("HEAD").exists() {
            return Err(StoreError::NotInitialised);
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(cfg.path.join(LOCK_FILE))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(StoreError::Locked),
            Err(std::fs::TryLockError::Error(e)) => return Err(StoreError::Io(e)),
        }
        let signer = load_signer(&cfg.signing_key)?;
        let trusted = trusted_signers(cfg, &signer)?;
        let reader = Reader::open(&cfg.path, &trusted)?;
        let head = reader.head()?;
        let origin = reader.snapshot(head)?.origin()?;
        if origin != cfg.origin {
            return Err(StoreError::InstanceMismatch {
                registry: origin,
                configured: cfg.origin.clone(),
            });
        }
        let marker = read_marker(&cfg.path);
        let n = reader.verify_chain(marker, head)?;
        tracing::info!(path = %cfg.path.display(), %head, verified = n, "registry opened");
        write_marker(&cfg.path, head)?;
        Ok(Registry {
            cfg: cfg.clone(),
            reader,
            signer,
            write: Mutex::new(WriteState { head }),
            head: RwLock::new(head),
            housekeeping: Housekeeping::new(&cfg.path, cfg.gc_every),
            metrics: sigillr_telemetry::Metrics::noop(),
            _lock: lock,
        })
    }

    /// Sets the recorders; until then nothing is recorded.
    pub fn set_metrics(&mut self, m: sigillr_telemetry::Metrics) {
        self.metrics = m;
    }

    /// The head this registry last verified or wrote.
    pub fn head(&self) -> CommitId {
        *self.head.read().unwrap_or_else(|p| p.into_inner())
    }

    /// Waits for a housekeeping pass in progress, if any.
    pub fn wait_for_housekeeping(&self) {
        self.housekeeping.wait();
    }

    /// The verifying reader over the same repository.
    pub fn reader(&self) -> &Reader {
        &self.reader
    }

    /// Its configuration.
    pub fn config(&self) -> &RegistryConfig {
        &self.cfg
    }

    /// Registers an identity with its first key, in one signed commit (R-1): `identity.yaml`
    /// (self-asserted, R-2), the key file, the fingerprint file, op 1 `acknowledge` when
    /// `notice_version` is given, and the `bind` op with its signature.
    pub fn register(&self, req: Register, now: OffsetDateTime) -> Result<Committed, StoreError> {
        let Register {
            user_id,
            kind,
            pseudonym,
            tags,
            key,
            notice_version,
        } = req;
        // the naming rules of FEAT-013: an email-like or otherwise refused name never reaches git
        let user_id = names::check_user_id(user_id.as_str()).map_err(StoreError::NameRefused)?;
        let pseudonym = match pseudonym {
            Some(p) => Some(names::check_pseudonym(p.as_str()).map_err(StoreError::NameRefused)?),
            None => None,
        };
        let uid = user_id.clone();
        self.commit(&user_id, now, move |e| {
            if e.identity().is_some() || e.snapshot().exists(&layout::identity_dir(&uid))? {
                return Err(StoreError::UserIdTaken(uid));
            }
            if let Some(owner) = e.snapshot().owner_of(&key.fingerprint)? {
                return Err(StoreError::KeyAlreadyBound { owner });
            }
            // IdentityRecord::new sets proofing and status (R-2); with no pseudonym the field is
            // cleared afterwards
            let record = match pseudonym {
                Some(p) => IdentityRecord::new(uid.clone(), kind, p, tags, now),
                None => {
                    let p = Pseudonym::from_registry(uid.as_str())
                        .map_err(|e| StoreError::Git(e.to_string()))?;
                    let mut r = IdentityRecord::new(uid.clone(), kind, p, tags, now);
                    r.pseudonym = None;
                    r
                }
            };
            e.put_identity(record)?;
            if let Some(v) = notice_version {
                let mut detail = Mapping::new();
                detail.insert("notice_version", v);
                e.push_op(OpKind::ACKNOWLEDGE, By::User, None, detail)?;
            }
            let seq = e.push_op(
                OpKind::BIND,
                By::User,
                Some(key.fingerprint),
                Mapping::new(),
            )?;
            e.put_key(KeyRecord {
                fingerprint: key.fingerprint,
                key_type: key.key_type,
                usage: key.usage,
                algorithm: key.algorithm,
                public_key: key.public_key,
                not_before: key.not_before,
                not_after: key.not_after,
                issuer: key.issuer,
                status: KeyStatus::Active,
                bound: Bound { at: now, op: seq },
                revoked: None,
                subkeys: key.subkeys,
            })
        })
    }

    /// Revokes one of the identity's keys: sets `status: revoked` and `revoked`, and pushes a
    /// `revoke` op (`detail.reason`, `detail.authorised_by` when given, `detail.issuer` for a
    /// CA), in one commit.
    pub fn revoke_key(
        &self,
        user_id: &UserId,
        fp: &Fingerprint,
        by: By,
        reason: &str,
        authorised_by: Option<&Fingerprint>,
        now: OffsetDateTime,
    ) -> Result<Committed, StoreError> {
        let committed = self.commit(user_id, now, |e| {
            if e.identity().is_none() {
                return Err(StoreError::UnknownIdentity(user_id.clone()));
            }
            let mut key = e.key(fp).cloned().ok_or(StoreError::UnknownKey(*fp))?;
            if key.status == KeyStatus::Revoked {
                return Err(StoreError::KeyAlreadyRevoked);
            }
            let mut detail = Mapping::new();
            detail.insert("reason", reason);
            if let Some(a) = authorised_by {
                detail.insert("authorised_by", a.to_string());
            }
            if by == By::Ca
                && let Issuer::Ca { dn } = &key.issuer
            {
                detail.insert("issuer", dn.as_str());
            }
            let seq = e.push_op(OpKind::REVOKE, by, Some(*fp), detail)?;
            key.status = KeyStatus::Revoked;
            key.revoked = Some(Revocation {
                at: now,
                by,
                reason: reason.to_owned(),
                op: seq,
            });
            e.put_key(key)
        })?;
        match by {
            By::User => self.metrics.revocation(sigillr_telemetry::RevokedBy::User),
            By::Ca => self.metrics.revocation(sigillr_telemetry::RevokedBy::Ca),
            _ => {}
        }
        Ok(committed)
    }

    /// The extension point every write goes through: under the write mutex, re-reads head and
    /// verifies any commit not yet seen, builds the edit with `f` against head, and writes one
    /// signed commit that moves head by compare-and-swap. If `f` fails nothing is written.
    pub fn commit(
        &self,
        user_id: &UserId,
        now: OffsetDateTime,
        f: impl FnOnce(&mut Edit<'_>) -> Result<(), StoreError>,
    ) -> Result<Committed, StoreError> {
        let mut state = self.write.lock().unwrap_or_else(|p| p.into_inner());
        // 1. old head; anything not seen is verified first (a tampered ref fails here)
        let old = self.reader.head()?;
        if old != state.head {
            self.reader.verify_chain(Some(state.head), old)?;
        }
        // 2. the edit, against Snapshot(old)
        let snap = self.reader.snapshot(old)?;
        let mut edit = Edit::new(&snap, &self.signer, user_id.clone(), now)?;
        f(&mut edit)?;
        // 3-4. blobs (records and ops serialised and signed as staged), then the tree
        let repo = self.reader.repo();
        let objects = self.cfg.path.join("objects");
        let base_tree = repo
            .find_commit(old.object_id())
            .map_err(git)?
            .tree_id()
            .map_err(git)?
            .detach();
        let mut editor = repo.edit_tree(base_tree).map_err(git)?;
        let mut dirs: Vec<&str> = Vec::new();
        for (path, bytes) in edit.staged() {
            let id = repo.write_blob(bytes).map_err(git)?.detach();
            sync_object(&objects, &id);
            editor
                .upsert(path.as_str(), gix::objs::tree::EntryKind::Blob, id)
                .map_err(git)?;
            let mut p = path.as_str();
            while let Some((d, _)) = p.rsplit_once('/') {
                dirs.push(d);
                p = d;
            }
        }
        let tree = editor.write().map_err(git)?.detach();
        sync_object(&objects, &tree);
        dirs.sort_unstable();
        dirs.dedup();
        let tree_obj = repo.find_tree(tree).map_err(git)?;
        for d in dirs {
            if let Some(e) = tree_obj.lookup_entry_by_path(d).map_err(git)? {
                sync_object(&objects, &e.object_id());
            }
        }
        // 5-6. the commit, signed
        let who = signature(&self.cfg, now);
        let mut commit = gix::objs::Commit {
            tree,
            parents: std::iter::once(old.object_id()).collect(),
            author: who.clone(),
            committer: who.clone(),
            encoding: None,
            message: message(edit.pushed(), user_id).into(),
            extra_headers: Vec::new(),
        };
        self.signer
            .commit(&mut commit)
            .map_err(|e| StoreError::Git(e.to_string()))?;
        let id = repo.write_object(&commit).map_err(git)?.detach();
        sync_object(&objects, &id);
        // 7. compare-and-swap of refs/heads/main (R-4)
        let head_op = edit.pushed().last().map_or("edit", |k| k.as_str());
        let reflog = format!("sigillr: {head_op} {user_id}");
        if let Err(e) = move_main(
            &repo,
            &who,
            PreviousValue::MustExistAndMatch(Target::Object(old.object_id())),
            id,
            &reflog,
        ) {
            let found = self.reader.head()?;
            if found != old {
                return Err(StoreError::NotFastForward {
                    expected: old,
                    found,
                });
            }
            return Err(e);
        }
        // 8. durability
        sync_ref(&self.cfg.path);
        // 9. the verified marker
        let new = CommitId::new(id);
        state.head = new;
        *self.head.write().unwrap_or_else(|p| p.into_inner()) = new;
        write_marker(&self.cfg.path, new)?;
        // 10. housekeeping, in the background and outside this mutex's work
        self.housekeeping.committed();
        Ok(Committed {
            commit: new,
            parent: old,
            changed: vec![user_id.clone()],
        })
    }
}

/// fsync the ref file and its reflog.
fn sync_ref(path: &Path) {
    for p in [path.join(MAIN), path.join("logs").join(MAIN)] {
        if let Ok(f) = File::open(&p) {
            let _ = f.sync_all();
        }
    }
    sync_dir(&path.join("refs/heads"));
}
