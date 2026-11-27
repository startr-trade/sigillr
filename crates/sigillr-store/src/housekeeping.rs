//! Housekeeping: every `gc_every` commits, a background thread runs `git gc --auto --quiet` and
//! then `git update-server-info`, outside the write mutex. A failure is logged at `warn` and is
//! never fatal. Without `git` on `PATH`, one `warn` is logged at open and housekeeping is skipped.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::JoinHandle;

/// Schedules housekeeping for one registry.
pub(crate) struct Housekeeping {
    path: PathBuf,
    every: u32,
    git: bool,
    since: AtomicU32,
    running: Mutex<Option<JoinHandle<()>>>,
}

/// Whether `git` runs.
fn git_on_path() -> bool {
    Command::new("git")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs one git command in the repository; logs a failure at `warn`.
fn git(path: &Path, args: &[&str]) -> bool {
    match Command::new("git")
        .arg("-C")
        .arg(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(s) if s.success() => true,
        Ok(s) => {
            tracing::warn!(path = %path.display(), command = args[0], status = %s, "registry housekeeping failed");
            false
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), command = args[0], error = %e, "registry housekeeping did not run");
            false
        }
    }
}

/// One housekeeping pass, synchronously: `gc --auto --quiet`, then `update-server-info`.
pub fn run(path: &Path) -> bool {
    let gc = git(path, &["gc", "--auto", "--quiet"]);
    let info = git(path, &["update-server-info"]);
    gc && info
}

impl Housekeeping {
    /// `every == 0` disables it.
    pub(crate) fn new(path: &Path, every: u32) -> Housekeeping {
        let git = every > 0 && git_on_path();
        if every > 0 && !git {
            tracing::warn!(path = %path.display(), "git is not on PATH; registry housekeeping is skipped");
        }
        Housekeeping {
            path: path.to_owned(),
            every,
            git,
            since: AtomicU32::new(0),
            running: Mutex::new(None),
        }
    }

    /// Counts one commit; every `every` commits starts a pass in the background, unless the
    /// previous one is still running (then the next commit tries again).
    pub(crate) fn committed(&self) {
        if !self.git {
            return;
        }
        let n = self.since.fetch_add(1, Ordering::Relaxed) + 1;
        if n < self.every {
            return;
        }
        let mut running = self.running.lock().unwrap_or_else(|p| p.into_inner());
        if running.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        if let Some(h) = running.take() {
            let _ = h.join();
        }
        self.since.store(0, Ordering::Relaxed);
        let path = self.path.clone();
        *running = std::thread::Builder::new()
            .name("sigillr-housekeeping".into())
            .spawn(move || {
                run(&path);
            })
            .ok();
    }

    /// Waits for a pass in progress, if any.
    pub(crate) fn wait(&self) {
        let h = self
            .running
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(h) = h {
            let _ = h.join();
        }
    }
}

impl Drop for Housekeeping {
    fn drop(&mut self) {
        self.wait();
    }
}
