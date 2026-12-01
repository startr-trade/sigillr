//! The start file (FTR-024): while `sigillr serve` starts, the progress counter is written to a
//! file in the temporary directory every few seconds, and `sigillr healthcheck --live` reads it,
//! so a start that makes progress is never taken for a stalled one however long it runs.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sigillr_telemetry::{Progress, ProgressSnapshot};

/// The start file's name, in the temporary directory.
pub const START_FILE: &str = "sigillr-start.json";
/// How often the start file is written.
pub const START_FILE_EVERY: Duration = Duration::from_secs(5);

/// Where the start file is: `$TMPDIR/sigillr-start.json`. The service and the live check read
/// the same environment, so they agree on it.
pub fn start_file_path() -> PathBuf {
    std::env::temp_dir().join(START_FILE)
}

/// What the start file holds, as one JSON line.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct StartRecord {
    /// The phase: `starting`, `registry` or `index`.
    pub phase: String,
    /// Items done in the phase.
    pub done: u64,
    /// Items to do in the phase; 0 when unknown.
    pub total: u64,
    /// Unix seconds when the phase, the count or the beats last changed.
    pub moved_at: u64,
    /// Unix seconds when this line was written.
    pub written_at: u64,
}

impl StartRecord {
    /// Reads and parses the start file at `path`; `None` if it is missing or does not parse.
    pub fn read(path: &Path) -> Option<StartRecord> {
        let text = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(text.trim()).ok()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The writer of the start file: a task that stops and removes the file in [`StartFile::finish`].
pub struct StartFile {
    task: tokio::task::JoinHandle<()>,
    stop: Arc<tokio::sync::Notify>,
    path: PathBuf,
}

impl StartFile {
    /// Writes the file at once and then every `every`, from `progress`. Needs a tokio runtime.
    pub fn spawn(path: PathBuf, progress: Progress, every: Duration) -> StartFile {
        let stop = Arc::new(tokio::sync::Notify::new());
        let task = {
            let (path, stop) = (path.clone(), Arc::clone(&stop));
            tokio::spawn(async move {
                let mut warned = false;
                let mut last: Option<ProgressSnapshot> = None;
                let mut moved_at = unix_now();
                loop {
                    let snap = progress.snapshot();
                    if last != Some(snap) {
                        last = Some(snap);
                        moved_at = unix_now();
                    }
                    let record = StartRecord {
                        phase: snap.phase.as_str().to_owned(),
                        done: snap.done,
                        total: snap.total,
                        moved_at,
                        written_at: unix_now(),
                    };
                    if let Err(e) = write_atomically(&path, &record)
                        && !warned
                    {
                        warned = true;
                        tracing::warn!(error = %e, "start progress file not written; the live check relies on /readyz");
                    }
                    tokio::select! {
                        () = tokio::time::sleep(every) => {}
                        () = stop.notified() => return,
                    }
                }
            })
        };
        StartFile { task, stop, path }
    }

    /// Stops the writer and removes the file; a missing file is not an error.
    pub async fn finish(self) {
        self.stop.notify_one();
        let _ = self.task.await;
        let _ = std::fs::remove_file(&self.path);
    }
}

fn write_atomically(path: &Path, record: &StartRecord) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let line = serde_json::to_string(record).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, format!("{line}\n"))?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigillr_telemetry::StartPhase;

    /// FTR-024 R-2. A start file that cannot be written does not stop the start: `finish`
    /// returns and nothing panics.
    #[tokio::test]
    async fn start_file_failure_does_not_stop_start() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("missing").join(START_FILE);
        let file = StartFile::spawn(path.clone(), Progress::new(), Duration::from_millis(20));
        tokio::time::sleep(Duration::from_millis(100)).await;
        file.finish().await;
        assert!(!path.exists());
    }

    /// The file holds the phase and counts, and `finish` removes it.
    #[tokio::test]
    async fn start_file_is_written_and_removed() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join(START_FILE);
        let progress = Progress::new();
        progress.enter(StartPhase::Registry);
        progress.set_total(9);
        progress.add(3);
        let file = StartFile::spawn(path.clone(), progress, Duration::from_millis(20));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let r = StartRecord::read(&path).expect("a record");
        assert_eq!((r.phase.as_str(), r.done, r.total), ("registry", 3, 9));
        assert!(r.moved_at <= r.written_at);
        file.finish().await;
        assert!(!path.exists());
    }
}
