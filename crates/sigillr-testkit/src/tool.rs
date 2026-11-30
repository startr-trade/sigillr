//! Outside programs in tests, with a timeout (DEF-030 R-4).
//!
//! Every test and testkit function that runs a program other than the crate's own binaries or
//! cargo (git, ssh-keygen, openssl, docker, pg_dump, …) runs it through [`run_tool`] or
//! [`run_tool_input`], so a program that hangs fails the test with its name after the timeout
//! instead of stopping the run. The architecture test `outside_tools_in_tests_have_a_timeout`
//! holds every test to it. Standard library only.

use std::io::{self, Read, Write};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// How long an outside tool may run unless the caller gives another limit.
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a `docker run` may take, which pulls its image first when it is not there yet.
pub const PULL_TIMEOUT: Duration = Duration::from_secs(600);

/// Runs `cmd` to completion like [`Command::output`] (stdin empty, stdout and stderr captured),
/// but kills it and returns an error of kind [`io::ErrorKind::TimedOut`] that names the program
/// when it has not finished within `timeout`. A program that cannot start returns the spawn
/// error unchanged (`NotFound` when it is not installed).
pub fn run_tool(cmd: &mut Command, timeout: Duration) -> io::Result<Output> {
    run(cmd, None, timeout)
}

/// [`run_tool`], with `input` written to the program's stdin.
pub fn run_tool_input(cmd: &mut Command, input: &[u8], timeout: Duration) -> io::Result<Output> {
    run(cmd, Some(input), timeout)
}

fn run(cmd: &mut Command, input: Option<&[u8]>, timeout: Duration) -> io::Result<Output> {
    let deadline = Instant::now() + timeout;
    let name = cmd.get_program().to_string_lossy().into_owned();
    let timed_out = |what: &str| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "`{name}` {what} within {} s; it was killed",
                timeout.as_secs_f64()
            ),
        )
    };
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
        let bytes = bytes.to_vec();
        // a program that stops reading closes the pipe; its exit status tells the caller
        thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        });
    }
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let mut pause = Duration::from_millis(1);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(timed_out("did not finish"));
        }
        thread::sleep(pause.min(deadline.saturating_duration_since(Instant::now())));
        pause = (pause * 2).min(Duration::from_millis(50));
    };
    // a program it started may still hold the pipes open; the deadline covers that wait, too
    let mut collect = |rx: mpsc::Receiver<Vec<u8>>| {
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| timed_out("left its output open"))
    };
    Ok(Output {
        status,
        stdout: collect(stdout)?,
        stderr: collect(stderr)?,
    })
}

/// Reads `pipe` to its end on a thread of its own, so a full pipe never blocks the program.
fn drain(pipe: Option<impl Read + Send + 'static>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = vec![];
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shell command line, for `sh -c` or `cmd /C`.
    fn shell(line: &str) -> Command {
        if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", line]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", line]);
            c
        }
    }

    #[test]
    fn run_tool_returns_status_and_output() {
        let line = if cfg!(windows) {
            "echo out& echo err 1>&2& exit /b 3"
        } else {
            "echo out; echo err >&2; exit 3"
        };
        let out = run_tool(&mut shell(line), TOOL_TIMEOUT).expect("runs");
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "out");
        assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "err");
    }

    #[test]
    fn run_tool_kills_a_hang_and_names_the_tool() {
        let (mut cmd, name) = if cfg!(windows) {
            let mut c = Command::new("ping");
            c.args(["-n", "60", "127.0.0.1"]);
            (c, "ping")
        } else {
            let mut c = Command::new("sleep");
            c.arg("60");
            (c, "sleep")
        };
        let started = Instant::now();
        let err = run_tool(&mut cmd, Duration::from_millis(300)).expect_err("times out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains(&format!("`{name}`")), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn run_tool_input_feeds_stdin() {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("findstr");
            c.arg("^");
            c
        } else {
            Command::new("cat")
        };
        let out = run_tool_input(&mut cmd, b"fed\n", TOOL_TIMEOUT).expect("runs");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "fed");
        // without input, stdin is empty: the program does not wait for it
        let out = run_tool(&mut cmd, TOOL_TIMEOUT).expect("runs");
        assert!(String::from_utf8_lossy(&out.stdout).trim().is_empty());
    }

    #[test]
    fn missing_tool_is_not_found() {
        let err = run_tool(&mut Command::new("sigillr-no-such-tool"), TOOL_TIMEOUT)
            .expect_err("not installed");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
