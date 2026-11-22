//! The container image, its release jobs, its scan exceptions and the reference deployment (FEAT-023).

use sigillr_archtest::read;
use std::collections::BTreeMap;

struct Job {
    needs: Vec<String>,
    body: String,
}

/// The jobs of a workflow: name -> (`needs`, raw text), read by indentation (no YAML dependency).
fn jobs(text: &str) -> BTreeMap<String, Job> {
    let mut out: BTreeMap<String, Job> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_jobs = false;
    for line in text.lines() {
        if line.starts_with("jobs:") {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':') {
            let name = line.trim().trim_end_matches(':').to_string();
            out.insert(
                name.clone(),
                Job {
                    needs: vec![],
                    body: String::new(),
                },
            );
            current = Some(name);
            continue;
        }
        if let Some(job) = current.as_ref().and_then(|n| out.get_mut(n)) {
            job.body.push_str(line);
            job.body.push('\n');
            if let Some(v) = line.strip_prefix("    needs:") {
                job.needs = v
                    .trim()
                    .trim_matches(['[', ']'])
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
    }
    out
}

fn job<'a>(jobs: &'a BTreeMap<String, Job>, name: &str) -> &'a Job {
    jobs.get(name)
        .unwrap_or_else(|| panic!("release.yml has no `{name}` job"))
}

/// The Dockerfile's instructions, comments dropped and `\` continuations joined.
fn instructions(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    for line in text.lines() {
        let t = line.trim();
        if cur.is_empty() && (t.is_empty() || t.starts_with('#')) {
            continue;
        }
        if let Some(head) = t.strip_suffix('\\') {
            cur.push_str(head.trim_end());
            cur.push(' ');
        } else {
            cur.push_str(t);
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn is_sha256_pin(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(_, d)| {
        d.len() == 64 && d.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    })
}

/// R-1 supporting (B-025, B-039). Every `FROM` of an image is pinned by digest and none says
/// `latest`; the last stage runs as a numeric non-root user; `ENTRYPOINT` is exec form; the
/// dependency and binary builds are `--locked`.
#[test]
fn dockerfile_is_hardened() {
    let text = read("Dockerfile");
    let ins = instructions(&text);
    let mut stages: Vec<String> = vec![];
    let mut last_stage_start = 0;
    for (i, l) in ins.iter().enumerate() {
        let words: Vec<&str> = l.split_whitespace().collect();
        if !words
            .first()
            .is_some_and(|w| w.eq_ignore_ascii_case("FROM"))
        {
            continue;
        }
        last_stage_start = i;
        let image = words
            .iter()
            .skip(1)
            .find(|w| !w.starts_with("--"))
            .expect("FROM names an image");
        assert!(
            !image.to_ascii_lowercase().contains(":latest"),
            "`{l}` uses a latest tag"
        );
        if !stages.iter().any(|s| s == image) {
            assert!(is_sha256_pin(image), "`{l}` is not pinned by @sha256:");
        }
        if let Some(pos) = words.iter().position(|w| w.eq_ignore_ascii_case("AS")) {
            stages.push(words[pos + 1].to_string());
        }
    }
    assert!(stages.len() >= 2, "expected a multi-stage Dockerfile");
    let last = &ins[last_stage_start..];
    let user = last
        .iter()
        .rev()
        .find_map(|l| l.strip_prefix("USER "))
        .expect("the last stage sets USER");
    let uid = user.trim().split(':').next().expect("uid");
    let uid: u32 = uid
        .parse()
        .unwrap_or_else(|_| panic!("USER `{user}` is not numeric"));
    assert_ne!(uid, 0, "the last stage runs as root");
    let entry = last
        .iter()
        .find_map(|l| l.strip_prefix("ENTRYPOINT "))
        .expect("the last stage sets ENTRYPOINT");
    assert!(
        entry.trim_start().starts_with('['),
        "ENTRYPOINT is not exec form: {entry}"
    );
    for step in ["cargo chef cook", "cargo build"] {
        let l = ins
            .iter()
            .find(|l| l.contains(step))
            .unwrap_or_else(|| panic!("no `{step}` step"));
        assert!(l.contains("--locked"), "`{step}` does not run --locked");
    }
}

/// R-1 supporting (B-020). The `image` job waits for `ci-green` and builds the commit it was
/// triggered on (no other ref is checked out).
#[test]
fn release_workflow_builds_image_from_tag_commit() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let image = job(&jobs, "image");
    assert!(
        image.needs.iter().any(|n| n == "ci-green"),
        "image does not need ci-green"
    );
    assert!(
        !image.body.lines().any(|l| l.trim().starts_with("ref:")),
        "image checks out another ref"
    );
    assert!(
        image.body.contains("docker/build-push-action@")
            && image
                .body
                .contains("outputs: type=oci,dest=sigillr-image.tar"),
        "image does not build the OCI archive"
    );
    assert!(
        image.body.contains("REVISION=${{ github.sha }}"),
        "image does not label the revision"
    );
}

/// R-2 (B-023, B-041, B-043, B-050, B-051). `image-scan` runs Trivy over the image archive
/// (HIGH,CRITICAL, fixable only, failing the job, the recorded exceptions only) and runs in a dry
/// run; `publish-image` needs the scan and the smoke test, is skipped unless a tag was pushed,
/// pushes the scanned archive and attests it; every image job has a timeout; image-scan.yml scans
/// the published image weekly and on a Dockerfile, lockfile or exception change.
#[test]
fn release_workflow_scans_image_before_push() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let scan = job(&jobs, "image-scan");
    for needle in [
        "aquasecurity/trivy-action@",
        "scan-type: image",
        "input: sigillr-image.tar",
        "severity: HIGH,CRITICAL",
        "ignore-unfixed: true",
        "exit-code: \"1\"",
        "trivyignores: .trivyignore.yaml",
    ] {
        assert!(scan.body.contains(needle), "image-scan lacks `{needle}`");
    }
    assert!(
        !scan.body.contains("dry_run") && !scan.body.contains("    if:"),
        "image-scan must run in a dry run too"
    );
    let publish = job(&jobs, "publish-image");
    for need in ["image-scan", "image-smoke"] {
        assert!(
            publish.needs.iter().any(|n| n == need),
            "publish-image does not need {need}"
        );
    }
    assert!(
        publish
            .body
            .contains("    if: ${{ github.event_name == 'push' }}"),
        "publish-image is not skipped outside a tag push"
    );
    assert!(
        publish.body.contains("oci-archive:sigillr-image.tar"),
        "publish-image does not push the scanned archive"
    );
    assert!(
        publish.body.contains("actions/attest-build-provenance@")
            && publish.body.contains("push-to-registry: true"),
        "publish-image does not attest the image in the registry"
    );
    for name in [
        "image",
        "image-scan",
        "image-scan-selftest",
        "image-smoke",
        "publish-image",
    ] {
        assert!(
            job(&jobs, name).body.contains("    timeout-minutes:"),
            "job `{name}` has no timeout"
        );
    }
    let selftest = job(&jobs, "image-scan-selftest");
    assert!(selftest.body.contains("scripts/image-scan-selftest.sh"));
    assert!(selftest.body.contains("inputs.scan_selftest"));

    let weekly = read(".github/workflows/image-scan.yml");
    for needle in [
        "schedule:",
        "cron:",
        "workflow_dispatch:",
        "- Dockerfile",
        "- Cargo.lock",
        "- .trivyignore.yaml",
        "aquasecurity/trivy-action@",
        "scan-type: image",
        "severity: HIGH,CRITICAL",
        "ignore-unfixed: true",
        "exit-code: \"1\"",
        "trivyignores: .trivyignore.yaml",
        "timeout-minutes:",
    ] {
        assert!(weekly.contains(needle), "image-scan.yml lacks `{needle}`");
    }
    assert!(
        !weekly.contains("build-push-action") && !weekly.contains("docker build"),
        "image-scan.yml must not rebuild the image"
    );
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_date(s: &str) -> Option<i64> {
    let s = s.trim().trim_matches(['"', '\'']);
    let date = s.get(..10)?;
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then(|| days_from_civil(y, m, d))
}

/// Longest life of a recorded exception, in days (placeholder pending Q-40).
const MAX_EXCEPTION_DAYS: i64 = 90;

/// R-2 supporting. Every `.trivyignore.yaml` entry names its `id`, says why in `statement`, and
/// expires (`expired_at`) no more than 90 days from today.
#[test]
fn trivy_exceptions_are_recorded() {
    let text = read(".trivyignore.yaml");
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs() as i64
        / 86_400;
    let mut entries: Vec<BTreeMap<String, String>> = vec![];
    let mut in_vulns = false;
    for line in text.lines() {
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('-') {
            in_vulns = line.starts_with("vulnerabilities:");
            continue;
        }
        if !in_vulns {
            continue;
        }
        let t = line.trim_start();
        let kv = if let Some(rest) = t.strip_prefix("- ") {
            entries.push(BTreeMap::new());
            rest
        } else {
            t
        };
        if let (Some(entry), Some((k, v))) = (entries.last_mut(), kv.split_once(':')) {
            entry.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    for e in &entries {
        let id = e.get("id").filter(|v| !v.is_empty());
        let id = id.unwrap_or_else(|| panic!("an exception has no id: {e:?}"));
        assert!(
            e.get("statement")
                .is_some_and(|v| !v.trim_matches(['"', '\'']).is_empty()),
            "exception {id} has no statement"
        );
        let expiry = e
            .get("expired_at")
            .and_then(|v| parse_date(v))
            .unwrap_or_else(|| panic!("exception {id} has no valid expired_at"));
        assert!(
            expiry - today <= MAX_EXCEPTION_DAYS,
            "exception {id} expires more than {MAX_EXCEPTION_DAYS} days out"
        );
    }
}
