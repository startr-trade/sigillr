//! The image for linux/amd64 and linux/arm64: one index built from native binaries, each platform
//! scanned, smoke-tested and attested (FTR-023 R-1, R-2).

use sigillr_archtest::read;
use std::collections::BTreeMap;

struct Job {
    needs: Vec<String>,
    body: String,
}

/// The jobs of release.yml: name -> (`needs`, raw text), read by indentation (no YAML dependency).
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
        .unwrap_or_else(|| panic!("the workflow has no `{name}` job"))
}

/// The steps of a job body, each from its `- ` line at step indentation.
fn steps(body: &str) -> Vec<&str> {
    body.split("\n      - ").skip(1).collect()
}

/// R-1. The `image` job builds one index for `linux/amd64,linux/arm64` from the two per-platform
/// image binaries, downloaded into `prebuilt/amd64` and `prebuilt/arm64`, with no emulator and no
/// compile; the `build` matrix has one Linux entry per `docker_arch`, each in the builder container
/// on a runner of its own processor.
#[test]
fn release_image_is_multi_platform_from_native_binaries() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let image = job(&jobs, "image");
    let platforms: Vec<&str> = image
        .body
        .lines()
        .filter_map(|l| l.trim().strip_prefix("platforms:"))
        .map(str::trim)
        .collect();
    assert_eq!(platforms, ["linux/amd64,linux/arm64"]);
    for arch in ["amd64", "arm64"] {
        assert!(
            steps(&image.body)
                .iter()
                .any(|s| s.contains("actions/download-artifact@")
                    && s.lines()
                        .any(|l| l.trim() == format!("name: image-binary-{arch}"))
                    && s.lines()
                        .any(|l| l.trim() == format!("path: prebuilt/{arch}"))),
            "the image job downloads image-binary-{arch} into prebuilt/{arch}"
        );
    }
    for banned in ["setup-qemu-action", "binfmt", "cargo"] {
        assert!(
            !image.body.contains(banned),
            "the image job must not use `{banned}`"
        );
    }
    let build = &job(&jobs, "build").body;
    let entries: Vec<&str> = build
        .split("- target: ")
        .skip(1)
        .filter(|e| e.contains("docker_arch:"))
        .collect();
    assert_eq!(entries.len(), 2, "two entries with a docker_arch");
    for (arch, os) in [("amd64", "ubuntu-24.04"), ("arm64", "ubuntu-24.04-arm")] {
        let e = entries
            .iter()
            .find(|e| e.contains(&format!("docker_arch: {arch}\n")))
            .unwrap_or_else(|| panic!("a build entry with docker_arch {arch}"));
        assert!(
            e.contains(&format!("os: {os}\n")) && e.contains("container: rust:"),
            "the {arch} entry runs in the builder container on {os}: {e}"
        );
    }
}

/// R-2. Each platform's image is scanned, its SBOM checked for `libgcc-s1` and uploaded under the
/// platform's name, and smoke-tested and quickstart-tested on a runner of that platform, loaded by
/// `--override-arch` and checked to be that architecture.
#[test]
fn release_scans_and_smoke_tests_each_platform() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let scan = &job(&jobs, "image-scan").body;
    assert!(
        scan.contains("        arch: [amd64, arm64]\n"),
        "image-scan has the arch matrix"
    );
    assert!(scan.contains("fail-fast: false"));
    assert!(scan.contains("runs-on: ubuntu-24.04\n"));
    let take = scan
        .find("skopeo copy --preserve-digests --override-os linux --override-arch \"$ARCH\" oci-archive:sigillr-image.tar oci:sigillr-image-oci")
        .expect("image-scan takes its platform out of the archive");
    let trivy = scan
        .find("aquasecurity/trivy-action@")
        .expect("image-scan runs Trivy");
    assert!(take < trivy, "the platform is taken out before Trivy runs");
    assert!(scan.contains("ARCH: ${{ matrix.arch }}"));
    assert!(
        scan.contains(
            "jq -e '[.components[] | select(.name == \"libgcc-s1\")] | length == 1' sigillr-image.cdx.json"
        ),
        "image-scan checks libgcc-s1 in the SBOM"
    );
    assert!(scan.contains("name: image-sbom-${{ matrix.arch }}\n"));

    for name in ["image-smoke", "quickstart"] {
        let body = &job(&jobs, name).body;
        assert!(
            body.contains("- { arch: amd64, os: ubuntu-24.04 }")
                && body.contains("- { arch: arm64, os: ubuntu-24.04-arm }"),
            "{name} runs amd64 on ubuntu-24.04 and arm64 on ubuntu-24.04-arm"
        );
        assert!(body.contains("fail-fast: false"), "{name}");
        assert!(body.contains("runs-on: ${{ matrix.os }}"), "{name}");
        assert!(
            body.contains("command -v skopeo || { sudo apt-get update && sudo apt-get install -y --no-install-recommends skopeo; }"),
            "{name} installs skopeo where it is missing"
        );
        let load = body
            .find("skopeo copy --override-os linux --override-arch \"$ARCH\" oci-archive:sigillr-image.tar docker-daemon:sigillr:ci")
            .unwrap_or_else(|| panic!("{name} loads its platform's image"));
        let check = body
            .find("test \"$(docker image inspect sigillr:ci --format '{{.Architecture}}')\" = \"$ARCH\"")
            .unwrap_or_else(|| panic!("{name} checks the loaded image's architecture"));
        assert!(load < check, "{name}");
    }
}

/// R-2. `publish-image` pushes the index and both platform images (`--all`), fails unless the pushed
/// manifest hashes to the `image` job's index digest, and attests the index and each platform's
/// image; the `image` job declares those three digests from its `digests` step.
#[test]
fn release_attests_the_index_and_each_platform() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let image = &job(&jobs, "image").body;
    for (output, step) in [
        ("index_digest", "index"),
        ("amd64_digest", "amd64"),
        ("arm64_digest", "arm64"),
    ] {
        assert!(
            image.contains(&format!(
                "      {output}: ${{{{ steps.digests.outputs.{step} }}}}\n"
            )),
            "image declares {output}"
        );
    }
    assert!(
        image.contains("id: digests")
            && image
                .contains("run: scripts/image-digests.sh sigillr-image.tar >> \"$GITHUB_OUTPUT\""),
        "image has the digests step"
    );
    let publish = job(&jobs, "publish-image");
    assert!(publish.needs.iter().any(|n| n == "image"));
    let body = &publish.body;
    let pushes: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("skopeo copy ") && l.contains("docker://"))
        .collect();
    assert_eq!(pushes.len(), 2, "two pushes: {pushes:?}");
    for p in &pushes {
        assert!(p.contains(" --all "), "`{p}` pushes every platform");
    }
    assert!(!body.contains("--digestfile"));
    assert!(body.contains("DIGEST: ${{ needs.image.outputs.index_digest }}"));
    let compare = body
        .find("skopeo inspect --raw \"docker://${IMAGE}:${version}\" | sha256sum")
        .expect("the pushed manifest is hashed");
    assert!(body[compare..].contains("if [ \"$pushed\" != \"$DIGEST\" ]; then"));
    let attests: Vec<&str> = steps(body)
        .into_iter()
        .filter(|s| s.contains("actions/attest-build-provenance@"))
        .collect();
    let subjects: Vec<&str> = attests
        .iter()
        .filter_map(|s| {
            s.lines()
                .find_map(|l| l.trim().strip_prefix("subject-digest:"))
                .map(str::trim)
        })
        .collect();
    assert_eq!(
        subjects,
        [
            "${{ needs.image.outputs.index_digest }}",
            "${{ needs.image.outputs.amd64_digest }}",
            "${{ needs.image.outputs.arm64_digest }}",
        ]
    );
    assert!(
        compare
            < body
                .find("actions/attest-build-provenance@")
                .expect("attest"),
        "the digest is compared before anything is attested"
    );
    for name in [
        "sigillr-${VERSION}-image-linux-amd64.cdx.json",
        "sigillr-${VERSION}-image-linux-arm64.cdx.json",
    ] {
        assert!(body.contains(name), "publish-image attaches {name}");
    }
    assert!(!body.contains("\"sigillr-${VERSION}-image.cdx.json\""));
    for arch in ["amd64", "arm64"] {
        assert!(
            body.contains(&format!("name: image-sbom-{arch}\n"))
                && body.contains(&format!("path: sbom-{arch}\n")),
            "publish-image downloads image-sbom-{arch}"
        );
    }
}

/// R-2. The weekly scan scans each platform of the release's image: an `arch` matrix, a `platform
/// image` step that reads the manifest with `skopeo inspect --raw`, and Trivy's `image-ref` from it.
#[test]
fn weekly_scan_covers_each_platform() {
    let text = read(".github/workflows/image-scan.yml");
    let jobs = jobs(&text);
    let scan = &job(&jobs, "scan").body;
    assert!(scan.contains("        arch: [amd64, arm64]\n"));
    assert!(scan.contains("fail-fast: false"));
    let steps = steps(scan);
    let platform = steps
        .iter()
        .position(|s| s.starts_with("name: platform image\n"))
        .expect("a `platform image` step");
    let login = steps
        .iter()
        .position(|s| s.contains("docker/login-action@"))
        .expect("a login");
    let trivy = steps
        .iter()
        .position(|s| s.contains("aquasecurity/trivy-action@"))
        .expect("a Trivy step");
    assert!(login < platform && platform < trivy);
    assert!(steps[platform].contains("id: platform"));
    assert!(steps[platform].contains("skopeo inspect --raw \"docker://${REF}\""));
    assert!(steps[platform].contains("ARCH: ${{ matrix.arch }}"));
    assert!(
        steps[platform].contains(
            "echo \"::notice::release ${TAG} has no linux/${ARCH} image; nothing to scan\""
        ),
        "a release without that platform is a notice"
    );
    assert!(steps[trivy].contains("image-ref: ${{ steps.platform.outputs.ref }}"));
    assert!(steps[trivy].contains("steps.platform.outputs.ref != ''"));
}

#[cfg(unix)]
mod digests {
    use sha2::{Digest, Sha256};
    use sigillr_archtest::repo_root;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    fn have(tool: &str) -> bool {
        sigillr_testkit::tool::run_tool(
            Command::new(tool).arg("--version"),
            sigillr_testkit::tool::TOOL_TIMEOUT,
        )
        .is_ok_and(|o| o.status.success())
    }

    fn sha(bytes: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(bytes))
    }

    fn put_blob(dir: &Path, bytes: &[u8]) -> String {
        let digest = sha(bytes);
        let blobs = dir.join("blobs/sha256");
        std::fs::create_dir_all(&blobs).expect("blobs dir");
        std::fs::write(blobs.join(&digest["sha256:".len()..]), bytes).expect("blob");
        digest
    }

    /// An OCI archive whose index.json points at one entry of `media`; when that is an image
    /// index, its blob lists `platforms` (os/arch, each with a digest of its own).
    fn archive(
        root: &Path,
        name: &str,
        media: &str,
        platforms: &[&str],
    ) -> (PathBuf, String, Vec<String>) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).expect("layout dir");
        let mut digests = vec![];
        let entries: Vec<String> = platforms
            .iter()
            .map(|p| {
                let (os, arch) = p.split_once('/').expect("os/arch");
                let d = put_blob(&dir, format!("manifest {p}").as_bytes());
                digests.push(d.clone());
                format!(
                    r#"{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{d}","size":1,"platform":{{"architecture":"{arch}","os":"{os}"}}}}"#
                )
            })
            .collect();
        let index_blob = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{}]}}"#,
            entries.join(",")
        );
        let top = put_blob(&dir, index_blob.as_bytes());
        std::fs::write(
            dir.join("index.json"),
            format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"{media}","digest":"{top}","size":1}}]}}"#
            ),
        )
        .expect("index.json");
        std::fs::write(dir.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#)
            .expect("layout");
        let tar = root.join(format!("{name}.tar"));
        let st = sigillr_testkit::tool::run_tool(
            Command::new("tar")
                .arg("-cf")
                .arg(&tar)
                .arg("-C")
                .arg(&dir)
                .args(["oci-layout", "index.json", "blobs"]),
            sigillr_testkit::tool::TOOL_TIMEOUT,
        )
        .map(|o| o.status)
        .expect("tar");
        assert!(st.success());
        (tar, top, digests)
    }

    fn run(tar: &Path) -> Output {
        sigillr_testkit::tool::run_tool(
            Command::new("bash")
                .arg(repo_root().join("scripts/image-digests.sh"))
                .arg(tar),
            sigillr_testkit::tool::TOOL_TIMEOUT,
        )
        .expect("run image-digests.sh")
    }

    pub fn check() {
        if !have("tar") || !have("jq") {
            eprintln!("skipped: image_digests_script_reads_index_and_platforms needs tar and jq");
            return;
        }
        let root =
            std::env::temp_dir().join(format!("sigillr-image-digests-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        const INDEX: &str = "application/vnd.oci.image.index.v1+json";
        const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

        let (tar, index, d) = archive(&root, "both", INDEX, &["linux/amd64", "linux/arm64"]);
        let out = run(&tar);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            stdout,
            format!("index={index}\namd64={}\narm64={}\n", d[0], d[1])
        );

        for (name, media, platforms, says) in [
            ("no-arm64", INDEX, &["linux/amd64"][..], "linux/amd64"),
            (
                "single",
                MANIFEST,
                &["linux/amd64"][..],
                "not an image index",
            ),
            (
                "three",
                INDEX,
                &["linux/amd64", "linux/arm64", "linux/s390x"][..],
                "linux/s390x",
            ),
        ] {
            let (tar, _, _) = archive(&root, name, media, platforms);
            let out = run(&tar);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{name}: {stderr}");
            assert!(out.stdout.is_empty(), "{name} prints no digest");
            assert!(stderr.contains(says), "{name}: {stderr}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// R-2. `scripts/image-digests.sh` prints the index's digest and each platform's for an archive of
/// one image index of linux/amd64 and linux/arm64, and exits 1 for an index without arm64, a single
/// image instead of an index, and an index with a third platform.
#[test]
fn image_digests_script_reads_index_and_platforms() {
    #[cfg(unix)]
    digests::check();
}
