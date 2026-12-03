//! `make image-arm64`: a linux/arm64 test image built on an x86_64 machine with no emulation
//! (FTR-023 R-10).

use sigillr_archtest::read;

/// R-10. The Makefile's `image-arm64` runs `scripts/image-arm64.sh` under `$(HEAVY_EXCL)`; the
/// script takes the builder from the Dockerfile's `chef` line, runs it on the host's own processor
/// (no `--platform` on `docker run`, no emulator named), installs `libgcc-s1:arm64`, checks the
/// binary's glibc versions before it builds the arm64 image, and builds with `BIN=bin-prebuilt`.
#[test]
fn image_arm64_target_builds_in_bookworm_without_emulation() {
    let makefile = read("Makefile");
    let recipe: Vec<&str> = makefile
        .lines()
        .skip_while(|l| !l.starts_with("image-arm64:"))
        .skip(1)
        .take_while(|l| l.starts_with('\t'))
        .map(str::trim)
        .collect();
    assert_eq!(recipe, ["$(HEAVY_EXCL) scripts/image-arm64.sh"]);
    assert!(
        makefile
            .lines()
            .filter(|l| l.starts_with(".PHONY:"))
            .any(|l| l.split_whitespace().any(|w| w == "image-arm64")),
        "image-arm64 is phony"
    );

    let script = read("scripts/image-arm64.sh");
    let live: Vec<&str> = script
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    let text = live.join("\n");
    assert!(script.contains("set -euo pipefail"));
    assert!(
        text.contains(r#"BUILDER="$(sed -n 's/^FROM \([^ ]*\) AS chef$/\1/p' Dockerfile)""#),
        "the builder is read from the Dockerfile's chef line"
    );
    let run = text
        .find("docker run --rm")
        .expect("the binary is built with docker run");
    let run_cmd = &text[run..text[run..]
        .find("\"$BUILDER\"")
        .map_or(text.len(), |e| run + e)];
    assert!(
        !run_cmd.contains("--platform"),
        "docker run takes the host's own platform: {run_cmd}"
    );
    for banned in ["qemu", "binfmt", "setup-qemu"] {
        assert!(
            !text.to_lowercase().contains(banned),
            "the script must not use `{banned}`"
        );
    }
    assert!(
        text.contains("libgcc-s1:arm64"),
        "it installs libgcc-s1:arm64"
    );
    assert!(text.contains("dpkg-query -s libgcc-s1:arm64 > prebuilt/arm64/libgcc-s1.status"));
    assert!(
        text.contains(
            "cp /lib/aarch64-linux-gnu/libgcc_s.so.1 prebuilt/arm64/lib/aarch64-linux-gnu/"
        )
    );
    let glibc = text
        .find("aarch64-linux-gnu-readelf -V prebuilt/arm64/sigillr")
        .expect("the glibc versions are read");
    assert!(
        text.contains(r#"[ "$newest" -gt 36 ]"#),
        "glibc 2.36 at most"
    );
    let build = text
        .find("docker buildx build --platform linux/arm64 --build-arg BIN=bin-prebuilt")
        .expect("the image is built for linux/arm64 from bin-prebuilt");
    assert!(
        glibc < build,
        "the glibc check comes before the image build"
    );
    assert!(
        text.contains(
            r#"test "$(docker image inspect "$TAG" --format '{{.Architecture}}')" = arm64"#
        ),
        "the image is checked to be arm64"
    );
    assert!(
        !live
            .iter()
            .any(|l| l.trim_start().starts_with("docker push")),
        "the script pushes nothing (it only prints how)"
    );
}
