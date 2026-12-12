//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-archtest --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-archtest --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

#[path = "all/agent_neutral.rs"]
mod agent_neutral;

#[path = "all/audit_store.rs"]
mod audit_store;

#[path = "all/bench_set.rs"]
mod bench_set;

#[path = "all/brand.rs"]
mod brand;

#[path = "all/ci_steps.rs"]
mod ci_steps;

#[path = "all/client.rs"]
mod client;

#[path = "all/clients.rs"]
mod clients;

#[path = "all/cpu_features.rs"]
mod cpu_features;

#[path = "all/deploy_arch.rs"]
mod deploy_arch;

#[path = "all/deploy_images.rs"]
mod deploy_images;

#[path = "all/docs_status.rs"]
mod docs_status;

#[path = "all/guide.rs"]
mod guide;

#[path = "all/guide_doors.rs"]
mod guide_doors;

#[path = "all/guide_landing.rs"]
mod guide_landing;

#[path = "all/guide_names_every_setting_and_audit_event.rs"]
mod guide_names_every_setting_and_audit_event;

#[path = "all/guide_register.rs"]
mod guide_register;

#[path = "all/guide_roadmap.rs"]
mod guide_roadmap;

#[path = "all/guide_status.rs"]
mod guide_status;

#[path = "all/guide_use.rs"]
mod guide_use;

#[path = "all/ignored_tests.rs"]
mod ignored_tests;

#[path = "all/image.rs"]
mod image;

#[path = "all/image_published.rs"]
mod image_published;

#[path = "all/install_scripts.rs"]
mod install_scripts;

#[path = "all/instance.rs"]
mod instance;

#[path = "all/issue_forms.rs"]
mod issue_forms;

#[path = "all/licences.rs"]
mod licences;

#[path = "all/local_arm64_image.rs"]
mod local_arm64_image;

#[path = "all/make_targets.rs"]
mod make_targets;

#[path = "all/no_external_git.rs"]
mod no_external_git;

#[path = "all/no_upload.rs"]
mod no_upload;

#[path = "all/object_reads.rs"]
mod object_reads;

#[path = "all/observability_guide.rs"]
mod observability_guide;

#[path = "all/openbao.rs"]
mod openbao;

#[path = "all/outside_tools.rs"]
mod outside_tools;

#[path = "all/platforms.rs"]
mod platforms;

#[path = "all/postgres_library.rs"]
mod postgres_library;

#[path = "all/private_store.rs"]
mod private_store;

#[path = "all/public_roots.rs"]
mod public_roots;

#[path = "all/published_crates.rs"]
mod published_crates;

#[path = "all/publishing.rs"]
mod publishing;

#[path = "all/publish_script.rs"]
mod publish_script;

#[path = "all/quickstart.rs"]
mod quickstart;

#[path = "all/readme.rs"]
mod readme;

#[path = "all/release.rs"]
mod release;

#[path = "all/reuse_script.rs"]
mod reuse_script;

#[path = "all/screenshots.rs"]
mod screenshots;

#[path = "all/signup_content.rs"]
mod signup_content;

#[path = "all/sigstore.rs"]
mod sigstore;

#[path = "all/sigstore_guide.rs"]
mod sigstore_guide;

#[path = "all/sizing.rs"]
mod sizing;

#[path = "all/supply_chain.rs"]
mod supply_chain;

#[path = "all/telemetry.rs"]
mod telemetry;

#[path = "all/test_layout.rs"]
mod test_layout;

#[path = "all/toolchain.rs"]
mod toolchain;

#[path = "all/verifier_guide.rs"]
mod verifier_guide;
