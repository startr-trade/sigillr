# sigillr: run what CI runs, before pushing.
#
#   make          list the targets
#   make ci       everything .github/workflows/ci.yml runs, cheapest first, plus the Windows and
#                 macOS compile checks (clippy over every test for each target)
#
# The toolchain and targets are whatever rust-toolchain.toml pins (the version CI installs), so a
# lint CI would raise is raised here too. Heavy targets run their cargo under the shared `heavy`
# lock when `heavy` is on PATH and CI is unset; override with `make ci HEAVY=`.

SHELL := /bin/bash
.DEFAULT_GOAL := help
.NOTPARALLEL:

NPROC := $(shell nproc 2>/dev/null || echo 4)
CARGO_JOBS ?= $(shell n=$$(( $(NPROC) - 2 )); [ $$n -ge 1 ] || n=1; echo $$n)
TARGETS := x86_64-pc-windows-msvc x86_64-apple-darwin aarch64-apple-darwin

ifeq ($(origin HEAVY),undefined)
ifeq ($(CI),)
HEAVY := $(if $(shell command -v heavy 2>/dev/null),heavy compile)
else
HEAVY :=
endif
endif

# Image builds take the whole budget and the kind targets a container slot; heavy, on demand and
# nightly, never a PR gate (house rules). Override with `make kind-test HEAVY_EXCL= HEAVY_DOCKER=`.
ifeq ($(origin HEAVY_EXCL),undefined)
HEAVY_EXCL := $(if $(and $(shell command -v heavy 2>/dev/null),$(if $(CI),,yes)),heavy excl)
endif
ifeq ($(origin HEAVY_DOCKER),undefined)
HEAVY_DOCKER := $(if $(and $(shell command -v heavy 2>/dev/null),$(if $(CI),,yes)),heavy docker)
endif
IMAGE_DEV := ghcr.io/startr-trade/sigillr:dev
QUICKSTART_IMAGE ?= sigillr:dev

.PHONY: help ci fmt lint deny cross test-archive test test-pg obs-check obs-check-remote actionlint docs no-c css public-roots image kind-up kind-test kind-down quickstart quickstart-down quickstart-test quickstart-test-ps sigstore-up sigstore-test sigstore-sign sigstore-down clients
.PHONY: help ci fmt lint deny cross test-archive test test-pg obs-check obs-check-remote actionlint docs no-c css public-roots image kind-up kind-test kind-down quickstart quickstart-down quickstart-test screenshots screenshots-down screenshots-check screenshots-deny sigstore-up sigstore-test sigstore-sign sigstore-down quickstart-test-ps

# The Tailwind standalone CLI, for `make css` only; never needed by cargo or `make ci`.
# Pinned: tailwindcss v4.3.5 (linux-x64 standalone), sha256 e47695cee3f0d90623a91f3939b08bdee610eb5ad99340adff9d4145b284d6cc.
TAILWIND ?= tailwindcss
WEB := crates/sigillr-web

help: ## List the targets.
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-10s %s\n", $$1, $$2}'

ci: ## Everything CI runs on Linux plus the cross-target checks, cheapest first (no-c only on a dependency change).
	@$(MAKE) --no-print-directory fmt
	@$(MAKE) --no-print-directory lint
	@$(MAKE) --no-print-directory deny
	@$(MAKE) --no-print-directory cross
	@$(MAKE) --no-print-directory test-archive
	@$(MAKE) --no-print-directory test
	@$(MAKE) --no-print-directory test-pg
	@$(MAKE) --no-print-directory obs-check
	@if [ -z "$(NO_C_BASE)" ]; then echo "no-c: neither $(BASE) nor $(BASE_FALLBACK) resolves; running it"; \
	 $(MAKE) --no-print-directory no-c; \
	 elif [ -n "$(NO_C_CHANGED)" ]; then $(MAKE) --no-print-directory no-c; \
	 else echo "no-c: skipped (no dependency or toolchain change since $(NO_C_BASE); run make no-c to force)"; fi
	@echo "make ci: all steps passed"

fmt: ## cargo fmt --check.
	cargo fmt --all -- --check

# The client's optional `delegation` feature (FTR-028) is linted and tested with the rest; the
# release build does not enable it.
CLIENT_FEATURES := --features sigillr-client/delegation

lint: ## cargo clippy over the workspace, warnings denied.
	$(HEAVY) cargo clippy --workspace --all-targets --locked $(CLIENT_FEATURES) -j$(CARGO_JOBS) -- -D warnings

deny: ## cargo-deny: advisories, licences, bans and sources (needs the advisory database).
	cargo deny --locked check advisories licenses bans sources

cross: ## Clippy over every test for Windows and macOS (compiles, does not link or run).
	@for t in $(TARGETS); do \
		echo "== $$t"; \
		$(HEAVY) cargo clippy --workspace --all-targets --locked $(CLIENT_FEATURES) -j$(CARGO_JOBS) --target $$t -- -D warnings || exit 1; \
	done

NEXTEST := $(shell cargo nextest --version >/dev/null 2>&1 && echo yes)

# The test programs are compiled once and packed (MNT-007): one archive without and one with
# `sigillr/test-hooks`. `test`, `test-pg` and `obs-check` run from an archive when it exists and
# build in place when it does not. built-at.txt records the checkout path, because some tests read
# `env!("CARGO_MANIFEST_DIR")`, which is fixed at compile time.
PLAIN_ARCHIVE ?= target/nextest/plain.tar.zst
HOOKS_ARCHIVE ?= target/nextest/hooks.tar.zst

test-archive: ## Build the test programs once and pack them: one archive without and one with sigillr/test-hooks.
ifeq ($(NEXTEST),yes)
	mkdir -p target/nextest
	$(HEAVY) cargo nextest archive --workspace --locked $(CLIENT_FEATURES) --build-jobs $(CARGO_JOBS) --archive-file $(PLAIN_ARCHIVE)
	$(HEAVY) cargo nextest archive --workspace --locked --features sigillr/test-hooks --build-jobs $(CARGO_JOBS) --archive-file $(HOOKS_ARCHIVE)
	pwd > target/nextest/built-at.txt
else
	@echo "test-archive: cargo-nextest is not installed; the test targets build in place"
endif

test: ## Workspace tests (cargo-nextest and doctests when nextest is installed).
ifeq ($(NEXTEST),yes)
	if [ -f $(PLAIN_ARCHIVE) ]; then \
	  $(HEAVY) cargo nextest run --archive-file $(PLAIN_ARCHIVE) --workspace-remap . --no-fail-fast; \
	else \
	  $(HEAVY) cargo nextest run --workspace --locked $(CLIENT_FEATURES) --build-jobs $(CARGO_JOBS) --no-fail-fast; \
	fi
	$(HEAVY) cargo test --workspace --doc --locked $(CLIENT_FEATURES) -j$(CARGO_JOBS)
else
	$(HEAVY) cargo test --workspace --locked $(CLIENT_FEATURES) -j$(CARGO_JOBS) --no-fail-fast
endif

# The PostgreSQL tests are `#[ignore]`d; they use the server named by SIGILLR_TEST_DATABASE_URL, or
# start a postgres:17-alpine container themselves (sigillr-testkit::pg). They hold the docker slot.
ifeq ($(origin HEAVY_PG),undefined)
ifeq ($(CI),)
HEAVY_PG := $(if $(shell command -v heavy 2>/dev/null),heavy docker)
else
HEAVY_PG :=
endif
endif

test-pg: ## The PostgreSQL tests (the #[ignore]d ones, with sigillr/test-hooks for the restore test's crash step; needs Docker or SIGILLR_TEST_DATABASE_URL).
ifeq ($(NEXTEST),yes)
	if [ -f $(HOOKS_ARCHIVE) ]; then \
	  $(HEAVY_PG) cargo nextest run --archive-file $(HOOKS_ARCHIVE) --workspace-remap . --run-ignored only --no-fail-fast -E 'not (binary_id(sigillr::all) and test(/^(observability|sigstore_local)::/))'; \
	else \
	  $(HEAVY_PG) cargo nextest run --workspace --locked --features sigillr/test-hooks --build-jobs $(CARGO_JOBS) --run-ignored only --no-fail-fast -E 'not (binary_id(sigillr::all) and test(/^(observability|sigstore_local)::/))'; \
	fi
else
	$(HEAVY_PG) cargo test --workspace --locked --features sigillr/test-hooks -j$(CARGO_JOBS) --no-fail-fast -- --ignored --skip cosign_signs_and_verifies_with_local_sigillr_issuer \
	  --skip dashboards_show_data_from_running_instance --skip alert_rules_read_only_emitted_metrics \
	  --skip observability_check_runs_against_given_grafana --skip check_given_grafana_from_env
endif

# The observability check (FTR-007): the dashboards and alert rules in deploy/ proven against a
# running instance. Local mode starts the pinned otel-lgtm stack, one at a time; afterwards the
# containers carrying its label are removed whatever the result, and the tests' exit code is kept.
OBS_LEFTOVERS = docker ps -aq --filter label=sigillr-test=observability | xargs -r docker rm -f -v >/dev/null

obs-check: ## The observability check, local mode (FTR-007; needs Docker and the pinned otel-lgtm image).
ifeq ($(NEXTEST),yes)
	@rc=0; if [ -f $(PLAIN_ARCHIVE) ]; then \
	   $(HEAVY_EXCL) cargo nextest run --archive-file $(PLAIN_ARCHIVE) --workspace-remap . --run-ignored only --test-threads 1 --no-fail-fast --success-output immediate -E 'binary_id(sigillr::all) and test(/^observability::/) and not test(=observability::check_given_grafana_from_env)' || rc=$$?; \
	 else \
	   $(HEAVY_EXCL) cargo nextest run -p sigillr --locked --build-jobs $(CARGO_JOBS) --test all --run-ignored only --test-threads 1 --no-fail-fast --success-output immediate -E 'test(/^observability::/) and not test(=observability::check_given_grafana_from_env)' || rc=$$?; \
	 fi; \
	 $(OBS_LEFTOVERS); exit $$rc
else
	@rc=0; $(HEAVY_EXCL) cargo test -p sigillr --locked --test all -- observability:: --ignored --test-threads 1 --nocapture --skip check_given_grafana_from_env || rc=$$?; \
	 $(OBS_LEFTOVERS); exit $$rc
endif

# The SIGILLR_OBS_* settings come from the environment and pass through to the test as they are.
obs-check-remote: ## The observability check against a given Grafana: SIGILLR_OBS_GRAFANA_URL, a Viewer token (FTR-007).
ifeq ($(NEXTEST),yes)
	cargo nextest run -p sigillr --locked --build-jobs $(CARGO_JOBS) --test all --run-ignored only --success-output immediate -E 'test(=observability::check_given_grafana_from_env)'
else
	cargo test -p sigillr --locked --test all -- --ignored --nocapture --exact observability::check_given_grafana_from_env
endif

# MNT-008: the benches as a linux/arm64 test image for the cluster measurement's bench Job
# (scripts/measure-cluster.sh benches): cross-compiled in the bookworm builder, no emulation.
.PHONY: bench-arm64
bench-arm64: ## Build the benches as a linux/arm64 test image sigillr-bench:dev-arm64 (no emulation; pushes nothing).
	$(HEAVY_EXCL) scripts/bench-arm64.sh

actionlint: ## Lint the workflow files.
	actionlint .github/workflows/*.yml

docs: ## Build the user guide (mdBook).
	mdbook build docs/guide

# The no-C proof only changes when dependencies or the toolchain do, so `make ci` runs it only
# when this branch changes those files against BASE (CI also runs it nightly).
# BASE falls back to BASE_FALLBACK; when neither resolves, `make ci` runs the proof (DEF-005).
BASE ?= origin/main
BASE_FALLBACK ?= main
NO_C_PATHS := Cargo.toml Cargo.lock rust-toolchain.toml
NO_C_BASE = $(shell for b in $(BASE) $(BASE_FALLBACK); do git rev-parse -q --verify "$$b^{commit}" >/dev/null 2>&1 && { echo "$$b"; break; }; done)
NO_C_CHANGED = $(shell { git diff --name-only $(NO_C_BASE)...HEAD -- $(NO_C_PATHS); git diff --name-only HEAD -- $(NO_C_PATHS); } 2>/dev/null | head -1)

# Its own target directory: cargo does not rebuild for a changed CC, so reusing target/ would pass
# on artifacts a C compiler built.
no-c: ## Build everything, tests included, with no C compiler available (the build is the proof).
	CC=/bin/false CXX=/bin/false CARGO_TARGET_DIR=target/no-c $(HEAVY) cargo build --workspace --all-targets --locked -j$(CARGO_JOBS)

css: ## Regenerate the committed crates/sigillr-web/assets/app.css from the templates (Tailwind standalone CLI; not part of ci).
	$(TAILWIND) -i $(WEB)/tailwind/input.css -o $(WEB)/assets/app.css --minify

public-roots: ## Regenerate the committed public root bundle from CCADB (network; not part of ci).
	scripts/public-roots.sh

clients: ## Generate the Go, TypeScript and Python transport clients into target/clients and check they build (FTR-017; needs Docker and the network; run under `heavy docker`; not part of ci).
	scripts/clients/generate.sh target/clients
	scripts/clients/check-build.sh target/clients

image: ## Build the container image as sigillr:dev (and the ghcr.io name the kind manifests use).
	$(HEAVY_EXCL) docker build -t sigillr:dev -t $(IMAGE_DEV) .

.PHONY: image-arm64
image-arm64: ## Build a linux/arm64 test image as sigillr:dev-arm64 on an x86_64 machine: cross-compiled in the bookworm builder image, no emulation; not the release's build.
	$(HEAVY_EXCL) scripts/image-arm64.sh

kind-up: ## Create the local kind cluster (127.0.0.1:8443 only) and load the dev image.
	$(HEAVY_DOCKER) kind create cluster --name sigillr --config deploy/kind/kind.yaml
	$(HEAVY_DOCKER) kind load docker-image $(IMAGE_DEV) --name sigillr

# FTR-016: KIND_MODULE_SECRETS=true lets the module make the form-token key, the sealing key and the
# registry signing key (Secret sigillr-generated), with the state encrypted by the local sample
# passphrase of deploy/tofu/envs/kind/local-state-encryption.hcl. Default off: kind makes its own.
KIND_MODULE_SECRETS ?= false
KIND_TOFU_ENV :=
KIND_TOFU_VARS :=
ifeq ($(KIND_MODULE_SECRETS),true)
KIND_TOFU_ENV := env "TF_ENCRYPTION=$$(cat deploy/tofu/envs/kind/local-state-encryption.hcl)"
KIND_TOFU_VARS := -var module_secrets=true
endif

kind-test: ## Deploy the dev image to kind with OpenTofu and run scripts/kind-smoke.sh (KIND_MODULE_SECRETS=true: the module makes the secrets); runs kind-down on exit, pass or fail (DEF-030).
	rc=0; { \
	$(HEAVY_DOCKER) $(KIND_TOFU_ENV) tofu -chdir=deploy/tofu/envs/kind init -input=false && \
	$(HEAVY_DOCKER) $(KIND_TOFU_ENV) tofu -chdir=deploy/tofu/envs/kind apply -auto-approve -input=false -var image_tag=dev $(KIND_TOFU_VARS) && \
	kubectl --context kind-sigillr -n sigillr wait --for=condition=Available deploy/sigillr --timeout=300s && \
	$(HEAVY_DOCKER) scripts/kind-smoke.sh $(KIND_SMOKE_ARGS); } || rc=$$?; \
	$(MAKE) --no-print-directory kind-down; exit $$rc

kind-down: ## Delete the local kind cluster and the kind env's local state, including its lock file.
	kind delete cluster --name sigillr
	rm -f deploy/tofu/envs/kind/terraform.tfstate deploy/tofu/envs/kind/terraform.tfstate.backup deploy/tofu/envs/kind/.terraform.lock.hcl

quickstart: ## Start a local Sigillr and register an identity (FTR-003; needs Docker).
	scripts/quickstart.sh

quickstart-down:
	scripts/quickstart.sh --down

quickstart-test: ## The quickstart's container checks against $(QUICKSTART_IMAGE) (default sigillr:dev; run make image first).
	$(HEAVY_DOCKER) scripts/quickstart-test.sh $(QUICKSTART_IMAGE)

# The guide's screenshots (FTR-021): a real browser over a local quickstart. Heavy, on demand, never part
# of `make ci`. Needs Docker and `make image` first. The tool is a crate of its own outside the workspace.
screenshots: ## Regenerate docs/guide/images/screens with a real browser over a local quickstart (needs Docker and `make image`; FTR-021).
	$(HEAVY_EXCL) tools/screenshots/capture.sh

screenshots-down: ## Stop the screenshot grid and the quickstart it started.
	tools/screenshots/capture.sh --down

screenshots-check: ## Report screenshots older than the page templates (no browser; FTR-021).
	cd tools/screenshots && $(HEAVY) cargo run --locked --quiet -- --check

screenshots-deny: ## cargo-deny over the screenshot tool's own dependencies (not part of ci).
	$(HEAVY) cargo deny --manifest-path tools/screenshots/Cargo.toml --config tools/screenshots/deny.toml check
quickstart-test-ps: ## The same container checks against scripts/quickstart.ps1 under PowerShell 7 (FTR-014; needs pwsh).
	SIGILLR_QUICKSTART_TEST_SHELL=pwsh $(HEAVY_DOCKER) scripts/quickstart-test.sh $(QUICKSTART_IMAGE)

# The local Sigstore test (FEAT-025): cosign signs through a local Fulcio and Rekor that trust a
# local Sigillr. Heavy, on demand and nightly, never part of `make ci`. Needs `make image` first.
sigstore-up: ## Start the local Sigstore stack and Sigillr on kind (scripts/sigstore/up.sh).
	$(HEAVY_DOCKER) scripts/sigstore/up.sh

sigstore-test: sigstore-up ## Run the local Sigstore test against the stack sigstore-up starts.
	$(HEAVY) cargo test -p sigillr --locked --test all -- sigstore_local:: --ignored --nocapture

sigstore-sign: ## Sign FILE with your own certificate on the running stack, then verify and resolve (scripts/sigstore/sign.sh).
	scripts/sigstore/sign.sh "$(FILE)"

sigstore-down: ## Stop the port-forwards and delete the local Sigstore kind cluster.
	scripts/sigstore/down.sh
