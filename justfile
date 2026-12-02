# list all available just commands
default:
    @just --list

_nixery_meta := if arch() == "aarch64" { "arm64/shell" } else { "shell" }

build *ARGS:
  cargo build {{ARGS}}

build_release *ARGS:
  cargo build --release --workspace --all-targets {{ARGS}}

_nightly := "nightly-2026-05-23"

# Tests run in three tiers; each includes the one before it.
#
#   fast  `just test`        before every commit; seconds when warm
#   ci    `just test_ci`     PR CI; plain `cargo test` runs this tier
#   full  `just test_full`   scheduled CI; long proving regressions
#
# Before every commit run `just test`; before pushing, `just pre_push`. ARGS
# go to libtest, so `just test_ci proof::` runs fewer tests.
#
# A test in `ragu_pcd` declares its tier on its module, never on itself:
#
#   #[test] fn quick() {}               // every tier: no marker
#
#   #[cfg(ragu_tier_ci)]
#   mod ci { use super::*; ... }        // ci and full
#
#   #[cfg(ragu_tier_full)]
#   mod full { use super::*; ... }      // full only
#
# A file whose tests are all slow puts `#![cfg(ragu_tier_ci)]` (or
# `#![cfg(ragu_tier_full)]`) at its top, or on the `mod` that includes it.
# `#[ignore = "how to run it"]` is only for tools run by hand, such as
# timings. `qa_lint` checks these rules; `test_split` flags a slow fast test.

# clippy over every target of every tier, as CI lints them (rust.yml: clippy)
[group('dev')]
check *ARGS:
  RAGU_TEST_TIER=full cargo clippy --workspace --lib --tests --benches --locked --all-features {{ARGS}} -- -D warnings
  RAGU_TEST_TIER=full cargo clippy --workspace --locked --all-features --test corruption --test online_fp_oracles {{ARGS}} -- -D warnings

# fast tier: unit, integration and doc tests, slow suites left out, 32 cases per proptest; ARGS go to libtest
[group('dev')]
test *ARGS: (_test "fast" ARGS)

# ci tier: what PR CI tests; ARGS go to libtest
[group('dev')]
test_ci *ARGS: (_test "ci" ARGS)

# full tier: the ci tier and the scheduled regressions; ARGS go to libtest
[group('dev')]
test_full *ARGS: (_test "full" ARGS)

# The test recipes run unit, integration and bin tests through cargo-nextest,
# installed on first use, which runs the tests of every binary in one pool,
# each in its own process; on a warm fast tier it took 8 s where `cargo test`
# took 12.5 s. Doctests, which nextest does not run, go through `cargo test`.
# ARGS go after `--`, where nextest takes libtest's filters, `--ignored`,
# `--include-ignored`, `--exact` and `--nocapture`.
#
# `test` builds in the default target directory; `test_ci` and `test_full`
# build in `target/test-ci` and `target/test-full`. A tier change rebuilds
# `ragu_pcd` and what depends on it, about ten minutes for the ci tier, so
# each tier keeps its own build. The fast tier runs 32 cases of each proptest
# that takes its case count from `PROPTEST_CASES` (proptest's default is 256);
# set `PROPTEST_CASES` to run more.
_test TIER *ARGS: _nextest_setup
  {{ if TIER == "fast" { "PROPTEST_CASES=${PROPTEST_CASES:-32}" } else { "" } }} RAGU_TEST_TIER={{TIER}} cargo nextest run --cargo-profile fast-test {{ if TIER == "fast" { "" } else { '--target-dir "${CARGO_TARGET_DIR:-target}/test-' + TIER + '"' } }} --workspace --all-features --locked -- {{ARGS}}
  {{ if TIER == "fast" { "PROPTEST_CASES=${PROPTEST_CASES:-32}" } else { "" } }} RAGU_TEST_TIER={{TIER}} cargo test --profile fast-test {{ if TIER == "fast" { "" } else { '--target-dir "${CARGO_TARGET_DIR:-target}/test-' + TIER + '"' } }} --workspace --all-features --locked --doc -- {{ARGS}}

# fails on any fast-tier test that takes 5 s or more (test-split.yml); `--slow SECONDS` moves the limit
[group('dev')]
test_split *ARGS:
  python3 scripts/check_test_split.py {{ARGS}}

# before pushing: rustfmt, clippy and the fast tier
[group('dev')]
pre_push: fmt_check check test

# static checks CI enforces: rustfmt, every clippy configuration, rustdoc, QA source checks, book
[group('dev')]
lint: fmt_check clippy docs qa_lint fuzz_lint fv_lint _book_build

fix: _typos_setup
  cargo +{{_nightly}} fmt --all -- --config-path rustfmt.nightly.toml
  cargo fix --allow-dirty --allow-staged --all-features
  cargo clippy --fix --allow-dirty --allow-staged --all-features
  typos -w

_install_binstall:
  @command -v cargo-binstall > /dev/null || cargo install cargo-binstall

_book_setup: _install_binstall
  @cargo binstall --quiet --no-confirm mdbook@0.4.52 mdbook-katex@0.9.4 mdbook-mermaid@0.16.2 mdbook-linkcheck@0.7.7 mdbook-admonish@1.20.0

# the version CI installs (heavy-tests.yml), when none is installed
_nextest_setup: _install_binstall
  @command -v cargo-nextest > /dev/null || cargo binstall --quiet --no-confirm cargo-nextest@0.9.151

_typos_setup: _install_binstall
  @cargo binstall --quiet --no-confirm typos-cli

_gungraun_setup: _install_binstall
  @cargo binstall --quiet --no-confirm gungraun-runner@0.17.0

_flamegraph_setup: _install_binstall
  @cargo binstall --quiet --no-confirm flamegraph

# locally [build | serve | watch] Ragu book
book COMMAND: _book_setup
  mdbook {{COMMAND}} ./book --open

# run quicker proptests used for routine local/CI coverage
proptests_fast *ARGS:
  PROPTEST_CASES="${PROPTEST_CASES:-64}" cargo test --release -p ragu_core --locked --all-features proptest {{ARGS}}

# run slower proptests with higher default case counts
proptests_heavy *ARGS:
  PROPTEST_CASES="${PROPTEST_CASES:-256}" cargo test --release -p ragu_circuits --all-features proptest {{ARGS}}

# run the workflow bench suite natively, HEAD against main: 1 warmup, 3 runs, threads = logical CPUs capped at 12 (qa/bench/README.md)
bench *ARGS:
    python3 qa/bench/run.py run {{ARGS}}

# run the gungraun instruction-count benchmarks (Docker on macOS)
bench_gungraun *ARGS:
    @just _bench_gungraun_{{os()}} {{ARGS}}

_bench_gungraun_macos *ARGS:
    #!/bin/sh
    [ -t 1 ] && tty_opt="--tty" # use tty if stdout is a tty
    container=$(docker run $tty_opt --detach --interactive --init --rm \
        -v "{{justfile_dir()}}":/workspace:ro \
        -v ragu-cargo:/.cargo \
        -v ragu-rustup:/.rustup \
        -v "{{justfile_dir()}}"/target:/workspace/target \
        -e CARGO_HOME=/.cargo \
        -e RUSTUP_HOME=/.rustup \
        -w /workspace \
        --security-opt seccomp=unconfined \
        nixery.dev/{{_nixery_meta}}/cargo-binstall/gcc/just/rustup/valgrind \
        just _bench_gungraun_linux {{ARGS}})
    trap "docker kill $container > /dev/null 2>&1" EXIT HUP
    docker attach --no-stdin $container

_bench_gungraun_linux *ARGS: _gungraun_setup
    cargo bench --workspace --all-features --bench gungraun {{ARGS}}

# generate flamegraph in target/*.svg
flamegraph PACKAGE GROUP TARGET *ARGS:
    @just _flamegraph_{{os()}} {{PACKAGE}} {{GROUP}} {{TARGET}} {{ARGS}}

# generate flamegraph for ragu_pcd::fuse()
flamegraph_fuse:
    @just flamegraph ragu_pcd app_proof fuse

_flamegraph_macos PACKAGE GROUP TARGET *ARGS:
    #!/bin/sh
    [ -t 1 ] && tty_opt="--tty"
    container=$(docker run $tty_opt --detach --interactive --init --rm \
        -v "{{justfile_dir()}}":/workspace \
        -v ragu-cargo:/.cargo \
        -v ragu-rustup:/.rustup \
        -v ragu-flamegraph-target:/tmp/ragu-target \
        -e CARGO_HOME=/.cargo \
        -e RUSTUP_HOME=/.rustup \
        -w /workspace \
        --privileged \
        nixery.dev/{{_nixery_meta}}/cargo-binstall/busybox/gcc/just/rustup/perf \
        just _flamegraph_linux {{PACKAGE}} {{GROUP}} {{TARGET}} {{ARGS}})
    trap "docker kill $container > /dev/null 2>&1" EXIT HUP
    docker attach --no-stdin $container

_flamegraph_linux PACKAGE GROUP TARGET *ARGS: _flamegraph_setup
    #!/bin/sh
    set -e
    bench_file="crates/{{PACKAGE}}/benches/gungraun.rs"
    if [ ! -f "$bench_file" ]; then
        echo "error: bench file not found: $bench_file" >&2; exit 1
    fi
    bench_list=$(grep -A2 "name = {{GROUP}}" "$bench_file" | grep 'benchmarks' | sed 's/.*=\s*//;s/[^a-zA-Z0-9_,]//g')
    if [ -z "$bench_list" ]; then
        echo "error: group '{{GROUP}}' not found in $bench_file" >&2; exit 1
    fi
    func_idx=0
    for fn in $(echo "$bench_list" | tr ',' ' '); do
        [ "$fn" = "{{TARGET}}" ] && break
        func_idx=$((func_idx + 1))
    done
    CARGO_TARGET_DIR=/tmp/ragu-target CARGO_PROFILE_RELEASE_DEBUG=true \
        cargo flamegraph --release -p {{PACKAGE}} --bench gungraun \
        -o "target/flamegraph-{{PACKAGE}}-{{GROUP}}-{{TARGET}}.svg" {{ARGS}} \
        -- --gungraun-run {{GROUP}} "$func_idx" 0

# ---------------------------------------------------------------------------
# Lint pieces. `just lint` runs all of them; each mirrors a CI step, named in
# its comment, so a red CI check maps back to one recipe here.
# ---------------------------------------------------------------------------

# rustfmt with the pinned nightly (rust.yml: fmt)
[group('lint')]
fmt_check:
  cargo +{{_nightly}} fmt --all -- --config-path rustfmt.nightly.toml --check

# clippy in every configuration CI lints (rust.yml: clippy; backend.yml)
[group('lint')]
clippy: backend_clippy check
  cargo clippy -p ragu_pcd --lib --locked -- -D warnings
  cargo clippy -p ragu_pcd --lib --locked --features baked,multicore -- -D warnings

# rustdoc with warnings denied, private items included (rust.yml: docs)
[group('lint')]
docs:
  RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all --locked --all-features --document-private-items

# source checks with no compilation step, test tier declarations among them (lint.yml)
[group('lint')]
qa_lint:
  #!/usr/bin/env bash
  set -euo pipefail
  if git grep -n --untracked -e 'as GadgetKind.*>::Rebind' -- '*.rs' ':!crates/ragu_core/src/gadgets.rs'; then
    echo "error: verbose GadgetKind::Rebind UFCS pattern; use the Bound<'dr, D, K> alias instead" >&2
    exit 1
  fi
  PYTHONDONTWRITEBYTECODE=1 python3 qa/params/check_poseidon_params.py
  python3 scripts/check_test_tiers.py

# fuzz target census, circuit source lint against its baseline, harness compiles (rust.yml: fuzz-check; fuzz-cron.yml: source-lint)
[group('lint')]
fuzz_lint:
  qa/fuzz/check_targets.sh
  cd qa/fuzz && RUSTUP_TOOLCHAIN={{_nightly}} cargo run --locked --bin circuit_lint -- --deny-advisories
  cd qa/fuzz && RUSTUP_TOOLCHAIN={{_nightly}} cargo check --locked --bins

# FV trust-boundary census and exported Lean files up to date (fv.yml)
[group('lint')]
fv_lint:
  scripts/check_fv_endpoint_census.sh
  scripts/check_fv_contract_composition.sh
  cargo run --locked -p lean_extraction -- check

_book_build: _book_setup
  mdbook build ./book

# ---------------------------------------------------------------------------
# CI jobs. `just ci_local` runs every one that can run on this machine.
# ---------------------------------------------------------------------------

# every CI check runnable on this machine, serially; only the Windows/macOS matrix legs are left out. Expect well over an hour.
[group('ci')]
ci_local: lint test_ci ci_test_default ci_corruption ci_debug proptests_fast ci_bitrot ci_fuzz_harness backend_lane ci_fixtures ci_fv ci_supply_chain
  @echo "All CI checks passed!"

# The all-feature job (rust.yml: all-feature) runs the tests `just test_ci`
# runs.

# the ci tier with default features (rust.yml: default-feature)
[group('ci')]
ci_test_default:
  cargo test --release --all --locked

# opt-in corruption and online-oracle suites, recursive regression seeds (rust.yml: test-corruption)
[group('ci')]
ci_corruption:
  cargo test --release -p ragu_pcd --locked --all-features --test corruption
  cargo test --release -p ragu_pcd --locked --all-features --test online_fp_oracles
  PROPTEST_CASES=1 RAGU_TEST_TIER=full cargo test --release -p ragu_pcd --locked --all-features --lib -- --test-threads=1 \
    proof::recursive_boundary_tests::stages::full::same_lift_bit_substitutions_reject_through_two_generations \
    proof::recursive_boundary_tests::stages::full::corrupted_hoisted_products_reject_through_two_generations \
    proof::recursive_binding_tests::challenge_binding::full::partial_and_pre_beta_substitutions_reject_through_two_generations

# PCD debug-assertion regressions, optimized (rust.yml: test-debug-assertions)
[group('ci')]
ci_debug:
  CARGO_PROFILE_TEST_OPT_LEVEL=3 CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true \
    cargo test -p ragu_pcd --lib --locked --all-features proof::child_commitment_tests

# benches and examples still build (rust.yml: bitrot; bench.yml: build benchmarks)
[group('ci')]
ci_bitrot:
  cargo build --workspace --benches --examples --all-features
  cargo bench --workspace --all-features --locked --bench gungraun --no-run

# fuzz support and patcher tests, proof-wire entry points (rust.yml: fuzz-check)
[group('ci')]
ci_fuzz_harness: fuzz_lint
  #!/usr/bin/env bash
  set -euo pipefail
  cd qa/fuzz
  export RUSTUP_TOOLCHAIN={{_nightly}}
  cargo test --locked --lib
  PROPTEST_CASES=2 cargo test --release --locked --lib internal_patcher::tests -- --include-ignored
  PROPTEST_CASES=2 cargo test --release --locked --all-features --lib internal_patcher::tests -- --include-ignored
  cargo test --release --locked --lib proof_wire::tests::decode_to_verify_smoke -- --ignored --exact
  inputs=$(mktemp -d)
  trap 'rm -rf "$inputs"' EXIT
  printf '\001' > "$inputs/valid"
  printf '\005' > "$inputs/scalar"
  for target in fuzz_proof_wire fuzz_compressed_wire; do
    cargo run --release --locked --bin "$target" -- "$inputs"/* -timeout=180 -rss_limit_mb=4096
  done

# golden fuse and verifier fixtures (fixtures.yml)
[group('ci')]
ci_fixtures:
  RAGU_FIXTURES=check cargo test --release -p ragu_pcd --locked --all-features --lib proof::fuse_fixture_tests -- --include-ignored

# exporter tests, Lean build, fingerprint equivalence (fv.yml); skipped with a warning when `lake` is not installed
[group('ci')]
ci_fv: fv_lint
  #!/usr/bin/env bash
  set -euo pipefail
  cargo test --locked -p lean_extraction
  if ! command -v lake > /dev/null; then
    echo "warning: lake not found; skipping the Lean build and fingerprint checks of fv.yml" >&2
    exit 0
  fi
  out=$(mktemp -d)
  trap 'rm -rf "$out"' EXIT
  (cd qa/fv && lake exe cache get && lake build --wfail)
  cargo run --locked -p lean_extraction -- fingerprint | sort > "$out/rust.txt"
  (cd qa/fv && lake env lean --run Ragu/Fingerprint/Main.lean) | sort > "$out/lean.txt"
  diff -u "$out/rust.txt" "$out/lean.txt"
  seed=$(openssl rand -hex 32)
  echo "polynomial fingerprint seed: $seed"
  cargo run --locked -p lean_extraction -- polynomial-fingerprint --seed "$seed" --points 2 | sort > "$out/poly-rust.txt"
  (cd qa/fv && lake env lean --run Ragu/PolynomialFingerprint/Main.lean "$seed" 2) | sort > "$out/poly-lean.txt"
  diff -u "$out/poly-rust.txt" "$out/poly-lean.txt"

# cargo vet and cargo audit (vet.yml)
[group('ci')]
ci_supply_chain: _supply_chain_setup
  RUSTUP_TOOLCHAIN=stable cargo vet --locked --store-path ./qa/supply-chain/
  RUSTUP_TOOLCHAIN=stable cargo audit

_thumb_setup:
  @rustup target add thumbv7em-none-eabihf > /dev/null

_supply_chain_setup: _install_binstall
  @cargo binstall --quiet --no-confirm cargo-vet@0.10.2 cargo-audit@0.22.1

# ---------------------------------------------------------------------------
# Backend lane (backend.yml)
# ---------------------------------------------------------------------------

# backend feature configurations compile cleanly, and the PCD routes MSMs and FFTs through the backend
[group('backend')]
backend_clippy:
  cargo clippy -p ragu_acceleration --lib --tests --no-default-features -- -D warnings
  RAGU_TEST_TIER=full cargo clippy -p ragu_pcd --lib --tests --benches --no-default-features -- -D warnings
  RAGU_TEST_TIER=full cargo clippy -p ragu_pcd --no-default-features --test online_fp_oracles -- -D warnings
  CLIPPY_CONF_DIR=qa/backend cargo clippy -p ragu_pcd --lib --no-deps --all-features -- -D clippy::disallowed_methods

# backend lane: the PCD end-to-end equivalence, serially
[group('backend')]
backend_equivalence *ARGS:
  PROPTEST_CASES="${PROPTEST_CASES:-4}" cargo test --release -p ragu_pcd --no-default-features --lib backend_equivalence:: {{ARGS}} -- --test-threads=1

# correctness-first fallbacks retain their bare-metal no_std configurations
[group('backend')]
backend_nostd: _thumb_setup
  cargo build -p ragu_backend -p ragu_acceleration --lib --no-default-features --target thumbv7em-none-eabihf
  cargo build -p ragu_pcd --lib --no-default-features --features alloc --target thumbv7em-none-eabihf
  cargo build -p ragu_no_std --lib --no-default-features --locked --target thumbv7em-none-eabihf

# backend correctness lane: compilation, equivalence, and no_std
[group('backend')]
backend_lane: backend_clippy backend_equivalence backend_nostd
