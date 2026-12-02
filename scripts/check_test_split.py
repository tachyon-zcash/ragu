#!/usr/bin/env python3
"""Check that `just test` stays short.

Tests outside the fast tier sit in modules declared `ragu_tier_ci`.
This script runs the command `just test` runs, with libtest's per-test timing,
and fails if a test takes `--slow` seconds or more (default 5). Integration
targets declared with `test = false` remain opt-in CI suites.

Only the Python standard library is required.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent

# libtest reports per-test times only behind `-Zunstable-options`, which a
# stable test binary accepts when `RUSTC_BOOTSTRAP` is set. Setting it for
# Cargo would rerun the build scripts that read it, such as proc-macro2's,
# and rebuild everything above them, so a runner sets it for the test
# binaries alone. Tests run one at a time, so a test's time is its own and
# not its neighbours' contention for the machine.
TIMING_ARGS = ["-Zunstable-options", "--report-time", "--format", "json", "--test-threads=1"]

# Cargo's line before each test binary, such as
# `Running unittests src/lib.rs (target/fast-test/deps/ragu_pcd-0123abcd)`.
RUNNING = re.compile(r"^\s*Running (?:unittests )?(\S+) \((\S+)\)\s*$")


def run(*command):
    return subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True)


def runner():
    """Return the runner that sets `RUSTC_BOOTSTRAP` for each test binary."""
    command = "env RUSTC_BOOTSTRAP=1"
    # macOS strips the `DYLD_*` variables Cargo sets from `/usr/bin/env`, and
    # a proc-macro crate's test binary links the standard library dynamically,
    # so the runner names its directory again.
    if sys.platform == "darwin":
        libdir = run("rustc", "--print", "target-libdir").stdout.strip()
        command += f" DYLD_FALLBACK_LIBRARY_PATH={libdir}"
    return command


def time_fast_suite():
    """Run `just test`'s unit and integration tests; return each test's time."""
    # `--dry-run` prints the commands `just test` would run, interpolated. The
    # first runs the unit and integration tests; the second runs the doctests,
    # which take no runner on stable and are left out.
    lines = run("just", "--dry-run", "test", *TIMING_ARGS).stderr.splitlines()
    command = next(line for line in lines if line.strip())
    if "cargo test" not in command or " --doc " in command:
        sys.exit(f"error: `just test` no longer starts with its unit tests: {command}")

    host = re.search(r"^host: (\S+)$", run("rustc", "-vV").stdout, re.MULTILINE).group(1)
    variable = "CARGO_TARGET_" + re.sub(r"\W", "_", host).upper() + "_RUNNER"
    print(f"$ {command}", file=sys.stderr, flush=True)
    # Uncolored, so that `RUNNING` matches Cargo's lines on CI too.
    process = subprocess.Popen(
        ["sh", "-c", command],
        cwd=ROOT,
        env={**os.environ, variable: runner(), "CARGO_TERM_COLOR": "never"},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    binary, times = "?", []
    for line in process.stdout:
        running = RUNNING.match(line)
        if running:
            source, executable = running.groups()
            binary = re.sub(r"-[0-9a-f]+$", "", Path(executable).name) + " " + source
        if line.startswith("{"):
            try:
                event = json.loads(line)
            except ValueError:
                event = None
            if isinstance(event, dict):
                if event.get("type") == "test" and "exec_time" in event:
                    times.append((event["exec_time"], binary, event["name"]))
                continue
        sys.stderr.write(line)
    if process.wait() != 0:
        sys.exit("error: `just test` failed; fix it before checking the split")
    return times


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--slow",
        type=float,
        default=5.0,
        metavar="SECONDS",
        help="report each test in `just test` that takes this long or longer (default: 5)",
    )
    args = parser.parse_args()

    problems = []
    times = sorted(time_fast_suite(), reverse=True)
    print(
        f"`just test` ran {len(times)} tests, {sum(t for t, _, _ in times):.1f} s "
        "between them; the slowest:"
    )
    for seconds, binary, name in times[:5]:
        print(f"  {seconds:6.2f} s  {binary}  {name}")
    for seconds, binary, name in times:
        if seconds >= args.slow:
            problems.append(
                f"`{name}` ({binary}) took {seconds:.1f} s in `just test`; "
                "move it into its file's `#[cfg(ragu_tier_ci)] mod ci` "
                "(see the test tiers at the top of the justfile)"
            )

    prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
    for problem in problems:
        print(prefix + problem)
    if problems:
        sys.exit(1)
    print("The test split is up to date.")


if __name__ == "__main__":
    main()
