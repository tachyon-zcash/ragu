#!/usr/bin/env python3
"""Check that `just test` stays short.

Tests outside the fast tier sit in modules declared `ragu_tier_ci`. This
script runs the nextest command `just test` runs, one test at a time, and
fails if a test takes `--slow` seconds or more (default 5). Doctests are left
out. Integration targets declared with `test = false` remain opt-in CI
suites.

Only the Python standard library is required.
"""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent

# One test at a time, so a test's time is its own and not its neighbours'
# contention for the machine; every passing test is printed, uncolored.
TIMING_ARGS = [
    "--test-threads",
    "1",
    "--status-level",
    "pass",
    "--final-status-level",
    "none",
    "--color",
    "never",
]

# nextest's line for each passing test, such as
# `PASS [   0.006s] (  1/740) ragu_pcd::paging some::test_name`.
PASS = re.compile(r"^\s*PASS \[\s*([0-9.]+)s\]\s+(?:\(\s*\d+/\s*\d+\)\s+)?(\S+)\s+(\S.*?)\s*$")


def time_fast_suite():
    """Run `just test`'s nextest command; return each test's time."""
    # `--dry-run` prints the commands `just test` would run, interpolated.
    lines = subprocess.run(
        ["just", "--dry-run", "test"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stderr.splitlines()
    command = next((line for line in lines if "cargo nextest run" in line), None)
    if command is None:
        sys.exit("error: `just test` no longer runs `cargo nextest run`")
    # nextest's own options go before the `--` that starts libtest's.
    before, separator, after = command.partition(" -- ")
    command = before + " " + " ".join(TIMING_ARGS) + separator + after

    print(f"$ {command}", file=sys.stderr, flush=True)
    process = subprocess.Popen(
        ["sh", "-c", command],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    times = []
    for line in process.stdout:
        passed = PASS.match(line)
        if passed:
            seconds, binary, name = passed.groups()
            times.append((float(seconds), binary, name))
        else:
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
