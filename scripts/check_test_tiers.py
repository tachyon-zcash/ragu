#!/usr/bin/env python3
"""Check that test tiers are declared on modules only.

A test that the fast tier leaves out sits in a module that carries its
tier's cfg, as the justfile's header describes:

- `#[cfg(ragu_tier_ci)]` or `#[cfg(ragu_tier_full)]` is placed on a `mod`
  item, or at the top of a file as `#![cfg(...)]`. It is never placed on a
  single test, helper or statement, and `cfg!(ragu_tier_*)` is not used.
- An inline tier module is named after its tier: `mod ci { ... }` or
  `mod full { ... }`.
- `#[ignore]` gives a reason, which says how to run the test by hand.

Only the Python standard library is required.
"""

from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent

OUTER_TIER = re.compile(r"^\s*#\[cfg(_attr)?\(.*\bragu_tier_(ci|full)\b")
INNER_TIER = re.compile(r"^\s*#!\[cfg(_attr)?\(.*\bragu_tier_")
CFG_MACRO = re.compile(r"\bcfg!\(.*\bragu_tier_")
SKIPPABLE = re.compile(r"^\s*(#\[|///|//|$)")
MOD_ITEM = re.compile(r"^\s*(pub(\([a-z]+\))? )?mod (\w+)\s*([;{])")
BARE_IGNORE = re.compile(r"^\s*#\[ignore\]")
RETIRED = re.compile(r"ragu_pcd_(fast|nightly)_tests|RAGU_PCD_(FAST|NIGHTLY)_TESTS")


def rust_files():
    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "*.rs"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    return [ROOT / path for path in listed if (ROOT / path).is_file()]


def tier_of(attribute):
    """The tier module name an outer attribute declares, or None."""
    if "not(ragu_tier_" in attribute:
        return None
    if "ragu_tier_full" in attribute:
        return "full"
    if "ragu_tier_ci" in attribute:
        return "ci"
    return None


def check(path, problems):
    lines = path.read_text().splitlines()
    where = path.relative_to(ROOT)
    for index, line in enumerate(lines):
        here = f"{where}:{index + 1}"
        if RETIRED.search(line):
            problems.append(f"{here}: retired test cfg; use a tier module")
        if CFG_MACRO.search(line):
            problems.append(f"{here}: `cfg!` on a test tier; put the code in a tier module")
        if BARE_IGNORE.match(line):
            problems.append(f"{here}: `#[ignore]` without a reason; say how to run the test by hand")
        if INNER_TIER.match(line) or not OUTER_TIER.match(line):
            continue
        tier = tier_of(line)
        following = next(
            (later for later in lines[index + 1 :] if not SKIPPABLE.match(later)),
            "",
        )
        item = MOD_ITEM.match(following)
        if tier is None or not item:
            name = tier or "ci"
            problems.append(
                f"{here}: a test tier marks a module, not a single item or statement; "
                f"move the code into `mod {name} {{ use super::*; ... }}`"
            )
        elif item.group(4) == "{" and item.group(3) != tier:
            problems.append(f"{here}: an inline {tier}-tier module is named `{tier}`, not `{item.group(3)}`")


def main():
    problems = []
    for path in rust_files():
        check(path, problems)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        print("See the test tiers at the top of the justfile.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
