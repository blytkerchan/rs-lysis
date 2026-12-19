#!/usr/bin/env python3
"""Check line and branch coverage of the lines a change adds.

Reads an LCOV file (from `cargo llvm-cov --branch --lcov`) and the output of
`git diff -U0 <base>...HEAD`, and fails when the added lines that the
coverage tool instruments are less than THRESHOLD percent covered, for lines
or for branches. Lines the tool doesn't instrument (comments, tests excluded
with `coverage(off)`) don't count.

Usage: diff_coverage.py --lcov lcov.info --base origin/dev [--threshold 95]
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_diff(text: str) -> dict[str, set[int]]:
    """Map each file a unified diff (-U0) touches to its added line numbers."""
    added: dict[str, set[int]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            current = None if path == "/dev/null" else path.removeprefix("b/")
            if current is not None:
                added.setdefault(current, set())
            continue
        m = HUNK.match(line)
        if m and current is not None:
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            added[current].update(range(start, start + count))
    return added


@dataclass
class FileCoverage:
    """Hit counts per line, and branch outcomes per line."""

    lines: dict[int, int] = field(default_factory=dict)
    branches: dict[int, list[bool]] = field(default_factory=dict)


def parse_lcov(text: str, root: str) -> dict[str, FileCoverage]:
    """Read LCOV records, keyed by path relative to `root`."""
    files: dict[str, FileCoverage] = {}
    cur: FileCoverage | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("SF:"):
            path = os.path.relpath(line[3:], root).replace(os.sep, "/")
            cur = files.setdefault(path, FileCoverage())
        elif line.startswith("DA:") and cur is not None:
            num, hits = line[3:].split(",")[:2]
            n = int(num)
            cur.lines[n] = max(cur.lines.get(n, 0), int(hits))
        elif line.startswith("BRDA:") and cur is not None:
            num, _block, _branch, taken = line[5:].split(",")
            cur.branches.setdefault(int(num), []).append(taken not in ("-", "0"))
        elif line == "end_of_record":
            cur = None
    return files


@dataclass
class Result:
    """Covered and total counts, with what was missed."""

    lines_hit: int = 0
    lines_total: int = 0
    branches_hit: int = 0
    branches_total: int = 0
    missed_lines: dict[str, list[int]] = field(default_factory=dict)
    missed_branches: dict[str, list[int]] = field(default_factory=dict)


def measure(added: dict[str, set[int]], cov: dict[str, FileCoverage]) -> Result:
    """Count coverage over the added lines only."""
    res = Result()
    for path, nums in sorted(added.items()):
        fc = cov.get(path)
        if fc is None:
            continue
        for n in sorted(nums):
            if n in fc.lines:
                res.lines_total += 1
                if fc.lines[n] > 0:
                    res.lines_hit += 1
                else:
                    res.missed_lines.setdefault(path, []).append(n)
            for taken in fc.branches.get(n, []):
                res.branches_total += 1
                if taken:
                    res.branches_hit += 1
                else:
                    res.missed_branches.setdefault(path, []).append(n)
    return res


def percent(hit: int, total: int) -> float:
    """Coverage in percent; nothing to cover counts as fully covered."""
    return 100.0 if total == 0 else 100.0 * hit / total


def report(res: Result, threshold: float) -> tuple[bool, str]:
    """Return whether the gate passes, and a Markdown report."""
    lp = percent(res.lines_hit, res.lines_total)
    bp = percent(res.branches_hit, res.branches_total)
    ok = lp >= threshold and bp >= threshold
    out = [
        "## Coverage of new code",
        "",
        "| | Covered | Total | Percent |",
        "| --- | --- | --- | --- |",
        f"| Lines | {res.lines_hit} | {res.lines_total} | {lp:.1f}% |",
        f"| Branches | {res.branches_hit} | {res.branches_total} | {bp:.1f}% |",
        "",
        f"Threshold: {threshold:g}% for each. Result: {'pass' if ok else 'FAIL'}.",
    ]
    for title, missed in (("Uncovered lines", res.missed_lines),
                          ("Lines with uncovered branches", res.missed_branches)):
        if missed:
            out += ["", f"### {title}", ""]
            for path, nums in missed.items():
                out.append(f"- `{path}`: {', '.join(str(n) for n in sorted(set(nums)))}")
    return ok, "\n".join(out) + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lcov", required=True)
    ap.add_argument("--base", required=True, help="git ref the change is measured against")
    ap.add_argument("--threshold", type=float, default=95.0)
    ap.add_argument("--root", default=".")
    ap.add_argument("--summary", help="also write the report to this file")
    args = ap.parse_args(argv)
    root = os.path.abspath(args.root)
    diff = subprocess.run(
        ["git", "diff", "-U0", "--no-color", f"{args.base}...HEAD", "--", "*.rs"],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout
    with open(args.lcov, encoding="utf-8") as f:
        cov = parse_lcov(f.read(), root)
    ok, text = report(measure(parse_diff(diff), cov), args.threshold)
    print(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as f:
            f.write(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
