#!/usr/bin/env python3
"""Regression check for the literal incorrect pip install references in #188.

Run from any directory: python tools/test_issue_188_dependencies.py
Read-only; no package installation, imports of skill code, or network access.
This checks the reported command pattern, not package ownership generally.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = (
    "aleapp", "cobalt-strike-parser", "frida-ios-dump", "graphql-cop",
    "ileapp", "jwt_tool", "kubiscan", "nosqli", "nosqlmap", "pypi-scan",
    "pyusn", "sstimap", "xlmdeobfuscator", "zsteg",
)
# Matches every installer verb used in the collection, not just `pip install`,
# so `python -m pip`, `pipx` and `uv pip` cannot slip past the gate. Options
# between `install` and the package (e.g. --upgrade) are skipped.
PATTERN = re.compile(
    r"(?:\bpip3?|pipx|uv\s+pip|python3?\s+-m\s+pip)\s+install\s+"
    r"(?:-{1,2}[A-Za-z][\w-]*\s+)*[\"']?("
    + "|".join(map(re.escape, NAMES))
    + r")(?![\w.-])", re.IGNORECASE
)


def main():
    failures = []
    for path in sorted((ROOT / "skills").rglob("*.md")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for match in PATTERN.finditer(line):
                failures.append(f"{path.relative_to(ROOT)}:{number}: {match.group(1)}")
    for failure in failures:
        print(f"FAIL {failure}")
    print(f"Issue #188 literal install references: {len(failures)}")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
