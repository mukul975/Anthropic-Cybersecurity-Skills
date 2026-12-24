#!/usr/bin/env python3
"""Verify no skill instructs pip-installing known quarantined placeholder PyPI names (issue #188)."""

import pathlib
import re
import sys

QUARANTINED_PYPI_NAMES = {
    "aleapp",
    "cobalt-strike-parser",
    "frida-ios-dump",
    "graphql-cop",
    "kubiscan",
    "nosqli",
    "nosqlmap",
    "pypi-scan",
    "pyusn",
    "sstimap",
    "xlmdeobfuscator",
    "zsteg",
}

PIP_INSTALL_RE = re.compile(r"pip3?\s+install\b([^\n`\"')#]*)", re.IGNORECASE)


def extract_package_args(arg_str: str) -> list[str]:
    parts = arg_str.split()
    pkgs: list[str] = []
    skip_next = False
    for part in parts:
        if skip_next:
            skip_next = False
            continue
        if part in {"-r", "--requirement", "-c", "--constraint", "-e", "--editable"}:
            skip_next = True
            continue
        if part.startswith("-"):
            continue
        pkg = re.split(r"[<>=!~\[]", part, maxsplit=1)[0]
        if pkg:
            pkgs.append(pkg)
    return pkgs


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent / "skills"
    findings: list[str] = []
    for md in sorted(root.rglob("*.md")):
        for lineno, line in enumerate(md.read_text(encoding="utf-8").splitlines(), 1):
            for match in PIP_INSTALL_RE.finditer(line):
                for pkg in extract_package_args(match.group(1)):
                    if pkg.lower() in QUARANTINED_PYPI_NAMES:
                        rel = md.relative_to(root.parent)
                        findings.append(f"{rel}:{lineno}: pip install {pkg}")
    if findings:
        print(f"FAIL: found {len(findings)} quarantined PyPI pip-install reference(s):")
        for f in findings:
            print(f"  - {f}")
        return 1
    print("PASS: 0 quarantined PyPI pip-install references found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
