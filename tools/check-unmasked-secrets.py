#!/usr/bin/env python3
"""Verify credential-handling skills mask secrets instead of printing/exporting them verbatim (issue #176)."""

import pathlib
import re
import sys

FORBIDDEN_PATTERNS: list[tuple[str, str, str]] = [
    ("skills/exploiting-vulnerabilities-with-metasploit-framework/SKILL.md", r"creds -o /tmp/captured_creds\.csv", "unrestricted /tmp credential CSV export"),
    ("skills/extracting-config-from-agent-tesla-rat/SKILL.md", r"print\(json\.dumps\(report, indent=2\)\)", "unmasked full AgentTesla config printed to stdout"),
    ("skills/extracting-credentials-from-memory-dump/SKILL.md", r"NTLM Hash: \{nt\}", "unmasked NTLM hash printed"),
    ("skills/extracting-credentials-from-memory-dump/SKILL.md", r"Kerberos Password: \{password\}", "unmasked Kerberos password printed"),
    ("skills/extracting-credentials-from-memory-dump/SKILL.md", r"WDigest Password: \{pwd\}", "unmasked WDigest password printed"),
    ("skills/implementing-disk-encryption-with-bitlocker/SKILL.md", r"Select-Object -ExpandProperty msFVE-RecoveryPassword", "unmasked BitLocker recovery password printed"),
    ("skills/performing-credential-access-with-lazagne/SKILL.md", r"lazagne\.exe all -oJ -output C:\\Temp\\creds", "unrestricted C:\\Temp credential JSON export"),
    ("skills/reverse-engineering-dotnet-malware-with-dnspy/SKILL.md", r"Str0ngP@ssw0rd2025", "verbatim SMTP password in report template"),
    ('skills/reverse-engineering-ios-app-with-frida/SKILL.md', r'\[CCCrypt\] Key: " \+ hexify\(this\.key\)', 'unmasked CCCrypt key logged'),
    ('skills/reverse-engineering-ios-app-with-frida/SKILL.md', r'\[NSUserDefaults\] " \+ this\.key \+ " = " \+ value\.toString\(\)', 'unmasked NSUserDefaults value logged'),
    ("skills/testing-api-authentication-weaknesses/SKILL.md", r"cookie\.value\[:20\]", "unmasked cookie prefix printed"),
    ('skills/testing-api-authentication-weaknesses/SKILL.md', r"JWT secret found: '\{secret\}'", 'unmasked JWT secret printed'),
]


def main() -> int:
    root = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
    findings: list[str] = []
    for rel, pattern, desc in FORBIDDEN_PATTERNS:
        text = (root / rel).read_text(encoding="utf-8")
        if re.search(pattern, text):
            findings.append(f"{rel}: {desc}")
    if findings:
        print(f"FAIL: found {len(findings)} unmasked secret exposure(s):")
        for f in findings:
            print(f"  - {f}")
        return 1
    print("PASS: 0 unmasked secret exposures found across credential-handling skills.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
