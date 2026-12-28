"""Regression tests: the paste monitor example must not persist raw credentials.

Extracts the PastebinMonitor class from the Step 1 code block of
skills/performing-paste-site-monitoring-for-credentials/SKILL.md and checks:
  - the findings contain no raw secret and no unsalted SHA-256 of it;
  - _save_alerts writes the alert file with mode 0o600, including when a
    file with the same name already exists with looser permissions, and the
    written file contains no raw secret.
"""
import datetime as _dt
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import tempfile

SKILL = pathlib.Path(__file__).resolve().parent.parent / (
    "skills/performing-paste-site-monitoring-for-credentials/SKILL.md")

# AWS documentation example key (not a live credential).
SECRET = "AKIAIOSFODNN7EXAMPLE"
CONTENT = f"config: aws_key={SECRET} mycompany.com"


def load_monitor_class():
    text = SKILL.read_text(encoding="utf-8")
    blocks = re.findall(r"```python\n(.*?)```", text, re.S)
    code = next(b for b in blocks if "class PastebinMonitor" in b)
    # Drop the module-level example that performs network calls.
    code = code.split("monitor = PastebinMonitor(")[0]
    namespace = {}
    exec(compile(code, str(SKILL), "exec"), namespace)
    return namespace["PastebinMonitor"]


def test_samples_do_not_contain_raw_secret():
    cls = load_monitor_class()
    monitor = cls(keywords=["mycompany.com"], output_dir="unused")
    findings = monitor.analyze_paste(CONTENT, {})
    dumped = json.dumps(findings)
    assert SECRET not in dumped, (
        f"raw credential persisted in findings: {dumped}")
    unsalted = hashlib.sha256(SECRET.encode()).hexdigest()[:16]
    assert unsalted not in dumped, (
        f"unsalted digest of credential persisted in findings: {dumped}")


def test_saved_alert_file_is_owner_only_and_redacted():
    cls = load_monitor_class()
    out_dir = tempfile.mkdtemp(prefix="paste_alerts_test_")
    try:
        # Pin the timestamp so the target filename is known in advance.
        class FixedDatetime(_dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return _dt.datetime(2026, 1, 1, 0, 0, 0)

        module_globals = cls._save_alerts.__globals__
        original = module_globals["datetime"]
        module_globals["datetime"] = FixedDatetime
        try:
            monitor = cls(keywords=["mycompany.com"], output_dir=out_dir)
            target = os.path.join(out_dir, "alerts_20260101_000000.json")
            # Pre-existing file with permissive mode must be tightened.
            with open(target, "w") as f:
                f.write("stale")
            os.chmod(target, 0o644)

            alerts = [{"paste_key": "abc", "findings":
                       monitor.analyze_paste(CONTENT, {})}]
            monitor._save_alerts(alerts)
        finally:
            module_globals["datetime"] = original

        mode = stat.S_IMODE(os.stat(target).st_mode)
        assert mode == 0o600, f"alert file mode is {oct(mode)}, expected 0o600"
        with open(target, encoding="utf-8") as f:
            saved = f.read()
        assert SECRET not in saved, (
            f"raw credential persisted in alert file: {saved}")
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


if __name__ == "__main__":
    test_samples_do_not_contain_raw_secret()
    test_saved_alert_file_is_owner_only_and_redacted()
    print("PASS: no raw credential in findings or alert file; alert file is 0o600")
