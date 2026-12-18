"""Builds the example report in docs/ from the weak test server.

    python tools/make_example.py

Writes docs/sample-report.html (before), docs/sample-fix.txt (the script it generates),
docs/sample-after.html (after running the script) and docs/sample-diff.txt.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(HERE), str(HERE / "tests")]

from systems import weak  # noqa: E402

from hardaudit import audit, diff, fix, report  # noqa: E402

EAT = timezone(timedelta(hours=3))
LABEL = "/mnt/images/duka-web-01"


def main() -> None:
    docs = HERE / "docs"
    docs.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tree = weak(Path(tmp) / "duka-web-01")
        system = tree.system()
        before = audit.run(system, now=datetime(2026, 12, 18, 9, 0, tzinfo=EAT))
        before.root = LABEL
        script = fix.build(before, system, "fix.sh").replace(repr(str(system.root)).strip("'"), LABEL)
        script = script.replace(f"ROOT={system.root}", f"ROOT={LABEL}")
        (docs / "sample-report.html").write_text(report.to_html(before, "Example: hardening audit of duka-web-01"))
        (docs / "sample-fix.txt").write_text(script)

        real_script = Path(tmp) / "fix.sh"
        real_script.write_text(fix.build(before, system, "fix.sh"))
        subprocess.run(["bash", str(real_script), "--apply"], check=True, capture_output=True)
        after = audit.run(tree.system(), now=datetime(2026, 12, 18, 9, 5, tzinfo=EAT))
        after.root = LABEL
        (docs / "sample-after.html").write_text(report.to_html(after, "Example: duka-web-01 after the fix script"))
        d = diff.compare(before.to_dict(), after.to_dict())
        (docs / "sample-diff.txt").write_text(diff.to_text(d))
    for name in ("sample-report.html", "sample-after.html", "sample-fix.txt", "sample-diff.txt"):
        os.chmod(docs / name, 0o644)
    print(f"Before {before.score}/100, after {after.score}/100. Wrote docs/sample-*.")


if __name__ == "__main__":
    main()
