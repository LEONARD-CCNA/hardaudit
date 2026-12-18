"""Reports, diff and the command line."""
import json
import os
import subprocess
import sys

from hardaudit import audit, diff, report
from hardaudit.cli import main


def test_html_report_escapes_everything_from_the_system(weak_tree):
    weak_tree.file("/etc/passwd", (weak_tree.root / "etc/passwd").read_text() + "<script>alert(1)</script>:x:0:0::/:/bin/sh\n")
    rep = audit.run(weak_tree.system())
    page = report.to_html(rep)
    assert "<script>alert(1)" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "default-src 'none'" in page


def test_text_report_lists_failures_and_the_summary(weak_tree):
    rep = audit.run(weak_tree.system())
    text = report.to_text(rep)
    assert text.splitlines()[0].startswith("duka-web-01  Ubuntu 24.04.1 LTS")
    assert f"Score {rep.score}/100" in text
    assert "  FAIL    SSH-01" in text and "  PASS    " not in text
    assert "  PASS    SSH-03" in report.to_text(rep, show_all=True)


def test_json_has_everything_needed_to_compare(weak_tree):
    rep = audit.run(weak_tree.system())
    data = json.loads(report.to_json(rep))
    assert data["tool"] == "hardaudit" and data["score"] == rep.score
    assert len(data["findings"]) == 56
    f = next(x for x in data["findings"] if x["id"] == "KRN-02")
    assert f["scripted"] and f["fixes"][0] == {"type": "Sysctl", "key": "net.ipv4.ip_forward", "value": "0"}


def test_diff_finds_what_got_weaker(hard_tree, tmp_path):
    before = audit.run(hard_tree.system()).to_dict()
    hard_tree.file("/etc/sudoers.d/ci", "deploy ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    hard_tree.file("/etc/crontab", "* * * * * root /tmp/x\n", 0o666)
    after = audit.run(hard_tree.system()).to_dict()
    d = diff.compare(before, after)
    assert [c.id for c in d.regressions] == ["ACC-08", "FILE-04", "FILE-06"]
    assert d.score_after < d.score_before
    assert "Got weaker (3)" in diff.to_text(d)
    back = diff.compare(after, before)
    assert [c.id for c in back.fixed] == ["ACC-08", "FILE-04", "FILE-06"] and not back.regressions


def test_cli_scan_exit_codes_and_files(weak_tree, hard_tree, tmp_path, capsys):
    uid = str(os.getuid())
    out = tmp_path / "r"
    code = main(["scan", "--root", str(weak_tree.root), "--root-uid", uid, "--json", f"{out}.json",
                 "--html", f"{out}.html", "--fix-script", f"{out}.sh", "--quiet"])
    assert code == 2                                     # high-severity failures
    assert json.loads((tmp_path / "r.json").read_text())["mode"] == "config"
    assert os.stat(tmp_path / "r.json").st_mode & 0o777 == 0o600   # reports describe weaknesses: keep them private
    assert os.stat(tmp_path / "r.sh").st_mode & 0o777 == 0o700
    assert "Score" in capsys.readouterr().out
    assert main(["scan", "--root", str(hard_tree.root), "--root-uid", uid, "--quiet"]) == 0
    assert main(["scan", "--root", str(hard_tree.root), "--root-uid", uid, "--quiet", "--only", "nonsense"]) == 3
    assert main(["scan", "--root", str(tmp_path / "missing")]) == 3


def test_cli_only_low_failures_exit_1(hard_tree):
    hard_tree.file("/etc/login.defs", "UID_MIN 1000\nUMASK 022\n")
    assert main(["scan", "--root", str(hard_tree.root), "--root-uid", str(os.getuid()), "--quiet"]) == 1


def test_cli_diff_list_and_explain(hard_tree, tmp_path, capsys):
    uid = str(os.getuid())
    main(["scan", "--root", str(hard_tree.root), "--root-uid", uid, "--quiet", "--json", str(tmp_path / "a.json")])
    hard_tree.file("/etc/ssh/sshd_config.d/00-hardening.conf", "PermitRootLogin yes\n", 0o600)
    main(["scan", "--root", str(hard_tree.root), "--root-uid", uid, "--quiet", "--json", str(tmp_path / "b.json")])
    capsys.readouterr()
    assert main(["diff", str(tmp_path / "a.json"), str(tmp_path / "b.json")]) == 1
    assert "SSH-01" in capsys.readouterr().out
    assert main(["diff", str(tmp_path / "a.json"), str(tmp_path / "a.json")]) == 0
    (tmp_path / "x.json").write_text('{"tool": "other"}')
    assert main(["diff", str(tmp_path / "a.json"), str(tmp_path / "x.json")]) == 3
    assert main(["list"]) == 0 and "56 checks." in capsys.readouterr().out
    assert main(["explain", "fw-01"]) == 0 and "default-deny" in capsys.readouterr().out
    assert main(["explain", "NOPE"]) == 3


def test_runs_as_a_module():
    r = subprocess.run([sys.executable, "-m", "hardaudit", "--version"], capture_output=True, text=True)
    assert r.stdout.strip() == "hardaudit 1.0.0"
