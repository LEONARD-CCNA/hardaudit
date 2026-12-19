"""The fix script: it changes nothing without --apply, fixes what it claims to, and can't be tricked."""
import hashlib
import os
import subprocess

from conftest import statuses
from systems import base
from hardaudit import audit, fix, sshd, sysctl


def snapshot(root):
    """Contents, modes and link targets of every file under root."""
    out = {}
    for dirpath, dirs, files in os.walk(root):
        for name in dirs + files:
            p = os.path.join(dirpath, name)
            st = os.lstat(p)
            if os.path.islink(p):
                out[p] = ("link", os.readlink(p))
            elif os.path.isfile(p):
                out[p] = (st.st_mode, hashlib.sha256(open(p, "rb").read()).hexdigest())
            else:
                out[p] = (st.st_mode, None)
    return out


def write_script(tree, tmp_path):
    s = tree.system()
    rep = audit.run(s)
    path = tmp_path / "fix.sh"
    path.write_text(fix.build(rep, s))
    return rep, path


def run(path, *args):
    return subprocess.run(["bash", str(path), *args], capture_output=True, text=True, timeout=60)


def test_script_is_valid_bash(weak_tree, tmp_path):
    _, path = write_script(weak_tree, tmp_path)
    assert subprocess.run(["bash", "-n", str(path)]).returncode == 0


def test_preview_changes_nothing(weak_tree, tmp_path):
    _, path = write_script(weak_tree, tmp_path)
    before = snapshot(weak_tree.root)
    r = run(path)
    assert r.returncode == 0, r.stderr
    assert "would chmod go-rwx /etc/ssh/ssh_host_rsa_key" in r.stdout
    assert "Nothing was changed" in r.stdout
    assert snapshot(weak_tree.root) == before


def test_apply_fixes_every_scripted_failure_and_breaks_nothing(weak_tree, tmp_path):
    rep, path = write_script(weak_tree, tmp_path)
    r = run(path, "--apply")
    assert r.returncode == 0, r.stderr
    after, rep2 = statuses(weak_tree.system())
    for f in rep.failures():
        if f.scripted:
            assert after[f.id].status == "pass", (f.id, after[f.id].detail)
    newly_failing = [k for k, f in after.items() if f.status == "fail" and k not in {x.id for x in rep.failures()}]
    assert newly_failing == []
    assert rep2.score > rep.score + 25


def test_apply_backs_up_every_changed_file(weak_tree, tmp_path):
    original = (weak_tree.root / "etc/ssh/sshd_config").read_text()
    _, path = write_script(weak_tree, tmp_path)
    run(path, "--apply")
    backups = list((weak_tree.root / "var/backups").glob("hardaudit-*"))
    assert len(backups) == 1
    assert (backups[0] / "etc/ssh/sshd_config").read_text() == original
    assert (backups[0] / "etc/login.defs").exists()


def test_second_run_has_nothing_left_to_script(weak_tree, tmp_path):
    _, path = write_script(weak_tree, tmp_path)
    run(path, "--apply")
    rep2, path2 = write_script(weak_tree, tmp_path)
    assert rep2.counts["scripted"] == 0
    assert "It fixes 0 finding(s)" in path2.read_text()


def test_ssh_settings_go_first_so_they_win_over_includes(weak_tree, tmp_path):
    weak_tree.file("/etc/ssh/sshd_config.d/40-vendor.conf", "X11Forwarding yes\nMaxAuthTries 9\n")
    _, path = write_script(weak_tree, tmp_path)
    run(path, "--apply")
    cfg = sshd.parse(weak_tree.system())
    assert cfg.get("X11Forwarding").value == "no"
    assert cfg.get("MaxAuthTries").value == "4"
    assert cfg.get("MaxAuthTries").file == "/etc/ssh/sshd_config"


def test_later_sysctl_files_that_would_undo_the_fix_are_commented_out(tree, tmp_path):
    base(tree)
    (tree.root / "etc/sysctl.d/99-sysctl.conf").unlink()           # like Red Hat: sysctl.conf is applied last
    tree.file("/etc/sysctl.conf", "net.ipv4.ip_forward = 1\nkernel.sysrq = 1\n")
    tree.file("/etc/sysctl.d/99-zzz-local.conf", "net.ipv4.conf.all.log_martians = 0\n")
    _, path = write_script(tree, tmp_path)
    assert run(path, "--apply").returncode == 0
    s = tree.system()
    assert sysctl.persistent(s, "net.ipv4.ip_forward").value == "0"
    assert sysctl.persistent(s, "net.ipv4.conf.all.log_martians").value == "1"
    text = (tree.root / "etc/sysctl.conf").read_text()
    assert "# disabled by hardaudit: net.ipv4.ip_forward = 1" in text
    assert "\nkernel.sysrq = 1" in text                              # unrelated settings are left alone


def test_a_file_swapped_for_a_link_after_the_audit_is_skipped(weak_tree, tmp_path):
    _, path = write_script(weak_tree, tmp_path)
    victim = weak_tree.file("/etc/important", "keep me", 0o666)
    target = weak_tree.root / "etc/app/settings.conf"
    target.unlink()
    target.symlink_to(victim)
    r = run(path, "--apply")
    assert r.returncode == 0
    assert "skipped /etc/app/settings.conf: it's now a symbolic link" in r.stderr
    assert victim.stat().st_mode & 0o777 == 0o666


def test_hostile_file_names_are_quoted(weak_tree, tmp_path):
    name = "$(touch PWNED) ; touch PWNED2 `touch PWNED3`'\""
    weak_tree.file(f"/etc/app/{name}", "x", 0o666)
    _, path = write_script(weak_tree, tmp_path)
    r = run(path, "--apply")
    assert r.returncode == 0, r.stderr
    for marker in ("PWNED", "PWNED2", "PWNED3"):
        assert not (tmp_path / marker).exists() and not os.path.exists(marker)
    assert (weak_tree.root / "etc/app" / name).stat().st_mode & 0o002 == 0


def test_bad_argument_is_refused(weak_tree, tmp_path):
    _, path = write_script(weak_tree, tmp_path)
    r = run(path, "--aply")
    assert r.returncode == 64 and "Usage" in r.stderr


def test_risky_fixes_are_never_scripted(weak_tree, tmp_path):
    rep, path = write_script(weak_tree, tmp_path)
    script = path.read_text()
    for cid in ("SSH-01", "SSH-02", "FW-01", "ACC-01", "ACC-02"):
        f = next(x for x in rep.findings if x.id == cid)
        assert f.status == "fail" and not f.scripted and f.advice
    assert "PermitRootLogin" not in script and "PasswordAuthentication" not in script and "ufw enable" not in script


def test_live_script_refuses_to_apply_without_root(tmp_path):
    if os.geteuid() == 0:
        return
    from hardaudit.audit import Report
    from hardaudit.system import System
    s = System("/")
    rep = Report("h", "os", "live", "/", "2026-12-18T00:00:00+00:00")
    path = tmp_path / "fix.sh"
    path.write_text(fix.build(rep, s))
    r = run(path, "--apply")
    assert r.returncode == 1 and "sudo" in r.stderr


def test_thousands_of_fixes_build_quickly(weak_tree, tmp_path):
    import time
    for i in range(3000):
        weak_tree.file(f"/srv/data/file{i}.txt", "x", 0o666)
    s = weak_tree.system()
    rep = audit.run(s)
    start = time.time()
    script = fix.build(rep, s)
    assert time.time() - start < 5
    assert script.count("fix_chmod o-w /srv/data/file") == 3000


def test_batched_apply_handles_odd_names_and_a_percent_root(tmp_path):
    import subprocess
    from hardaudit.model import Chmod
    root = tmp_path / "100% disk"
    names = [f"/srv/f{i}" for i in range(300)] + ["/srv/with space", "/srv/new\nline", "/srv/-dash", "/srv/a&b"]
    for n in names:
        f = root / n.lstrip("/")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x")
        f.chmod(0o666)
    lines = [fix.HEADER.format(version="t", generated="t", host="h", os="o", score=0, n=1, ids="FILE-06",
                               name="fix.sh", root=fix.q(str(root)), live=0), 'step "Tighten file permissions"']
    lines += [f"fix_chmod o-w {fix.q(n)}" for n in names] + ["flush_queue", fix.FOOTER]
    script = tmp_path / "fix.sh"
    script.write_text("\n".join(lines))
    preview = subprocess.run(["bash", str(script)], capture_output=True, text=True, check=True).stdout
    assert preview.count("would chmod o-w") == 25 and "and 279 more" in preview
    assert all((root / n.lstrip("/")).stat().st_mode & 0o777 == 0o666 for n in names)
    subprocess.run(["bash", str(script), "--apply"], capture_output=True, text=True, check=True)
    assert all((root / n.lstrip("/")).stat().st_mode & 0o777 == 0o664 for n in names)


def test_cron_job_that_is_a_link_gets_its_target_fixed(hard_tree, tmp_path):
    import subprocess
    # Like the Edge browser's daily job on GitHub's runners: a link in /etc/cron.daily to a file anyone can change.
    target = hard_tree.file("/opt/vendor/cron/update", "#!/bin/sh\n", 0o777)
    hard_tree.link("/etc/cron.daily/vendor-update", "/opt/vendor/cron/update")
    s = hard_tree.system()
    rep = audit.run(s)
    f04 = next(f for f in rep.findings if f.id == "FILE-04")
    assert f04.status == "fail"
    assert any("/etc/cron.daily/vendor-update -> /opt/vendor/cron/update" in e for e in f04.evidence)
    script = tmp_path / "fix.sh"
    script.write_text(fix.build(rep, s))
    subprocess.run(["bash", str(script), "--apply"], capture_output=True, text=True, check=True)
    assert target.stat().st_mode & 0o022 == 0
    assert next(f for f in audit.run(hard_tree.system()).findings if f.id == "FILE-04").status == "pass"
