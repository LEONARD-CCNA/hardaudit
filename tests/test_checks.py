"""Each check against the weak and hardened example servers, plus the cases that are easy to get wrong."""
import os

import pytest

from conftest import IS_ROOT, statuses
from systems import base
from hardaudit import audit
from hardaudit.system import System
from hardaudit.model import REGISTRY

WEAK_FAILS = {
    "SSH-01", "SSH-02", "SSH-04", "SSH-05", "SSH-06", "SSH-07", "SSH-08", "SSH-10",
    "ACC-01", "ACC-02", "ACC-03", "ACC-04", "ACC-05", "ACC-06", "ACC-07", "ACC-08",
    "FILE-02", "FILE-04", "FILE-06", "FILE-07", "FILE-08", "FILE-10",
    "KRN-02", "KRN-03", "KRN-04", "KRN-05", "KRN-09", "KRN-10", "KRN-15", "KRN-16",
    "MNT-01", "MNT-02", "SVC-01", "SVC-03", "SVC-04", "LOG-01", "LOG-03", "LOG-04", "FW-01", "UPD-01",
}


def test_every_check_has_a_unique_id_and_valid_fields():
    ids = [c.id for c in REGISTRY]
    assert len(ids) == len(set(ids)) == 56
    for c in REGISTRY:
        assert c.severity in ("high", "medium", "low")
        assert c.why.endswith(".") and c.title


def test_weak_server_fails_exactly_what_is_wrong_with_it(weak_tree):
    found, rep = statuses(weak_tree.system())
    fails = {k for k, f in found.items() if f.status == "fail"}
    assert fails == WEAK_FAILS
    assert rep.score < 40


def test_hardened_server_passes_everything(hard_tree):
    found, rep = statuses(hard_tree.system())
    assert [f.id for f in rep.findings if f.status not in ("pass", "skip")] == []
    assert rep.score == 100
    assert {k for k, f in found.items() if f.status == "skip"} == {"SVC-02"}   # ports need a running system


def test_every_failure_says_why_and_shows_evidence_or_a_fix(weak_tree):
    _, rep = statuses(weak_tree.system())
    for f in rep.failures():
        assert f.why
        assert f.evidence or f.fixes or f.advice, f.id
        assert f.scripted or f.advice, f"{f.id} has no way to fix it"


# ---------------------------------------------------------------- SSH
def test_ssh_defaults_are_used_when_nothing_is_set(tree):
    base(tree)
    tree.file("/etc/ssh/sshd_config", "UsePAM yes\n")
    tree.file("/etc/ssh/sshd_config.d/50-cloud-init.conf", "")
    found, _ = statuses(tree.system(), only={"ssh"})
    assert found["SSH-01"].status == "fail"
    assert "prohibit-password" in found["SSH-01"].detail          # OpenSSH's default
    assert found["SSH-02"].status == "fail"                       # default is yes
    assert found["SSH-04"].status == "pass"                       # default is no
    assert "isn't set" in found["SSH-04"].evidence[0]


def test_ssh_checks_skip_without_an_ssh_server(tree):
    base(tree)
    (tree.root / "etc/ssh/sshd_config").unlink()
    found, _ = statuses(tree.system(), only={"ssh"})
    assert {f.status for f in found.values()} == {"skip"}


def test_time_values_with_units(tree):
    base(tree)
    tree.file("/etc/ssh/sshd_config", "LoginGraceTime 1m\nClientAliveInterval 5m\n")
    found, _ = statuses(tree.system(), only={"ssh"})
    assert found["SSH-06"].status == "pass" and found["SSH-07"].status == "pass"
    tree.file("/etc/ssh/sshd_config", "LoginGraceTime 2m\nClientAliveInterval 0\n")
    found, _ = statuses(tree.system(), only={"ssh"})
    assert found["SSH-06"].status == "fail" and found["SSH-07"].status == "fail"


def test_host_keys_may_be_readable_by_the_ssh_keys_group(tree):
    base(tree)
    tree.file("/etc/group", (tree.root / "etc/group").read_text() + f"ssh_keys:x:{os.getgid()}:\n")
    for k in ("rsa", "ecdsa", "ed25519"):
        tree.file(f"/etc/ssh/ssh_host_{k}_key", "key", 0o640)
    s = tree.system()
    s.root_gid = -1                           # keep the real group, which is now ssh_keys
    found, _ = statuses(s, only={"ssh"})
    assert found["SSH-10"].status == "pass"


# ---------------------------------------------------------------- accounts
@pytest.mark.skipif(IS_ROOT, reason="root can read any file")
def test_unreadable_shadow_is_unknown_not_a_pass(tree):
    base(tree)
    os.chmod(tree.root / "etc/shadow", 0o000)
    found, _ = statuses(tree.system(), only={"accounts"})
    assert found["ACC-01"].status == "unknown"
    assert "sudo" in found["ACC-01"].advice


def test_password_length_from_pam_line_overrides_the_conf_file(tree):
    base(tree)
    tree.file("/etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3 minlen=8\n")
    tree.file("/etc/security/pwquality.conf", "minlen = 16\n")
    found, _ = statuses(tree.system(), only={"accounts"})
    assert found["ACC-04"].status == "fail" and "8" in found["ACC-04"].detail
    assert not found["ACC-04"].fixes            # a drop-in wouldn't help; the PAM line wins


def test_password_length_drop_in_is_offered_when_it_would_work(tree):
    base(tree)
    tree.file("/etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3\n")
    found, _ = statuses(tree.system(), only={"accounts"})
    assert found["ACC-04"].status == "fail" and found["ACC-04"].fixes


def test_sudoers_d_files_with_dots_are_ignored_like_sudo_does(tree):
    base(tree)
    tree.file("/etc/sudoers.d/old.bak", "grace ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    tree.file("/etc/sudoers.d/notes~", "grace ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    found, _ = statuses(tree.system(), only={"accounts"})
    assert found["ACC-08"].status == "pass"


def test_redhat_pam_files_are_used_on_rocky(tree):
    base(tree)
    tree.file("/etc/os-release", 'ID="rocky"\nID_LIKE="rhel centos fedora"\n')
    tree.file("/etc/pam.d/system-auth", "auth required pam_faillock.so preauth\npassword requisite pam_pwquality.so local_users_only\n")
    tree.file("/etc/security/pwquality.conf", "# minlen = 9\n")
    tree.file("/etc/security/pwquality.conf.d/50-policy.conf", "minlen = 12\n")
    found, _ = statuses(tree.system(), only={"accounts"})
    assert found["ACC-05"].status == "pass"
    assert found["ACC-04"].status == "pass"


# ---------------------------------------------------------------- kernel, live and at boot
class LiveSystem(System):
    """Pretends to be the running machine, with the given running sysctl values."""
    live = property(lambda self: True)

    def __init__(self, tree, values):
        super().__init__(tree.root, root_uid=os.getuid(), root_gid=os.getgid())
        self.values = values

    def running_sysctl(self, key):
        return self.values.get(key)


def test_fine_now_and_nothing_set_at_boot_passes(hard_tree):
    (hard_tree.root / "etc/sysctl.d/60-hardening.conf").write_text("")
    s = LiveSystem(hard_tree, {"kernel.dmesg_restrict": "1"})
    found, _ = statuses(s, only={"kernel"})
    f = found["KRN-10"]
    assert f.status == "pass" and "relies on the kernel's default" in f.detail     # fine now, nothing to set at boot


def test_wrong_value_at_boot_fails_even_if_right_now(hard_tree):
    hard_tree.file("/etc/sysctl.d/70-docker.conf", "net.ipv4.ip_forward = 1\n")
    s = LiveSystem(hard_tree, {"net.ipv4.ip_forward": "0"})
    found, _ = statuses(s, only={"kernel"})
    f = found["KRN-02"]
    assert f.status == "fail" and "after a reboot" in f.detail
    assert any("70-docker.conf:1" in e for e in f.evidence)


def test_running_value_beats_a_correct_file(hard_tree):
    s = LiveSystem(hard_tree, {"kernel.randomize_va_space": "0"})
    found, _ = statuses(s, only={"kernel"})
    assert found["KRN-01"].status == "fail"
    assert "running value  kernel.randomize_va_space = 0" in found["KRN-01"].evidence


def test_settings_the_kernel_lacks_are_skipped(hard_tree):
    s = LiveSystem(hard_tree, {})
    found, _ = statuses(s, only={"kernel"})
    assert found["KRN-12"].status == "skip"


# ---------------------------------------------------------------- mounts, services, logging, firewall, updates
def test_tmp_through_systemd_tmp_mount(tree):
    base(tree)
    tree.unit("tmp.mount", target="local-fs.target",
              body="[Mount]\nWhat=tmpfs\nWhere=/tmp\nType=tmpfs\nOptions=mode=1777,nosuid,nodev,noexec\n")
    found, _ = statuses(tree.system(), only={"mounts"})
    assert found["MNT-01"].status == "pass"


def test_tmp_missing_noexec(tree):
    base(tree)
    tree.file("/etc/fstab", "tmpfs /tmp tmpfs defaults,nosuid,nodev 0 0\n")
    found, _ = statuses(tree.system(), only={"mounts"})
    assert found["MNT-01"].status == "fail" and "noexec" in found["MNT-01"].detail


@pytest.mark.parametrize("files,units,expect", [
    ({"/etc/ufw/ufw.conf": "ENABLED=yes\n", "/etc/default/ufw": 'DEFAULT_INPUT_POLICY="ACCEPT"\n'}, [], "fail"),
    ({"/etc/ufw/ufw.conf": "ENABLED=yes\n", "/etc/default/ufw": 'DEFAULT_INPUT_POLICY="DROP"\n'}, [], "pass"),
    ({"/etc/firewalld/firewalld.conf": "DefaultZone=public\n"}, ["firewalld.service"], "pass"),
    ({"/etc/firewalld/firewalld.conf": "DefaultZone=trusted\n"}, ["firewalld.service"], "fail"),
    ({"/etc/nftables.conf": "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n"}, ["nftables.service"], "pass"),
    ({"/etc/nftables.conf": "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n }\n}\n"}, ["nftables.service"], "fail"),
    ({"/etc/iptables/rules.v4": "*filter\n:INPUT DROP [0:0]\nCOMMIT\n"}, ["netfilter-persistent.service"], "pass"),
])
def test_firewalls(tree, files, units, expect):
    base(tree)
    for p, text in files.items():
        tree.file(p, text)
    for u in units:
        tree.unit(u)
    found, _ = statuses(tree.system(), only={"firewall"})
    assert found["FW-01"].status == expect


def test_updates_on_redhat(tree):
    base(tree)
    tree.file("/etc/os-release", 'ID="rocky"\nID_LIKE="rhel centos fedora"\n')
    tree.file("/etc/dnf/automatic.conf", "[commands]\nupgrade_type = security\napply_updates = yes\n")
    found, _ = statuses(tree.system(), only={"updates"})
    assert found["UPD-01"].status == "fail"               # configured, but the timer isn't on
    tree.unit("dnf-automatic.timer", target="timers.target")
    found, _ = statuses(tree.system(), only={"updates"})
    assert found["UPD-01"].status == "pass"


def test_updates_skip_on_unknown_distributions(tree):
    base(tree)
    tree.file("/etc/os-release", 'ID=alpine\nPRETTY_NAME="Alpine Linux"\n')
    found, _ = statuses(tree.system(), only={"updates"})
    assert found["UPD-01"].status == "skip"


def test_audit_rules_with_partial_coverage(hard_tree):
    hard_tree.file("/etc/audit/rules.d/identity.rules", "-w /etc/passwd -p wa -k identity\n-a always,exit -F path=/etc/shadow -F perm=wa\n")
    found, _ = statuses(hard_tree.system(), only={"logging"})
    f = found["LOG-02"]
    assert f.status == "fail" and "/etc/passwd" not in f.detail and "/etc/shadow" not in f.detail
    assert f.fixes and "-w /etc/sudoers -p wa" in f.fixes[0].content


def test_journald_persistent_storage(tree):
    base(tree)
    tree.dir("/var/log/journal")
    found, _ = statuses(tree.system(), only={"logging"})
    assert found["LOG-03"].status == "pass"                # Storage=auto with the folder present


def test_modules_disabled_with_dash_or_underscore(tree):
    base(tree)
    tree.file("/etc/modprobe.d/x.conf", "".join(f"install {m} /bin/true\n" for m in
                                                ["cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "dccp", "sctp", "rds", "tipc"]))
    found, _ = statuses(tree.system(), only={"kernel"})
    assert found["KRN-16"].status == "pass"


# ---------------------------------------------------------------- files
def test_world_writable_file_inside_skipped_folders_is_ignored(hard_tree):
    hard_tree.file("/var/tmp/scratch.txt", "x", 0o666)
    hard_tree.file("/var/lib/docker/overlay/file", "x", 0o666)
    found, _ = statuses(hard_tree.system(), only={"files"})
    assert found["FILE-06"].status == "pass"


def test_symlinks_are_not_reported_as_world_writable(hard_tree):
    hard_tree.link("/etc/alternatives/editor", "/usr/bin/ls")
    found, _ = statuses(hard_tree.system(), only={"files"})
    assert found["FILE-06"].status == "pass"


def test_ownerless_files(hard_tree):
    if not IS_ROOT:
        pytest.skip("needs root to give a file to a user ID with no account")
    p = hard_tree.file("/opt/old/tool", "x")
    os.chown(p, 4242, 4242)
    found, _ = statuses(hard_tree.system(), only={"files"})
    assert found["FILE-09"].status == "fail" and "/opt/old/tool" in found["FILE-09"].evidence[0]


def test_skip_and_only(weak_tree):
    found, rep = statuses(weak_tree.system(), skip={"krn-02"}, only={"kernel"})
    assert found["KRN-02"].status == "skip"
    assert {f.category for f in rep.findings} == {"kernel"}


def test_a_crashing_check_is_reported_as_unknown(weak_tree, monkeypatch):
    from hardaudit.model import REGISTRY as R
    check = next(c for c in R if c.id == "UPD-01")
    monkeypatch.setattr(check, "func", lambda s: 1 / 0)
    found, _ = statuses(weak_tree.system(), only={"updates"})
    assert found["UPD-01"].status == "unknown" and "division by zero" in found["UPD-01"].detail


def test_unset_setting_that_is_right_now_is_not_assumed_to_revert(hard_tree):
    # Ubuntu 26.04 turns these on at boot without a sysctl file; don't guess the kernel default.
    (hard_tree.root / "usr/lib/sysctl.d/99-protect-links.conf").unlink()
    s = LiveSystem(hard_tree, {"fs.protected_symlinks": "1", "fs.protected_hardlinks": "1"})
    found, _ = statuses(s, only={"kernel"})
    assert found["KRN-14"].status == "pass"


def test_keyboard_interactive_logins_count_as_passwords(tree):
    healthy_ssh = "PasswordAuthentication no\nUsePAM yes\n"
    for extra, expected in [("", "fail"), ("KbdInteractiveAuthentication yes\n", "fail"),
                            ("KbdInteractiveAuthentication no\n", "pass"), ("ChallengeResponseAuthentication no\n", "pass"),
                            ("AuthenticationMethods publickey,keyboard-interactive\n", "pass")]:
        tree.file("/etc/ssh/sshd_config", healthy_ssh + extra)
        found, _ = statuses(tree.system(), only={"ssh"})
        assert found["SSH-02"].status == expected, extra
