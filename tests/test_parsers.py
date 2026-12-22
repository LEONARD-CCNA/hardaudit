"""The parts that read configuration: paths inside a root, sshd_config and sysctl files."""
import os

from hardaudit import sshd, sysctl
from hardaudit.system import System, _decode_addr


# ---------------------------------------------------------------- paths inside the audited root
def test_links_are_followed_inside_the_root(tree):
    tree.file("/etc/real.conf", "x")
    tree.link("/etc/relative.conf", "real.conf")
    tree.link("/etc/absolute.conf", "/etc/real.conf")
    s = tree.system()
    assert s.read("/etc/relative.conf") == "x"
    assert s.read("/etc/absolute.conf") == "x"
    assert s.real("/etc/absolute.conf") == tree.root / "etc/real.conf"


def test_links_and_dotdot_never_escape_the_root(tree, tmp_path):
    (tmp_path / "outside.txt").write_text("secret")
    tree.link("/etc/escape", "../../../outside.txt")
    tree.link("/etc/absolute-escape", str(tmp_path / "outside.txt"))
    s = tree.system()
    assert s.read("/etc/escape") is None
    assert s.read("/etc/absolute-escape") is None
    assert s.read("/../../outside.txt") is None


def test_link_loops_end(tree):
    tree.link("/etc/a", "/etc/b")
    tree.link("/etc/b", "/etc/a")
    assert tree.system().read("/etc/a") is None


def test_unit_enabled_and_masked(tree):
    tree.unit("auditd.service")
    tree.unit("cups.service", enabled=False)
    tree.unit("telnet.socket", target="sockets.target")
    tree.unit("avahi-daemon.service")
    tree.link("/etc/systemd/system/avahi-daemon.service", "/dev/null")
    s = tree.system()
    assert s.unit_enabled("auditd.service")
    assert not s.unit_enabled("cups.service")
    assert s.unit_enabled("telnet.socket")
    assert not s.unit_enabled("avahi-daemon.service")   # masked wins


def test_os_family(tree):
    tree.file("/etc/os-release", 'ID="rocky"\nID_LIKE="rhel centos fedora"\nPRETTY_NAME="Rocky Linux 9.4"\n')
    s = tree.system()
    assert s.family == "redhat" and s.pretty_name == "Rocky Linux 9.4"


def test_proc_net_addresses_decode():
    assert _decode_addr("0100007F") == "127.0.0.1"
    assert _decode_addr("00000000") == "0.0.0.0"
    assert _decode_addr("00000000000000000000000000000000") == "::"
    assert _decode_addr("00000000000000000000000001000000") == "::1"


def test_config_only_is_never_live(tree):
    assert not System(tree.root).live
    assert not System("/", config_only=True).live
    assert System("/").live


# ---------------------------------------------------------------- sshd_config
def test_first_value_wins_and_includes_are_read_in_place(tree):
    tree.file("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nX11Forwarding yes\n")
    tree.file("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n")
    tree.file("/etc/ssh/sshd_config.d/10-early.conf", "x11forwarding no\n")
    cfg = sshd.parse(tree.system())
    assert cfg.get("PasswordAuthentication").value == "yes"
    assert cfg.get("passwordauthentication").where == "/etc/ssh/sshd_config.d/50-cloud-init.conf:1"
    assert cfg.get("X11Forwarding").value == "no"     # 10- is read before 50-, and both before the main file's line
    assert cfg.files[0] == "/etc/ssh/sshd_config"


def test_relative_include_equals_sign_and_match_blocks(tree):
    tree.file("/etc/ssh/sshd_config", "Include extra/*.conf\nMaxAuthTries=3\nMatch User backup\n  PermitRootLogin yes\n")
    tree.file("/etc/ssh/extra/a.conf", "LoginGraceTime = 20\n")
    cfg = sshd.parse(tree.system())
    assert cfg.value("MaxAuthTries", "6") == "3"
    assert cfg.value("LoginGraceTime", "120") == "20"
    assert cfg.get("PermitRootLogin") is None          # only applies to one user


def test_no_sshd_config_means_no_ssh_server(tree):
    tree.file("/etc/hostname", "x")
    assert sshd.parse(tree.system()) is None


def test_weak_algorithm_detection_respects_modifiers():
    assert sshd.weak_algorithms("ciphers", "aes256-gcm@openssh.com,aes128-ctr") == []
    assert sshd.weak_algorithms("ciphers", "+aes128-cbc") == ["aes128-cbc"]
    assert sshd.weak_algorithms("ciphers", "-aes128-cbc,3des-cbc") == ["3des-cbc"]
    assert sshd.weak_algorithms("macs", "hmac-sha2-512,hmac-sha1-etm@openssh.com") == ["hmac-sha1-etm@openssh.com"]
    assert sshd.weak_algorithms("kexalgorithms", "^diffie-hellman-group14-sha1") == ["diffie-hellman-group14-sha1"]


# ---------------------------------------------------------------- sysctl
def test_sysctl_order_and_precedence(tree):
    tree.file("/usr/lib/sysctl.d/50-default.conf", "kernel.sysrq = 16\nnet.ipv4.ip_forward = 1\n")
    tree.file("/etc/sysctl.d/50-default.conf", "kernel.sysrq = 0\n")          # replaces the /usr/lib file entirely
    tree.file("/etc/sysctl.d/90-late.conf", "net/ipv4/tcp_syncookies=1\n-kernel.yama.ptrace_scope = 2\n")
    tree.file("/etc/sysctl.d/20-early.conf", "net.ipv4.tcp_syncookies = 0\n")
    s = tree.system()
    assert sysctl.persistent(s, "kernel.sysrq").value == "0"
    assert sysctl.persistent(s, "net.ipv4.ip_forward") is None                # the /usr/lib file was replaced
    assert sysctl.persistent(s, "net.ipv4.tcp_syncookies").value == "1"       # later file wins, slashes allowed
    assert sysctl.persistent(s, "kernel.yama.ptrace_scope").value == "2"      # leading dash is ignored


def test_sysctl_conf_is_applied_last_unless_linked(tree):
    tree.file("/etc/sysctl.d/99-zz-hardaudit.conf", "net.ipv4.ip_forward = 0\n")
    tree.file("/etc/sysctl.conf", "net.ipv4.ip_forward = 1\n")
    s = tree.system()
    assert sysctl.files(s)[-1] == "/etc/sysctl.conf"
    assert sysctl.persistent(s, "net.ipv4.ip_forward").value == "1"
    tree.link("/etc/sysctl.d/99-sysctl.conf", "../sysctl.conf")             # Debian and Ubuntu do this
    s = tree.system()
    assert "/etc/sysctl.conf" not in sysctl.files(s)
    assert sysctl.persistent(s, "net.ipv4.ip_forward").value == "0"         # 99-zz sorts after 99-sysctl


def test_sysctl_globs(tree):
    tree.file("/etc/sysctl.d/10-all.conf", "net.ipv4.conf.*.rp_filter = 1\n")
    assert sysctl.persistent(tree.system(), "net.ipv4.conf.default.rp_filter").value == "1"


def test_unreadable_sysctl_file_is_skipped(tree):
    if os.geteuid() == 0:
        return   # root can read everything
    tree.file("/etc/sysctl.d/10-secret.conf", "kernel.sysrq = 0\n", 0o000)
    assert sysctl.persistent(tree.system(), "kernel.sysrq") is None


def test_sshd_comments_after_a_value(tree):
    tree.file("/etc/ssh/sshd_config", 'PermitRootLogin no   # agreed with Brian\nBanner "/etc/issue #1.net"\nPort 22\n')
    cfg = sshd.parse(tree.system())
    assert cfg.value("permitrootlogin", "?") == "no"
    assert cfg.value("banner", "?") == "/etc/issue #1.net"
