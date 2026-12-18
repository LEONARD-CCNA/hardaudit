"""Builds small but complete Ubuntu-like systems in a folder, for tests and the example report.

`weak` is a typical neglected server: Ubuntu defaults plus the mistakes people make. `hardened`
is the same server after someone has worked through the audit.
"""
from __future__ import annotations

import os
from pathlib import Path

from hardaudit.system import System


class Tree:
    def __init__(self, root: Path):
        self.root = Path(root)

    def file(self, path: str, text: str = "", mode: int = 0o644) -> Path:
        p = self.root / path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        os.chmod(p, mode)
        return p

    def dir(self, path: str, mode: int = 0o755) -> Path:
        p = self.root / path.lstrip("/")
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, mode)
        return p

    def link(self, path: str, target: str) -> None:
        p = self.root / path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.is_symlink() or p.exists():
            p.unlink()
        p.symlink_to(target)

    def unit(self, name: str, enabled: bool = True, target: str = "multi-user.target", body: str = "") -> None:
        self.file(f"/usr/lib/systemd/system/{name}", body or f"[Unit]\nDescription={name}\n")
        link = self.root / f"etc/systemd/system/{target}.wants/{name}".lstrip("/")
        if enabled:
            self.link(f"/etc/systemd/system/{target}.wants/{name}", f"/usr/lib/systemd/system/{name}")
        elif link.is_symlink():
            link.unlink()

    def system(self, **kw) -> System:
        return System(self.root, root_uid=os.getuid(), root_gid=os.getgid(), **kw)


PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin
syslog:x:104:111::/home/syslog:/usr/sbin/nologin
sshd:x:105:65534::/run/sshd:/usr/sbin/nologin
grace:x:1000:1000:Grace Wanjiru:/home/grace:/bin/bash
otieno:x:1001:1001:Otieno Ouma:/home/otieno:/bin/bash
"""

GROUP = """root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:syslog,grace
shadow:x:42:
sudo:x:27:grace
www-data:x:33:
nogroup:x:65534:
syslog:x:111:
systemd-network:x:998:
grace:x:1000:
otieno:x:1001:
"""

SHADOW = """root:*:20000:0:99999:7:::
daemon:*:20000:0:99999:7:::
bin:*:20000:0:99999:7:::
sys:*:20000:0:99999:7:::
sync:*:20000:0:99999:7:::
www-data:*:20000:0:99999:7:::
nobody:*:20000:0:99999:7:::
systemd-network:!*:20000::::::
syslog:!:20000::::::
sshd:!:20000::::::
grace:$y$j9T$abc$def:20000:0:99999:7:::
otieno:$y$j9T$ghi$jkl:20000:0:99999:7:::
"""

SSHD_MAIN = """# This is the sshd server system-wide configuration file.
Include /etc/ssh/sshd_config.d/*.conf

#PermitRootLogin prohibit-password
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes
PrintMotd no
AcceptEnv LANG LC_*
Subsystem sftp /usr/lib/openssh/sftp-server
"""

SYSCTL_UBUNTU = {
    "/etc/sysctl.d/10-network-security.conf": "# Turn on Source Address Verification in all interfaces\nnet.ipv4.conf.default.rp_filter=2\nnet.ipv4.conf.all.rp_filter=2\n",
    "/etc/sysctl.d/10-kernel-hardening.conf": "kernel.kptr_restrict = 1\n",
    "/etc/sysctl.d/10-ptrace.conf": "kernel.yama.ptrace_scope = 1\n",
    "/usr/lib/sysctl.d/99-protect-links.conf": "fs.protected_fifos = 1\nfs.protected_hardlinks = 1\nfs.protected_regular = 2\nfs.protected_symlinks = 1\n",
    "/usr/lib/sysctl.d/50-default.conf": "kernel.sysrq = 0x01b6\nnet.ipv4.conf.default.promote_secondaries = 1\n",
}

HARDENED_SYSCTL = """net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 2
kernel.randomize_va_space = 2
net.ipv4.ip_forward = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
fs.suid_dumpable = 0
"""

MODULES = "".join(f"install {m} /bin/false\nblacklist {m}\n" for m in
                  ["cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "dccp", "sctp", "rds", "tipc"])


def base(t: Tree) -> Tree:
    """What every Ubuntu 24.04 server has."""
    t.file("/etc/os-release", 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\n')
    t.file("/etc/hostname", "duka-web-01\n")
    t.file("/etc/passwd", PASSWD)
    t.file("/etc/group", GROUP)
    t.file("/etc/shadow", SHADOW, 0o640)
    t.file("/etc/gshadow", "root:*::\nshadow:*::\ngrace:!::\n", 0o640)
    t.file("/etc/login.defs", "MAIL_DIR /var/mail\nUID_MIN 1000\nUID_MAX 60000\nUMASK\t\t022\nENCRYPT_METHOD YESCRYPT\n")
    t.file("/etc/ssh/sshd_config", SSHD_MAIN)
    t.file("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n", 0o600)
    for k in ("rsa", "ecdsa", "ed25519"):
        t.file(f"/etc/ssh/ssh_host_{k}_key", "-----BEGIN OPENSSH PRIVATE KEY-----\n", 0o600)
        t.file(f"/etc/ssh/ssh_host_{k}_key.pub", "ssh-ed25519 AAAA\n", 0o644)
    t.file("/etc/sudoers", "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o440)
    t.file("/etc/sudoers.d/README", "# files here are read by sudo\n", 0o440)
    t.file("/etc/crontab", "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n", 0o644)
    for d in ("cron.d", "cron.hourly", "cron.daily", "cron.weekly", "cron.monthly"):
        t.dir(f"/etc/{d}", 0o755)
    t.file("/etc/cron.daily/logrotate", "#!/bin/sh\n", 0o755)
    t.file("/boot/grub/grub.cfg", "set default=0\n", 0o444)
    for path, text in SYSCTL_UBUNTU.items():
        t.file(path, text)
    t.file("/etc/sysctl.conf", "# /etc/sysctl.conf\n")
    t.link("/etc/sysctl.d/99-sysctl.conf", "../sysctl.conf")
    t.file("/etc/fstab", "UUID=1234 / ext4 errors=remount-ro 0 1\nUUID=5678 /boot ext4 defaults 0 2\n")
    t.file("/etc/pam.d/common-password", "password [success=1 default=ignore] pam_unix.so obscure yescrypt\npassword requisite pam_deny.so\n")
    t.file("/etc/pam.d/common-auth", "auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\n")
    t.file("/etc/systemd/journald.conf", "[Journal]\n#Storage=auto\n")
    t.dir("/var/log", 0o775)
    t.file("/var/log/syslog", "Dec 18 kernel: started\n", 0o640)
    t.file("/var/log/auth.log", "Dec 18 sshd: started\n", 0o640)
    t.file("/var/log/dpkg.log", "install\n", 0o644)
    t.dir("/var/tmp", 0o1777)
    t.dir("/tmp", 0o1777)
    t.file("/etc/ufw/ufw.conf", "ENABLED=no\nLOGLEVEL=low\n")
    t.file("/etc/default/ufw", 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n')
    for name in ("passwd", "chsh", "su", "sudo", "mount", "umount", "pkexec"):
        t.file(f"/usr/bin/{name}", "#!/bin/sh\n", 0o4755)
    t.file("/usr/bin/ls", "#!/bin/sh\n", 0o755)
    t.file("/usr/sbin/unix_chkpwd", "#!/bin/sh\n", 0o2755)
    t.unit("ssh.service")
    t.unit("cron.service")
    t.unit("systemd-timesyncd.service", target="sysinit.target")
    t.unit("rsyslog.service", enabled=False)
    t.unit("auditd.service", enabled=False)
    t.unit("tmp.mount", enabled=False, body="[Mount]\nWhat=tmpfs\nWhere=/tmp\nType=tmpfs\nOptions=mode=1777,strictatime,nosuid,nodev,size=50%\n")
    t.dir("/home/grace", 0o750)
    t.dir("/home/otieno", 0o750)
    return t


def weak(root: Path) -> Tree:
    """Ubuntu defaults, plus the mistakes a busy admin makes."""
    t = base(Tree(root))
    t.file("/etc/ssh/sshd_config", SSHD_MAIN + "PermitRootLogin yes\nMaxAuthTries 10\nCiphers +aes128-cbc\nMACs hmac-sha1,hmac-sha2-256\n")
    t.file("/etc/ssh/ssh_host_rsa_key", "-----BEGIN OPENSSH PRIVATE KEY-----\n", 0o644)
    t.file("/etc/shadow", SHADOW.replace("otieno:$y$j9T$ghi$jkl", "otieno:") + "backup:$y$j9T$x$y:20000:0:99999:7:::\n", 0o644)
    t.file("/etc/passwd", PASSWD + "backup:x:0:0:old backup job:/root:/bin/bash\n" + "postgres:x:113:120::/var/lib/postgresql:/bin/bash\n")
    t.file("/etc/sudoers.d/deploy", "grace ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    t.file("/etc/cron.d/backup", "0 2 * * * root /usr/local/bin/backup.sh\n", 0o666)
    t.file("/etc/app/settings.conf", "db_host=localhost\n", 0o666)
    t.dir("/srv/shared", 0o777)
    t.file("/usr/local/bin/backup-helper", "#!/bin/sh\n", 0o4755)
    t.file("/etc/sysctl.conf", "# /etc/sysctl.conf\nnet.ipv4.ip_forward=1\n")
    t.file("/var/log/app.log", "started\n", 0o666)
    t.file("/var/log/auth.log", "Dec 18 sshd: started\n", 0o644)
    t.dir("/home/otieno", 0o755)
    t.unit("telnet.socket", target="sockets.target")
    t.unit("vsftpd.service")
    t.unit("avahi-daemon.service")
    t.unit("cups.service")
    t.unit("systemd-timesyncd.service", enabled=False, target="sysinit.target")
    return t


def hardened(root: Path) -> Tree:
    """The same server after the audit's advice, including the steps that need a person."""
    t = base(Tree(root))
    t.file("/etc/ssh/sshd_config.d/00-hardening.conf",
           "PermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\nMaxAuthTries 3\nLoginGraceTime 30\nClientAliveInterval 300\n", 0o600)
    t.file("/etc/login.defs", "MAIL_DIR /var/mail\nUID_MIN 1000\nUID_MAX 60000\nUMASK\t\t027\n")
    t.file("/etc/sysctl.d/60-hardening.conf", HARDENED_SYSCTL)
    t.file("/etc/modprobe.d/cis.conf", MODULES)
    t.file("/etc/fstab", "UUID=1234 / ext4 errors=remount-ro 0 1\ntmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0\n"
           "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0\n")
    t.file("/etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3\npassword [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt\n")
    t.file("/etc/security/pwquality.conf", "minlen = 14\n")
    t.file("/etc/pam.d/common-auth", "auth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\n")
    t.file("/etc/ufw/ufw.conf", "ENABLED=yes\nLOGLEVEL=low\n")
    t.file("/etc/apt/apt.conf.d/20auto-upgrades", 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
    t.file("/usr/bin/unattended-upgrade", "#!/usr/bin/python3\n", 0o755)
    t.unit("auditd.service")
    t.unit("rsyslog.service")
    t.file("/etc/audit/rules.d/identity.rules", "".join(
        f"-w {p} -p wa -k identity\n" for p in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh/sshd_config")), 0o640)
    t.file("/etc/audit/audit.rules", "-D\n", 0o640)
    return t
