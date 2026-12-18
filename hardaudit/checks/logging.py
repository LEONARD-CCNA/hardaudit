"""Logging and auditing."""
from __future__ import annotations

import stat

from ..model import Chmod, DropIn, check, failed, passed, skipped
from . import describe_mode

WATCHED = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh/sshd_config"]


@check("LOG-01", "The audit system is running", "logging", "medium",
       "auditd records who changed what at the kernel level, which is what an investigation needs after a break-in.")
def auditd(system):
    if system.unit_enabled("auditd.service"):
        return passed("auditd is enabled.", ["systemd  auditd.service is enabled"])
    installed = system.unit_file("auditd.service") is not None
    return failed("auditd is installed but not enabled." if installed else "auditd isn't installed.",
                  advice="'sudo apt install auditd' or 'sudo dnf install audit', then 'sudo systemctl enable --now auditd'.")


def _rules_text(system):
    paths = ["/etc/audit/audit.rules"] + system.glob("/etc/audit/rules.d/*.rules")
    text = []
    for p in paths:
        try:
            text.append(system.read(p) or "")
        except PermissionError:
            return None
    return "\n".join(text)


@check("LOG-02", "Changes to accounts and sudo are audited", "logging", "low",
       "Audit rules on the account, sudo and SSH files record every change to who can log in and who is root.")
def audit_rules(system):
    if not system.exists("/etc/audit"):
        return skipped("There's no /etc/audit folder, so there are no audit rules to check.")
    text = _rules_text(system)
    if text is None:
        return failed("The audit rules can't be read by this user, so they can't be checked.",
                      advice="Run the audit with sudo.")
    missing = [p for p in WATCHED if f"-w {p}" not in text and f"path={p}" not in text and f"dir={p}" not in text]
    if not missing:
        return passed(f"All {len(WATCHED)} files are watched.")
    rules = "# Written by hardaudit: record every change to accounts, sudo and SSH settings.\n" + "".join(
        f"-w {p} -p wa -k {'scope' if 'sudoers' in p else 'sshd' if 'ssh' in p else 'identity'}\n" for p in WATCHED)
    return failed(f"{len(missing)} file(s) aren't watched: {', '.join(missing)}.",
                  [f"audit rules  no watch on {p}" for p in missing],
                  [DropIn("/etc/audit/rules.d/60-hardaudit.rules", rules, "augenrules --load")])


@check("LOG-03", "Logs survive a reboot", "logging", "medium",
       "If logs are only kept in memory, a reboot, whether a crash or an attacker covering their tracks, wipes the evidence.")
def persistent_logs(system):
    for unit in ("rsyslog.service", "syslog-ng.service"):
        if system.unit_enabled(unit):
            return passed(f"{unit} writes logs to disk.", [f"systemd  {unit} is enabled"])
    storage, where = "auto", "journald's default"
    for p in ["/etc/systemd/journald.conf"] + sorted(system.glob("/etc/systemd/journald.conf.d/*.conf")):
        for n, line in enumerate((system.read(p) or "").splitlines(), 1):
            if line.strip().startswith("Storage="):
                storage, where = line.split("=", 1)[1].strip().lower(), f"{p}:{n}"
    if storage == "persistent" or (storage == "auto" and system.is_dir("/var/log/journal")):
        return passed(f"journald keeps logs on disk (Storage={storage}).", [f"{where}  Storage={storage}"])
    fix = DropIn("/etc/systemd/journald.conf.d/60-hardaudit.conf",
                 "# Written by hardaudit: keep the journal on disk.\n[Journal]\nStorage=persistent\n",
                 "systemctl restart systemd-journald")
    return failed(f"journald keeps logs in memory only (Storage={storage}) and no syslog service is enabled.",
                  [f"{where}  Storage={storage}"], [fix])


@check("LOG-04", "Log files can't be changed by other users", "logging", "medium",
       "Logs are only evidence if nobody but root can edit them, and authentication logs shouldn't be readable by everyone.")
def log_perms(system):
    if not system.is_dir("/var/log"):
        return skipped("No /var/log.")
    bad, fixes = [], []
    for path, st in system.walk("/var/log"):
        if path.count("/") > 4 or stat.S_ISLNK(st.st_mode):
            continue
        name = path.rsplit("/", 1)[1]
        if stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
            bad.append(f"{path}  {describe_mode(system, st)}")
            fixes.append(Chmod(path, "o-w"))
        elif stat.S_ISREG(st.st_mode) and name in ("auth.log", "secure", "btmp", "audit.log") and st.st_mode & 0o004:
            bad.append(f"{path}  {describe_mode(system, st)}")
            fixes.append(Chmod(path, "o-rwx"))
    if not bad:
        return passed("No log file can be changed by every user, and the authentication logs are private.")
    return failed(f"{len(bad)} log file(s) are open to every user.", bad[:25], fixes)
