"""Accounts, passwords and sudo."""
from __future__ import annotations

import re

from ..model import DropIn, LoginDefs, check, failed, passed, skipped, unknown

NO_LOGIN_SHELLS = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "", "/bin/sync",
                   "/usr/bin/sync", "/sbin/shutdown", "/usr/sbin/shutdown", "/sbin/halt", "/usr/sbin/halt"}


def _shadow(system):
    try:
        text = system.read("/etc/shadow")
    except PermissionError:
        return None
    rows = []
    for n, line in enumerate((text or "").splitlines(), 1):
        f = line.split(":")
        if len(f) >= 2 and f[0] and not line.startswith("#"):
            rows.append((f[0], f[1], n))
    return rows


@check("ACC-01", "Every account has a password or is locked", "accounts", "high",
       "An account with an empty password field can be logged into without a password, at the console or through su.")
def empty_password(system):
    rows = _shadow(system)
    if rows is None:
        return unknown("/etc/shadow can't be read by this user.", "Run the audit with sudo.")
    empty = [(name, n) for name, pw, n in rows if pw == ""]
    if not empty:
        return passed(f"All {len(rows)} accounts have a password or are locked.")
    return failed(f"{len(empty)} account(s) have no password: {', '.join(n for n, _ in empty)}.",
                  [f"/etc/shadow:{n}  {name} has an empty password field" for name, n in empty],
                  advice="Lock each one with 'sudo passwd -l NAME', or give it a password with 'sudo passwd NAME'.")


@check("ACC-02", "Only root has user ID 0", "accounts", "high",
       "Any account with user ID 0 is root under another name, and is easy to miss in a review.")
def uid_zero(system):
    extra = [a for a in system.accounts if a.uid == 0 and a.name != "root"]
    if not extra:
        return passed("root is the only account with user ID 0.")
    return failed(f"{len(extra)} other account(s) have user ID 0: {', '.join(a.name for a in extra)}.",
                  [f"/etc/passwd  {a.name}:x:0:..." for a in extra],
                  advice="Find out who created them. If they aren't needed, remove them with 'sudo userdel NAME'; otherwise give them their own ID and use sudo.")


@check("ACC-03", "No two accounts share a user ID", "accounts", "medium",
       "Accounts that share an ID share every file and permission, and the logs can't tell them apart.")
def duplicate_uids(system):
    seen: dict[int, list[str]] = {}
    for a in system.accounts:
        seen.setdefault(a.uid, []).append(a.name)
    dupes = {uid: names for uid, names in seen.items() if len(names) > 1}
    if not dupes:
        return passed(f"All {len(system.accounts)} accounts have their own user ID.")
    return failed(f"{len(dupes)} user ID(s) are shared.",
                  [f"/etc/passwd  user ID {uid}: {', '.join(n)}" for uid, n in sorted(dupes.items())],
                  advice="Give each account its own ID with 'sudo usermod -u NEWID NAME', then fix the ownership of its files.")


def _pam_files(system):
    if system.family == "debian":
        return ["/etc/pam.d/common-password"], ["/etc/pam.d/common-auth"]
    return ["/etc/pam.d/system-auth", "/etc/pam.d/password-auth"], ["/etc/pam.d/system-auth", "/etc/pam.d/password-auth"]


def _pam_lines(system, paths, module):
    found = []
    for p in paths:
        for n, line in enumerate((system.read(p) or "").splitlines(), 1):
            s = line.strip()
            if s and not s.startswith("#") and module in s:
                found.append((p, n, s))
    return found


@check("ACC-04", "Passwords must be at least 12 characters", "accounts", "low",
       "Length matters more than anything else for a password. Short ones fall quickly to guessing.")
def password_length(system):
    pw_files, _ = _pam_files(system)
    lines = _pam_lines(system, pw_files, "pam_pwquality.so") or _pam_lines(system, pw_files, "pam_cracklib.so")
    if not lines:
        return failed("No password quality module is set up, so any password is accepted.",
                      advice="Install it ('sudo apt install libpam-pwquality' or 'sudo dnf install libpwquality'), then run the audit again; "
                             "the fix script will then set a minimum of 14 characters.")
    minlen, where = 8, "libpwquality's default"
    for p in ["/etc/security/pwquality.conf"] + sorted(system.glob("/etc/security/pwquality.conf.d/*.conf")):
        for n, line in enumerate((system.read(p) or "").splitlines(), 1):
            m = re.match(r"^\s*minlen\s*=\s*(\d+)", line)
            if m:
                minlen, where = int(m.group(1)), f"{p}:{n}"
    for p, n, s in lines:
        m = re.search(r"\bminlen=(\d+)", s)
        if m:
            minlen, where = int(m.group(1)), f"{p}:{n}"
    if minlen >= 12:
        return passed(f"The minimum password length is {minlen}.", [f"{where}  minlen = {minlen}"])
    fix = DropIn("/etc/security/pwquality.conf.d/60-hardaudit.conf", "# Written by hardaudit\nminlen = 14\n")
    fixes = [fix] if not any("minlen=" in s for _, _, s in lines) else []
    return failed(f"The minimum password length is {minlen}.", [f"{where}  minlen = {minlen}"], fixes,
                  advice="Set 'minlen = 14' in /etc/security/pwquality.conf." if not fixes else "")


@check("ACC-05", "Repeated wrong passwords lock the account", "accounts", "low",
       "Without a lockout, someone at the console or using su can try passwords as fast as they can type.")
def faillock(system):
    _, auth_files = _pam_files(system)
    if not any(system.exists(p) for p in auth_files):
        return skipped("No PAM configuration found.")
    lines = _pam_lines(system, auth_files, "pam_faillock.so") or _pam_lines(system, auth_files, "pam_tally2.so")
    if lines:
        p, n, s = lines[0]
        return passed("pam_faillock locks accounts after repeated failures.", [f"{p}:{n}  {s}"])
    advice = ("On Red Hat family systems run 'sudo authselect enable-feature with-faillock'. "
              "On Debian and Ubuntu add pam_faillock to /etc/pam.d/common-auth as described in 'man pam_faillock', "
              "and test from a second session before logging out.")
    return failed("Nothing locks an account after repeated wrong passwords.", advice=advice)


@check("ACC-06", "New files aren't readable by everyone", "accounts", "low",
       "The default umask decides who can read files people create. 027 keeps them from users outside the owner's group.")
def umask(system):
    value = system.login_defs.get("UMASK")
    if value is None:
        if not system.exists("/etc/login.defs"):
            return skipped("No /etc/login.defs.")
        return failed("UMASK isn't set in /etc/login.defs, so new files get 022 and every user can read them.",
                      fixes=[LoginDefs("UMASK", "027")])
    try:
        mask = int(value, 8)
    except ValueError:
        return unknown(f"UMASK in /etc/login.defs is '{value}', which isn't a number.")
    line = _line_of(system, "/etc/login.defs", r"^\s*UMASK\b")
    if mask & 0o027 == 0o027:
        return passed(f"UMASK is {value}.", [f"/etc/login.defs:{line}  UMASK {value}"])
    return failed(f"UMASK is {value}, so every user can read new files.", [f"/etc/login.defs:{line}  UMASK {value}"],
                  [LoginDefs("UMASK", "027")])


def _line_of(system, path, pattern):
    for n, line in enumerate((system.read(path) or "").splitlines(), 1):
        if re.match(pattern, line):
            return n
    return 0


@check("ACC-07", "System accounts can't log in", "accounts", "medium",
       "Service accounts like www-data or mysql should never have an interactive shell; one that does is a door if its service is broken into.")
def system_shells(system):
    bad = [a for a in system.accounts
           if 0 < a.uid < system.uid_min and a.name not in ("sync", "shutdown", "halt")
           and a.shell not in NO_LOGIN_SHELLS]
    if not bad:
        return passed("No system account has a login shell.")
    return failed(f"{len(bad)} system account(s) have a login shell: {', '.join(a.name for a in bad)}.",
                  [f"/etc/passwd  {a.name} (user ID {a.uid}) uses {a.shell}" for a in bad],
                  advice="Unless a service needs it, run 'sudo usermod -s /usr/sbin/nologin NAME' for each.")


@check("ACC-08", "sudo always asks for a password", "accounts", "medium",
       "NOPASSWD means anyone who takes over that account, or a script running as it, is root at once.")
def nopasswd(system):
    files = ["/etc/sudoers"] + [p for p in system.glob("/etc/sudoers.d/*")
                                if "." not in p.rsplit("/", 1)[1] and not p.endswith("~")]
    found, unreadable = [], False
    for p in files:
        try:
            text = system.read(p)
        except PermissionError:
            unreadable = True
            continue
        for n, line in enumerate((text or "").splitlines(), 1):
            s = line.strip()
            if s and not s.startswith("#") and "NOPASSWD" in s:
                found.append(f"{p}:{n}  {s}")
    if found:
        return failed(f"{len(found)} sudo rule(s) skip the password.", found,
                      advice="Remove NOPASSWD with 'sudo visudo' (or 'sudo visudo -f FILE'). If an automated job needs it, limit the rule to the exact commands the job runs.")
    if unreadable:
        return unknown("The sudoers files can't be read by this user.", "Run the audit with sudo.")
    if not system.exists("/etc/sudoers"):
        return skipped("sudo isn't installed.")
    return passed("Every sudo rule asks for a password.")
