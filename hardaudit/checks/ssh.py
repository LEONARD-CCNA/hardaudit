"""SSH server settings."""
from __future__ import annotations

import stat

from .. import sshd
from ..model import Chmod, Chown, SshOption, check, failed, passed, skipped, unknown
from . import describe_mode

def config(system):
    if "sshd" not in system._cache:
        try:
            system._cache["sshd"] = ("ok", sshd.parse(system))
        except PermissionError:
            system._cache["sshd"] = ("denied", None)
    return system._cache["sshd"]


def _get(system):
    state, cfg = config(system)
    if state == "denied":
        return None, unknown("sshd_config can't be read by this user.", "Run the audit with sudo.")
    if cfg is None:
        return None, skipped("No SSH server is installed (no /etc/ssh/sshd_config).")
    return cfg, None


def _setting(system, key, default, good, *, label, fix_value, why_bad, advice=""):
    cfg, early = _get(system)
    if early:
        return early
    s = cfg.get(key)
    value = s.value if s else default
    where = [f"{s.where}  {key_case(key)} {s.value}"] if s else [f"{key_case(key)} isn't set, so sshd uses its default: {default}"]
    if good(value.lower()):
        return passed(f"{label} is {value}.", where)
    fixes = [SshOption(key_case(key), fix_value)] if fix_value else []
    return failed(f"{label} is {value}. {why_bad}", where, fixes, advice)


_CASE = {
    "permitrootlogin": "PermitRootLogin", "passwordauthentication": "PasswordAuthentication",
    "permitemptypasswords": "PermitEmptyPasswords", "x11forwarding": "X11Forwarding",
    "maxauthtries": "MaxAuthTries", "logingracetime": "LoginGraceTime",
    "clientaliveinterval": "ClientAliveInterval", "ciphers": "Ciphers", "macs": "MACs",
    "kexalgorithms": "KexAlgorithms", "hostbasedauthentication": "HostbasedAuthentication",
    "ignorerhosts": "IgnoreRhosts",
}


def key_case(key: str) -> str:
    return _CASE.get(key.lower(), key)


def _seconds(value: str) -> int | None:
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    total, num = 0, ""
    for ch in value.lower():
        if ch.isdigit():
            num += ch
        elif ch in units and num:
            total += int(num) * units[ch]
            num = ""
        else:
            return None
    return total + (int(num) if num else 0)


@check("SSH-01", "Root can't log in over SSH", "ssh", "high",
       "A direct root login gives an attacker who guesses or steals one credential full control, and leaves no record of which person logged in.")
def root_login(system):
    return _setting(
        system, "permitrootlogin", "prohibit-password", lambda v: v == "no",
        label="PermitRootLogin", fix_value=None,
        why_bad="Log in as a named user and use sudo instead.",
        advice="Make sure another account can log in and use sudo, then set 'PermitRootLogin no' in "
               "/etc/ssh/sshd_config and reload sshd. It isn't in the fix script because on some cloud "
               "servers root is the only account, and you'd be locked out.")


@check("SSH-02", "SSH passwords are turned off", "ssh", "medium",
       "Password logins can be guessed by the bots that try every server on the internet all day. Keys can't.")
def password_auth(system):
    cfg, early = _get(system)
    if early:
        return early
    methods = cfg.value("authenticationmethods", "any").lower().split()
    if methods and methods != ["any"] and all("publickey" in m.split(",") for m in methods):
        s = cfg.get("authenticationmethods")
        return passed("Every login needs a key; a password alone isn't enough.", [f"{s.where}  AuthenticationMethods {s.value}"])
    # Turning PasswordAuthentication off isn't enough by itself: with UsePAM on, keyboard-interactive logins ask
    # for the same password.
    keyboard = cfg.get("kbdinteractiveauthentication") or cfg.get("challengeresponseauthentication")
    if (cfg.value("passwordauthentication", "yes").lower() == "no" and cfg.value("usepam", "no").lower() == "yes"
            and (keyboard is None or keyboard.value.lower() == "yes")):
        s = cfg.get("passwordauthentication")
        where = [f"{s.where}  PasswordAuthentication no", f"{cfg.get('usepam').where}  UsePAM yes",
                 f"{keyboard.where}  KbdInteractiveAuthentication yes" if keyboard else
                 "KbdInteractiveAuthentication isn't set, so sshd uses its default: yes"]
        return failed("PasswordAuthentication is no, but keyboard-interactive logins still accept the same passwords.", where,
                      advice="Set 'KbdInteractiveAuthentication no' as well (ChallengeResponseAuthentication before OpenSSH 8.7), "
                             "check from a second terminal that your key still works, then reload sshd. If it's there for "
                             "one-time codes, require a key with it: 'AuthenticationMethods publickey,keyboard-interactive'.")
    return _setting(
        system, "passwordauthentication", "yes", lambda v: v == "no",
        label="PasswordAuthentication", fix_value=None,
        why_bad="Anyone can try passwords against this server.",
        advice="Copy your public key to the server (ssh-copy-id), check that you can log in with it from "
               "a second terminal, then set 'PasswordAuthentication no' and reload sshd. It isn't in the "
               "fix script because doing it before keys are in place locks everyone out.")


@check("SSH-03", "Empty passwords are refused", "ssh", "high",
       "An account with no password would let anyone in.")
def empty_passwords(system):
    return _setting(system, "permitemptypasswords", "no", lambda v: v == "no",
                    label="PermitEmptyPasswords", fix_value="no",
                    why_bad="Accounts without a password can log in over SSH.")


@check("SSH-04", "X11 forwarding is off", "ssh", "low",
       "Servers rarely need graphical programs forwarded, and X11 forwarding exposes the client's display to the server.")
def x11(system):
    return _setting(system, "x11forwarding", "no", lambda v: v == "no",
                    label="X11Forwarding", fix_value="no", why_bad="Turn it off unless someone runs graphical programs over SSH.")


@check("SSH-05", "Few password attempts per connection", "ssh", "low",
       "Limiting attempts per connection slows down password guessing and makes it show up in the logs sooner.")
def max_auth(system):
    def ok(v):
        return v.isdigit() and 1 <= int(v) <= 4
    return _setting(system, "maxauthtries", "6", ok, label="MaxAuthTries", fix_value="4",
                    why_bad="Allow 4 at most.")


@check("SSH-06", "Short login grace time", "ssh", "low",
       "Connections that haven't logged in still use a slot; a short grace time stops them piling up.")
def grace(system):
    def ok(v):
        s = _seconds(v)
        return s is not None and 0 < s <= 60
    return _setting(system, "logingracetime", "120", ok, label="LoginGraceTime", fix_value="60",
                    why_bad="Allow a minute at most.")


@check("SSH-07", "Dead sessions are closed", "ssh", "low",
       "Without keepalive checks, sessions from a laptop that was closed or lost stay open on the server.")
def client_alive(system):
    def ok(v):
        s = _seconds(v)
        return s is not None and 0 < s <= 900
    return _setting(system, "clientaliveinterval", "0", ok, label="ClientAliveInterval", fix_value="300",
                    why_bad="sshd never checks whether the other end is still there.")


@check("SSH-08", "No weak SSH algorithms", "ssh", "medium",
       "CBC ciphers, MD5 and SHA-1 MACs and SHA-1 key exchange have known weaknesses. Current OpenSSH doesn't use them unless the configuration turns them back on.")
def weak_algos(system):
    cfg, early = _get(system)
    if early:
        return early
    found, evidence = [], []
    for key in ("ciphers", "macs", "kexalgorithms"):
        s = cfg.get(key)
        if s:
            weak = sshd.weak_algorithms(key, s.value)
            if weak:
                found += weak
                evidence.append(f"{s.where}  {key_case(key)} {s.value}")
    if not found:
        return passed("The configuration doesn't turn on any weak algorithms.")
    return failed(f"Weak algorithms are turned on: {', '.join(found)}.", evidence,
                  advice="Remove those algorithms from the lines shown, or delete the lines to use OpenSSH's defaults, then run 'sshd -t' and reload sshd. "
                         "Old clients that only speak these algorithms will need updating.")


@check("SSH-09", "SSH configuration can't be changed by other users", "ssh", "high",
       "Anyone who can write sshd's configuration can let themselves in as any user, including root.")
def config_perms(system):
    cfg, early = _get(system)
    if early:
        return early
    bad, fixes, evidence = [], [], []
    for path in cfg.files:
        st = system.stat(path)
        if st is None:
            continue
        owner = system.owner_uid(st)
        line = f"{path}  {describe_mode(system, st)}"
        if owner != 0:
            bad.append(path)
            fixes.append(Chown(path, "root"))
            evidence.append(line)
        if st.st_mode & 0o022:
            bad.append(path)
            fixes.append(Chmod(path, "go-w"))
            evidence.append(line)
    if not bad:
        return passed(f"{len(cfg.files)} configuration file(s) are owned by root and only root can change them.")
    return failed("Users other than root can change the SSH server's configuration.", sorted(set(evidence)), fixes)


@check("SSH-10", "SSH host keys are private", "ssh", "high",
       "A readable host private key lets anyone impersonate this server and intercept logins.")
def host_keys(system):
    cfg, early = _get(system)
    if early:
        return early
    keys = [p for p in system.glob("/etc/ssh/ssh_host_*_key")]
    if not keys:
        return skipped("No host keys found in /etc/ssh.")
    ssh_keys_gid = system.group_id("ssh_keys")
    bad, fixes, evidence = [], [], []
    for path in keys:
        st = system.stat(path)
        if st is None or not stat.S_ISREG(st.st_mode):
            continue
        group_ok = ssh_keys_gid is not None and st.st_gid == ssh_keys_gid
        if st.st_mode & 0o007 or (st.st_mode & 0o070 and not group_ok):
            bad.append(path)
            evidence.append(f"{path}  {describe_mode(system, st)}")
            fixes.append(Chmod(path, "o-rwx" if group_ok else "go-rwx"))
        if system.owner_uid(st) != 0:
            bad.append(path)
            fixes.append(Chown(path, "root"))
    if not bad:
        return passed(f"{len(keys)} host key(s) can only be read by root.")
    return failed("Other users can read SSH host private keys.", evidence, fixes,
                  advice="After fixing the permissions, consider the keys exposed: generate new ones with 'ssh-keygen -A' after removing the old ones, and tell users the fingerprint will change.")
