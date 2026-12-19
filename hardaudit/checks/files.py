"""File and folder permissions."""
from __future__ import annotations

import stat

from ..model import Chmod, Chown, check, failed, passed, skipped
from . import describe_mode

# Folders scanned for world-writable files, ownerless files and SUID programs. Home folders,
# temporary folders and container storage are left out: they are expected to be busy.
SCAN = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/opt", "/boot", "/var", "/srv", "/root")
SCAN_SKIP = ("/var/tmp", "/var/crash", "/var/lib/docker", "/var/lib/containers", "/var/lib/lxd", "/var/lib/snapd",
             "/var/snap", "/var/cache", "/var/spool/postfix", "/var/lib/kubelet")

# SUID and SGID programs that standard Debian, Ubuntu and Red Hat systems ship.
KNOWN_SETID = {
    "passwd", "chsh", "chfn", "newgrp", "gpasswd", "su", "sudo", "sudoedit", "mount", "umount", "pkexec",
    "fusermount", "fusermount3", "ssh-keysign", "ssh-agent", "unix_chkpwd", "pam_timestamp_check", "chage", "expiry",
    "crontab", "at", "write", "wall", "write.ul", "dbus-daemon-launch-helper", "polkit-agent-helper-1", "Xorg.wrap",
    "ntfs-3g", "snap-confine", "pppd", "mount.nfs", "mount.cifs", "mount.ecryptfs_private", "ping", "ping6",
    "traceroute6.iputils", "staprun", "userhelper", "usernetctl", "lockdev", "utempter", "bsd-write", "screen",
    "plocate", "mlocate", "locate", "chrome-sandbox", "VBoxHeadless", "dmcrypt-get-device", "postdrop", "postqueue",
    "netreport", "ssh_keys_helper", "sg", "vmware-user-suid-wrapper", "newuidmap", "newgidmap", "grub2-set-bootflag",
    "pt_chown", "lppasswd", "exim4", "procmail", "uuidd",
}


def _scan(system):
    """One pass over the scanned folders, shared by the checks that need it."""
    if "scan" in system._cache:
        return system._cache["scan"]
    known_uids = {a.uid for a in system.accounts}
    ww_files, ww_dirs, setid, unowned = [], [], [], []
    count = 0
    for top in SCAN:
        if system.is_link(top):
            continue
        for path, st in system.walk(top, SCAN_SKIP):
            count += 1
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                continue
            if stat.S_ISREG(mode):
                if mode & 0o002:
                    ww_files.append((path, st))
                if mode & (stat.S_ISUID | stat.S_ISGID):
                    setid.append((path, st))
            elif stat.S_ISDIR(mode) and mode & 0o002 and not mode & stat.S_ISVTX:
                ww_dirs.append((path, st))
            if system.owner_uid(st) not in known_uids and known_uids:
                unowned.append((path, st))
    system._cache["scan"] = (ww_files, ww_dirs, setid, unowned, count)
    return system._cache["scan"]


def _perm_check(system, items, *, bad_mode, fix_mode, owner_root=True, groups_ok=None, label):
    """items: list of paths. Fails if any has bits in bad_mode, isn't owned by root, or has a group not in groups_ok."""
    present, evidence, fixes = 0, [], []
    for path in items:
        st = system.stat(path)
        if st is None:
            continue
        present += 1
        wrong = False
        # A link is harmless itself; what matters is the file it leads to, so fix that file.
        # (The fix script refuses to act through links, in case one is swapped after the audit.)
        target = system.resolve(path) or path
        if st.st_mode & bad_mode:
            wrong = True
            fixes.append(Chmod(target, fix_mode))
        if owner_root and system.owner_uid(st) != 0:
            wrong = True
            fixes.append(Chown(target, "root"))
        if groups_ok is not None and system.group_name(system.owner_gid(st)) not in groups_ok:
            wrong = True
            fixes.append(Chown(target, ":root"))
        if wrong:
            shown = path if target == path else f"{path} -> {target}"
            evidence.append(f"{shown}  {describe_mode(system, st)}")
    return present, evidence, fixes


@check("FILE-01", "The user and group lists can only be changed by root", "files", "high",
       "Anyone who can write /etc/passwd or /etc/group can make themselves root.")
def passwd_group(system):
    n, ev, fx = _perm_check(system, ["/etc/passwd", "/etc/group", "/etc/passwd-", "/etc/group-"],
                            bad_mode=0o022, fix_mode="go-w", label="")
    if not ev:
        return passed(f"{n} file(s) are owned by root and only root can change them.")
    return failed("Users other than root can change the list of accounts or groups.", ev, fx)


@check("FILE-02", "Password hashes are private", "files", "high",
       "Readable password hashes can be copied and cracked offline, at billions of guesses a second.")
def shadow_files(system):
    n, ev, fx = _perm_check(system, ["/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"],
                            bad_mode=0o037, fix_mode="u-x,g-wx,o-rwx", groups_ok={"root", "shadow"}, label="")
    if not ev:
        return passed(f"{n} file(s) can only be read by root and the shadow group.")
    return failed("Users outside root and the shadow group can read or change password hashes.", ev, fx)


@check("FILE-03", "sudo rules can only be changed by root", "files", "high",
       "A writable sudoers file lets anyone give themselves full root access.")
def sudoers_files(system):
    paths = ["/etc/sudoers"] + system.glob("/etc/sudoers.d/*")
    if not system.exists("/etc/sudoers"):
        return skipped("sudo isn't installed.")
    n, ev, fx = _perm_check(system, paths, bad_mode=0o022, fix_mode="go-w", label="")
    if not ev:
        return passed(f"{n} sudo file(s) are owned by root and only root can change them.")
    return failed("Users other than root can change sudo rules.", ev, fx)


@check("FILE-04", "Scheduled jobs can only be changed by root", "files", "high",
       "cron runs these files as root. If anyone else can change them, they can run anything as root.")
def cron_files(system):
    paths = ["/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
             "/etc/cron.monthly", "/etc/anacrontab"]
    for d in ("/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"):
        paths += system.glob(f"{d}/*")
    if not any(system.exists(p) for p in paths):
        return skipped("cron isn't installed.")
    n, ev, fx = _perm_check(system, paths, bad_mode=0o022, fix_mode="go-w", label="")
    if not ev:
        return passed(f"{n} cron file(s) and folder(s) are owned by root and only root can change them.")
    return failed("Users other than root can change jobs that cron runs as root.", ev, fx)


@check("FILE-05", "The boot configuration can only be changed by root", "files", "medium",
       "Whoever can edit the bootloader configuration can boot the machine into a root shell.")
def boot_config(system):
    paths = [p for p in ("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/boot/grub2/grubenv", "/boot/grub/grubenv")
             if system.exists(p)]
    if not paths:
        return skipped("No GRUB configuration found.")
    n, ev, fx = _perm_check(system, paths, bad_mode=0o022, fix_mode="go-w", label="")
    if not ev:
        return passed(f"{n} boot file(s) are owned by root and only root can change them.")
    return failed("Users other than root can change the boot configuration.", ev, fx)


def _listed(items, system, limit=25):
    out = [f"{p}  {describe_mode(system, st)}" for p, st in items[:limit]]
    if len(items) > limit:
        out.append(f"... and {len(items) - limit} more")
    return out


@check("FILE-06", "No system files anyone can change", "files", "medium",
       "A world-writable file under /etc, /usr or /var can be changed by every account, including a broken web app's.")
def world_writable_files(system):
    ww, _, _, _, count = _scan(system)
    if not ww:
        return passed(f"None of the {count:,} files and folders checked can be changed by everyone.")
    return failed(f"{len(ww)} file(s) can be changed by every user.", _listed(ww, system),
                  [Chmod(p, "o-w") for p, _ in ww])


@check("FILE-07", "Shared folders are protected", "files", "medium",
       "In a folder everyone can write to, the sticky bit stops users deleting or replacing each other's files.")
def sticky(system):
    _, wd, _, _, count = _scan(system)
    if not wd:
        return passed("Every folder that anyone can write to has the sticky bit.")
    return failed(f"{len(wd)} folder(s) can be written to by everyone without the sticky bit.", _listed(wd, system),
                  [Chmod(p, "+t") for p, _ in wd])


@check("FILE-08", "No unexpected SUID or SGID programs", "files", "medium",
       "SUID programs run with their owner's rights, usually root's. An unexpected one is a common way to become root, or a sign someone already has.")
def setid(system):
    _, _, found, _, _ = _scan(system)
    unexpected = [(p, st) for p, st in found if p.rsplit("/", 1)[1] not in KNOWN_SETID]
    if not unexpected:
        return passed(f"{len(found)} SUID or SGID program(s) found, all ones the operating system ships.")
    return failed(f"{len(unexpected)} SUID or SGID program(s) aren't on the list of ones Linux normally ships.",
                  _listed(unexpected, system),
                  advice="Check where each came from ('dpkg -S PATH' or 'rpm -qf PATH'). If it isn't needed, remove the bit with 'sudo chmod u-s,g-s PATH'.")


@check("FILE-09", "Every file has an owner", "files", "low",
       "Files owned by a deleted account will belong to whoever is next given that user ID.")
def unowned(system):
    _, _, _, found, _ = _scan(system)
    if not found:
        return passed("Every file checked belongs to an existing account.")
    return failed(f"{len(found)} file(s) belong to user IDs with no account.", _listed(found, system),
                  advice="Give them to the right account with 'sudo chown USER PATH', or delete them if they're leftovers.")


@check("FILE-10", "Home folders are private", "files", "medium",
       "Home folders hold SSH keys, shell history and personal files. Other users shouldn't be able to change them, and ideally not read them.")
def homes(system):
    users = [a for a in system.accounts if a.uid >= system.uid_min and a.uid != 65534
             and a.shell not in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")]
    if not users:
        return skipped("No user accounts with home folders.")
    writable, readable, fixes = [], [], []
    for a in users:
        st = system.stat(a.home)
        if st is None or not stat.S_ISDIR(st.st_mode):
            continue
        line = f"{a.home}  {describe_mode(system, st)}"
        if st.st_mode & 0o022:
            writable.append(line)
            fixes.append(Chmod(a.home, "go-w"))
        elif st.st_mode & 0o007:
            readable.append(line)
            fixes.append(Chmod(a.home, "o-rwx"))
    if writable:
        return failed(f"{len(writable)} home folder(s) can be changed by other users.", writable + readable, fixes)
    if readable:
        return failed(f"{len(readable)} home folder(s) can be read by every user.", readable, fixes)
    return passed(f"{len(users)} home folder(s) are closed to other users.")
