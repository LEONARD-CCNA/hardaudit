"""Mount options for shared temporary folders."""
from __future__ import annotations

from ..model import check, failed, passed, skipped

WANT = ("nodev", "nosuid", "noexec")


def _mount(system, point):
    found = None
    for dev, mnt, fstype, opts in system.mounts():
        if mnt == point:
            found = (dev, fstype, opts)          # the last mount on a point is the one in effect
    return found


def _tmp_from_unit(system):
    """Debian 13 and Fedora mount /tmp through systemd's tmp.mount instead of fstab."""
    if not system.unit_enabled("tmp.mount") and not system.exists("/etc/systemd/system/tmp.mount"):
        return None
    path = system.unit_file("tmp.mount")
    for line in (system.read(path) or "").splitlines() if path else []:
        if line.strip().startswith("Options="):
            return ("tmpfs", "tmpfs", line.split("=", 1)[1].strip().split(","))
    return None


def _check_point(system, point, unit_fallback=False):
    m = _mount(system, point)
    if m is None and unit_fallback and not system.live:
        m = _tmp_from_unit(system)
    source = "running mounts" if system.live else "/etc/fstab"
    if m is None:
        return None, source
    missing = [o for o in WANT if o not in m[2]]
    return (m, missing), source


@check("MNT-01", "/tmp is mounted on its own, without device files, SUID or programs", "mounts", "low",
       "Everyone can write to /tmp. Mounting it with nodev, nosuid and noexec stops it being used to run planted programs or SUID files.")
def tmp(system):
    r, source = _check_point(system, "/tmp", unit_fallback=True)
    advice = ("Add a line like 'tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime,size=2G 0 0' to /etc/fstab, "
              "or run 'sudo systemctl enable tmp.mount'. Some installers unpack and run programs in /tmp; "
              "if one fails, run it with TMPDIR pointing elsewhere.")
    if r is None:
        return failed(f"/tmp is part of the root file system ({source}), so none of these options can be set on it.", advice=advice)
    (dev, fstype, opts), missing = r
    line = f"{source}  {dev} /tmp {fstype} {','.join(opts)}"
    if missing:
        return failed(f"/tmp is mounted without {', '.join(missing)}.", [line], advice=advice)
    return passed("/tmp has its own mount with nodev, nosuid and noexec.", [line])


@check("MNT-02", "/dev/shm is mounted without device files, SUID or programs", "mounts", "low",
       "Shared memory is another folder every user can write to, and a favourite place to hide a running program.")
def shm(system):
    r, source = _check_point(system, "/dev/shm")
    advice = "Add 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' to /etc/fstab, then 'sudo mount -o remount /dev/shm'."
    if r is None:
        if not system.live:
            return failed("/etc/fstab doesn't mount /dev/shm, so it gets systemd's defaults, which allow running programs.", advice=advice)
        return skipped("/dev/shm isn't mounted.")
    (dev, fstype, opts), missing = r
    line = f"{source}  {dev} /dev/shm {fstype} {','.join(opts)}"
    if missing:
        return failed(f"/dev/shm is mounted without {', '.join(missing)}.", [line], advice=advice)
    return passed("/dev/shm is mounted with nodev, nosuid and noexec.", [line])
