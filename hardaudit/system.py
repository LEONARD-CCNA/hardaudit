"""Read-only access to the system being audited.

The same code audits the running machine (root "/") or a disk image, container or backup mounted
somewhere else (--root /mnt/image). Every path the checks use is absolute as seen from inside that
system; this module maps it under the root and follows symbolic links without ever leaving it.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from fnmatch import fnmatch
from functools import cached_property
from pathlib import Path

PSEUDO = ("/proc", "/sys", "/dev", "/run")


@dataclass
class Account:
    name: str
    uid: int
    gid: int
    home: str
    shell: str


@dataclass
class System:
    root: Path = Path("/")
    config_only: bool = False
    # Files owned by this uid count as owned by root. Used when an image was unpacked by an
    # ordinary user, so every file in it belongs to that user rather than to root.
    root_uid: int = 0
    root_gid: int = 0
    _cache: dict = field(default_factory=dict, repr=False)

    def __post_init__(self):
        self.root = Path(self.root).resolve()

    @property
    def live(self) -> bool:
        """True when auditing the machine this runs on, with its running state available."""
        return self.root == Path("/") and not self.config_only

    # ---------------------------------------------------------------- paths
    def real(self, path: str) -> Path | None:
        """The host path for `path`, following links inside the audited system. None if missing."""
        parts = [p for p in path.split("/") if p]
        current: list[str] = []
        hops = 0
        while parts:
            name = parts.pop(0)
            if name == ".":
                continue
            if name == "..":
                if current:
                    current.pop()
                continue
            candidate = self.root.joinpath(*current, name)
            try:
                st = candidate.lstat()
            except OSError:
                return None
            if stat.S_ISLNK(st.st_mode):
                hops += 1
                if hops > 40:
                    return None
                target = os.readlink(candidate)
                if target.startswith("/"):
                    current = []
                parts = [p for p in target.split("/") if p] + parts
                continue
            current.append(name)
        return self.root.joinpath(*current)

    def exists(self, path: str) -> bool:
        return self.real(path) is not None

    def is_dir(self, path: str) -> bool:
        p = self.real(path)
        return p is not None and p.is_dir()

    def read(self, path: str) -> str | None:
        """File contents, or None if the file is missing. Raises PermissionError if unreadable."""
        p = self.real(path)
        if p is None or not p.is_file():
            return None
        return p.read_text(encoding="utf-8", errors="replace")

    def can_read(self, path: str) -> bool:
        try:
            self.read(path)
            return True
        except PermissionError:
            return False

    def resolve(self, path: str) -> str | None:
        """`path` with every link followed, as a path inside the audited system. None if missing."""
        p = self.real(path)
        if p is None:
            return None
        try:
            return "/" + str(p.relative_to(self.root)).lstrip(".").lstrip("/")
        except ValueError:
            return None

    def stat(self, path: str) -> os.stat_result | None:
        p = self.real(path)
        if p is None:
            return None
        try:
            return p.stat()
        except OSError:
            return None

    def listdir(self, path: str) -> list[str]:
        p = self.real(path)
        if p is None or not p.is_dir():
            return []
        try:
            return sorted(os.listdir(p))
        except OSError:
            return []

    def glob(self, pattern: str) -> list[str]:
        """Absolute paths in the audited system matching a pattern like /etc/sysctl.d/*.conf."""
        directory, _, name = pattern.rpartition("/")
        directory = directory or "/"
        return [f"{directory.rstrip('/')}/{n}" for n in self.listdir(directory) if fnmatch(n, name)]

    def is_link(self, path: str) -> bool:
        p = self.root / path.lstrip("/")
        try:
            return stat.S_ISLNK(p.lstat().st_mode)
        except OSError:
            return False

    # ---------------------------------------------------------------- owners
    def owner_uid(self, st: os.stat_result) -> int:
        return 0 if st.st_uid == self.root_uid else st.st_uid

    def owner_gid(self, st: os.stat_result) -> int:
        return 0 if st.st_gid == self.root_gid else st.st_gid

    def user_name(self, uid: int) -> str:
        for a in self.accounts:
            if a.uid == uid:
                return a.name
        return str(uid)

    def group_name(self, gid: int) -> str:
        return self.groups.get(gid, str(gid))

    # ---------------------------------------------------------------- accounts
    @cached_property
    def accounts(self) -> list[Account]:
        out = []
        for line in (self.read("/etc/passwd") or "").splitlines():
            f = line.split(":")
            if len(f) < 7 or line.startswith("#"):
                continue
            try:
                out.append(Account(f[0], int(f[2]), int(f[3]), f[5], f[6]))
            except ValueError:
                continue
        return out

    @cached_property
    def groups(self) -> dict[int, str]:
        out = {}
        for line in (self.read("/etc/group") or "").splitlines():
            f = line.split(":")
            if len(f) >= 3:
                try:
                    out[int(f[2])] = f[0]
                except ValueError:
                    pass
        return out

    def group_id(self, name: str) -> int | None:
        for gid, n in self.groups.items():
            if n == name:
                return gid
        return None

    @cached_property
    def login_defs(self) -> dict[str, str]:
        out = {}
        for line in (self.read("/etc/login.defs") or "").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                out[parts[0].upper()] = parts[1].strip()
        return out

    @property
    def uid_min(self) -> int:
        try:
            return int(self.login_defs.get("UID_MIN", "1000"))
        except ValueError:
            return 1000

    # ---------------------------------------------------------------- os
    @cached_property
    def os_release(self) -> dict[str, str]:
        out = {}
        text = self.read("/etc/os-release") or self.read("/usr/lib/os-release") or ""
        for line in text.splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"')
        return out

    @property
    def family(self) -> str:
        """debian, redhat or other."""
        ids = (self.os_release.get("ID", "") + " " + self.os_release.get("ID_LIKE", "")).lower().split()
        if any(i in ("debian", "ubuntu") for i in ids):
            return "debian"
        if any(i in ("rhel", "fedora", "centos", "rocky", "almalinux") for i in ids):
            return "redhat"
        return "other"

    @property
    def pretty_name(self) -> str:
        return self.os_release.get("PRETTY_NAME", "Linux")

    @cached_property
    def hostname(self) -> str:
        if self.live:
            return os.uname().nodename
        text = (self.read("/etc/hostname") or "").strip()
        return text or self.root.name or "image"

    # ---------------------------------------------------------------- systemd
    UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
                 "/usr/lib/systemd/system", "/lib/systemd/system")

    def unit_file(self, unit: str) -> str | None:
        for d in self.UNIT_DIRS:
            p = f"{d}/{unit}"
            if self.exists(p):
                return p
        return None

    def unit_masked(self, unit: str) -> bool:
        p = self.root / "etc/systemd/system" / unit
        try:
            return os.readlink(p) == "/dev/null"
        except OSError:
            return False

    def unit_enabled(self, unit: str) -> bool:
        """Enabled the way systemctl enable leaves it: a link in some .wants or .requires folder."""
        if self.unit_masked(unit):
            return False
        for d in ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"):
            for sub in self.listdir(d):
                if sub.endswith((".wants", ".requires")) and unit in self.listdir(f"{d}/{sub}"):
                    if d == "/etc/systemd/system" or sub.startswith(("multi-user", "sysinit", "sockets", "basic")):
                        return True
        return False

    # ---------------------------------------------------------------- running state (live only)
    def running_sysctl(self, key: str) -> str | None:
        if not self.live:
            return None
        p = Path("/proc/sys") / key.replace(".", "/")
        try:
            return p.read_text().strip()
        except OSError:
            return None

    def mounts(self) -> list[tuple[str, str, str, list[str]]]:
        """(device, mount point, type, options). Running mounts when live, /etc/fstab otherwise."""
        rows = []
        if self.live:
            text = Path("/proc/self/mounts").read_text()
        else:
            text = self.read("/etc/fstab") or ""
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            f = line.split()
            if len(f) >= 4:
                rows.append((f[0], f[1].replace("\\040", " "), f[2], f[3].split(",")))
        return rows

    def listening(self) -> list[tuple[str, str, int]] | None:
        """TCP sockets listening on something other than loopback: (family, address, port)."""
        if not self.live:
            return None
        out = []
        for name, fam in (("tcp", "IPv4"), ("tcp6", "IPv6")):
            try:
                lines = Path(f"/proc/net/{name}").read_text().splitlines()[1:]
            except OSError:
                continue
            for line in lines:
                f = line.split()
                if len(f) < 4 or f[3] != "0A":
                    continue
                addr_hex, port_hex = f[1].split(":")
                addr = _decode_addr(addr_hex)
                if addr.startswith("127.") or addr == "::1" or addr.startswith("::ffff:127."):
                    continue
                out.append((fam, addr, int(port_hex, 16)))
        return sorted(set(out), key=lambda r: (r[2], r[0]))

    def loaded_modules(self) -> set[str]:
        if not self.live:
            return set()
        try:
            return {line.split()[0] for line in Path("/proc/modules").read_text().splitlines() if line}
        except OSError:
            return set()

    # ---------------------------------------------------------------- walking
    def walk(self, top: str, skip: tuple[str, ...] = ()):
        """Yield (absolute path, lstat) for everything under `top`, without following links."""
        start = self.root / top.lstrip("/")
        if not start.is_dir() or start.is_symlink():
            return
        stack = [start]
        root_s = str(self.root).rstrip("/")
        while stack:
            d = stack.pop()
            try:
                entries = list(os.scandir(d))
            except OSError:
                continue
            for e in entries:
                rel = "/" + os.path.relpath(e.path, self.root) if root_s else e.path
                if rel.startswith(PSEUDO) or any(rel == s or rel.startswith(s + "/") for s in skip):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                yield rel, st
                if stat.S_ISDIR(st.st_mode):
                    stack.append(Path(e.path))


def _decode_addr(h: str) -> str:
    if len(h) == 8:
        b = bytes.fromhex(h)[::-1]
        return ".".join(str(x) for x in b)
    b = bytes.fromhex(h)
    words = [b[i:i + 4][::-1] for i in range(0, 16, 4)]
    raw = b"".join(words)
    import ipaddress
    return str(ipaddress.IPv6Address(raw))
