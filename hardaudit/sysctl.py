"""Works out the kernel settings a system will have after a reboot.

systemd-sysctl reads *.conf from these folders. A file in an earlier folder replaces a file of the
same name in a later one; then all files are applied in name order, so later files win. Debian and
Ubuntu link /etc/sysctl.d/99-sysctl.conf to /etc/sysctl.conf; elsewhere `sysctl --system` applies
/etc/sysctl.conf last, so it is applied last here too.
"""
from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatch

from .system import System

DIRS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d")

# The file the fix script writes. It sorts after the usual 99-sysctl.conf, so it wins.
FIX_FILE = "/etc/sysctl.d/99-zz-hardaudit.conf"


@dataclass
class Entry:
    key: str          # may contain * when the file uses a glob
    value: str
    file: str
    line: int
    shown: str = ""       # the file a link points to, which is what people edit

    @property
    def where(self) -> str:
        return f"{self.shown or self.file}:{self.line}"


def norm_key(key: str) -> str:
    return key.strip().lstrip("-").replace("/", ".")


def files(system: System) -> list[str]:
    chosen: dict[str, str] = {}
    for d in DIRS:
        for name in system.listdir(d):
            if name.endswith(".conf") and name not in chosen:
                chosen[name] = f"{d}/{name}"
    ordered = [chosen[n] for n in sorted(chosen)]
    via_link = any(system.real(p) == system.real("/etc/sysctl.conf") for p in ordered) if system.exists("/etc/sysctl.conf") else True
    if not via_link:
        ordered.append("/etc/sysctl.conf")
    return ordered


def entries(system: System) -> list[Entry]:
    out = []
    for path in files(system):
        shown = ""
        if system.is_link(path):
            real = system.real(path)
            if real is not None:
                shown = "/" + str(real.relative_to(system.root))
        try:
            text = system.read(path) or ""
        except PermissionError:
            continue
        for n, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line[0] in "#;" or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out.append(Entry(norm_key(k), v.strip(), path, n, shown))
    return out


def persistent(system: System, key: str, all_entries: list[Entry] | None = None) -> Entry | None:
    """The last entry that sets `key`, directly or through a glob, or None if nothing sets it."""
    result = None
    for e in all_entries if all_entries is not None else entries(system):
        if e.key == key or ("*" in e.key and fnmatch(key, e.key)):
            result = e
    return result
