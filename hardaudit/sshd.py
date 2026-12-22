"""Reads sshd_config the way sshd itself does.

- Keywords are case-insensitive and the first value given for a keyword wins.
- Include pulls in other files at that point, in sorted order, with paths relative to /etc/ssh.
- Everything after the first Match line applies only to some connections, so it isn't a global setting.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .system import System

MAIN = "/etc/ssh/sshd_config"


@dataclass
class Setting:
    value: str
    file: str
    line: int

    @property
    def where(self) -> str:
        return f"{self.file}:{self.line}"


class SshdConfig:
    def __init__(self, settings: dict[str, Setting], files: list[str], include_dirs: list[str], first_line: dict[str, int]):
        self.settings = settings
        self.files = files
        self.include_dirs = include_dirs
        # For each file, the position of its first directive (used to decide where fixes must go).
        self.first_line = first_line

    def get(self, key: str) -> Setting | None:
        return self.settings.get(key.lower())

    def value(self, key: str, default: str) -> str:
        s = self.get(key)
        return s.value if s else default


def _split(line: str) -> tuple[str, str] | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = re.match(r"^(\S+?)\s*(?:=\s*|\s+)(.*)$", line)
    if not m:
        return line.lower(), ""
    return m.group(1).lower(), _value(m.group(2))


def _value(text: str) -> str:
    """The value without its quotes or a comment after it, which sshd allows since OpenSSH 8.5."""
    out, quoted = "", False
    for i, ch in enumerate(text):
        if ch == '"':
            quoted = not quoted
        elif ch == "#" and not quoted and (i == 0 or text[i - 1].isspace()):
            break
        else:
            out += ch
    return out.strip()


def parse(system: System) -> SshdConfig | None:
    if not system.exists(MAIN):
        return None
    settings: dict[str, Setting] = {}
    files: list[str] = []
    include_dirs: list[str] = []
    first_line: dict[str, int] = {}
    stopped = False

    def read_file(path: str, depth: int) -> None:
        nonlocal stopped
        if depth > 8 or stopped:
            return
        text = system.read(path)
        if text is None:
            return
        files.append(path)
        for n, raw in enumerate(text.splitlines(), 1):
            if stopped:
                return
            kv = _split(raw)
            if kv is None:
                continue
            key, value = kv
            first_line.setdefault(path, n)
            if key == "match":
                stopped = True
                return
            if key == "include":
                for pattern in value.split():
                    if not pattern.startswith("/"):
                        pattern = "/etc/ssh/" + pattern
                    include_dirs.append(pattern.rpartition("/")[0])
                    for inc in sorted(system.glob(pattern)):
                        read_file(inc, depth + 1)
                continue
            if key not in settings:
                settings[key] = Setting(value, path, n)

    read_file(MAIN, 0)
    return SshdConfig(settings, files, include_dirs, first_line)


# Algorithms considered weak: CBC-mode and RC4 ciphers, MD5/SHA-1 MACs, SHA-1 key exchange.
WEAK = {
    "ciphers": ("cbc", "arcfour", "3des", "blowfish", "cast128"),
    "macs": ("hmac-md5", "hmac-sha1", "umac-64", "hmac-ripemd160"),
    "kexalgorithms": ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
                      "diffie-hellman-group-exchange-sha1", "gss-gex-sha1", "gss-group1-sha1", "gss-group14-sha1"),
}


def weak_algorithms(key: str, value: str) -> list[str]:
    """Weak algorithms a Ciphers/MACs/KexAlgorithms line turns on. "-x" removes x, so it doesn't count."""
    found = []
    for algo in value.split(","):
        algo = algo.strip()
        if not algo or algo.startswith("-"):
            continue
        name = algo.lstrip("+^")
        if any(w in name for w in WEAK[key]):
            found.append(name)
    return found
