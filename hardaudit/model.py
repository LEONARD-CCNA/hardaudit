"""Findings, the fixes they carry, and the registry of checks."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Callable

SEVERITY_WEIGHT = {"high": 10, "medium": 5, "low": 2}
SEVERITIES = ("high", "medium", "low")

CATEGORIES = {
    "ssh": "SSH",
    "accounts": "Accounts and passwords",
    "files": "File permissions",
    "kernel": "Kernel and network",
    "mounts": "Mounts",
    "services": "Services",
    "logging": "Logging and auditing",
    "firewall": "Firewall",
    "updates": "Updates",
}


# ---------------------------------------------------------------- fixes the script can make
@dataclass(frozen=True)
class Sysctl:
    key: str
    value: str


@dataclass(frozen=True)
class SshOption:
    name: str
    value: str


@dataclass(frozen=True)
class Chmod:
    path: str
    mode: str          # chmod syntax, such as "o-w" or "go-rwx"


@dataclass(frozen=True)
class Chown:
    path: str
    owner: str


@dataclass(frozen=True)
class DisableModule:
    module: str


@dataclass(frozen=True)
class LoginDefs:
    key: str
    value: str


@dataclass(frozen=True)
class DropIn:
    """A whole file the script writes, such as audit rules or a journald setting."""
    path: str
    content: str
    then: str = ""     # command to run afterwards on a live system, if it exists


Fix = Sysctl | SshOption | Chmod | Chown | DisableModule | LoginDefs | DropIn


@dataclass
class Finding:
    id: str
    title: str
    category: str
    severity: str
    status: str                    # pass, fail, unknown or skip
    detail: str
    why: str = ""
    advice: str = ""               # how to fix it by hand
    evidence: list[str] = field(default_factory=list)
    fixes: list = field(default_factory=list)

    @property
    def scripted(self) -> bool:
        return bool(self.fixes)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fixes"] = [{"type": type(f).__name__, **asdict(f)} for f in self.fixes]
        d["scripted"] = self.scripted
        return d


@dataclass
class Check:
    id: str
    title: str
    category: str
    severity: str
    why: str
    func: Callable


REGISTRY: list[Check] = []


def check(id: str, title: str, category: str, severity: str, why: str):
    """Register a check. The function gets the System and returns (status, detail, evidence, fixes, advice)."""
    def wrap(func):
        REGISTRY.append(Check(id, title, category, severity, why, func))
        return func
    return wrap


def result(status: str, detail: str, evidence=None, fixes=None, advice: str = ""):
    return status, detail, list(evidence or []), list(fixes or []), advice


def passed(detail: str, evidence=None):
    return result("pass", detail, evidence)


def failed(detail: str, evidence=None, fixes=None, advice: str = ""):
    return result("fail", detail, evidence, fixes, advice)


def unknown(detail: str, advice: str = ""):
    return result("unknown", detail, advice=advice)


def skipped(detail: str):
    return result("skip", detail)
