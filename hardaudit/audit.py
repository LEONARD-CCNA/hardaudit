"""Runs the checks and scores the result."""
from __future__ import annotations

import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__, checks  # noqa: F401  (importing checks registers them)
from .model import CATEGORIES, REGISTRY, SEVERITY_WEIGHT, Finding
from .system import System


@dataclass
class Report:
    host: str
    os: str
    mode: str                      # "live" or "config"
    root: str
    generated: str
    findings: list[Finding] = field(default_factory=list)

    def counted(self) -> list[Finding]:
        return [f for f in self.findings if f.status in ("pass", "fail")]

    @property
    def score(self) -> int:
        total = sum(SEVERITY_WEIGHT[f.severity] for f in self.counted())
        good = sum(SEVERITY_WEIGHT[f.severity] for f in self.counted() if f.status == "pass")
        return round(100 * good / total) if total else 100

    def failures(self, severity: str | None = None) -> list[Finding]:
        return [f for f in self.findings if f.status == "fail" and (severity is None or f.severity == severity)]

    @property
    def counts(self) -> dict:
        c = {s: 0 for s in ("pass", "fail", "unknown", "skip")}
        for f in self.findings:
            c[f.status] += 1
        c["fail_by_severity"] = {s: len(self.failures(s)) for s in ("high", "medium", "low")}
        c["scripted"] = sum(1 for f in self.failures() if f.scripted)
        return c

    def to_dict(self) -> dict:
        return {
            "tool": "hardaudit", "version": __version__, "host": self.host, "os": self.os, "mode": self.mode,
            "root": self.root, "generated": self.generated, "score": self.score, "counts": self.counts,
            "findings": [f.to_dict() for f in self.findings],
        }


def run(system: System, skip: set[str] | None = None, only: set[str] | None = None, now: datetime | None = None) -> Report:
    skip = {s.upper() for s in (skip or set())}
    report = Report(
        host=system.hostname, os=system.pretty_name, mode="live" if system.live else "config",
        root=str(system.root), generated=(now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
    )
    for c in REGISTRY:
        if only and c.category not in only:
            continue
        if c.id in skip:
            report.findings.append(Finding(c.id, c.title, c.category, c.severity, "skip", "Skipped with --skip.", c.why))
            continue
        try:
            status, detail, evidence, fixes, advice = c.func(system)
        except Exception as exc:  # a broken check shouldn't stop the others
            status, detail, evidence, fixes, advice = "unknown", f"The check failed: {exc}", [traceback.format_exc(limit=1).strip().splitlines()[-1]], [], ""
        report.findings.append(Finding(c.id, c.title, c.category, c.severity, status, detail, c.why, advice, evidence, fixes))
    return report


def category_name(key: str) -> str:
    return CATEGORIES.get(key, key)
