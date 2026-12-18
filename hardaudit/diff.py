"""Compares two JSON reports: what got weaker, what was fixed."""
from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass
class Change:
    id: str
    title: str
    severity: str
    before: str
    after: str
    detail: str


@dataclass
class Diff:
    host_before: str
    host_after: str
    score_before: int
    score_after: int
    regressions: list[Change]
    fixed: list[Change]
    other: list[Change]


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("tool") != "hardaudit":
        raise ValueError(f"{path} isn't a hardaudit JSON report")
    return data


def compare(before: dict, after: dict) -> Diff:
    b = {f["id"]: f for f in before["findings"]}
    a = {f["id"]: f for f in after["findings"]}
    regressions, fixed, other = [], [], []
    for cid in sorted(set(a) | set(b)):
        fb, fa = b.get(cid), a.get(cid)
        sb = fb["status"] if fb else "absent"
        sa = fa["status"] if fa else "absent"
        if sb == sa:
            continue
        f = fa or fb
        ch = Change(cid, f["title"], f["severity"], sb, sa, (fa or fb)["detail"])
        if sa == "fail":
            regressions.append(ch)
        elif sb == "fail" and sa == "pass":
            fixed.append(ch)
        else:
            other.append(ch)
    return Diff(before["host"], after["host"], before["score"], after["score"], regressions, fixed, other)


def to_text(d: Diff) -> str:
    host = d.host_after if d.host_before == d.host_after else f"{d.host_before} -> {d.host_after}"
    change = d.score_after - d.score_before
    out = [f"{host}: score {d.score_before} -> {d.score_after} ({'+' if change >= 0 else ''}{change})", ""]
    if d.regressions:
        out.append(f"Got weaker ({len(d.regressions)}):")
        out += [f"  {c.id.ljust(8)}{c.title} [{c.severity}]  {c.before} -> {c.after}\n{'':10}{c.detail}" for c in d.regressions]
        out.append("")
    if d.fixed:
        out.append(f"Fixed ({len(d.fixed)}):")
        out += [f"  {c.id.ljust(8)}{c.title}" for c in d.fixed]
        out.append("")
    if d.other:
        out.append(f"Other changes ({len(d.other)}):")
        out += [f"  {c.id.ljust(8)}{c.title}  {c.before} -> {c.after}" for c in d.other]
        out.append("")
    if not (d.regressions or d.fixed or d.other):
        out.append("No changes.")
    return "\n".join(out).rstrip() + "\n"
