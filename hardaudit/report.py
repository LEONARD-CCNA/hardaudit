"""Terminal, JSON and HTML output."""
from __future__ import annotations

import html
import json
from datetime import datetime

from .audit import Report
from .model import CATEGORIES, SEVERITIES

LABEL = {"pass": "PASS", "fail": "FAIL", "unknown": "UNKNOWN", "skip": "SKIP"}


def _when(iso: str) -> str:
    try:
        d = datetime.fromisoformat(iso)
        return d.strftime("%d %b %Y %H:%M ") + (d.tzname() or "")
    except ValueError:
        return iso


def summary_line(report: Report) -> str:
    c = report.counts
    fs = c["fail_by_severity"]
    parts = [f"{fs[s]} {s}" for s in SEVERITIES if fs[s]]
    fails = f"{c['fail']} failed ({', '.join(parts)})" if c["fail"] else "nothing failed"
    return f"Score {report.score}/100: {c['pass']} passed, {fails}, {c['unknown']} unknown, {c['skip']} skipped."


def to_text(report: Report, show_all: bool = False, color: bool = False) -> str:
    def paint(text, code):
        return f"\033[{code}m{text}\033[0m" if color else text
    colors = {"pass": "32", "fail": "31", "unknown": "33", "skip": "90"}
    mode = "running system" if report.mode == "live" else f"configuration only ({report.root})"
    out = [f"{report.host}  {report.os}", f"Checked {_when(report.generated)}, {mode}", summary_line(report), ""]
    for key, name in CATEGORIES.items():
        rows = [f for f in report.findings if f.category == key and (show_all or f.status in ("fail", "unknown"))]
        if not rows:
            continue
        out.append(name)
        for f in rows:
            sev = f"[{f.severity}]" if f.status == "fail" else ""
            out.append(f"  {paint(LABEL[f.status].ljust(8), colors[f.status])}{f.id.ljust(8)}{f.title} {sev}".rstrip())
            out.append(f"{'':18}{f.detail}")
            for e in f.evidence[:6]:
                out.append(f"{'':18}> {e}")
            if f.status == "fail":
                if f.scripted:
                    out.append(f"{'':18}Fix: in the fix script.")
                elif f.advice:
                    out.append(f"{'':18}Fix: {f.advice}")
            elif f.status == "unknown" and f.advice:
                out.append(f"{'':18}{f.advice}")
        out.append("")
    if report.failures():
        n = report.counts["scripted"]
        out.append(f"{n} of {len(report.failures())} failures can be fixed by the script (--fix-script FILE); the rest need a person to decide.")
    return "\n".join(out).rstrip() + "\n"


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


# ---------------------------------------------------------------- HTML
CSS = """
:root{--ink:#1b2430;--muted:#5b6675;--rule:#dde2e8;--band:#f4f6f8;--pass:#1f7a4d;--fail:#b3261e;--warn:#9a6700;--high:#b3261e;--medium:#b45309;--low:#5b6675}
*{box-sizing:border-box}body{margin:0;font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:#fff}
main{max-width:1060px;margin:0 auto;padding:40px 24px 64px}h1{font-size:30px;line-height:1.15;margin:0}h2{font-size:21px;margin:44px 0 6px}
.meta{color:var(--muted);margin:6px 0 0}code,.ev{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.top{display:grid;grid-template-columns:auto 1fr;gap:28px;align-items:center;margin-top:28px;padding:22px 24px;background:var(--band);border-radius:8px}
.score{font-size:60px;font-weight:700;line-height:1}.score small{font-size:20px;color:var(--muted);font-weight:500}
.figs{display:flex;flex-wrap:wrap;gap:10px 30px}.figs div b{display:block;font-size:22px}.figs div span{color:var(--muted);font-size:14px}
.cats{width:100%;border-collapse:collapse;margin-top:24px;font-size:15px}.cats th,.cats td{text-align:left;padding:8px 10px 8px 0;border-bottom:1px solid var(--rule)}
.cats th{font-size:13px;color:var(--muted);font-weight:500}.cats td.n{font-variant-numeric:tabular-nums}
.bar{height:8px;background:var(--rule);border-radius:4px;overflow:hidden;min-width:120px}.bar i{display:block;height:100%;background:var(--pass)}
.f{border-top:1px solid var(--rule);padding:14px 0}.f-head{display:flex;flex-wrap:wrap;gap:6px 12px;align-items:baseline}
.st{font-weight:700;font-size:13px;min-width:66px}.st.pass{color:var(--pass)}.st.fail{color:var(--fail)}.st.unknown{color:var(--warn)}.st.skip{color:var(--muted)}
.id{color:var(--muted);font-size:13px}.t{font-weight:600}.sev{font-size:12px;border:1px solid currentColor;border-radius:3px;padding:0 5px}
.sev.high{color:var(--high)}.sev.medium{color:var(--medium)}.sev.low{color:var(--low)}
.d{margin:4px 0 0 78px}.why{margin:2px 0 0 78px;color:var(--muted);font-size:14px}
.ev{margin:6px 0 0 78px;padding:8px 10px;background:var(--band);border-radius:5px;white-space:pre-wrap;overflow-wrap:anywhere}
.fx{margin:6px 0 0 78px;font-size:14px}.fx b{color:var(--pass)}.passed summary{cursor:pointer;color:var(--muted);margin-top:10px}
footer{margin-top:48px;color:var(--muted);font-size:13px}
@media(max-width:640px){.top{grid-template-columns:1fr}.d,.why,.ev,.fx{margin-left:0}.cats .opt{display:none}}
"""


def _e(s) -> str:
    return html.escape(str(s), quote=True)


def _finding(f) -> str:
    sev = f'<span class="sev {f.severity}">{f.severity}</span>' if f.status == "fail" else ""
    parts = [f'<div class="f"><div class="f-head"><span class="st {f.status}">{LABEL[f.status]}</span>'
             f'<span class="id">{_e(f.id)}</span><span class="t">{_e(f.title)}</span>{sev}</div>',
             f'<p class="d">{_e(f.detail)}</p>']
    if f.status == "fail":
        parts.append(f'<p class="why">{_e(f.why)}</p>')
    if f.evidence:
        parts.append(f'<div class="ev">{_e(chr(10).join(f.evidence[:12]))}</div>')
    if f.status == "fail":
        if f.scripted:
            parts.append('<p class="fx"><b>Fixed by the script.</b> Review it, then run it with --apply.</p>')
        elif f.advice:
            parts.append(f'<p class="fx">To fix: {_e(f.advice)}</p>')
    elif f.status == "unknown" and f.advice:
        parts.append(f'<p class="fx">{_e(f.advice)}</p>')
    parts.append("</div>")
    return "".join(parts)


def to_html(report: Report, title: str | None = None) -> str:
    c = report.counts
    fs = c["fail_by_severity"]
    title = title or f"Hardening audit: {report.host}"
    mode = "the running system" if report.mode == "live" else f"its configuration files ({report.root})"
    rows = []
    for key, name in CATEGORIES.items():
        fl = [f for f in report.findings if f.category == key]
        counted = [f for f in fl if f.status in ("pass", "fail")]
        if not fl:
            continue
        ok = sum(1 for f in counted if f.status == "pass")
        pct = round(100 * ok / len(counted)) if counted else 100
        bad = sum(1 for f in fl if f.status == "fail")
        rows.append(f'<tr><td><a href="#{key}">{_e(name)}</a></td><td class="n">{ok} of {len(counted)}</td>'
                    f'<td class="n">{bad or ""}</td><td class="opt"><div class="bar"><i style="width:{pct}%"></i></div></td></tr>')
    sections = []
    for key, name in CATEGORIES.items():
        fl = [f for f in report.findings if f.category == key]
        if not fl:
            continue
        open_ = [f for f in fl if f.status in ("fail", "unknown")]
        rest = [f for f in fl if f.status not in ("fail", "unknown")]
        body = "".join(_finding(f) for f in open_)
        if rest:
            body += f'<details class="passed"><summary>{len(rest)} passed or skipped</summary>{"".join(_finding(f) for f in rest)}</details>'
        sections.append(f'<section id="{key}"><h2>{_e(name)}</h2>{body}</section>')
    fails = ", ".join(f"{fs[s]} {s}" for s in SEVERITIES if fs[s]) or "none"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{_e(title)}</title><style>{CSS}</style></head><body><main>
<h1>{_e(title)}</h1>
<p class="meta">{_e(report.host)}, {_e(report.os)}. Checked {_e(_when(report.generated))} from {_e(mode)} by hardaudit.</p>
<div class="top"><div class="score">{report.score}<small>/100</small></div>
<div class="figs"><div><b>{c['pass']}</b><span>checks passed</span></div><div><b>{c['fail']}</b><span>failed: {_e(fails)}</span></div>
<div><b>{c['scripted']}</b><span>fixed by the script</span></div><div><b>{c['unknown'] + c['skip']}</b><span>unknown or skipped</span></div></div></div>
<table class="cats"><thead><tr><th>Area</th><th>Passed</th><th>Failed</th><th class="opt"></th></tr></thead><tbody>{''.join(rows)}</tbody></table>
{''.join(sections)}
<footer>The score weights each check by severity: high 10, medium 5, low 2. Unknown and skipped checks don't count.
Everything above comes from the files and settings shown; the report contains no passwords or file contents beyond the lines quoted.</footer>
</main></body></html>
"""
