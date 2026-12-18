"""Command line.

Exit status for scan: 0 nothing failed, 1 only medium or low failures, 2 a high-severity failure.
Exit status for diff: 0 nothing got weaker, 1 something did. 3 means the tool couldn't run.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, audit, diff, fix, report
from .model import CATEGORIES, REGISTRY
from .system import System


def _write(path: str, text: str, mode: int = 0o644) -> None:
    p = Path(path)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)


def cmd_scan(args) -> int:
    root = Path(args.root)
    if not root.is_dir():
        print(f"hardaudit: {args.root} isn't a folder", file=sys.stderr)
        return 3
    # --root-uid: count files owned by this user as root's, for an image unpacked without sudo.
    root_uid = int(args.root_uid) if args.root_uid is not None else 0
    root_gid = os.getgid() if args.root_uid is not None else 0
    system = System(root=root, config_only=args.config_only, root_uid=root_uid, root_gid=root_gid)
    only = set(args.only.split(",")) if args.only else None
    if only and not only <= set(CATEGORIES):
        print(f"hardaudit: --only takes {', '.join(CATEGORIES)}", file=sys.stderr)
        return 3
    rep = audit.run(system, skip=set(args.skip or []), only=only)
    if not args.quiet:
        sys.stdout.write(report.to_text(rep, show_all=args.all, color=sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
    else:
        print(report.summary_line(rep))
    if args.json:
        _write(args.json, report.to_json(rep), 0o600)
    if args.html:
        _write(args.html, report.to_html(rep, args.title), 0o600)
    if args.fix_script:
        _write(args.fix_script, fix.build(rep, system, Path(args.fix_script).name), 0o700)
        print(f"Wrote the fix script to {args.fix_script}. Read it, then run 'sudo bash {args.fix_script}' to preview it.")
    if not system.live and system.root == Path("/") and not args.quiet:
        print("Only configuration files were checked; running values and open ports weren't.")
    if os.geteuid() != 0 and system.live and not args.quiet:
        print("Some checks need root to read their files. Run with sudo for a complete audit.")
    if rep.failures("high"):
        return 2
    return 1 if rep.failures() else 0


def cmd_diff(args) -> int:
    try:
        before, after = diff.load(args.before), diff.load(args.after)
    except (OSError, ValueError) as exc:
        print(f"hardaudit: {exc}", file=sys.stderr)
        return 3
    d = diff.compare(before, after)
    sys.stdout.write(diff.to_text(d))
    return 1 if d.regressions else 0


def cmd_list(args) -> int:
    for key, name in CATEGORIES.items():
        print(name)
        for c in REGISTRY:
            if c.category == key:
                print(f"  {c.id.ljust(8)}{c.severity.ljust(7)}{c.title}")
    print(f"\n{len(REGISTRY)} checks.")
    return 0


def cmd_explain(args) -> int:
    for c in REGISTRY:
        if c.id == args.id.upper():
            print(f"{c.id}  {c.title}\nArea: {CATEGORIES[c.category]}. Severity: {c.severity}.\n\n{c.why}")
            return 0
    print(f"hardaudit: no check called {args.id}. 'hardaudit list' shows them all.", file=sys.stderr)
    return 3


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hardaudit", description="Audit a Linux server's hardening and write a script that fixes what's safe to fix.")
    p.add_argument("--version", action="version", version=f"hardaudit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="audit this machine, or an image mounted elsewhere")
    s.add_argument("--root", default="/", help="audit the system under this folder, such as a mounted disk image (default: this machine)")
    s.add_argument("--config-only", action="store_true", help="check configuration files only, not running values or open ports (for containers)")
    s.add_argument("--skip", action="append", metavar="ID", help="leave out a check, such as KRN-02 on a Docker host; repeat for more")
    s.add_argument("--only", metavar="AREAS", help=f"only these areas, comma-separated: {','.join(CATEGORIES)}")
    s.add_argument("--all", action="store_true", help="also list checks that passed")
    s.add_argument("--quiet", action="store_true", help="print only the summary line")
    s.add_argument("--json", metavar="FILE", help="write the full result as JSON, for diff or other tools")
    s.add_argument("--html", metavar="FILE", help="write an HTML report")
    s.add_argument("--title", help="title for the HTML report")
    s.add_argument("--fix-script", metavar="FILE", help="write a bash script that fixes what's safe to fix")
    s.add_argument("--root-uid", help=argparse.SUPPRESS)
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("diff", help="compare two JSON reports and show what got weaker")
    d.add_argument("before")
    d.add_argument("after")
    d.set_defaults(func=cmd_diff)

    lst = sub.add_parser("list", help="list every check")
    lst.set_defaults(func=cmd_list)

    ex = sub.add_parser("explain", help="why a check matters")
    ex.add_argument("id")
    ex.set_defaults(func=cmd_explain)
    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except AttributeError:
            pass
    args = parser().parse_args(argv)
    return args.func(args)
