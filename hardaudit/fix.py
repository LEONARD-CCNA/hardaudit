"""Writes a bash script that fixes the failures that are safe to fix automatically.

The script is meant to be read before it's run. Without arguments it only prints what it would do;
with --apply it backs up every file it touches to /var/backups/hardaudit-<time>/ and makes the
changes. Changes that could lock someone out (SSH passwords, root login, the firewall) are never in
it; the report gives the steps for those instead.
"""
from __future__ import annotations

import shlex
from collections import OrderedDict

from . import __version__, sysctl
from .audit import Report
from .model import Chmod, Chown, DisableModule, DropIn, LoginDefs, SshOption, Sysctl
from .sshd import MAIN as SSHD_MAIN
from .system import System

MODPROBE_FILE = "/etc/modprobe.d/60-hardaudit.conf"

HEADER = r'''#!/usr/bin/env bash
# hardaudit {version} fix script
# Generated {generated} for {host} ({os}), audit score {score}/100.
#
# It fixes {n} finding(s): {ids}
# Everything else in the report needs a person to decide; the report says how.
#
# Read it first. Then:
#   sudo bash {name}            shows what it would change, and changes nothing
#   sudo bash {name} --apply    makes the changes, backing up every file it touches first
set -euo pipefail

ROOT={root}
LIVE={live}
APPLY=0
case "${{1:-}}" in
  --apply) APPLY=1 ;;
  "") ;;
  *) echo "Usage: bash $0 [--apply]" >&2; exit 64 ;;
esac
if [[ $APPLY == 1 && $LIVE == 1 && $EUID -ne 0 ]]; then
  echo "Run it as root: sudo bash $0 --apply" >&2
  exit 1
fi
BACKUP="$( [[ $ROOT == / ]] && echo "" || echo "${{ROOT%/}}" )/var/backups/hardaudit-$(date +%Y%m%d-%H%M%S)"

# The path of a file in the system being fixed.
p() {{ if [[ $ROOT == / ]]; then printf '%s' "$1"; else printf '%s%s' "${{ROOT%/}}" "$1"; fi; }}
step() {{ printf '\n== %s\n' "$1"; }}
would() {{ printf '   would %s\n' "$*"; }}
done_() {{ printf '   done: %s\n' "$*"; }}
backup() {{
  local f; f=$(p "$1")
  [[ -e $f && ! -e $BACKUP$1 ]] || return 0
  mkdir -p "$BACKUP$(dirname "$1")"
  cp -a "$f" "$BACKUP$1"
}}
# Never follow a symbolic link: someone could have swapped a file for a link since the audit.
# Plain tests, no subshells: a neglected server can need hundreds of thousands of these.
safe() {{
  local f=$1; [[ $ROOT == / ]] || f=${{ROOT%/}}$1
  if [[ -L $f ]]; then echo "   skipped $1: it's now a symbolic link" >&2; return 1; fi
  if [[ ! -e $f ]]; then echo "   skipped $1: it no longer exists" >&2; return 1; fi
}}
# chmod and chown are queued and run in batches by flush_queue, not once per file.
Q_KIND=(); Q_ARG=(); Q_PATH=()
fix_chmod() {{ safe "$2" || return 0; Q_KIND+=(chmod); Q_ARG+=("$1"); Q_PATH+=("$2"); }}
fix_chown() {{ safe "$2" || return 0; Q_KIND+=(chown); Q_ARG+=("$1"); Q_PATH+=("$2"); }}
SHOW=25
flush_queue() {{
  local n=${{#Q_PATH[@]}} i key kind arg keys=() list=()
  (( n )) || return 0
  local -A seen=()
  for (( i = 0; i < n; i++ )); do
    key="${{Q_KIND[i]}} ${{Q_ARG[i]}}"
    [[ -n ${{seen[$key]:-}} ]] || {{ seen[$key]=1; keys+=("$key"); }}
  done
  for key in "${{keys[@]}}"; do
    kind=${{key%% *}}; arg=${{key#* }}; list=()
    for (( i = 0; i < n; i++ )); do
      [[ ${{Q_KIND[i]}} == "$kind" && ${{Q_ARG[i]}} == "$arg" ]] && list+=("${{Q_PATH[i]}}")
    done
    for (( i = 0; i < ${{#list[@]}} && i < SHOW; i++ )); do
      if [[ $APPLY == 1 ]]; then done_ "$kind $arg ${{list[i]}}"; else would "$kind $arg ${{list[i]}}"; fi
    done
    (( ${{#list[@]}} > SHOW )) && echo "   ...and $(( ${{#list[@]}} - SHOW )) more, all listed in this script"
    if [[ $APPLY == 1 ]]; then
      local opt=(); [[ $kind == chown ]] && opt=(-h)
      local pre=""; [[ $ROOT == / ]] || pre=${{ROOT%/}}
      for i in "${{list[@]}}"; do printf '%s%s\0' "$pre" "$i"; done |
        xargs -0 -r "$kind" "${{opt[@]}}" "$arg" ||
        echo "   warning: some $kind $arg changes failed; run hardaudit again to see which" >&2
    fi
  done
  Q_KIND=(); Q_ARG=(); Q_PATH=()
}}
write_file() {{  # path, mode, content
  if [[ $APPLY == 1 ]]; then
    backup "$1"
    mkdir -p "$(dirname "$(p "$1")")"
    printf '%s' "$3" > "$(p "$1")"
    chmod "$2" "$(p "$1")"
    done_ "wrote $1"
  else
    would "write $1:"
    printf '%s' "$3" | sed 's/^/      | /'
  fi
}}
set_login_defs() {{  # key, value
  local f; f=$(p /etc/login.defs)
  if [[ $APPLY == 1 ]]; then
    backup /etc/login.defs
    if grep -Eq "^[[:space:]]*$1([[:space:]]|$)" "$f"; then
      sed -i -E "s/^[[:space:]]*$1([[:space:]].*)?$/$1\t\t$2/" "$f"
    else
      printf '%s\t\t%s\n' "$1" "$2" >> "$f"
    fi
    done_ "set $1 to $2 in /etc/login.defs"
  else
    would "set $1 to $2 in /etc/login.defs"
  fi
}}
disable_line() {{  # file, line number: comment out a setting that would override the fix
  if [[ $APPLY == 1 ]]; then
    backup "$1"
    sed -i "$2s/^/# disabled by hardaudit: /" "$(p "$1")"
    done_ "commented out line $2 of $1"
  else
    would "comment out line $2 of $1"
  fi
}}
reload_sshd() {{
  [[ $LIVE == 1 ]] || return 0
  if [[ $APPLY != 1 ]]; then would "reload the SSH server"; return 0; fi
  if [[ ! -d /run/systemd/system ]]; then echo "   note: no systemd here; restart sshd yourself to use the new settings"; return 0; fi
  if systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; then done_ "reloaded the SSH server"
  else echo "   note: the SSH server isn't running as a service; it reads the new settings when it next starts"; fi
}}
on_live() {{  # run a command only on the machine itself, and don't stop if it fails
  if [[ $LIVE != 1 ]]; then return 0; fi
  if [[ $APPLY == 1 ]]; then
    if "$@" >/dev/null 2>&1; then done_ "$*"; else echo "   warning: '$*' failed; the change applies after a reboot" >&2; fi
  else
    would "run $*"
  fi
}}
'''

FOOTER = r'''
echo
if [[ $APPLY == 1 ]]; then
  echo "Done. Backups of changed files are in $BACKUP."
  echo "Run hardaudit again to check the result."
else
  echo "Nothing was changed. Run 'sudo bash $0 --apply' to make these changes."
fi
'''


def q(s: str) -> str:
    return shlex.quote(s)


def build(report: Report, system: System, name: str = "fix.sh") -> str:
    fixed = [f for f in report.failures() if f.scripted]
    root = str(system.root)
    out = [HEADER.format(
        version=__version__, generated=report.generated, host=report.host, os=report.os, score=report.score,
        n=len(fixed), ids=", ".join(f.id for f in fixed) or "none", name=name, root=q(root),
        live=1 if system.live else 0)]

    # Fixes are hashable, so duplicates are dropped in constant time: a busy server can need thousands.
    owners: dict[type, dict] = OrderedDict((t, {}) for t in (Chown, Chmod, LoginDefs, Sysctl, SshOption, DisableModule, DropIn))
    for f in fixed:
        for fx in f.fixes:
            owners[type(fx)].setdefault(fx, f.id)
    groups = {t: list(d) for t, d in owners.items()}

    if groups[Chown]:
        out.append('step "Give files back to root"')
        out += [f"fix_chown {q(fx.owner)} {q(fx.path)}   # {owners[Chown][fx]}" for fx in groups[Chown]]
        out.append("flush_queue")
    if groups[Chmod]:
        out.append('step "Tighten file permissions"')
        out += [f"fix_chmod {q(fx.mode)} {q(fx.path)}   # {owners[Chmod][fx]}" for fx in groups[Chmod]]
        out.append("flush_queue")
    if groups[LoginDefs]:
        out.append('step "Account defaults in /etc/login.defs"')
        out += [f"set_login_defs {q(fx.key)} {q(fx.value)}   # {owners[LoginDefs][fx]}" for fx in groups[LoginDefs]]
    if groups[Sysctl]:
        out += _sysctl(system, groups[Sysctl], owners[Sysctl])
    if groups[SshOption]:
        out += _ssh(system, groups[SshOption], owners[SshOption])
    if groups[DisableModule]:
        existing = ""
        try:
            existing = system.read(MODPROBE_FILE) or ""
        except PermissionError:
            pass
        lines = existing or "# Written by hardaudit: kernel modules this server doesn't need.\n"
        for fx in groups[DisableModule]:
            lines += f"install {fx.module} /bin/false\nblacklist {fx.module}\n"
        out.append('step "Stop rarely used kernel modules from loading"   # KRN-16')
        out.append(f"write_file {q(MODPROBE_FILE)} 644 {q(lines)}")
    for fx in groups[DropIn]:
        out.append(f'step {q("Write " + fx.path)}   # {owners[DropIn][fx]}')
        out.append(f"write_file {q(fx.path)} 644 {q(fx.content)}")
        if fx.then:
            out.append(f"command -v {q(fx.then.split()[0])} >/dev/null && on_live {fx.then}")
    out.append(FOOTER)
    return "\n".join(out)


def _sysctl(system: System, fixes: list[Sysctl], owners: dict) -> list[str]:
    entries = sysctl.entries(system)
    wanted = OrderedDict()
    for e in entries:                         # keep what an earlier run wrote
        if e.file == sysctl.FIX_FILE:
            wanted[e.key] = e.value
    for fx in fixes:
        wanted[fx.key] = fx.value
    ids = sorted({owners[fx] for fx in fixes})
    body = "# Written by hardaudit: kernel and network hardening.\n" + "".join(f"{k} = {v}\n" for k, v in wanted.items())
    out = [f'step "Kernel and network settings"   # {", ".join(ids)}',
           f"write_file {q(sysctl.FIX_FILE)} 644 {q(body)}"]
    # Files applied after ours would undo it; comment out the lines that set the same keys.
    order = _order_with_fix(system)
    ours = order.index(sysctl.FIX_FILE)
    for e in entries:
        if e.file == sysctl.FIX_FILE or e.key not in wanted or e.value == wanted[e.key]:
            continue
        if order.index(e.file) > ours:
            real = system.real(e.file)
            path = "/" + str(real.relative_to(system.root)) if real else e.file
            out.append(f"disable_line {q(path)} {e.line}   # it sets {e.key} = {e.value}")
    out.append("on_live sysctl --system")
    return out


def _order_with_fix(system: System) -> list[str]:
    """The order sysctl files are applied in once the fix file exists."""
    order = sysctl.files(system)
    if sysctl.FIX_FILE in order:
        return order
    tail = order[-1:] if order and order[-1] == "/etc/sysctl.conf" else []
    body = order[:len(order) - len(tail)] + [sysctl.FIX_FILE]
    body.sort(key=lambda p: p.rsplit("/", 1)[1])
    return body + tail


def _ssh(system: System, fixes: list[SshOption], owners: dict) -> list[str]:
    ids = sorted({owners[fx] for fx in fixes})
    block = ("# >>> hardaudit\n# Added by hardaudit. sshd uses the first value it finds for a setting, so these\n"
             "# are at the top to take effect whatever the rest of the file or the included files say.\n"
             + "".join(f"{fx.name} {fx.value}\n" for fx in fixes) + "# <<< hardaudit\n")
    return [
        f'step "SSH server settings"   # {", ".join(ids)}',
        f"SSH_BLOCK={q(block)}",
        f"if [[ $APPLY == 1 ]] && safe {q(SSHD_MAIN)}; then",
        f"  backup {q(SSHD_MAIN)}",
        f'  f=$(p {q(SSHD_MAIN)})',
        '  { printf \'%s\' "$SSH_BLOCK"; cat "$f"; } > "$f.hardaudit-new"',
        '  cat "$f.hardaudit-new" > "$f" && rm -f "$f.hardaudit-new"',
        '  err=$(mktemp)',
        '  if [[ $ROOT == / ]] && command -v sshd >/dev/null && ! sshd -t 2>"$err"; then',
        '    cp -a "$BACKUP/etc/ssh/sshd_config" "$f"',
        '    echo "   sshd rejected the new settings, so the old file was put back:" >&2',
        '    cat "$err" >&2; rm -f "$err"',
        "    exit 1",
        "  fi",
        '  rm -f "$err"',
        f'  done_ "added {len(fixes)} setting(s) to the top of {SSHD_MAIN}"',
        "elif [[ $APPLY != 1 ]]; then",
        f'  would "add to the top of {SSHD_MAIN}:"',
        '  printf \'%s\' "$SSH_BLOCK" | sed \'s/^/      | /\'',
        "fi",
        "reload_sshd",
    ]
