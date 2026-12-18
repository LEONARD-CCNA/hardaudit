"""All checks. Importing this package registers them, in the order they appear in reports."""
from __future__ import annotations

import os


def describe_mode(system, st: os.stat_result) -> str:
    """Like ls: 'mode 0644, owner root, group root'."""
    owner = system.user_name(system.owner_uid(st))
    group = system.group_name(system.owner_gid(st))
    return f"mode {st.st_mode & 0o7777:04o}, owner {owner}, group {group}"


from . import ssh, accounts, files, kernel, mounts, services, logging, firewall, updates  # noqa: E402,F401
