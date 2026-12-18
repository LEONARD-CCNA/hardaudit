"""Automatic security updates."""
from __future__ import annotations

import re

from ..model import check, failed, passed, skipped


@check("UPD-01", "Security updates install themselves", "updates", "medium",
       "Most break-ins use holes that already had a fix. Installing security updates automatically closes them within a day instead of whenever someone remembers.")
def auto_updates(system):
    if system.family == "debian":
        text = "\n".join(system.read(p) or "" for p in system.glob("/etc/apt/apt.conf.d/*"))
        installed = system.exists("/usr/bin/unattended-upgrade")
        on = re.search(r'APT::Periodic::Unattended-Upgrade\s+"1"', text)
        if installed and on:
            return passed("unattended-upgrades installs security updates every day.",
                          ['apt configuration  APT::Periodic::Unattended-Upgrade "1"'])
        return failed("unattended-upgrades isn't installed." if not installed else "unattended-upgrades is installed but turned off.",
                      advice="Run 'sudo apt install unattended-upgrades', then 'sudo dpkg-reconfigure -plow unattended-upgrades' and answer Yes.")
    if system.family == "redhat":
        conf = system.read("/etc/dnf/automatic.conf") or ""
        timer = system.unit_enabled("dnf-automatic.timer") or system.unit_enabled("dnf-automatic-install.timer")
        applies = re.search(r"^\s*apply_updates\s*=\s*(yes|true|1)", conf, re.M | re.I) or system.unit_enabled("dnf-automatic-install.timer")
        if timer and applies:
            return passed("dnf-automatic installs updates on a timer.", ["systemd  dnf-automatic timer is enabled"])
        return failed("dnf-automatic isn't set up to install updates.",
                      advice="Run 'sudo dnf install dnf-automatic', set 'upgrade_type = security' and 'apply_updates = yes' in /etc/dnf/automatic.conf, "
                             "then 'sudo systemctl enable --now dnf-automatic.timer'.")
    return skipped(f"Automatic updates aren't checked on {system.pretty_name}.")
