"""Host firewall."""
from __future__ import annotations

import re

from ..model import check, failed, passed


def _kv(text):
    out = {}
    for line in (text or "").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


@check("FW-01", "A firewall blocks incoming connections by default", "firewall", "high",
       "Without a default-deny firewall, every service that starts listening, including ones installed by accident, is reachable from the network.")
def firewall(system):
    # ufw (Ubuntu)
    ufw = _kv(system.read("/etc/ufw/ufw.conf"))
    if ufw.get("ENABLED", "").lower() == "yes":
        policy = _kv(system.read("/etc/default/ufw")).get("DEFAULT_INPUT_POLICY", "DROP").upper()
        ev = ["/etc/ufw/ufw.conf  ENABLED=yes", f"/etc/default/ufw  DEFAULT_INPUT_POLICY=\"{policy}\""]
        if policy in ("DROP", "REJECT"):
            return passed(f"ufw is on and drops incoming connections unless a rule allows them.", ev)
        return failed(f"ufw is on, but its default for incoming connections is {policy}.", ev,
                      advice="Run 'sudo ufw default deny incoming'.")
    # firewalld (Red Hat family)
    if system.unit_enabled("firewalld.service"):
        zone = _kv(system.read("/etc/firewalld/firewalld.conf")).get("DefaultZone", "public")
        ev = ["systemd  firewalld.service is enabled", f"/etc/firewalld/firewalld.conf  DefaultZone={zone}"]
        if zone == "trusted":
            return failed("firewalld is on, but its default zone is 'trusted', which accepts everything.", ev,
                          advice="Run 'sudo firewall-cmd --set-default-zone=public'.")
        return passed(f"firewalld is on with default zone '{zone}'.", ev)
    # nftables
    if system.unit_enabled("nftables.service"):
        text = system.read("/etc/nftables.conf") or system.read("/etc/sysconfig/nftables.conf") or ""
        if re.search(r"hook\s+input[^;}]*;\s*policy\s+drop", text):
            return passed("nftables is on and its input chain drops by default.", ["systemd  nftables.service is enabled"])
    # iptables-persistent / iptables-services
    for path, unit in (("/etc/iptables/rules.v4", "netfilter-persistent.service"), ("/etc/sysconfig/iptables", "iptables.service")):
        text = system.read(path)
        if text and system.unit_enabled(unit) and re.search(r"^:INPUT (DROP|REJECT)", text, re.M):
            return passed(f"iptables rules from {path} drop incoming connections by default.", [f"{path}  :INPUT DROP"])
    return failed("No firewall is enabled that blocks incoming connections by default.",
                  advice="On Ubuntu: 'sudo ufw allow OpenSSH', then 'sudo ufw default deny incoming', then 'sudo ufw enable'. "
                         "On Red Hat family systems: 'sudo systemctl enable --now firewalld'. "
                         "Allow SSH before turning the firewall on, or you'll lock yourself out; that's why this isn't in the fix script.")
