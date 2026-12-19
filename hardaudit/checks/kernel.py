"""Kernel and network settings (sysctl).

On a running system each setting is checked twice: the value in force now, and the value it will
have after a reboot. A setting that's right now but will be lost at the next reboot is a failure too.
"""
from __future__ import annotations

from .. import sysctl
from ..model import Sysctl, check, failed, passed, skipped

# (id, title, severity, keys, good values, value to set, kernel default when nothing sets it, why)
# A default of None means it depends on how the kernel was built, so it can't be known from files.
SETTINGS = [
    ("KRN-01", "Memory layout is randomised", "high", ["kernel.randomize_va_space"], {"2"}, "2", "2",
     "Address space randomisation makes memory-corruption exploits much harder to write reliably."),
    ("KRN-02", "This machine doesn't route traffic", "medium", ["net.ipv4.ip_forward"], {"0"}, "0", "0",
     "A server that forwards packets can be used to reach networks behind it. Docker, Kubernetes and VPN servers need forwarding; skip this check on those."),
    ("KRN-03", "ICMP redirects are ignored", "medium",
     ["net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.default.accept_redirects",
      "net.ipv6.conf.all.accept_redirects", "net.ipv6.conf.default.accept_redirects"], {"0"}, "0", "1",
     "A forged redirect can silently send this machine's traffic through an attacker's computer."),
    ("KRN-04", "ICMP redirects aren't sent", "low",
     ["net.ipv4.conf.all.send_redirects", "net.ipv4.conf.default.send_redirects"], {"0"}, "0", "1",
     "Only routers need to send redirects; a server that sends them leaks how the network is set up."),
    ("KRN-05", "Source-routed packets are refused", "medium",
     ["net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.default.accept_source_route",
      "net.ipv6.conf.all.accept_source_route", "net.ipv6.conf.default.accept_source_route"], {"0"}, "0", None,
     "Source routing lets the sender choose the path a packet takes, which can get it past firewalls."),
    ("KRN-06", "Spoofed source addresses are dropped", "medium",
     ["net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter"], {"1", "2"}, "1", "0",
     "Reverse path filtering drops packets claiming to come from addresses that couldn't reach this interface."),
    ("KRN-07", "SYN flood protection is on", "medium", ["net.ipv4.tcp_syncookies"], {"1"}, "1", "1",
     "SYN cookies keep the server answering during a SYN flood, a cheap and common denial-of-service attack."),
    ("KRN-08", "Broadcast pings are ignored", "low", ["net.ipv4.icmp_echo_ignore_broadcasts"], {"1"}, "1", "1",
     "Answering broadcast pings lets this machine be used to amplify an attack on someone else."),
    ("KRN-09", "Impossible packets are logged", "low",
     ["net.ipv4.conf.all.log_martians", "net.ipv4.conf.default.log_martians"], {"1"}, "1", "0",
     "Packets with impossible source addresses are often spoofing; logging them gives early warning."),
    ("KRN-10", "Kernel messages are restricted to root", "low", ["kernel.dmesg_restrict"], {"1"}, "1", None,
     "The kernel log can reveal memory addresses and hardware details that help exploits."),
    ("KRN-11", "Kernel addresses are hidden", "low", ["kernel.kptr_restrict"], {"1", "2"}, "1", None,
     "Kernel memory addresses in /proc help an attacker who has found a kernel bug."),
    ("KRN-12", "Programs can't attach to each other", "low", ["kernel.yama.ptrace_scope"], {"1", "2", "3"}, "1", None,
     "With ptrace unrestricted, any program can read the memory of every other program its user runs, such as a password manager or ssh-agent."),
    ("KRN-13", "SUID programs don't write core dumps", "low", ["fs.suid_dumpable"], {"0"}, "0", "0",
     "A core dump of a privileged program can contain password hashes and keys from its memory."),
    ("KRN-14", "Link tricks in shared folders are blocked", "medium",
     ["fs.protected_symlinks", "fs.protected_hardlinks"], {"1"}, "1", "0",
     "Without this, a user can plant links in /tmp that trick root's programs into overwriting system files."),
    ("KRN-15", "Unprivileged BPF is off", "low", ["kernel.unprivileged_bpf_disabled"], {"1", "2"}, "2", None,
     "BPF lets ordinary users load code into the kernel; several kernel privilege escalations have used it."),
]


def _entries(system):
    if "sysctl" not in system._cache:
        system._cache["sysctl"] = sysctl.entries(system)
    return system._cache["sysctl"]


def _evaluate(system, keys, good, fix_value, default):
    entries = _entries(system)
    problems, evidence, fixes, missing = [], [], [], 0
    for key in keys:
        running = system.running_sysctl(key)
        if system.live and running is None:
            missing += 1           # this kernel doesn't have the setting, e.g. IPv6 turned off
            continue
        entry = sysctl.persistent(system, key, entries)
        # On a running system, a setting no file mentions keeps whatever set it at boot (the kernel, or
        # systemd itself), so only an explicit line can say it will change. Images only have the files.
        boot = entry.value if entry else (None if system.live else default)
        source = f"{entry.where}  {key} = {entry.value}" if entry else f"{key} isn't set in any sysctl file" + (f"; the kernel default is {default}" if default and not system.live else "")
        if system.live:
            if running not in good:
                problems.append(f"{key} is {running}")
                evidence.append(f"running value  {key} = {running}")
                evidence.append(source)
                fixes.append(Sysctl(key, fix_value))
            elif boot is not None and boot not in good:
                problems.append(f"{key} is {running} now but will be {boot} after a reboot")
                evidence.append(source)
                fixes.append(Sysctl(key, fix_value))
            elif boot is None:
                fixes.append(Sysctl(key, fix_value))   # fine now; write it down so it survives a reboot
                evidence.append(f"running value  {key} = {running}; nothing sets it at boot")
        else:
            if boot is None:
                problems.append(f"{key} isn't set, and its default depends on how the kernel was built")
                evidence.append(source)
                fixes.append(Sysctl(key, fix_value))
            elif boot not in good:
                problems.append(f"{key} will be {boot}")
                evidence.append(source)
                fixes.append(Sysctl(key, fix_value))
    return problems, evidence, fixes, missing


def _make(spec):
    cid, title, severity, keys, good, fix_value, default, why = spec

    @check(cid, title, "kernel", severity, why)
    def run(system):
        problems, evidence, fixes, missing = _evaluate(system, keys, good, fix_value, default)
        if missing == len(keys):
            return skipped("This kernel doesn't have the setting.")
        if problems:
            return failed("; ".join(problems) + ".", evidence, fixes)
        noun = "Set correctly" if system.live else "Set correctly in the configuration"
        names = ", ".join(keys)
        if fixes:   # right now, but only because of the kernel's defaults; nothing to fail
            return passed(f"{noun} now ({names}). Nothing sets it at boot, so it relies on the kernel's default.", evidence)
        return passed(f"{noun}: {names}.")

    return run


for _spec in SETTINGS:
    _make(_spec)
