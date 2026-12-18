"""Services that shouldn't be running, and ports open to the network."""
from __future__ import annotations

from ..model import DisableModule, check, failed, passed, skipped

# (unit, what it is, severity)
LEGACY = [
    ("telnet.socket", "Telnet", "high"), ("telnetd.socket", "Telnet", "high"), ("inetd.service", "inetd", "medium"),
    ("openbsd-inetd.service", "inetd", "medium"), ("xinetd.service", "xinetd", "medium"),
    ("rsh.socket", "rsh", "high"), ("rlogin.socket", "rlogin", "high"), ("rexec.socket", "rexec", "high"),
    ("tftp.socket", "TFTP", "high"), ("tftpd-hpa.service", "TFTP", "high"), ("ypbind.service", "NIS", "high"),
    ("ypserv.service", "NIS", "high"), ("vsftpd.service", "FTP", "medium"), ("proftpd.service", "FTP", "medium"),
    ("pure-ftpd.service", "FTP", "medium"), ("rpcbind.service", "rpcbind", "low"), ("rpcbind.socket", "rpcbind", "low"),
    ("avahi-daemon.service", "Avahi (mDNS)", "low"), ("cups.service", "CUPS printing", "low"),
    ("snmpd.service", "SNMP", "low"),
]

# Ports that shouldn't be reachable from the network on a typical server.
RISKY_PORTS = {
    23: ("Telnet", "high"), 21: ("FTP", "medium"), 512: ("rexec", "high"), 513: ("rlogin", "high"), 514: ("rsh", "high"),
    111: ("rpcbind", "medium"), 2375: ("Docker API without TLS", "high"), 3306: ("MySQL", "medium"),
    5432: ("PostgreSQL", "medium"), 6379: ("Redis", "high"), 27017: ("MongoDB", "high"), 11211: ("Memcached", "high"),
    9200: ("Elasticsearch", "high"), 5900: ("VNC", "medium"), 3389: ("Remote Desktop", "medium"),
    445: ("SMB file sharing", "medium"), 139: ("NetBIOS", "medium"), 1433: ("SQL Server", "medium"),
}

MODULES = ["cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "dccp", "sctp", "rds", "tipc"]


@check("SVC-01", "No old or unneeded network services", "services", "high",
       "Telnet, rsh, TFTP and NIS send passwords and data unencrypted; FTP and inetd-style services are rarely needed on a modern server.")
def legacy(system):
    return _units(system, ("high", "medium"), "None of these services are enabled: Telnet, rsh, rlogin, rexec, TFTP, NIS, FTP or inetd.")


def _units(system, severities, ok_text):
    on = [(u, name) for u, name, sev in LEGACY if sev in severities and system.unit_enabled(u)]
    if not on:
        return passed(ok_text)
    lines = [f"systemd  {u} is enabled ({name})" for u, name in on]
    return failed(f"Enabled: {', '.join(sorted({n for _, n in on}))}.", lines,
                  advice="For each one that isn't needed: 'sudo systemctl disable --now UNIT', then remove its package.")


@check("SVC-04", "No desktop-style services on a server", "services", "low",
       "Printing, network discovery (Avahi), rpcbind and SNMP are useful on desktops and file servers, but on other servers they're just more code listening on the network.")
def desktopish(system):
    return _units(system, ("low",), "Printing, Avahi, rpcbind and SNMP aren't enabled.")


@check("SVC-02", "Databases and admin services aren't open to the network", "services", "high",
       "Redis, MongoDB, Memcached, Elasticsearch and an unencrypted Docker API are taken over within hours when exposed. Databases should listen on localhost unless another machine needs them.")
def exposed(system):
    ports = system.listening()
    if ports is None:
        return skipped("Listening ports can only be checked on the running system.")
    risky = [(fam, addr, port) for fam, addr, port in ports if port in RISKY_PORTS]
    others = sorted({port for _, _, port in ports if port not in RISKY_PORTS})
    if not risky:
        extra = f" Other open ports: {', '.join(map(str, others))}." if others else ""
        return passed(f"No database or admin service is listening on the network.{extra}")
    lines = [f"listening  {addr}:{port}  {RISKY_PORTS[port][0]}" for _, addr, port in risky]
    return failed(f"Listening on the network: {', '.join(sorted({RISKY_PORTS[p][0] for _, _, p in risky}))}.", lines,
                  advice="Make each one listen on 127.0.0.1 (for example 'bind 127.0.0.1' in redis.conf, 'bindIp: 127.0.0.1' in mongod.conf), "
                         "or allow only the machines that need it in the firewall.")


@check("SVC-03", "The clock is kept in sync", "services", "medium",
       "Logs from different machines can only be lined up if their clocks agree, and TLS and Kerberos fail when clocks drift.")
def timesync(system):
    for unit in ("chrony.service", "chronyd.service", "systemd-timesyncd.service", "ntp.service", "ntpd.service", "ntpsec.service", "openntpd.service"):
        if system.unit_enabled(unit):
            return passed(f"{unit} keeps the clock in sync.", [f"systemd  {unit} is enabled"])
    return failed("No time synchronisation service is enabled.",
                  advice="Install and enable one: 'sudo apt install chrony' or 'sudo dnf install chrony', then 'sudo systemctl enable --now chronyd' (chrony on Debian).")


def _disabled_modules(system):
    disabled = {}
    files = []
    for d in ("/etc/modprobe.d", "/run/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d"):
        files += [p for p in system.glob(f"{d}/*.conf")]
    for p in files:
        for n, line in enumerate((system.read(p) or "").splitlines(), 1):
            f = line.split()
            if len(f) >= 3 and f[0] == "install" and f[2] in ("/bin/false", "/bin/true", "/usr/bin/false", "/usr/bin/true"):
                disabled.setdefault(f[1].replace("-", "_"), f"{p}:{n}")
    return disabled


@check("KRN-16", "Rarely used kernel modules can't be loaded", "kernel", "low",
       "Old file systems and network protocols like cramfs, DCCP and TIPC are rarely used and have had serious bugs; the kernel loads them automatically if asked.")
def modules(system):
    disabled = _disabled_modules(system)
    loaded = system.loaded_modules()
    allowed = [m for m in MODULES if m not in disabled]
    if not allowed:
        return passed(f"All {len(MODULES)} are blocked from loading.")
    lines = [f"modprobe  {m} can be loaded" + (" (loaded now)" if m in loaded else "") for m in allowed]
    return failed(f"{len(allowed)} can still be loaded: {', '.join(allowed)}.", lines, [DisableModule(m) for m in allowed])
