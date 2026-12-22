# hardaudit

[![tests](https://github.com/LEONARD-CCNA/hardaudit/actions/workflows/tests.yml/badge.svg)](https://github.com/LEONARD-CCNA/hardaudit/actions/workflows/tests.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB)
![No dependencies](https://img.shields.io/badge/dependencies-none-success)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

`hardaudit` checks how well a Linux server is locked down, and writes a script to fix what's safe to fix.

It runs 56 checks across SSH, accounts and passwords, file permissions, kernel and network settings, mounts, services, logging, the firewall and updates. Every finding says what it found, the exact file and line it came from, why it matters and how to fix it. The result is a score out of 100, weighted by severity.

Then it writes a **fix script for you to read before running**. Run plainly, the script only shows what it would change; with `--apply` it backs up every file first, then makes the changes. Anything that could lock you out of the server, like turning off SSH passwords or switching on the firewall, is never in the script: the report gives the steps and the order to do them in instead.

**[See an example report](https://leonard-ccna.github.io/hardaudit/sample-report.html)** of a neglected web server, the [fix script it wrote](https://leonard-ccna.github.io/hardaudit/sample-fix.txt), and [the same server afterwards](https://leonard-ccna.github.io/hardaudit/sample-after.html): 29/100 before, 62/100 after, with the rest left to a person.

![The example report](docs/report.png)

## Why

Most servers are set up once, by whoever needed them running, and never looked at again. They keep the defaults: root can log in over SSH, the kernel accepts ICMP redirects, there's no firewall, logs vanish at reboot. Benchmarks like CIS list hundreds of settings, but reading one against a server by hand takes a day.

`hardaudit` does that reading in seconds, explains each finding in plain words, and fixes the safe ones the same way every time.

## Quick start

```bash
pip install git+https://github.com/LEONARD-CCNA/hardaudit.git

sudo hardaudit scan                                  # problems only
sudo hardaudit scan --all                            # include what passed
sudo hardaudit scan --html report.html --json today.json --fix-script fix.sh

less fix.sh                                          # read it
sudo bash fix.sh                                     # see what it would change; changes nothing
sudo bash fix.sh --apply                             # make the changes, backing up files first
sudo hardaudit scan                                  # check the result
```

```text
duka-web-01  Ubuntu 24.04.1 LTS
Score 29/100: 14 passed, 40 failed (8 high, 17 medium, 15 low), 0 unknown, 2 skipped.

SSH
  FAIL    SSH-01  Root can't log in over SSH [high]
                  PermitRootLogin is yes. Log in as a named user and use sudo instead.
                  > /etc/ssh/sshd_config:11  PermitRootLogin yes
                  Fix: Make sure another account can log in and use sudo, then set 'PermitRootLogin no' ...
  FAIL    SSH-02  SSH passwords are turned off [medium]
                  PasswordAuthentication is yes. Anyone can try passwords against this server.
                  > /etc/ssh/sshd_config.d/50-cloud-init.conf:1  PasswordAuthentication yes
...
Kernel and network
  FAIL    KRN-02  This machine doesn't route traffic [medium]
                  net.ipv4.ip_forward will be 1.
                  > /etc/sysctl.conf:2  net.ipv4.ip_forward = 1
                  Fix: in the fix script.
```

It works as a normal user, but some files (`/etc/shadow`, sudo rules, audit rules) can only be read by root. Checks that can't read what they need say "unknown" and how to include them. They never guess.

## What it checks

| Area | Checks | Examples |
|---|---|---|
| SSH | 10 | root login, password logins, weak ciphers and MACs, host key and config permissions |
| Accounts and passwords | 8 | empty passwords, extra user ID 0 accounts, password length, lockout, NOPASSWD sudo |
| File permissions | 10 | shadow and sudoers permissions, writable cron jobs, world-writable files, unexpected SUID programs |
| Kernel and network | 16 | ASLR, IP forwarding, ICMP redirects, source routing, reverse path filtering, ptrace, BPF, rare modules |
| Mounts | 2 | `/tmp` and `/dev/shm` with `nodev,nosuid,noexec` |
| Services | 4 | Telnet, FTP, TFTP and NIS; databases listening on the network; time sync |
| Logging and auditing | 4 | auditd and its rules, logs that survive a reboot, log file permissions |
| Firewall | 1 | ufw, firewalld, nftables or iptables dropping incoming connections by default |
| Updates | 1 | unattended-upgrades or dnf-automatic installing security updates |

`hardaudit list` shows all 56, and `hardaudit explain KRN-06` says why one matters.

### Running now, and after a reboot

A kernel setting can be right now and wrong at the next reboot, or the other way round. On a running machine every kernel and network check looks at both: the value in `/proc/sys`, and what the `sysctl.d` files will set at boot. Those files are read in the order systemd-sysctl uses: same-named files in `/etc` replace those in `/usr/lib`, then everything is applied in name order, and `/etc/sysctl.conf` comes last on systems that don't link it in. The report names the line that will win.

SSH settings are read the way sshd reads them: the first value wins, `Include` files are read where the `Include` line is, and settings after a `Match` line are left out because they only apply to some connections. That's why it can tell you a cloud image's `50-cloud-init.conf` is the line that turns password logins back on.

## The fix script

The script covers 36 of the checks:

- file permissions and ownership, without ever following a symbolic link;
- kernel settings, written to `/etc/sysctl.d/99-zz-hardaudit.conf`, which sorts after the distribution's files so it wins. Any line in a later file that would undo a fix gets commented out;
- SSH settings, added to the top of `sshd_config` so they win over included files. They're checked with `sshd -t` and the old file is put back if sshd rejects them;
- the default umask, rare kernel modules, audit rules for account and sudo files, persistent journald storage, and password length.

Every changed file is copied to `/var/backups/hardaudit-<time>/` first. The script is safe to read: file names are quoted, so even a file called `$(rm -rf /)` is only ever a file name. Running the audit again after the script leaves nothing more for it to do.

## Auditing an image or a container

```bash
sudo hardaudit scan --root /mnt/vm-image --html image.html --fix-script fix-image.sh
hardaudit scan --config-only                      # inside a container: files only, not /proc
```

With `--root`, every path is read inside that folder and links can't lead out of it, so you can check a VM image, a backup or a container's file system before it ever boots. The fix script it writes works on that folder too.

## Catching drift

Save a JSON report and compare it later. `diff` lists what got weaker, what was fixed, and the score change, and exits with 1 if anything got weaker:

```bash
sudo hardaudit scan --quiet --json /var/lib/hardaudit/$(date +%F).json
hardaudit diff /var/lib/hardaudit/2026-12-01.json /var/lib/hardaudit/2026-12-18.json
```

```text
duka-web-01: score 100 -> 95 (-5)

Got weaker (2):
  ACC-08  sudo always asks for a password [medium]  pass -> fail
          1 sudo rule(s) skip the password.
  FILE-04 Scheduled jobs can only be changed by root [high]  pass -> fail
          Users other than root can change jobs that cron runs as root.
```

Exit codes for `scan`: 0 if nothing failed, 1 for medium or low failures only, 2 for any high-severity failure. That makes it easy to run from cron or a CI pipeline.

## How it's built

```text
system.py    reads the audited system: the running machine, or one under --root, without leaving it
sshd.py      sshd_config the way sshd reads it
sysctl.py    sysctl files the way systemd-sysctl and sysctl --system apply them
checks/      the 56 checks, one file per area; each returns its status, evidence and fixes
audit.py     runs the checks and scores the result
fix.py       turns the fixes into the reviewed bash script
report.py    terminal, JSON and HTML (escaped, with a Content Security Policy that blocks scripts)
diff.py      compares two JSON reports
```

Checks only report; they never change anything. Fixes are plain data, such as "chmod o-w /etc/crontab" or "set net.ipv4.ip_forward = 0", so the script, the report and the tests all work from the same list.

## Tests

77 tests run against two complete example servers built in a temporary folder: a neglected Ubuntu web server and the same server after hardening. The neglected one must fail exactly the 40 checks it should; the hardened one must score 100. Other tests:

- the fix script's preview changes no file;
- `--apply` fixes every failure it claims to, without breaking anything else;
- a file swapped for a symbolic link after the audit is skipped, and a cron job that is a link is fixed at the file it leads to;
- permission changes run in batches, so a machine with hundreds of thousands of loose files is fixed in seconds;
- hostile file names can't inject commands;
- later sysctl files can't silently undo a fix.

On every push, CI also:

- **audits the real Ubuntu machine GitHub provides**: it previews the fix script, proving no file in `/etc` changed, then applies it as root, restarts SSH, proves a key login still works, and audits again. Every fix the script claimed must now pass;
- **does the same in Ubuntu 24.04, Debian 12 and Rocky Linux 9 containers**, after deliberately breaking a few settings first.

GitHub's runner is a good stress test: it has 770,332 files and folders anyone can change. On a recent run it scored 61/100, the script fixed all of them in under a minute, and it scored 79 afterwards; the containers went from 52 to 79 (Rocky Linux), 59 to 83 (Debian) and 62 to 81 (Ubuntu).

## What I practised

| Course | Where it shows up |
|---|---|
| Google IT Support: IT Security | hardening, least privilege, password policy and lockout through PAM, firewalls, auditing |
| Google IT Support: Operating Systems | Linux permissions, SUID and sticky bits, users, groups and `/etc/shadow`, mount options, kernel parameters |
| Google IT Support: System Administration and IT Infrastructure Services | systemd services, scheduled jobs, logging, automatic updates, scripting changes safely |
| Cisco Network Defense | host hardening, reducing the attack surface, firewalls, logging and monitoring |
| CCNA: Introduction to Networks | ICMP redirects, IP forwarding and routing, TCP SYN, ports and services |
| KCA University: Software Testing | example systems with known answers, apply-and-reaudit tests, CI on a real machine and three distributions |

## Limitations

- It follows common hardening guidance, including the CIS Benchmarks and distribution security guides, but it isn't a CIS Benchmark implementation and a pass doesn't mean CIS compliance.
- Debian, Ubuntu and the Red Hat family (Rocky, Alma, RHEL, Fedora) are covered fully. On other distributions the update check is skipped. Service checks assume systemd.
- PAM is checked by looking for the modules in the usual files, not by evaluating the whole PAM stack, and SSH `Match` blocks aren't evaluated.
- The firewall check reads the configuration that loads at boot; it doesn't inspect live nftables rules.
- It reads settings; it doesn't try to break in. Use it alongside a vulnerability scanner, not instead of one.

## License

MIT
