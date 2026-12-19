#!/usr/bin/env bash
# Runs inside a fresh container in CI: install an SSH server, audit the configuration, apply the
# fix script, check sshd still accepts its configuration, and audit again.
set -euo pipefail
. /etc/os-release
case "$ID" in
  ubuntu|debian)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq python3 openssh-server >/dev/null
    PY=python3 ;;
  rocky|almalinux|rhel|centos)
    dnf install -y -q python3.11 openssh-server >/dev/null
    PY=python3.11 ;;
  *) echo "unsupported: $ID"; exit 1 ;;
esac
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
# A few of the mistakes the audit is for.
chmod 644 /etc/ssh/ssh_host_*_key
printf 'X11Forwarding yes\nMaxAuthTries 10\n' >> /etc/ssh/sshd_config
mkdir -p /srv/shared && chmod 777 /srv/shared
echo "net.ipv4.ip_forward = 1" >> /etc/sysctl.conf

export PYTHONPATH=/src
out=/src/out/$ID-$VERSION_ID
mkdir -p "$out"
# Reports are private by default (mode 600); let the CI runner outside the container upload them.
trap 'chmod -R a+rX /src/out' EXIT
$PY -m hardaudit scan --config-only --json "$out/before.json" --html "$out/before.html" --fix-script "$out/fix.sh" --quiet || true
bash "$out/fix.sh" > "$out/preview.txt"
bash "$out/fix.sh" --apply | tee "$out/apply.txt"
/usr/sbin/sshd -t
$PY -m hardaudit scan --config-only --json "$out/after.json" --html "$out/after.html" --quiet || true
$PY /src/tools/ci_compare.py "$out/before.json" "$out/after.json"
