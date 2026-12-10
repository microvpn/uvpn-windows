#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# User data that turns a fresh Ubuntu 26.04 arm64 instance into the e2e
# server image (image.sh fills in the files, then snapshots the result):
# OpenVPN 2.7 and nftables installed, the DNS helper in /opt/e2e, and
# services that server.sh, the per-run user data, configures and starts.
# Nothing that runs at boot is left to compete with the tests on a
# t4g.nano: no snapd, no apt timers.
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>
set -eux
exec > >(tee /dev/console) 2>&1
export DEBIAN_FRONTEND=noninteractive

mkdir -p /opt/e2e/www /etc/e2e
cd /opt/e2e
base64 -d <<'B64' | tar xzf -
@FILES@
B64
chmod 755 tinydns.py

apt-get update -q
apt-get -y -q -o Dpkg::Options::=--force-confold upgrade
apt-get install -y -q --no-install-recommends openvpn nftables
apt-get purge -y -q snapd unattended-upgrades || true
apt-get autoremove -y -q
apt-get clean
rm -rf /var/lib/apt/lists/*
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer man-db.timer || true
systemctl disable openvpn.service || true

# server.sh writes /etc/e2e/env (X, N, ...) and /etc/e2e/server.conf.
# Each service retries until the tunnel address it binds exists.
cat > /etc/systemd/system/e2e-openvpn.service <<'U'
[Unit]
StartLimitIntervalSec=0
Description=e2e OpenVPN server
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/e2e/server.conf

[Service]
ExecStart=/usr/sbin/openvpn --config /etc/e2e/server.conf
Restart=always
RestartSec=1
StandardOutput=journal+console
U
cat > /etc/systemd/system/e2e-dns.service <<'U'
[Unit]
StartLimitIntervalSec=0
Description=e2e DNS for serverX.vpn
After=e2e-openvpn.service
ConditionPathExists=/etc/e2e/env

[Service]
EnvironmentFile=/etc/e2e/env
ExecStart=/usr/bin/python3 /opt/e2e/tinydns.py 10.${N}.0.1 fd${N}::1 server${x}.vpn resource.server${x}.vpn=10.${N}.0.1,fd${N}::1
Restart=always
RestartSec=1
StandardOutput=journal+console
U
cat > /etc/systemd/system/e2e-http.service <<'U'
[Unit]
StartLimitIntervalSec=0
Description=e2e web page for resource.serverX.vpn
After=e2e-openvpn.service
ConditionPathExists=/etc/e2e/env

[Service]
EnvironmentFile=/etc/e2e/env
ExecStart=/usr/bin/python3 -m http.server 80 --bind 10.${N}.0.1 --directory /opt/e2e/www
Restart=always
RestartSec=1
StandardOutput=journal+console
U
systemctl daemon-reload

# The network: DHCP on whatever the interface is.  cloud-init wrote a
# config matching this instance's MAC, which a new instance must rewrite
# at boot before it can reach its metadata; that races, and a server
# that loses never sees its user data.
rm -f /etc/netplan/50-cloud-init.yaml
cat > /etc/netplan/50-e2e.yaml <<'N'
network:
  version: 2
  ethernets:
    nic:
      match:
        name: "en*"
      dhcp4: true
      dhcp6: false
N
chmod 600 /etc/netplan/50-e2e.yaml
echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-e2e-network.cfg

# a new instance runs its own user data again
cloud-init clean --logs --machine-id
echo 'e2e image ready' > /dev/console
poweroff
