#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# User data for an end-to-end test server on the image image.sh builds
# (up.sh fills in X, N, FULL and the files): OpenVPN on UDP 1194 at
# 10.N.0.1/24 and fdN::1/64, pushing its own DNS server for serverX.vpn,
# where resource.serverX.vpn is a web page that names the server.  With
# FULL=1 instead it pushes redirect-gateway and NATs the client to the
# internet.  It powers off (and so terminates) after 90 minutes whatever
# happens to the run.
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>
X=@X@
N=@N@
FULL=@FULL@
set -eux
exec > >(tee /dev/console) 2>&1
shutdown -h +90 || true

D=/etc/e2e
mkdir -p $D
cd $D
base64 -d <<'B64' | tar xzf - # ca.crt server.crt server.key tc.key
@FILES@
B64
chmod 600 server.key tc.key
x=$(echo $X | tr A-Z a-z)
printf 'X=%s\nx=%s\nN=%s\n' $X $x $N > env
echo "this is server $X" > /opt/e2e/www/index.html

cat > server.conf <<C
port 1194
proto udp
dev tun
topology subnet
server 10.$N.0.0 255.255.255.0
server-ipv6 fd$N::/64
ca $D/ca.crt
cert $D/server.crt
key $D/server.key
dh none
tls-crypt $D/tc.key
keepalive 10 60
verb 3
C
if [ "$FULL" = 1 ]; then
	cat >> server.conf <<C
push "redirect-gateway def1"
push "dns server 0 address 1.1.1.1"
C
	sysctl -w net.ipv4.ip_forward=1
	nft -f - <<F
table ip e2e {
	chain post {
		type nat hook postrouting priority 100;
		ip saddr 10.$N.0.0/24 masquerade
	}
}
F
else
	cat >> server.conf <<C
push "dns server 0 address 10.$N.0.1 fd$N::1"
push "dns server 0 resolve-domains server$x.vpn"
C
fi

systemctl start e2e-openvpn
[ "$FULL" = 1 ] || systemctl start e2e-dns e2e-http
echo "e2e server $X ready"
