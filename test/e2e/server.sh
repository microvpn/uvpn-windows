#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# User data for an end-to-end test server on the image image.sh builds
# (up.sh fills in X, N, MODE and the files): OpenVPN on UDP 1194 at
# 10.N.0.1/24 and fdN::1/64.  MODE:
# - split: it pushes its own DNS server for serverX.vpn, where
#   resource.serverX.vpn is a web page that names the server;
# - subnet: split, and a route to its own public address's /24, which
#   covers the server itself;
# - full: it pushes redirect-gateway and DNS 1.1.1.1, and NATs the client
#   to the internet;
# - halves: full, with 0.0.0.0/1 and 128.0.0.0/1 pushed as routes in
#   place of redirect-gateway, which cover the server itself.
# It powers off (and so terminates) after 90 minutes whatever happens to
# the run.
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>
X=@X@
N=@N@
MODE=@MODE@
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
case $MODE in
full | halves)
	if [ $MODE = full ]; then
		echo 'push "redirect-gateway def1"' >> server.conf
	else
		cat >> server.conf <<C
push "route 0.0.0.0 128.0.0.0"
push "route 128.0.0.0 128.0.0.0"
C
	fi
	echo 'push "dns server 0 address 1.1.1.1"' >> server.conf
	sysctl -w net.ipv4.ip_forward=1
	nft -f - <<F
table ip e2e {
	chain post {
		type nat hook postrouting priority 100;
		ip saddr 10.$N.0.0/24 masquerade
	}
}
F
	;;
*)
	cat >> server.conf <<C
push "dns server 0 address 10.$N.0.1 fd$N::1"
push "dns server 0 resolve-domains server$x.vpn"
C
	if [ $MODE = subnet ]; then
		t=$(curl -fsS -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' \
			http://169.254.169.254/latest/api/token)
		ip=$(curl -fsS -H "X-aws-ec2-metadata-token: $t" \
			http://169.254.169.254/latest/meta-data/public-ipv4)
		echo "push \"route ${ip%.*}.0 255.255.255.0\"" >> server.conf
	fi
	;;
esac

systemctl start e2e-openvpn
case $MODE in full | halves) ;; *) systemctl start e2e-dns e2e-http ;; esac
echo "e2e server $X ready"
