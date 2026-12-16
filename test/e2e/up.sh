#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Start the end-to-end test servers: five t4g.nano instances in eu-west-1
# from the newest image image.sh built, each with keys made here for this
# run only, reachable from this machine's address alone: serverA and serverB
# with split DNS (serverX.vpn), serverC full tunnel, serverD a full tunnel
# by two /1 routes, serverE split DNS and a route to its own /24 (both
# routes cover the server itself; server.sh).  Writes to OUT the client
# profiles three-servers.conf, one <pull> for each of A, B and C, and
# halves.conf and subnet.conf, D and E alone.
# Everything it makes is tagged Project=uvpn-e2e and e2e-run=$E2E_RUN;
# down.sh removes it.
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>
#
# usage: up.sh OUT        (AWS credentials in the environment)
set -euo pipefail

OUT=$1
HERE=$(cd "$(dirname "$0")" && pwd)
REGION=${AWS_REGION:-eu-west-1}
VPC=vpc-04a638e7cf3b97933
RUN=${E2E_RUN:?set E2E_RUN, e.g. the workflow run id}
TAGS="{Key=Project,Value=uvpn-e2e},{Key=e2e-run,Value=$RUN},{Key=Name,Value=uvpn-e2e-$RUN}"
export PYTHONUTF8=1
aws() { command aws --region "$REGION" "$@" | tr -d '\r'; } # aws.exe writes CRLF

mkdir -p "$OUT"
cd "$OUT"

# keys: one CA per server, as independent servers would have
ec() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$1" 2>/dev/null; }
for X in A B C D E; do
	mkdir -p $X
	ec $X/ca.key
	MSYS_NO_PATHCONV=1 openssl req -x509 -new -key $X/ca.key -days 2 -subj "/CN=uvpn-e2e-ca-$X" -out $X/ca.crt
	for n in server client; do
		ec $X/$n.key
		MSYS_NO_PATHCONV=1 openssl req -new -key $X/$n.key -subj "/CN=uvpn-e2e-$n-$X" -out $X/$n.csr
		[ $n = server ] && eku=serverAuth || eku=clientAuth
		printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=%s\n' $eku > $X/$n.ext
		openssl x509 -req -in $X/$n.csr -CA $X/ca.crt -CAkey $X/ca.key -CAcreateserial -days 2 \
			-extfile $X/$n.ext -out $X/$n.crt 2>/dev/null
	done
	{
		echo '-----BEGIN OpenVPN Static key V1-----'
		openssl rand -hex 256 | fold -w 32
		echo '-----END OpenVPN Static key V1-----'
	} > $X/tc.key
done

# the firewall: OpenVPN from here only
MYIP=$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')
SG=$(aws ec2 create-security-group --vpc-id $VPC --group-name "uvpn-e2e-$RUN" \
	--description "uvpn-windows e2e run $RUN" \
	--tag-specifications "ResourceType=security-group,Tags=[$TAGS]" --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id "$SG" \
	--ip-permissions "IpProtocol=udp,FromPort=1194,ToPort=1194,IpRanges=[{CidrIp=$MYIP/32,Description=e2e-runner}]" > /dev/null

AMI=$(aws ec2 describe-images --owners self --filters Name=tag:e2e-image,Values=server \
	Name=state,Values=available --query 'sort_by(Images,&CreationDate)[-1].ImageId' --output text)
[ "$AMI" != None ] || { echo 'no e2e server image: run test/e2e/image.sh'; exit 1; }
echo "image $AMI"

declare -A ID
for X in A B C D E; do
	case $X in
	A) N=88 MODE=split ;;
	B) N=89 MODE=split ;;
	C) N=90 MODE=full ;;
	D) N=91 MODE=halves ;;
	E) N=92 MODE=subnet ;;
	esac
	files=$(tar czf - -C $X ca.crt server.crt server.key tc.key | base64 -w 76)
	t=$(<"$HERE/server.sh")
	t=${t//$'\r'/}
	t=${t//@X@/$X}
	t=${t//@N@/$N}
	t=${t//@MODE@/$MODE}
	t=${t//@FILES@/$files}
	printf '%s\n' "$t" > $X/user-data.sh
	ID[$X]=$(aws ec2 run-instances --image-id "$AMI" --instance-type t4g.nano --count 1 \
		--security-group-ids "$SG" --user-data "file://$X/user-data.sh" \
		--instance-initiated-shutdown-behavior terminate \
		--credit-specification CpuCredits=standard \
		--metadata-options HttpTokens=required \
		--tag-specifications "ResourceType=instance,Tags=[$TAGS,{Key=e2e-server,Value=$X}]" \
		"ResourceType=volume,Tags=[$TAGS]" "ResourceType=network-interface,Tags=[$TAGS]" \
		--query 'Instances[0].InstanceId' --output text)
	echo "server$X: ${ID[$X]}"
done

aws ec2 wait instance-running --instance-ids ${ID[A]} ${ID[B]} ${ID[C]} ${ID[D]} ${ID[E]}
declare -A IP
for X in A B C D E; do
	IP[$X]=$(aws ec2 describe-instances --instance-ids ${ID[$X]} \
		--query 'Reservations[0].Instances[0].PublicIpAddress' --output text)
	echo "server$X: ${IP[$X]}"
done

# Running is not ready: wait for each server's user data to finish (its
# console's "e2e server X ready"), so a slow boot shows here, not as a
# slow first connect.  Late, the run goes on: the tests wait too
t0=$SECONDS
for X in A B C D E; do
	until aws ec2 get-console-output --instance-id ${ID[$X]} --latest --output text 2>/dev/null |
		grep -aq "e2e server $X ready"; do
		if [ $((SECONDS - t0)) -gt 300 ]; then
			echo "::warning::server$X not ready after 300 s"
			break
		fi
		sleep 3
	done
	echo "server$X ready, $((SECONDS - t0)) s after running"
done

# the client side
peer() { # X
	cat <<P
name server$1
proto udp
remote ${IP[$1]} 1194
remote-cert-tls server
<ca>
$(cat $1/ca.crt)
</ca>
<cert>
$(cat $1/client.crt)
</cert>
<key>
$(cat $1/client.key)
</key>
<tls-crypt>
$(cat $1/tc.key)
</tls-crypt>
P
}
for X in A B C; do
	echo '<pull>'
	peer $X
	echo '</pull>'
done > three-servers.conf
for p in D:halves E:subnet; do
	{
		echo '<pull>'
		peer ${p%%:*}
		echo '</pull>'
	} > ${p#*:}.conf
done

if [ -n "${GITHUB_ENV:-}" ]; then
	{
		echo "E2E_SERVER_A=${IP[A]}"
		echo "E2E_SERVER_B=${IP[B]}"
		echo "E2E_SERVER_C=${IP[C]}"
		echo "E2E_SERVER_D=${IP[D]}"
		echo "E2E_SERVER_E=${IP[E]}"
		echo "E2E_RUNNER_IP=$MYIP"
	} >> "$GITHUB_ENV"
fi
