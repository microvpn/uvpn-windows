#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Build the e2e server image (by hand, with an administrator's AWS
# credentials; rebuild now and then for updates): a t4g.small from the
# current Ubuntu 26.04 arm64 image runs image-setup.sh and powers off,
# and its disk becomes an AMI tagged Project=uvpn-e2e, e2e-image=server.
# up.sh uses the newest such image; this deregisters the older ones.
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REGION=${AWS_REGION:-eu-west-1}
export PYTHONUTF8=1
aws() { command aws --region "$REGION" "$@" | tr -d '\r'; } # aws.exe writes CRLF

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
files=$(tar czf - -C "$HERE" tinydns.py | base64 -w 76)
t=$(<"$HERE/image-setup.sh")
t=${t//$'\r'/}
printf '%s\n' "${t//@FILES@/$files}" > "$T/user-data.sh"

BASE=$(MSYS_NO_PATHCONV=1 aws ssm get-parameter \
	--name /aws/service/canonical/ubuntu/server/26.04/stable/current/arm64/hvm/ebs-gp3/ami-id \
	--query Parameter.Value --output text)
TAGS="{Key=Project,Value=uvpn-e2e},{Key=Name,Value=uvpn-e2e-image-build}"
ID=$(aws ec2 run-instances --image-id "$BASE" --instance-type t4g.small --count 1 \
	--user-data "file://$(cygpath -w "$T/user-data.sh" 2>/dev/null || echo "$T/user-data.sh")" \
	--instance-initiated-shutdown-behavior stop \
	--metadata-options HttpTokens=required \
	--tag-specifications "ResourceType=instance,Tags=[$TAGS]" "ResourceType=volume,Tags=[$TAGS]" \
	--query 'Instances[0].InstanceId' --output text)
echo "building on $ID from $BASE"
trap 'rm -rf "$T"; aws ec2 terminate-instances --instance-ids $ID > /dev/null; echo "terminated $ID"' EXIT

# image-setup.sh powers the instance off when, and only when, it is done:
# on an error it stops there and the instance keeps running
for i in $(seq 72); do
	s=$(aws ec2 describe-instances --instance-ids "$ID" --query 'Reservations[0].Instances[0].State.Name' --output text) || s=unknown # a network blip is no reason to stop
	[ "$s" = stopped ] && break
	sleep 10
done
if [ "$s" != stopped ]; then
	aws ec2 get-console-output --instance-id "$ID" --latest --output text | tail -40
	echo "setup did not finish: still $s after 12 minutes"
	exit 1
fi

NAME="uvpn-e2e-server-$(date -u +%Y%m%d-%H%M%S)"
AMI=$(aws ec2 create-image --instance-id "$ID" --name "$NAME" \
	--description "uvpn-windows e2e server: Ubuntu 26.04 arm64, OpenVPN, test/e2e/image-setup.sh" \
	--tag-specifications "ResourceType=image,Tags=[{Key=Project,Value=uvpn-e2e},{Key=e2e-image,Value=server},{Key=Name,Value=$NAME}]" \
	"ResourceType=snapshot,Tags=[{Key=Project,Value=uvpn-e2e},{Key=Name,Value=$NAME}]" \
	--query ImageId --output text)
echo "image $AMI ($NAME), waiting until available"
aws ec2 wait image-available --image-ids "$AMI"

for old in $(aws ec2 describe-images --owners self \
	--filters Name=tag:e2e-image,Values=server \
	--query "Images[?ImageId!='$AMI'].ImageId" --output text); do
	snaps=$(aws ec2 describe-images --image-ids "$old" \
		--query 'Images[0].BlockDeviceMappings[].Ebs.SnapshotId' --output text)
	aws ec2 deregister-image --image-id "$old" > /dev/null
	for s in $snaps; do aws ec2 delete-snapshot --snapshot-id "$s"; done
	echo "removed the older image $old"
done
echo "ready: $AMI"
