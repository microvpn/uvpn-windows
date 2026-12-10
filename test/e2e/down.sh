#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Remove what up.sh made for run $E2E_RUN: print the servers' boot output
# (for a failed run), terminate them, delete their security group.  With
# --sweep, instead remove what any run left behind: instances tagged
# Project=uvpn-e2e started over two hours ago, and their groups once unused.
# The servers also power themselves off after 90 minutes (server.sh).
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>
set -uo pipefail

REGION=${AWS_REGION:-eu-west-1}
export PYTHONUTF8=1 # aws.exe prints the console text
aws() { command aws --region "$REGION" "$@" | tr -d '\r'; } # aws.exe writes CRLF

if [ "${1:-}" = --sweep ]; then
	cutoff=$(date -u -d '2 hours ago' +%Y-%m-%dT%H:%M:%S)
	old=$(aws ec2 describe-instances \
		--filters Name=tag:Project,Values=uvpn-e2e Name=instance-state-name,Values=pending,running,stopped \
		--query "Reservations[].Instances[?LaunchTime<'$cutoff'].InstanceId" --output text)
	if [ -n "$old" ]; then
		echo "terminating leftovers: $old"
		aws ec2 terminate-instances --instance-ids $old > /dev/null
		aws ec2 wait instance-terminated --instance-ids $old
	fi
	filter="Name=tag:Project,Values=uvpn-e2e"
else
	RUN=${E2E_RUN:?set E2E_RUN}
	ids=$(aws ec2 describe-instances \
		--filters Name=tag:e2e-run,Values="$RUN" Name=instance-state-name,Values=pending,running,stopping,stopped \
		--query 'Reservations[].Instances[].InstanceId' --output text)
	for id in $ids; do
		echo "::group::boot output of $id"
		aws ec2 get-console-output --instance-id "$id" --latest --output text 2>/dev/null |
			grep -aE 'e2e server|e2e-|tinydns|type [0-9]+ from|Initial packet from|float|Peer Connection Initiated|error|Error|\+ ' | tail -80
		echo "::endgroup::"
	done
	if [ -n "$ids" ]; then
		aws ec2 terminate-instances --instance-ids $ids > /dev/null
		aws ec2 wait instance-terminated --instance-ids $ids
		echo "terminated: $ids"
	fi
	filter="Name=tag:e2e-run,Values=$RUN"
fi

# a group can go once no instance uses it any more.  The sweep leaves one
# in use: it may be another run's, going on at the same time
status=0
[ "${1:-}" = --sweep ] && tries=1 || tries=6
for sg in $(aws ec2 describe-security-groups --filters "$filter" --query 'SecurityGroups[].GroupId' --output text); do
	ok=
	for i in $(seq $tries); do
		aws ec2 delete-security-group --group-id "$sg" > /dev/null 2>&1 && { ok=1; break; }
		sleep 10
	done
	if [ -n "$ok" ]; then
		echo "deleted $sg"
	elif [ "${1:-}" = --sweep ]; then
		echo "left $sg: still in use"
	else
		echo "cannot delete $sg (still in use?)"
		status=1
	fi
done
exit $status
