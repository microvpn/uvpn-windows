# SPDX-License-Identifier: MPL-2.0
# The end-to-end tests, on a machine with uvpn installed, against the three
# servers up.sh started (the profile in -Dir, their addresses in
# $env:E2E_SERVER_A, _B and _C): serverA and serverB with split DNS,
# serverC full tunnel, all in one profile.  Each test checks what it is
# about and that the session leaves nothing behind.  Exit code 1 if any
# test failed.
param([Parameter(Mandatory)][string]$Dir)

$ErrorActionPreference = 'Stop'
$c = 'C:\Program Files\uvpn\uvpn-service.exe'
$servers = @{ A = $env:E2E_SERVER_A; B = $env:E2E_SERVER_B; C = $env:E2E_SERVER_C }
$results = [ordered]@{}

function Ctl { & $c --ctl @args 2>&1 | Out-String }

function State { (Ctl status) -split "`n" | Where-Object { $_ -match '^state:' } | Select-Object -First 1 }

function Wait-Until([scriptblock]$cond, [int]$secs, [string]$what) {
	$t = Get-Date
	while (-not (& $cond)) {
		if (((Get-Date) - $t).TotalSeconds -gt $secs) { throw "timed out after $secs s waiting for $what" }
		Start-Sleep -Milliseconds 500
	}
	'{0} after {1:N1} s' -f $what, ((Get-Date) - $t).TotalSeconds
}

# All three peers up
function All-Up {
	$p = (Ctl status) -split "`n" | Where-Object { $_ -match '^peer:' }
	@($p | Where-Object { $_ -match 'state=up' }).Count -ge 3
}

function Disconnect {
	Ctl disconnect | Out-Null
	Wait-Until { (State) -match 'disconnected' } 30 'disconnected'
}

# The address the internet sees
function Public-IP { (Invoke-RestMethod http://ipv4.icanhazip.com -TimeoutSec 15).Trim() }

$adapter = Get-NetAdapter | Where-Object InterfaceDescription -match 'OpenVPN Data Channel Offload' | Select-Object -First 1
if (-not $adapter) { throw 'no uvpn adapter' }

# Nothing of a session left: addresses and routes on the adapter, DNS
# rules, host routes to the servers
function Assert-Clean([string]$when) {
	$addrs = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq Manual)
	$routes = @(Get-NetRoute -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue | Where-Object Protocol -eq NetMgmt)
	$nrpt = @(Get-DnsClientNrptRule)
	$bypass = @(Get-NetRoute -DestinationPrefix ($servers.Values | ForEach-Object { "$_/32" }) -ErrorAction SilentlyContinue)
	if ($addrs.Count + $routes.Count + $nrpt.Count + $bypass.Count) {
		throw "left behind $when`: $($addrs.Count) addresses, $($routes.Count) routes on the adapter, $($nrpt.Count) DNS rules, $($bypass.Count) server routes"
	}
	"clean $when"
}

# What the network looked like when a test failed
function Show-State {
	Write-Host '--- status'; Write-Host (Ctl status)
	Write-Host '--- addresses on the adapter'
	Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue | Format-Table IPAddress, PrefixLength, PrefixOrigin, AddressState -AutoSize | Out-String -Width 200 | Write-Host
	Write-Host '--- routes on the adapter and to the servers'
	@(Get-NetRoute -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue) +
	@(Get-NetRoute -DestinationPrefix ($servers.Values | ForEach-Object { "$_/32" }) -ErrorAction SilentlyContinue) |
		Format-Table DestinationPrefix, NextHop, InterfaceAlias, RouteMetric, Protocol -AutoSize | Out-String -Width 200 | Write-Host
	Write-Host '--- DNS rules and servers'
	Get-DnsClientNrptPolicy | Format-Table Namespace, NameServers -AutoSize | Out-String -Width 200 | Write-Host
	Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex | Format-Table AddressFamily, ServerAddresses -AutoSize | Out-String -Width 200 | Write-Host
	foreach ($x in 'A', 'B') {
		$n = @{ A = 88; B = 89 }[$x]
		$h = "resource.server$($x.ToLower()).vpn"
		try { $r = Resolve-DnsName $h -Type A -DnsOnly -QuickTimeout; "$h through the DNS rules, again: $($r.IPAddress)" }
		catch { "$h through the DNS rules, again: $_" }
		try { $r = Resolve-DnsName $h -Type A -Server "10.$n.0.1" -DnsOnly -QuickTimeout; "$h asking 10.$n.0.1 directly: $($r.IPAddress)" }
		catch { "$h asking 10.$n.0.1 directly: $_" }
		"ping 10.$n.0.1: " + (Test-Connection "10.$n.0.1" -Count 1 -Quiet)
	}
	Write-Host '--- log'; Write-Host (Ctl log)
}

function Test([string]$name, [scriptblock]$body) {
	Write-Host "::group::$name"
	try {
		& $body | ForEach-Object { Write-Host "  $_" }
		$results[$name] = 'passed'
	} catch {
		Write-Host "::error::$name`: $_"
		$results[$name] = "FAILED: $_"
		Show-State
		try { Disconnect | Out-Null } catch {}
	}
	Write-Host '::endgroup::'
}

Write-Host (Ctl add "$Dir\three-servers.conf" e2e)
$home_ip = Public-IP
Write-Host "the internet sees this runner as $home_ip"

Test 'Three servers: split DNS through A and B, the rest through C' {
	Ctl connect e2e
	Wait-Until { All-Up } 240 'all three servers up'
	$via = Public-IP
	if ($via -ne $servers.C) { throw "the internet sees $via, not serverC ($($servers.C))" }
	"the internet sees ${via}: serverC"
	# Every server stays outside the tunnel, not only the one carrying the
	# default route: else A and B, connecting or reconnecting while C's
	# redirect is on, would go through C
	foreach ($x in 'A', 'B', 'C') {
		$r = Find-NetRoute -RemoteIPAddress $servers[$x] -ErrorAction SilentlyContinue |
			Where-Object DestinationPrefix | Select-Object -First 1
		$how = "$($r.DestinationPrefix) via $($r.NextHop) on $($r.InterfaceAlias)"
		if ($r.DestinationPrefix -ne "$($servers[$x])/32" -or $r.InterfaceIndex -eq $adapter.ifIndex) {
			throw "server$x ($($servers[$x])) is reached through the tunnel: $how"
		}
		"server$x ($($servers[$x])) stays outside: $how"
	}
	foreach ($x in 'A', 'B') {
		$n = @{ A = 88; B = 89 }[$x]
		$h = "resource.server$($x.ToLower()).vpn"
		$a = (Resolve-DnsName $h -Type A -DnsOnly).IPAddress
		if ($a -ne "10.$n.0.1") { throw "$h is '$a', not 10.$n.0.1" }
		$aaaa = (Resolve-DnsName $h -Type AAAA -DnsOnly).IPAddress
		if ($aaaa -ne "fd$n::1") { throw "$h AAAA is '$aaaa', not fd$n::1" }
		$page = (Invoke-WebRequest "http://$h/" -UseBasicParsing -TimeoutSec 10).Content.Trim()
		if ($page -ne "this is server $x") { throw "$h says '$page'" }
		if (-not (Test-Connection "fd$n::1" -Count 2 -Quiet)) { throw "no IPv6 through the tunnel to fd$n::1" }
		"$h -> $a, ${aaaa}: '$page'; fd$n::1 answers"
	}
	if (Resolve-DnsName resource.serverz.vpn -DnsOnly -ErrorAction SilentlyContinue) { throw 'a name of no server resolved' }
	Disconnect
	Assert-Clean 'after disconnect'
	$after = Public-IP
	if ($after -ne $home_ip) { throw "afterwards the internet sees $after, not $home_ip" }
	"afterwards the internet sees $after again"
}

Test 'uvpn killed' {
	Ctl connect e2e
	Wait-Until { All-Up } 120 'all three servers up'
	Stop-Process -Name uvpn -Force
	Wait-Until { (State) -match 'disconnected' } 15 'session ended'
	Assert-Clean 'after uvpn was killed'
	if ((Ctl log) -notmatch 'uvpn exited with code') { throw 'the log does not say uvpn exited' }
	$after = Public-IP
	if ($after -ne $home_ip) { throw "afterwards the internet sees $after, not $home_ip" }
}

Test 'A standard user connects, but cannot add profiles' {
	$user = 'uvpne2e'
	$pw = [Convert]::ToBase64String((1..18 | ForEach-Object { [byte](Get-Random -Max 256) })) + 'aA1!'
	$sec = ConvertTo-SecureString $pw -AsPlainText -Force
	New-LocalUser $user -Password $sec -AccountNeverExpires | Out-Null
	try {
		$cred = [pscredential]::new("$env:COMPUTERNAME\$user", $sec)
		Copy-Item "$Dir\three-servers.conf" C:\Users\Public\e2e.conf
		function As-User([string[]]$a) {
			$o = Join-Path $env:TEMP "e2e-user-$([guid]::NewGuid()).txt"
			$p = Start-Process $c -ArgumentList (@('--ctl') + $a) -Credential $cred -Wait -PassThru `
				-RedirectStandardOutput $o -RedirectStandardError "$o.err" -WorkingDirectory C:\Users\Public
			[pscustomobject]@{ Code = $p.ExitCode; Out = (Get-Content $o, "$o.err" -Raw -ErrorAction SilentlyContinue) -join '' }
		}
		$r = As-User @('add', 'C:\Users\Public\e2e.conf', 'e2e-user')
		if ($r.Code -eq 0 -or $r.Out -notmatch 'administrator') { throw "add as a standard user: exit $($r.Code): $($r.Out)" }
		"add refused: $($r.Out.Trim())"
		$r = As-User @('connect', 'e2e')
		if ($r.Code -ne 0) { throw "connect as a standard user: exit $($r.Code): $($r.Out)" }
		Wait-Until { All-Up } 120 'connected by the standard user'
		Disconnect # an administrator may disconnect it
		Assert-Clean 'after the standard user'
	} finally {
		Remove-LocalUser $user -ErrorAction SilentlyContinue
		Remove-Item C:\Users\Public\e2e.conf -ErrorAction SilentlyContinue
	}
}

Ctl remove e2e | Out-Null

$summary = "## uvpn end-to-end`n`n| Test | Result |`n| --- | --- |`n"
foreach ($k in $results.Keys) { $summary += "| $k | $($results[$k]) |`n" }
$summary
if ($env:GITHUB_STEP_SUMMARY) { $summary | Out-File -Append -Encoding utf8 $env:GITHUB_STEP_SUMMARY }
if ($results.Values | Where-Object { $_ -ne 'passed' }) { exit 1 }
