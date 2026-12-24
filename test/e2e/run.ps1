# SPDX-License-Identifier: MPL-2.0
# The end-to-end tests, on a machine with uvpn installed, against the
# servers up.sh started (the profiles in -Dir, their addresses in
# $env:E2E_SERVER_A to _E): serverA and serverB with split DNS, serverC
# full tunnel, all in one profile, and A and B alone; serverD and serverE
# alone, each pushing a route that covers the server itself.  Each test
# checks what it is about and that the tunnel leaves nothing behind.
# Exit code 1 if any test failed.
#
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>
param([Parameter(Mandatory)][string]$Dir)

$ErrorActionPreference = 'Stop'
$c = 'C:\Program Files\uvpn\uvpn-ctl.exe'
$servers = @{ A = $env:E2E_SERVER_A; B = $env:E2E_SERVER_B; C = $env:E2E_SERVER_C
	D = $env:E2E_SERVER_D; E = $env:E2E_SERVER_E }
$results = [ordered]@{}

function Ctl { & $c @args 2>&1 | Out-String }

function State { (Ctl status) -split "`n" | Where-Object { $_ -match '^state:' } | Select-Object -First 1 }

function Wait-Until([scriptblock]$cond, [int]$secs, [string]$what) {
	$t = Get-Date
	while (-not (& $cond)) {
		if (((Get-Date) - $t).TotalSeconds -gt $secs) { throw "timed out after $secs s waiting for $what" }
		Start-Sleep -Milliseconds 500
	}
	'{0} after {1:N1} s' -f $what, ((Get-Date) - $t).TotalSeconds
}

# The status line of peer $name
function Peer-Line([string]$name) {
	(Ctl status) -split "`r?`n" | Where-Object { $_ -match "^peer: $name " } | Select-Object -First 1
}

# All (three) peers up
function All-Up([int]$n = 3) {
	$p = (Ctl status) -split "`n" | Where-Object { $_ -match '^peer:' }
	@($p | Where-Object { $_ -match 'state=up' }).Count -ge $n
}

# All-Up, and every 5 s the peers not up yet, so a slow connect names its
# server and what uvpn makes of it
function All-Up-Shown([int]$n = 3) {
	$p = (Ctl status) -split "`r?`n" | Where-Object { $_ -match '^peer:' }
	$up = @($p | Where-Object { $_ -match 'state=up' }).Count -ge $n
	if (-not $up) {
		if (-not $script:shown) { $script:shown = Get-Date }
		if (((Get-Date) - $script:shown).TotalSeconds -ge 5) {
			$script:shown = Get-Date
			$p | Where-Object { $_ -notmatch 'state=up' } | ForEach-Object { Write-Host "  not yet: $_" }
		}
	} else { $script:shown = $null }
	$up
}

function Disconnect {
	Ctl disconnect | Out-Null
	Wait-Until { (State) -match 'disconnected' } 30 'disconnected'
}

# Server $x reached outside the tunnel, by a host route of its own
function Assert-Outside([string]$x) {
	$r = Find-NetRoute -RemoteIPAddress $servers[$x] -ErrorAction SilentlyContinue |
		Where-Object DestinationPrefix | Select-Object -First 1
	$how = "$($r.DestinationPrefix) via $($r.NextHop) on $($r.InterfaceAlias)"
	if ($r.DestinationPrefix -ne "$($servers[$x])/32" -or $r.InterfaceIndex -eq $adapter.ifIndex) {
		throw "server$x ($($servers[$x])) is reached through the tunnel: $how"
	}
	"server$x ($($servers[$x])) stays outside: $how"
}

# Pings to $addr through the tunnel for $secs seconds, all but one
# answered, and server $x up all along: no reconnect
function Assert-Stays-Up([string]$x, [string]$addr, [int]$secs) {
	$t = Get-Date
	$sent = 0
	$got = 0
	while (((Get-Date) - $t).TotalSeconds -lt $secs) {
		$sent++
		if (Test-Connection $addr -Count 1 -Quiet) { $got++ }
		Start-Sleep -Milliseconds 500
	}
	if ($got -lt $sent - 1) { throw "$addr answered $got of $sent pings" }
	$l = Peer-Line "server$x"
	if ($l -notmatch 'state=up') { throw "server$x is not up: $l" }
	if ($l -notmatch ' uptime=(\d+)' -or [int]$Matches[1] -lt $secs) { throw "server$x came up again: $l" }
	$ups = ([regex]::Matches((Ctl log), "peer server${x}: up")).Count
	if ($ups -ne 1) { throw "server$x came up $ups times" }
	"$addr answered $got of $sent pings in $secs s; server$x up for $($Matches[1]) s, once"
}

# The address the internet sees
function Public-IP { (Invoke-RestMethod http://ipv4.icanhazip.com -TimeoutSec 15).Trim() }

$adapter = Get-NetAdapter | Where-Object InterfaceDescription -match 'OpenVPN Data Channel Offload' | Select-Object -First 1
if (-not $adapter) { throw 'no uvpn adapter' }

# The runner's own DNS server, on its way to the internet outside the
# tunnel: what the DNS block must keep DNS away from
$lan_dns = Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } |
	ForEach-Object { (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses } |
	Select-Object -First 1
if (-not $lan_dns) { throw 'no DNS server on the runner' }
Write-Host "the runner's DNS server: $lan_dns"

# Does the runner's DNS server answer a query for example.com, over UDP
# or over TCP?  Sent from this process's own socket, as an application
# that skips the system resolver sends it.  (Resolve-DnsName -Server is no
# test: Windows Server may answer it from the DNS client's cache, without
# a packet.)
function LAN-DNS([switch]$Tcp) {
	# example.com A, id 0x1234, recursion desired
	$q = [byte[]](0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7) + [Text.Encoding]::ASCII.GetBytes('example') +
		[byte[]](3) + [Text.Encoding]::ASCII.GetBytes('com') + [byte[]](0, 0, 1, 0, 1)
	try {
		if ($Tcp) {
			$c = [Net.Sockets.TcpClient]::new()
			try {
				if (-not $c.ConnectAsync($lan_dns, 53).Wait(3000)) { return $false }
				$st = $c.GetStream()
				$st.ReadTimeout = 3000
				$m = [byte[]](0, $q.Length) + $q # length first
				$st.Write($m, 0, $m.Length)
				$r = [byte[]]::new(512)
				$n = $st.Read($r, 0, $r.Length)
				return $n -gt 14 -and $r[2] -eq 0x12 -and $r[3] -eq 0x34
			} finally { $c.Dispose() }
		}
		$u = [Net.Sockets.UdpClient]::new()
		try {
			$u.Client.ReceiveTimeout = 3000
			$null = $u.Send($q, $q.Length, $lan_dns, 53)
			$from = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
			$r = $u.Receive([ref]$from)
			return $r.Length -gt 12 -and $r[0] -eq 0x12 -and $r[1] -eq 0x34
		} finally { $u.Dispose() }
	} catch { $false }
}

# What WFP did with DNS to the runner's DNS server since @since: the
# connection audit events (5156 permitted, 5157 blocked) with the filter
# that decided, and the sublayers in order
function WFP-Diag([datetime]$since) {
	$f = Join-Path $env:TEMP "e2e-wfp-$([guid]::NewGuid()).xml"
	netsh wfp show filters file=$f | Out-Null
	[xml]$filters = Get-Content $f -Raw
	Remove-Item $f -ErrorAction SilentlyContinue
	Start-Sleep 2 # the audit events take a moment
	$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5156, 5157; StartTime = $since } -ErrorAction SilentlyContinue |
		ForEach-Object {
			$d = @{}
			([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
			if ($d.DestAddress -eq $lan_dns -and $d.DestPort -eq '53') {
				$flt = $filters.SelectSingleNode("//filters/item[filterId='$($d.FilterRTID)']")
				'{0} {1} {2} proto {3} layer {4}: filter {5} "{6}" ({7}, sublayer {8})' -f $_.TimeCreated.ToString('HH:mm:ss'),
					@{ 5156 = 'PERMITTED'; 5157 = 'BLOCKED' }[$_.Id], $d.Application, $d.Protocol, $d.LayerName,
					$d.FilterRTID, $flt.displayData.name, $flt.action.type, $flt.subLayerKey
			}
		})
	"audit events for $lan_dns`:53: $($ev.Count)"
	$ev | Select-Object -First 20
	$f = Join-Path $env:TEMP "e2e-wfp-$([guid]::NewGuid()).xml"
	netsh wfp show state file=$f | Out-Null
	# the dump goes on after its root element ends: keep the first one
	$t = Get-Content $f -Raw
	[xml]$state = $t.Substring(0, $t.IndexOf('</wfpstate>') + '</wfpstate>'.Length)
	Remove-Item $f -ErrorAction SilentlyContinue
	'sublayers, heaviest first:'
	$state.SelectNodes('//subLayers/item') | Sort-Object { [int]$_.weight } -Descending |
		ForEach-Object { '  {0,5} {1} {2}' -f $_.weight, $_.subLayerKey, $_.displayData.name }
	'filters at ALE_AUTH_CONNECT that permit and clear the action right (hard permits):'
	$filters.SelectNodes('//filters/item') | Where-Object {
		$_.layerKey -match 'ALE_AUTH_CONNECT' -and $_.action.type -eq 'FWP_ACTION_PERMIT' -and
		$_.flags.InnerText -match 'CLEAR_ACTION_RIGHT'
	} | ForEach-Object { '  {0} "{1}" sublayer {2} weight {3}' -f $_.filterId, $_.displayData.name, $_.subLayerKey, $_.effectiveWeight.uint64 }
}

# uvpn's DNS block filters in WFP
function WFP-Block {
	$f = Join-Path $env:TEMP "e2e-wfp-$([guid]::NewGuid()).xml"
	netsh wfp show filters file=$f | Out-Null
	$n = @(Select-String -Path $f -SimpleMatch 'uvpn: block DNS').Count
	Remove-Item $f -ErrorAction SilentlyContinue
	$n
}

# Nothing of a session left: addresses and routes on the adapter, DNS
# rules, host routes to the servers, the DNS block
function Assert-Clean([string]$when) {
	$addrs = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq Manual)
	$routes = @(Get-NetRoute -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue | Where-Object Protocol -eq NetMgmt)
	$nrpt = @(Get-DnsClientNrptRule)
	$bypass = @(Get-NetRoute -DestinationPrefix ($servers.Values | ForEach-Object { "$_/32" }) -ErrorAction SilentlyContinue)
	$wfp = WFP-Block
	if ($addrs.Count + $routes.Count + $nrpt.Count + $bypass.Count + $wfp) {
		throw "left behind $when`: $($addrs.Count) addresses, $($routes.Count) routes on the adapter, $($nrpt.Count) DNS rules, $($bypass.Count) server routes, $wfp DNS block filters"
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
	"the runner's DNS server $lan_dns answers: UDP $(LAN-DNS), TCP $(LAN-DNS -Tcp)"
	"uvpn DNS block filters: $(WFP-Block)"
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
# A and B alone: split DNS, no full tunnel
(Get-Content "$Dir\three-servers.conf" -Raw) -replace '(?s)<pull>\s*name serverC.*?</pull>\s*', '' |
	Set-Content "$Dir\two-servers.conf"
Write-Host (Ctl add "$Dir\two-servers.conf" e2e-split)
Write-Host (Ctl add "$Dir\halves.conf" e2e-halves)
Write-Host (Ctl add "$Dir\subnet.conf" e2e-subnet)
if (-not (LAN-DNS)) { throw "the runner's DNS server $lan_dns does not answer before any test" }
$home_ip = Public-IP
Write-Host "the internet sees this runner as $home_ip"

Test 'Three servers: split DNS through A and B, the rest through C' {
	# which WFP filter decides, in the Security log, if DNS leaks
	auditpol /set /subcategory:"Filtering Platform Connection" /success:enable /failure:enable | Out-Null
	Ctl connect e2e
	Wait-Until { All-Up-Shown } 240 'all three servers up'
	# how long uvpn took to start
	(Ctl log) -split "`r?`n" | Where-Object { $_ -match 'uvpn started:|first line came' }
	$since = Get-Date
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
	# A full tunnel with DNS for all names (C's): no DNS outside the tunnel,
	# from applications that skip the system resolver either.  The split
	# DNS test below shows that the runner's DNS server answers otherwise.
	$udp = LAN-DNS
	$tcp = LAN-DNS -Tcp
	if ($udp -or $tcp) { WFP-Diag $since }
	auditpol /set /subcategory:"Filtering Platform Connection" /success:disable /failure:disable | Out-Null
	if ($udp) { throw "DNS leaks: the runner's DNS server $lan_dns answers over UDP" }
	if ($tcp) { throw "DNS leaks: the runner's DNS server $lan_dns answers over TCP" }
	if (-not (WFP-Block)) { throw 'no DNS block filters' }
	"the runner's DNS server $lan_dns answers neither over UDP nor over TCP"
	# what the status tells the GUI
	$st = Ctl status
	if ($st -notmatch '(?m)^dns-block: 1') { throw "status does not say DNS is blocked:`n$st" }
	if ($st -notmatch '(?m)^uptime: \d+') { throw "status has no uptime:`n$st" }
	# not $c: Ctl runs that, and sees this scope's variables
	$sc = Peer-Line serverC
	if ($sc -notmatch ' redirect=1' -or $sc -notmatch ' dns=1\.1\.1\.1( |$)' -or $sc -match ' domains=' -or
	    $sc -notmatch ' uptime=\d+') { throw "serverC's status: $sc" }
	foreach ($x in 'A', 'B') {
		$n = @{ A = 88; B = 89 }[$x]
		$l = Peer-Line "server$x"
		if ($l -match ' redirect=' -or $l -notmatch " dns=10\.$n\.0\.1,fd${n}::1 domains=server$($x.ToLower())\.vpn( |$)") {
			throw "server${x}'s status: $l"
		}
	}
	"status: serverC carries everything with DNS 1.1.1.1 for all names, A and B split DNS, DNS blocked"
	Disconnect
	Assert-Clean 'after disconnect'
	$after = Public-IP
	if ($after -ne $home_ip) { throw "afterwards the internet sees $after, not $home_ip" }
	"afterwards the internet sees $after again"
}

Test 'Split DNS only: DNS outside the tunnel is left alone' {
	Ctl connect e2e-split
	Wait-Until { All-Up 2 } 240 'serverA and serverB up'
	foreach ($x in 'A', 'B') {
		$n = @{ A = 88; B = 89 }[$x]
		$h = "resource.server$($x.ToLower()).vpn"
		$a = (Resolve-DnsName $h -Type A -DnsOnly).IPAddress
		if ($a -ne "10.$n.0.1") { throw "$h is '$a', not 10.$n.0.1" }
		"$h -> $a"
	}
	if (-not (LAN-DNS)) { throw "the runner's DNS server $lan_dns does not answer with split DNS only" }
	if (WFP-Block) { throw 'DNS block filters with split DNS only' }
	$st = Ctl status
	if ($st -match '(?m)^dns-block:' -or $st -match ' redirect=1') { throw "status says DNS is blocked or a server carries everything:`n$st" }
	"the runner's DNS server $lan_dns answers, outside the tunnel (over TCP too: $(LAN-DNS -Tcp))"
	$via = Public-IP
	if ($via -ne $home_ip) { throw "the internet sees $via, not $home_ip" }
	Disconnect
	Assert-Clean 'after disconnect'
}

# serverD pushes 0.0.0.0/1 and 128.0.0.0/1, not redirect-gateway: uvpn
# lists its address as a bypass, as a route covers it, and the helper keeps
# it outside the tunnel, else the tunnel would carry its own packets
Test 'Routes over its own server: serverD stays outside the tunnel' {
	Ctl connect e2e-halves
	Wait-Until { All-Up 1 } 240 'serverD up'
	Assert-Outside D
	$halves = @(Get-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix 0.0.0.0/1, 128.0.0.0/1 -ErrorAction SilentlyContinue)
	if ($halves.Count -ne 2) { throw "$($halves.Count) of the /1 routes on the adapter" }
	$log = Ctl log
	if ($log -notmatch "$([regex]::Escape($servers.D)) stays outside the tunnel") { throw 'the helper does not log the bypass' }
	if ($log -match 'traffic goes through the tunnel') { throw 'a redirect was set' }
	$l = Peer-Line serverD
	if ($l -match ' redirect=1' -or $l -notmatch ' routes=0\.0\.0\.0/1,128\.0\.0\.0/1( |$)') { throw "serverD's status: $l" }
	"the /1 routes on the adapter, no redirect: $l"
	$via = Public-IP
	if ($via -ne $servers.D) { throw "the internet sees $via, not serverD ($($servers.D))" }
	"the internet sees ${via}: serverD"
	Assert-Stays-Up D 10.91.0.1 30
	Disconnect
	Assert-Clean 'after disconnect'
	$after = Public-IP
	if ($after -ne $home_ip) { throw "afterwards the internet sees $after, not $home_ip" }
}

# serverE pushes a route to its own public address's /24
Test 'A route over its own subnet: serverE stays outside the tunnel' {
	Ctl connect e2e-subnet
	Wait-Until { All-Up 1 } 240 'serverE up'
	Assert-Outside E
	$net = ($servers.E -replace '\.\d+$', '.0') + '/24'
	if (-not (Get-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix $net -ErrorAction SilentlyContinue)) {
		throw "no route to $net on the adapter"
	}
	if ((Ctl log) -notmatch "$([regex]::Escape($servers.E)) stays outside the tunnel") { throw 'the helper does not log the bypass' }
	$l = Peer-Line serverE
	if ($l -match ' redirect=1' -or $l -notmatch " routes=([^ ]*,)?$([regex]::Escape($net))(,| |$)") { throw "serverE's status: $l" }
	"$net on the adapter: $l"
	$a = (Resolve-DnsName resource.servere.vpn -Type A -DnsOnly).IPAddress
	if ($a -ne '10.92.0.1') { throw "resource.servere.vpn is '$a', not 10.92.0.1" }
	$page = (Invoke-WebRequest http://resource.servere.vpn/ -UseBasicParsing -TimeoutSec 10).Content.Trim()
	if ($page -ne 'this is server E') { throw "resource.servere.vpn says '$page'" }
	"resource.servere.vpn -> ${a}: '$page'"
	Assert-Stays-Up E 10.92.0.1 20
	$via = Public-IP
	if ($via -ne $home_ip) { throw "the internet sees $via, not $home_ip" }
	Disconnect
	Assert-Clean 'after disconnect'
}

# with the DNS block on, so that its teardown is tested too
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

# Cancel: before uvpn is running, and once it is connecting.  Nothing is up,
# so the service ends uvpn at once, not after its 15 s wait for a goodbye.
Test 'Cancel while connecting' {
	Ctl connect e2e | Out-Null
	Ctl disconnect | Out-Null
	Wait-Until { (State) -match 'disconnected' } 5 'cancelled at once'
	Assert-Clean 'after a cancel at once'
	Ctl connect e2e | Out-Null
	# uvpn reports its peers as soon as it starts; a quick server may be up
	# before a status read sees it connecting
	Wait-Until { (Ctl status) -match 'peer: .*state=(connecting|down|up)' } 30 'uvpn reporting its servers'
	$early = -not (All-Up 1) # else a server beat us to it: a plain disconnect
	Ctl disconnect | Out-Null
	Wait-Until { (State) -match 'disconnected' } $(if ($early) { 5 } else { 20 }) 'cancelled while connecting'
	Assert-Clean 'after a cancel while connecting'
	if ($early -and (Ctl log) -notmatch 'uvpn-service: cancelling') { throw 'the log does not say it cancelled' }
	if (-not $early) { 'a server was up first: disconnected instead' }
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
			$p = Start-Process $c -ArgumentList $a -Credential $cred -Wait -PassThru `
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

# Managed mode: the mock provider (test/provider) registered as the
# provider, run by the service for the user at the console (this runner),
# driven through uvpn-ctl as the GUI drives it; the tunnel is two-servers.conf
Test 'Managed mode: a provider signs in, connects, disconnects, signs out' {
	$console = (Get-CimInstance Win32_ComputerSystem).UserName
	if ($console -ne "$env:COMPUTERNAME\$env:USERNAME") {
		throw "the provider runs for the console's user, $(if ($console) { $console } else { 'nobody' }), not this runner's $env:USERNAME"
	}
	$pd = 'C:\Program Files\uvpn\e2e-provider'
	$mock = Join-Path $env:E2E_BINARIES 'uvpn-mock-provider.exe'
	New-Item -ItemType Directory -Force $pd | Out-Null
	Copy-Item $mock $pd
	Copy-Item "$Dir\two-servers.conf" "$pd\mock-profile.conf"
	New-ItemProperty -Path HKLM:\SOFTWARE\uvpn -Name Provider -PropertyType String -Force `
		-Value "$pd\uvpn-mock-provider.exe" | Out-Null
	function Field([string]$k) {
		$l = (Ctl status) -split "`r?`n" | Where-Object { $_ -match "^${k}: " } | Select-Object -First 1
		if ($l) { $l.Substring($k.Length + 2).Trim() } else { '' }
	}
	try {
		Restart-Service uvpn # the provider is read at start
		Wait-Until { (Field account) -eq 'signed-out' } 30 'the provider saying where it stands'
		if ((Field managed) -ne '1') { throw "managed: $(Field managed)" }

		# Sign in: the provider connects by itself, as soon as it is signed in
		Ctl sign-in | Out-Null
		Wait-Until { (Field account) -eq 'signed-in' -and (All-Up 2) } 120 'signed in and connected by the provider'
		if ((State) -notmatch '\(managed\)' -or (Field tunnel-owner) -ne 'self') { throw "not the managed tunnel: $(State), owner $(Field tunnel-owner)" }
		if (-not (Test-Path C:\ProgramData\uvpn\managed.conf)) { throw 'no managed.conf while up' }
		# the provider asked for disk encryption at sign-in: the service
		# read it as SYSTEM and logged it (ENOTSUP where there is no BitLocker)
		Wait-Until { (Ctl log) -match 'disk encryption: ' } 30 'the disk encryption read'
		"provider: " + (((Ctl log) -split "`r?`n" | Where-Object { $_ -match 'disk encryption: ' } | Select-Object -Last 1).Trim())
		# the GUI's Connect with a tunnel up is refused (the provider may replace it)
		$r = Ctl connect
		if ($r -notmatch 'disconnect first') { throw "a second connect: $r" }

		# a refresh: Sign in again sends the profile again, which replaces
		# the tunnel (a new uvpn: its uptime starts again)
		$uptime = { $l = (Ctl status) -split "`r?`n" | Where-Object { $_ -match '^uptime: ' }; if ($l) { [int]($l -replace '^uptime: ', '') } else { 0 } }
		Start-Sleep 3
		$before = & $uptime
		Ctl sign-in | Out-Null
		Wait-Until { (& $uptime) -lt $before -and (All-Up 2) } 120 'the tunnel replaced'
		if ((State) -notmatch '\(managed\)') { throw "after the replace: $(State)" }

		# Disconnect: stopped, the provider told, nothing left; it stays
		# down
		Disconnect
		if ((Field tunnel-reason) -ne 'user') { throw "tunnel-reason after disconnect: $(Field tunnel-reason)" }
		if (Test-Path C:\ProgramData\uvpn\managed.conf) { throw 'managed.conf left after disconnect' }
		Start-Sleep 5
		if ((State) -notmatch 'disconnected') { throw "up again after the user's disconnect: $(State)" }
		Assert-Clean 'after a managed disconnect'
		# Connect lets it go
		Ctl connect | Out-Null
		Wait-Until { All-Up 2 } 120 'connected again after Connect'

		# A tunnel that ends by itself (uvpn gone): the GUI says why, and
		# it stays down until Connect
		Stop-Process -Name uvpn -Force
		Wait-Until { (State) -match 'disconnected' -and (Field tunnel-reason) -eq 'error' } 30 'the tunnel ended by itself'
		"ended by itself: $(Field tunnel-text)"
		Start-Sleep 3
		if ((State) -notmatch 'disconnected') { throw "up again after it ended: $(State)" }
		Ctl connect | Out-Null
		Wait-Until { All-Up 2 } 120 'connected again after Connect'

		# Sign out while up: the tunnel goes first, and stays down
		Ctl sign-out | Out-Null
		Wait-Until { (Field account) -eq 'signed-out' -and (State) -match 'disconnected' } 30 'signed out'
		if ((Field tunnel-reason) -ne 'signed-out') { throw "tunnel-reason after sign-out: $(Field tunnel-reason)" }
		Start-Sleep 5
		if ((State) -notmatch 'disconnected') { throw "up again after sign-out: $(State)" }
		Assert-Clean 'after a managed sign-out'

		# A provider that exits is started again
		$restart = {
			param($what)
			$old = (Get-Process uvpn-mock-provider).Id
			Stop-Process -Id $old -Force
			Wait-Until { $p = Get-Process uvpn-mock-provider -ErrorAction SilentlyContinue; $p -and $p.Id -ne $old -and (Field account) -eq 'signed-out' } 30 $what
		}
		& $restart 'the provider started again'

		# Sign in in the browser, as a real provider does: it opens its own
		# page (here one it serves on 127.0.0.1) and waits for the answer
		New-Item -ItemType File -Force "$pd\mock-signin" | Out-Null
		& $restart 'the provider started again, signing in in the browser' # it reads the flag at start
		$signin = {
			Ctl sign-in | Out-Null
			Wait-Until { (Field account) -eq 'signing-in' -and (Field account-text) -match 'http://127\.0\.0\.1:\d+/' } 30 'its sign-in page' | Write-Host
			$p = [regex]::Match((Field account-text), 'http://127\.0\.0\.1:\d+/').Value
			if ((Invoke-WebRequest $p -UseBasicParsing -TimeoutSec 10).Content -notmatch 'Approve') { throw "the sign-in page: $p" }
			$p
		}
		$p = & $signin
		Invoke-WebRequest "${p}deny" -UseBasicParsing -TimeoutSec 10 | Out-Null
		Wait-Until { (Field account) -eq 'signed-out' -and (Field account-error) -eq 'denied' } 30 'refused in the browser'
		$p = & $signin
		Invoke-WebRequest "${p}approve" -UseBasicParsing -TimeoutSec 10 | Out-Null
		Wait-Until { (Field account) -eq 'signed-in' -and (All-Up 2) } 120 'signed in in the browser, and connected'
		"signed in at $p"

		# Its controller, polled while signed in (mock-state is the
		# answer): a paused account stops the tunnel and stays signed in,
		# Connect meanwhile does not bring it back, and the lifting does
		Set-Content "$pd\mock-state" 'suspended'
		Wait-Until { (State) -match 'disconnected' -and (Field tunnel-reason) -eq 'suspended' } 30 'the tunnel paused by its controller'
		if ((Field account) -ne 'signed-in') { throw "not signed in while paused: $(Field account)" }
		if ((Field tunnel-text) -notmatch 'paused') { throw "no reason given: $(Field tunnel-text)" }
		Ctl connect | Out-Null
		Start-Sleep 5
		if ((State) -notmatch 'disconnected') { throw "up while paused: $(State)" }
		if ((Field tunnel-reason) -ne 'suspended') { throw "the pause not shown after Connect: $(Field tunnel-reason)" }
		Set-Content "$pd\mock-state" 'ok'
		Wait-Until { All-Up 2 } 120 'connected again when the pause was lifted'

		# a revoked device signs out, which ends the tunnel, and the
		# provider does not bring it back
		Set-Content "$pd\mock-state" 'revoked'
		Wait-Until { (State) -match 'disconnected' -and (Field account-error) -eq 'revoked' -and (Field tunnel-reason) -eq 'signed-out' } 30 'the tunnel ended by its controller'
		if ((Field account-enrolled) -eq '1') { throw 'still enrolled after revoked' }
		Start-Sleep 5
		if ((State) -notmatch 'disconnected') { throw "up again after revoked: $(State)" }
		if ((Field account-text) -notmatch 'removed') { throw "no reason given: $(Field account-text)" }
		Remove-Item "$pd\mock-state", "$pd\mock-signin"
		Assert-Clean 'after the controller ended the tunnel'

		# Another user: someone else's VPN, nothing to steer
		$user = 'uvpne2em'
		$pw = [Convert]::ToBase64String((1..18 | ForEach-Object { [byte](Get-Random -Max 256) })) + 'aA1!'
		$sec = ConvertTo-SecureString $pw -AsPlainText -Force
		New-LocalUser $user -Password $sec -AccountNeverExpires | Out-Null
		try {
			$cred = [pscredential]::new("$env:COMPUTERNAME\$user", $sec)
			function As-Other([string[]]$a) {
				$o = Join-Path $env:TEMP "e2e-other-$([guid]::NewGuid()).txt"
				$p = Start-Process $c -ArgumentList $a -Credential $cred -Wait -PassThru `
					-RedirectStandardOutput $o -RedirectStandardError "$o.err" -WorkingDirectory C:\Users\Public
				[pscustomobject]@{ Code = $p.ExitCode; Out = (Get-Content $o, "$o.err" -Raw -ErrorAction SilentlyContinue) -join '' }
			}
			$r = As-Other @('status')
			if ($r.Out -notmatch 'managed: other') { throw "another user's status: $($r.Out)" }
			$r = As-Other @('sign-in')
			if ($r.Code -eq 0) { throw "another user signed in: $($r.Out)" }
			"another user: managed: other; sign-in refused: $($r.Out.Trim())"
		} finally {
			Remove-LocalUser $user -ErrorAction SilentlyContinue
		}
	} finally {
		Remove-ItemProperty -Path HKLM:\SOFTWARE\uvpn -Name Provider -ErrorAction SilentlyContinue
		Restart-Service uvpn
		Remove-Item $pd -Recurse -Force -ErrorAction SilentlyContinue
	}
	if ((Ctl status) -match 'managed:') { throw 'still managed after the provider was removed' }
}

# The last test: the adapter it leaves is another one.  The profiles stay
Test 'Uninstall and install again' {
	$s = 'C:\Program Files\uvpn\uvpn-service.exe'
	$id = (Get-ItemProperty HKLM:\SOFTWARE\uvpn).AdapterInstanceId
	if (-not $id) { throw 'no adapter in the registry' }
	$p = Start-Process $s '--uninstall' -Wait -PassThru -NoNewWindow
	if ($p.ExitCode) { throw "--uninstall: exit $($p.ExitCode)" }
	# listed until its last handle is closed
	Wait-Until { -not (Get-Service uvpn -ErrorAction SilentlyContinue) } 15 'the service gone'
	if (Get-PnpDevice -InstanceId $id -ErrorAction SilentlyContinue) { throw "the adapter $id is still there" }
	if ((Get-ItemProperty HKLM:\SOFTWARE\uvpn -ErrorAction SilentlyContinue).AdapterInstanceId) { throw 'the registry still names the adapter' }
	# another product's adapter keeps the driver
	$others = @(Get-PnpDevice -Class Net | Where-Object { $_.HardwareID -contains 'ovpn-dco' }).Count
	$driver = (pnputil /enum-drivers | Out-String) -match 'ovpn-dco\.inf'
	if ($driver -and -not $others) { throw 'the driver package is still there' }
	"the adapter is gone; other adapters: $others, the driver package there: $driver"

	$p = Start-Process $s '--install' -Wait -PassThru -NoNewWindow
	if ($p.ExitCode) { throw "--install: exit $($p.ExitCode)" }
	$script:adapter = Get-NetAdapter | Where-Object InterfaceDescription -match 'OpenVPN Data Channel Offload' | Select-Object -First 1
	if (-not $adapter) { throw 'no adapter after --install' }
	Wait-Until { State } 15 'the service answering'
	Ctl connect e2e-split
	Wait-Until { All-Up 2 } 120 'serverA and serverB up again'
	Disconnect
	Assert-Clean 'after the second install'
}

Ctl remove e2e | Out-Null
Ctl remove e2e-split | Out-Null
Ctl remove e2e-halves | Out-Null
Ctl remove e2e-subnet | Out-Null

$summary = "## uvpn end-to-end`n`n| Test | Result |`n| --- | --- |`n"
foreach ($k in $results.Keys) { $summary += "| $k | $($results[$k]) |`n" }
$summary
if ($env:GITHUB_STEP_SUMMARY) { $summary | Out-File -Append -Encoding utf8 $env:GITHUB_STEP_SUMMARY }
if ($results.Values | Where-Object { $_ -ne 'passed' }) { exit 1 }
