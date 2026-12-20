# uvpn-windows

> [!WARNING]
> Under active development and **not yet ready for production use**.

[uvpn](https://github.com/microvpn/uvpn) packaged for Windows: a service that
runs uvpn, a small tray GUI, and an installer that also installs the
[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) driver.

uvpn and [libdco](https://github.com/microvpn/libdco) stay portable and
Linux-first; everything Windows-only above them lives here.  Their Windows
support is not upstream yet: the submodules follow its branches in forks
of them, [lstipakov/uvpn](https://github.com/lstipakov/uvpn/tree/windows)
(`windows`) and
[lstipakov/libdco](https://github.com/lstipakov/libdco/tree/windows-backend)
(`windows-backend`), until it is.

<p align="center"><img src="docs/gui.png" width="400"
alt="The uvpn window, connected to a profile with two servers: a traffic
graph of the last minute and each peer with its addresses and DNS"></p>

"Show map" draws the connection as a small solar system: this PC is the
star, each peer a planet with its traffic along the link, its DNS domains
as moons and its routes as satellites or a belt.

<p align="center"><img src="docs/map.png" width="720"
alt="The map: two servers as planets around this PC, traffic flowing to
one of them, which has a belt of 58 routes and answers all DNS names"></p>

## Layout

| Path | What |
| --- | --- |
| `subprojects/libdco` | libdco (submodule): the data channel, ovpn-dco-win backend |
| `subprojects/uvpn` | uvpn (submodule): the VPN daemon, `uvpn.exe` |
| `service/` | `uvpn-service.exe`: the Windows service, the only elevated part |
| `gui/` | `uvpn-gui.exe`: tray app, runs as the user |
| `common/` | the pipe protocol shared by the service and the GUI |
| `installer/` | Inno Setup installer: copies the files, runs `uvpn-service --install` |
| `driver/` | the ovpn-dco-win package the installer ships (see its README) |

## Design

```
 user session                    LocalSystem                      no privileges
 +-----------+   named pipe    +---------------+  private channel  +----------+
 | uvpn-gui  | <-------------> | uvpn-service  | <---------------> | uvpn.exe |
 +-----------+  \\.\pipe\uvpn  +---------------+  + 3 handles      +----------+
                                       |                                |
                          IP Helper API, NRPT                ovpn-dco device handle
                                       |                                |
                                       +-------- ovpn-dco adapter ------+
```

**Service** (`uvpn-service`). Runs as LocalSystem and is the only part with
privileges. It is the privileged helper of uvpn's `docs/PRIVSEP.md`:

- runs one `uvpn.exe` at a time, for the connected profile, **without
  privileges**: a restricted token (no privileges, SYSTEM and Administrators
  for deny only, low integrity) on a window station and desktop of its own.
  uvpn inherits three open handles and nothing else: its end of a private
  channel (`--helper`), the profile (`--config-handle`) and the ovpn-dco
  device of the adapter the installer created (`--dco-handle`). A
  profile's `remote` lines and `<connection>` blocks are alternatives for
  one server; each `<pull>` block is one more server, connected at the
  same time, and each `<peer>` a mesh node;
- carries out what uvpn asks for over the channel, after checking it
  (`service/helper.cpp`): addresses, MTU and routes on the adapter,
  `redirect-gateway` as 0.0.0.0/1 + 128.0.0.0/1 (::/1 + 8000::/1) with a host
  route keeping each server outside the tunnel, and DNS as one NRPT rule per
  server (its domains, or all names). While a full tunnel and DNS for all
  names are in force, DNS (TCP and UDP port 53) is blocked on every other
  interface with WFP filters (`service/wfp.cpp`), so applications that send
  their own queries cannot leak them outside the tunnel either. A server
  that pushes `block-outside-dns` gets the same block when its DNS is for
  all names, even without a full tunnel. Only the session's
  adapter, never the default route outside redirect, gateways only on the
  tunnel, limits on everything. All of it is undone when uvpn exits, crashes
  or closes the channel, and what a crashed service left when it starts
  again (`service/netcfg.cpp`);
- stops uvpn with `ev=shutdown` on the channel, and kills it if it does not
  stop in time;
- takes the connection state from uvpn's notices on the channel, and keeps
  uvpn's output as the log (also written to `%ProgramData%\uvpn\uvpn.log`)
  for the GUI. The log is for people only: the service never acts on it;
- keeps profiles in `%ProgramData%\uvpn\config`, readable by the service and
  administrators only (uvpn itself cannot open them). A profile must carry
  its key material inline: options
  that make uvpn read a file (`ca`/`cert`/`key`/`tls-crypt`/`tls-crypt-v2
  FILE`, `auth-user-pass FILE`, `config`, `wire-plugin`) and the ones the
  service sets (`helper`, `config-handle`, `dco-handle`) are refused;
  `dev tun` is accepted, as uvpn runs on the service's adapter anyway,
  `dev tap` is not.
  uvpn's TLS key exchange is post-quantum (ML-KEM) only by default: for a
  server without ML-KEM, put `tls-groups X25519` in its settings, or the
  handshake times out. A server without a `tls-crypt` or `tls-crypt-v2` key
  also needs `no-tls-crypt`.

**GUI** (`uvpn-gui`). A tray icon and one window, no privileges. The window
shows the connection and the one thing to do about it (Connect, Cancel,
Disconnect); while connected, the traffic (rates, totals, the last minute as
a graph) and each peer with its addresses and DNS; while disconnected, the
profiles, to pick, add and remove. The log is behind "Show log". Closing the
window (or Esc) keeps the tray icon; `--tray` starts in the tray (autostart).
Screen readers see it through UI Automation, and the keyboard reaches all of
it (Tab, Enter, the arrow keys on profiles).

**Pipe protocol** (`common/proto.h`). One message-mode named pipe,
`\.\pipe\uvpn`, its ACL granting interactive users and administrators. A
client sends one request and reads one reply (`CallNamedPipe`); a message is
UTF-8 `key=value` lines, then optionally an empty line and a body. `hello`
returns the protocol version.

**Who may do what.** The service tells callers apart by their token. Any
interactive user may connect a profile. Adding and removing profiles needs
an administrator or a member of Network Configuration Operators
(`S-1-5-32-556`), looked for in the user's full token, so that the GUI works
without elevation. A connection belongs to the user who made it: only they
and those managers see its log and sign-in request, answer its challenge or
disconnect it. Others see only its state.

**Installer** (`installer/uvpn.iss`, Inno Setup). Copies the three
executables and the driver package, then runs `uvpn-service --install`,
which installs the driver, creates one adapter of its own and registers and
starts the service. Uninstall runs `uvpn-service --uninstall`, which removes
that adapter, and the driver package only if no other ovpn-dco adapter is
left. The service also takes `--ctl status|connect NAME|disconnect|log|add
FILE|remove NAME` for scripting and testing, and with the registry value
`HKLM\SOFTWARE\uvpn\HelperTest=1` starts `uvpn-service --fake-uvpn` in uvpn's
place: it reports what its token allows and sends the requests in the
profile, for testing the helper without uvpn.

## Tested

What has been tried end to end, and the release it was last tried for.
The clients were Windows 10 22H2 (a VM) and Windows Server 2025 (on AWS),
so both builds of the driver; the servers were OpenVPN 2.7 on Linux, on
AWS.  For 0.1.2 the tests ran during its development; after the last change
to the service before the tag (splitting its code into files) the two
servers, uvpn ending and a misbehaving uvpn were tried again.

Since 0.1.3 some rows also run in CI, on every push to main
(`.github/workflows/e2e.yml`, `test/e2e`): the installer that commit builds,
on a hosted Windows Server 2025 runner, against OpenVPN 2.7 servers started
for the run on AWS.  For 0.2.0 those are the rows marked with it, but
"Managed mode on Remote Desktop" and "One flavour at a time", which were
tried by hand on the Windows 10 VM.

| What | How | Last |
| --- | --- | --- |
| Full tunnel | `redirect-gateway`, IPv4 and IPv6 inside the tunnel; all traffic leaves through the server, the server itself is reached outside the tunnel | 0.1.2 |
| IPv6 transport | connecting to the server over IPv6, full tunnel on top | 0.1.2 |
| Two servers at once, split DNS | one profile with two `<pull>` servers, each pushing its own DNS server for its own domain: `resource.serverA.vpn` and `resource.serverB.vpn` resolve and load, each through its server | 0.2.0 |
| Split DNS through two servers, everything else through a third | one profile, three `<pull>` servers: A and B push their own DNS, C pushes `redirect-gateway`; the internet sees C, A's and B's names still resolve and load through A and B, and every server stays outside the tunnel, whether it connected before or after C's redirect | 0.2.0 |
| No DNS outside a full tunnel | the same three servers, C also pushing DNS for all names: a DNS query an application sends from its own socket to the runner's DNS server gets no answer, over UDP or TCP, while names still resolve through the tunnel | 0.2.0 |
| Split DNS leaves outside DNS alone | A and B alone: the runner's DNS server still answers queries sent outside the tunnel | 0.2.0 |
| A pushed route that covers the server | the server stays reachable outside the tunnel | 0.2.0 |
| Who may do what | a standard user connects, but cannot add or remove profiles | 0.2.0 |
| uvpn ends | disconnect, or uvpn killed: addresses, routes, DNS rules and the DNS block are gone at once | 0.2.0 |
| Cancel | disconnecting while still connecting, at once and while a server is connecting: over within 5 s, nothing left behind | 0.2.0 |
| A misbehaving uvpn | it cannot start other processes; closing its output does not end the session early | 0.1.2 |
| The service crashes | Windows restarts it every time, and it removes what the crashed run left | 0.1.2 |
| Data plane in userspace | udco on ovpn-dco-win 3.0.1's packet mode (the default; `PacketMode` = 0 in `HKLM\SOFTWARE\uvpn` for the driver's): over UDP and TCP, 1 and 4 iperf3 streams each way, against OpenVPN 2.7 with the kernel's ovpn on Ubuntu 26.04; Windows Server 2025 on AWS c6in.8xlarge. 4 streams, UDP: 5.9-6.3 Gbit/s up, 7.4 down (the driver: 7.2 / 7.4); TCP: 6.2-6.3 up, 4.7-6.3 down | 0.1.8 |
| A server reached through another server's DNS | one profile, two servers over udco: one pushes DNS for all names, the other is cut off by a firewall rule and reconnects by name, its lookup answered through the first one's tunnel; that tunnel carries traffic throughout (0.1.8 lost about 11 s of it every minute and never reconnected) | 0.1.9 |
| Managed mode | the mock provider registered as the provider: it starts for the console's user, signs in, connects its tunnel, disconnects and signs out, driven as the GUI drives it | 0.2.0 |
| Managed mode on Remote Desktop | nobody at the console, the user signed in over Remote Desktop: the provider runs in that session, and keeps running after the window is closed without signing out; with nobody signed in the status says `managed=unavailable` | 0.2.0 |
| One flavour at a time | setup of another product built on uvpn refuses while one is installed, and leaves it as it was | 0.2.0 |
| The data folder made by someone else | a folder or junction at `%ProgramData%\uvpn` created by a user beforehand is moved aside, never used | 0.1.2 |

Profile checks, the helper's checks of uvpn's requests and the message
format have unit tests (`meson test`), which CI runs.

## Building

Windows only, MSVC only (as libdco and uvpn). Everything links statically
(CRT, libdco, OpenSSL), so the executables need no DLLs. With OpenSSL 3.5 or
later from vcpkg (`openssl:x64-windows-static`) and its pkg-config
(`pkgconf:x64-windows`), and Inno Setup 6 for the installer:

```bat
git clone --recurse-submodules https://github.com/microvpn/uvpn-windows.git
cd uvpn-windows
set PKG_CONFIG=%VCPKG_ROOT%\installed\x64-windows\tools\pkgconf\pkgconf.exe
meson setup build --vsenv --pkg-config-path %VCPKG_ROOT%\installed\x64-windows-static\lib\pkgconfig
meson compile -C build
iscc installer\uvpn.iss
```

The installer lands in `installer\output`.

A build's branding and mode come from a flavour: a folder with a
`flavour.json` and its logo and icon (uvpn's `docs/GUI-CONTRACT.md`).
`meson setup build -Dflavour=DIR` takes one; the default is uvpn's own,
`flavour/uvpn`. The build checks the file and fails on one the rules
refuse. A flavour versioned on its own sets `-Dversion=MAJOR.MINOR.PATCH`
(each part up to 65535): the GUI, the executables' version resources and
the installer then carry it in place of `meson.build`'s. CI (`.github/workflows/build.yml`)
does the same, with vcpkg pinned to `.github/vcpkg-commit`.

## License

uvpn-windows is licensed under the [Mozilla Public License 2.0](COPYING)
(`MPL-2.0`), as uvpn and libdco are; every source file carries an
`SPDX-License-Identifier: MPL-2.0` header.

The installer also carries the
[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) driver, under its own
license (MIT), and the executables link OpenSSL statically (Apache-2.0).
