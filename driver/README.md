# ovpn-dco driver

`ovpn-dco/` holds the ovpn-dco-win driver the installer ships: the
amd64 package of the
[3.0.1 release](https://github.com/OpenVPN/ovpn-dco-win/releases/tag/3.0.1)
(a prerelease, built from 1ca8bc4), as it comes in
`ovpn-dco-win-3.0.1-amd64.zip`. uvpn needs 3.0.1: its multisocket (V3) ioctls, and the packet mode
udco runs on.

There are two builds, signed by Microsoft (attestation): `win11/` for
Windows 11 and Server 2025 (build 22000 and later), `win10/` for older
Windows. The installer puts the one for the machine in
`<install dir>\driver`, where `uvpn-service --install` installs it from.

SHA-256:

```
1feb27323fe16956a41e6b11f924430cb9e4fa3cdb39dd2157e69f2563560cdc  win10/ovpn-dco.cat
b5704bda3a675af37717ce967f2a1a8638c0942717b41946c9ebc77e71fccb53  win10/ovpn-dco.inf
2628772e42aa54071fa1314b8bfd23a1cf06aa9bbef9148da29a4b3739f498c8  win10/ovpn-dco.sys
49bb9525c8c2e9c08718492547110541c87b5b885906e291c934a04561fee270  win11/ovpn-dco.cat
b5704bda3a675af37717ce967f2a1a8638c0942717b41946c9ebc77e71fccb53  win11/ovpn-dco.inf
979727d235a167d9a079b0e1a5b0e4c12d951a7261085bda2d6ddade0542337e  win11/ovpn-dco.sys
```
