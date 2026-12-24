# Providers

A **provider** is a program that talks to an organisation's controller
and turns its state into a uvpn profile. In managed mode uvpn-service
runs it for one user, at the console or over Remote Desktop; the
provider never talks to uvpn,
only to the service. The service checks the profile, runs uvpn with it
and applies the network settings. The GUI shows the account and the
managed tunnel as uvpn's `docs/GUI-CONTRACT.md` says.

What a provider and its host say to each other, and the rules the host
holds it to, are uvpn's `docs/PROVIDER.md`; the service is that host,
with uvpn's `phost/` (built from the submodule, as its tests are). This
file is what only Windows has: how the program is found and run, and
what the service logs.

The provider is a separate program so that its code can stay out of
this repository and never runs as SYSTEM: it runs with the user's
token. `test/provider/` is a mock provider: a demo of managed mode for
the GUI and the e2e test, not a model of a real one.  CI's example
flavour installer ships it (`-Dprovider=mock`): Sign in opens its page,
where a profile is uploaded and the sign-in approved.

## Running it

- An administrator registers the program in `HKLM\SOFTWARE\uvpn`, value
  `Provider` (a path); an installer built with `-Dprovider=PATH` ships
  the program in `provider\` and registers it. The service starts
  nothing else, and never takes a program, a path or a command from the
  provider.
- The service starts it for one user, on their session's desktop,
  with their unprivileged token, in a job, as
  `provider.exe --helper HANDLE`: the handle is its end of a
  message-mode pipe, inherited and private to it, and overlapped, so that
  it can write (a poll's result) while a read waits.
- One that exits is started again with a back-off (1 s, doubling, at
  most 60 s); its tunnel keeps running meanwhile. Started again, it is
  told where the tunnel stands. One that stops reading for 2 s is sent
  nothing more.
- Which user (`service/seat.h`): there is one tunnel, so one provider.
  Its user keeps it while their session is active (locked counts), and
  while it is disconnected (Remote Desktop closed without signing out,
  or the console switched to another user) as long as nobody else is
  active. Otherwise it goes to the console's user if one is signed in
  and active there, else to the active session signed in earliest.
  Every other user's GUI shows `managed=other`; with nobody to run it
  for, `managed=unavailable`.
- When it goes to another user, the service stops the managed tunnel
  and then the provider: `ev=shutdown`, and the job terminated after
  5 s. Then it starts the new user's.
- Until the provider sends anything after it started, the GUI shows
  the account as `starting` and its buttons do nothing.
- It keeps its own secrets (DPAPI, for its user); the service holds
  none.

## The log

The provider's `log` requests go to the service's log, which the user's
GUI shows. The service logs the rest of the flow itself, in the same
log and for the same user only: the provider started or exited, each request (a
profile only by its size), each event and how long it took to write,
the user's presses and refusals. The lines since the last tunnel ended
are kept at the start of the next tunnel's log, so that its sign-in and
its start read as one.

`service/provider_run.c` is the process, the pipe, the user's session and
the tunnel's start; `service/provider.h` says how it uses phost.
