# Providers

A **provider** is a program that talks to an organisation's controller
and turns its state into a uvpn profile. In managed mode uvpn-service
runs it for the user at the console; the provider never talks to uvpn,
only to the service. The service checks the profile, runs uvpn with it
and applies the network settings. The GUI shows the account and the
managed tunnel as uvpn's `docs/GUI-CONTRACT.md` says.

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
- The service starts it for the user at the console, on their desktop,
  with their unprivileged token, in a job, as
  `provider.exe --helper HANDLE`: the handle is its end of a
  message-mode pipe, inherited and private to it, and overlapped, so that
  it can write (a poll's result) while a read waits.
- One that exits is started again with a back-off (1 s, doubling, at
  most 60 s); its tunnel keeps running meanwhile. Started again, it is
  told where the tunnel stands. One that stops reading for 2 s is sent
  nothing more.
- When another user takes the console, the service stops the managed
  tunnel and then the provider: `ev=shutdown`, and the job terminated
  after 5 s. Then it starts the new user's.
- Until the provider sends anything after it started, the GUI shows
  the account as `starting` and its buttons do nothing.
- It keeps its own secrets (DPAPI, for its user); the service holds
  none.

## Messages

`key=value` lines. A request has `op=` and `id=`; its reply carries the
`id`, and `status=ok` or `status=error` with `errno=` and `message=`.
An event has `ev=`. Only `tunnel-up` has a body, the profile, after an
empty line. A message is at most 1 MiB and 4 KiB. Both sides ignore
keys and events they do not know; an unknown op is `ENOTSUP`.

## Requests: provider to service

| op | keys, body | errors |
|---|---|---|
| `tunnel-up` | body: the profile | `EINVAL` (no profile, or the profile check: the GUI shows why), `EPERM` (the hold), `EBUSY` (a tunnel it does not own) |
| `tunnel-down` | `reason=CODE`, [`message`] | `EINVAL` (no code, or `user` or `signed-out`), `EBUSY` (a tunnel it does not own) |
| `log` | `text` | `EAGAIN` (more than 30 lines in 10 s) |
| `account-set` | `state=signed-out/signing-in/signed-in/removing`, [`enrolled=0/1`], [`user`], [`organisation`], [`message`], with `signed-out` [`error=CODE`] | `EINVAL` |

**`tunnel-up`** starts the managed tunnel with the profile, or replaces
the provider's own. `ok` means the profile was taken, not that the
tunnel is up: the outcome comes as `ev=tunnel`. A newer `tunnel-up`
replaces a profile not started yet. Until uvpn can reload a running
tunnel, a replace is a stop, then a start. While a start is under way
the service says nothing of the tunnel.

**`tunnel-down`** stops the provider's tunnel, and any start not made
yet, and keeps the user signed in: its controller suspended the user,
say, or the device failed a check. `reason` is a code, `[a-z0-9-]`,
that the GUI turns into its own text (`suspended`, `posture` and others
the flavour names), and `message` says more. It sets no hold: the
provider's own `tunnel-up` brings the tunnel back when its controller
allows it. Meanwhile it answers the user's Connect with `tunnel-down`
again, which keeps the reason shown.

**`log`** adds a line of the provider's own to the service's log, which
the user's GUI shows: what it did that the service cannot see (the
browser opened, the controller's answer). One line, cut at 256 bytes.
Never a token, a key or a password: the user and support read it.

The service logs the rest of the flow itself, in the same log and for
the same user only: the provider started or exited, each request (a
profile only by its size), each event and how long it took to write,
the user's presses and refusals. The lines since the last tunnel ended
are kept at the start of the next tunnel's log, so that its sign-in and
its start read as one.

**`account-set`** is what the GUI shows of the account. `message` is
shown while signing in (what to do: "Continue in your browser.") and
when signed out (why: "This device was removed."). Signed out (or
removing) is disconnected: the service stops the provider's tunnel and
any start not made yet. `error` is a code, `[a-z0-9-]`, that the GUI
turns into its own text: `network`, `denied`, `revoked`, `timeout` and
others the flavour names.

## Events: service to provider

| ev | keys | when |
|---|---|---|
| `tunnel` | `state=down/connecting/up`, `owner=self/other/none`, [`error`] | the tunnel changed, or the provider (re)started; `error` for a start that failed or a tunnel that ended by itself (the GUI shows it) |
| `user` | `action=sign-in/cancel/connect/disconnect/sign-out/remove-device` | the user pressed it in the GUI |
| `shutdown` | | exit within 5 seconds |

The service carries out `disconnect` itself, and stops the managed
tunnel the same way first on `sign-out` and `remove-device`, then tells
the provider: the user can always disconnect, even when the provider
hangs. `sign-out` ends the user's session and keeps the device
enrolled; `remove-device` unenrolls it (the provider tells its
controller) and deletes its keys and stored profile. The other actions
are only passed on; `connect` is refused while any tunnel is up.

On `sign-in`, `sign-out` and `remove-device` the service sets the
account to `signing-in`, `signed-out` or `removing` itself, so that the
GUI follows the user even when the provider hangs. If the provider says
nothing for 2 minutes after `sign-in` or `remove-device`, the service
sets `signed-out` with `error=timeout`; a sign-in that timed out is
also sent `ev=user action=cancel`.

## What a provider does

- **Sign in, and connect.** On `ev=user action=sign-in` it opens the
  sign-in page in the user's browser itself (the GUI let it come to the
  front), with its own listener on 127.0.0.1 for the redirect (with a
  `state` nonce, used once), and may say `account-set state=signing-in
  message=...`. Then `signed-in` and `tunnel-up`: signed in is
  connected. On `cancel` it stops waiting and closes the listener.
- **On Connect** (`ev=user action=connect`), after the user's Disconnect,
  it sends `tunnel-up` again.
- **While signed in** it asks its controller what changed, as often as
  it needs (once a minute, say), without holding up the messages from
  the service: a new profile is a `tunnel-up` (a replace); a device
  revoked is `account-set state=signed-out enrolled=0 error=revoked`,
  and the service stops the tunnel; the user suspended is `tunnel-down
  reason=suspended`, and the lifting of it a `tunnel-up` if the tunnel
  was up then. A controller it cannot reach is no reason to stop the
  tunnel.
- **A tunnel the user stopped, or that failed, stays down.** The user's
  Disconnect, Sign out or Remove this device comes as `ev=user`, after
  the service has stopped the tunnel; a failure as `ev=tunnel ...
  error=`, which the GUI shows. The provider does not connect again
  until the user's Connect or Sign in (and the service holds back a
  `tunnel-up` after the user's Disconnect anyway).
- **Its session** (tokens, keys) it keeps itself, DPAPI-protected for
  its user, so that a restart of the provider finds the user signed in.

## The rules

The provider is trusted code running as the user, but what it can make
the service do is bounded:

- **The profile** is checked as an imported one is: nothing that reads
  a file, none of the service's own options. A provider can make a
  tunnel do no more than a profile the user imported.
- **Ownership:** one managed tunnel; only its provider replaces it, and
  never a tunnel the user connected by hand.
- **The hold:** a provider may connect whenever it has a profile, unless
  the user's last action was Disconnect, Sign out or Remove this device;
  it may always disconnect (`tunnel-down`, or signed out), which sets no
  hold. The user's Connect or Sign in clears it, or
  a new login session; a restart of the provider does not.
- **Text** is one line: control characters dropped, cut at 256 bytes on
  a UTF-8 character.
- **Never:** a file path, a command, a program to start, an interface
  name, or a network setting outside a profile.

`phost/` holds these rules, with no Windows in it, and `phost_test.c`
tests them; `service/provider.cpp` is the process, the pipe and the
console.

## Open questions

1. Several users at once (version 1 follows the console only).
2. A tunnel whose provider went silent keeps running; a lease is later.
