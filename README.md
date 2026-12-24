# win-mmproxy

A PROXY protocol gateway for Windows that preserves the real client IP: what
[mmproxy](https://github.com/cloudflare/mmproxy) does on Linux, for a server
on Windows.

![A client connects to a proxy, and the proxy to win-mmproxy on a Windows machine, sending the client's address with the PROXY protocol. win-mmproxy hands the connection to the server on the same machine, which sees the client's address, with no change to the server.](docs/flow.svg)

**Download:** [Releases](https://github.com/denpaio/win-mmproxy/releases).
The program runs as soon as it is unpacked, with nothing to install or
compile; [Quick start](#quick-start) has the steps.

A TCP server behind a load balancer or a DDoS protection service sees every
connection come from the proxy, so per-address limits, bans and logs stop
working. The [PROXY protocol](https://www.haproxy.org/download/3.2/doc/proxy-protocol.txt)
carries the client's address across the proxy, but the server has to understand
it, and many, game servers above all, do not. win-mmproxy sits next to such a
server on Windows, reads the header for it, and hands over the connection so
that the server sees the client's own address, with no change to the server.

It shares no code with mmproxy and works differently, because
Windows has no transparent sockets: see [How it works](#how-it-works).

> **Status.** Tested on Windows Server 2019 and 2025, and on Windows 10 Home
> and Windows 11 Home as virtual machines, with Windows Firewall and Microsoft
> Defender on, against a test server; see [Tested](#tested). Not yet run in
> front of real clients, on home hardware, or with third-party security
> software.

## Requirements

- Windows 10 or Windows Server 2016 and later, x64.
- Administrator rights. Windows asks for them when the program starts.
- `WinDivert.dll` and `WinDivert64.sys` from
  [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2),
  in the same folder as `win-mmproxy.exe`.
- A server on the same machine that listens on all addresses (`0.0.0.0`)
  or on the machine's own address, not only on `127.0.0.1`.
- An IPv4 route on the machine. On a machine with IPv6 only, the program
  serves IPv6 clients alone, on ports with `ipv6_support = true`, and says so
  when it starts.

## Quick start

A walkthrough of these steps with screenshots, written for
[Denpa Network](https://network.denpa.io/) lines, is at
<https://network.denpa.io/guides/proxy-protocol/windows>, in English, Japanese
and Traditional Chinese.

1. Download the program (the link is at the top of this page) and unpack it
   to a folder that stays put, such as `C:\win-mmproxy`.
2. Open `win-mmproxy.toml` in Notepad and set the two ports:

   ```toml
   # The addresses your proxy connects from.
   trusted_proxies = ["103.123.128.0/22", "2403:a2c0::/32", "139.99.88.170"]

   [[forward]]
   listen = 8443   # the port your proxy connects to
   target = 443    # the server's port
   ```

3. Double-click `win-mmproxy.exe` and leave the window open. The program is
   not code-signed yet, so Windows asks before running it the first time. If
   Windows Firewall asks whether to let it accept connections, allow it.
4. Point the proxy at the listening port (`8443` above) with the PROXY
   protocol switched on, version 1 or 2.

Started with no `win-mmproxy.toml` beside it, the program writes one with an
empty `trusted_proxies` and stops, for you to fill in.

While it runs, the window shows what is happening. Addresses and ports here are
examples:

![The win-mmproxy window on Windows: the program starts, two clients connect through the proxy, a connection with no PROXY protocol header is closed and an untrusted address is refused.](docs/running.png)

```
[2026-12-05 02:14:24] win-mmproxy 0.1.1 starting.
[2026-12-05 02:14:24] Listening on port 8443, forwarding to port 443.
[2026-12-05 02:14:24] Running. Accepting PROXY protocol connections from 1 trusted source(s). Press Ctrl+C to stop.
[2026-12-05 02:14:31] 198.51.100.24 connected via 203.0.113.10 to port 8443, forwarded to port 443
[2026-12-05 02:14:38] 2001:db8:aaaa:1::5 connected via 203.0.113.10 to port 8443, forwarded to port 443 as fallback 100.116.6.34
[2026-12-05 02:15:02] Closed a connection from 203.0.113.10: no PROXY protocol header arrived in time. Is PROXY protocol switched on at the proxy?
[2026-12-05 02:15:10] Refused 192.0.2.77 (not in trusted_proxies).
```

A message that repeats, such as a refused address during a flood, is shown at
most once every ten seconds, with a count of the ones left out.

Closing the window, pressing Ctrl+C or shutting Windows down closes every
connection on both sides first, which takes up to three seconds, so the server
is not left holding connections to clients that are gone. Ending the process
in Task Manager gives it no chance to do that. A proxy that disappears without
closing its connections is noticed within about three minutes.

Only the listening port needs to be reachable from outside. Stop forwarding the
server's own port on your router: a client that connects to it directly
bypasses the proxy.

### Upgrading

Replace `win-mmproxy.exe` with the new one and start it again. Your
`win-mmproxy.toml` stays as it is.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `trusted_proxies` | none, required | Addresses or networks allowed to connect. Anyone else is dropped before a byte is read. |
| `[[forward]]` | none, required | One block per target port: `listen`, the port win-mmproxy listens on, and `target`, the server's port. Add `ipv6_support = true` for a server that accepts IPv6; see below. |
| `language` | `"auto"` | `"auto"` follows Windows; `"en"`, `"zh-Hant"` or `"ja"` to choose. |
| `ipv6_fallback` | `"100.64.0.0/10"` | Where IPv6 clients are mapped; see below. |
| `header_timeout_seconds` | `5` | How long to wait for the PROXY protocol header. |
| `log_connections` | `true` | Log one line per connection. |
| `connections_per_second` | `250` | The most new connections each `[[forward]]` block hands to its server each second; see below. |

`trusted_proxies` has no default on purpose. Whoever can reach the listening
port can claim to be any client, so the program does not start until the list
is filled in.

Write every other setting above the first `[[forward]]`: TOML reads each line
below a `[[forward]]` line as part of that block.

### Pacing new connections

The connection from win-mmproxy to the server is local, so its handshake
takes no time. Left alone, a few hundred clients arriving together are handed
over within milliseconds, faster than a server takes connections off its accept
queue. Once that queue is full, Windows drops the rest without answering, and
each dropped connection waits seconds for a retry.

`connections_per_second` spreads the hand-over out, as a real network would. A
client beyond the rate waits a moment instead of being dropped: at the default
of 250, a thousand clients arriving in the same instant are all connected
within four seconds. Lower it for a server that accepts connections slowly.
Each `[[forward]]` block is paced on its own. A connection whose turn is more
than ten seconds away is closed instead of queued.

### IPv6 clients

The proxy may connect to win-mmproxy over IPv4 or IPv6, whichever the machine
has; list its IPv6 network in `trusted_proxies` like any other. Which of the two
it uses says nothing about the client: the PROXY protocol header carries an
IPv4 or an IPv6 client's address over either.

A server that only speaks IPv4 cannot be shown an IPv6 address. A client
who reaches the proxy over IPv6 is shown under a fallback address taken
from `ipv6_fallback`. The fallback address is derived from the client's /64, so the same
household gets the same address every time and per-address limits and bans keep
working. Two households can land on the same fallback address, since the pool is far
smaller than IPv6; the log records which client is behind which fallback address.

The default pool, `100.64.0.0/10`, is the range carriers use for their own
address translation, so no client reaches a server from it over the internet.
Tailscale assigns addresses from the same range: on a machine that runs it,
set `ipv6_fallback` to another range that no client can come from, such as
`198.18.0.0/15`. The same goes for a machine whose own network hands it an
address from that range.

A server that accepts IPv6 connections on its port, one bound to `::`,
can be shown the client's own IPv6 address instead:

```toml
[[forward]]
listen = 8443
target = 443
ipv6_support = true
```

This needs working IPv6 on the machine itself: the server's answers are
addressed to the client, and Windows has to have a route for them before they
can be turned back. On a machine without one, or when the IPv6 connection to
the server fails, the client gets the fallback address and the log says
why; after a failure IPv6 is tried again a minute later. Check first that the
server, its ban list and its database store an IPv6 address correctly.

## Running as a service

Run these from an administrator Command Prompt in the program's folder:

```
win-mmproxy install
```

```
win-mmproxy uninstall
```

The service starts with Windows, restarts itself if it fails, and writes to
`win-mmproxy.log` beside the program. At 10 MB the log is renamed
`win-mmproxy.old.log`, replacing the previous one, and a new log is started.

The settings are read when the service starts. After changing
`win-mmproxy.toml`, restart it:

```
net stop win-mmproxy
net start win-mmproxy
```

## How it works

1. A trusted proxy connects to the listening port and sends a PROXY protocol
   header naming the client.
2. win-mmproxy opens a second connection to the server, from the machine's
   own address.
3. [WinDivert](https://reqrypt.org/windivert.html) intercepts the packets of
   that second connection. On the way to the server their source address is
   rewritten to the client's; the server's replies, addressed to the client,
   are turned back to win-mmproxy.

The server's socket therefore reports the client as its peer, while the bytes
still travel through win-mmproxy and the proxy.

## Windows Firewall

When the program first starts in a window, Windows Firewall may ask whether
to let it accept connections. Allow it. If the question is cancelled or left
unanswered, Windows keeps rules that block the program and does not ask
again; the program says so in its window.

Windows does not always ask: it did not on Windows Server 2025, and it never
asks a program started as a service. With no rule that allows the program,
connections do not get through, and there is no blocking rule for the
program to warn about.

In either case, run these from an administrator Command Prompt in the
program's folder. No restart is needed:

```
netsh advfirewall firewall delete rule name=all dir=in program="%cd%\win-mmproxy.exe"
```

```
netsh advfirewall firewall add rule name="win-mmproxy" dir=in action=allow program="%cd%\win-mmproxy.exe"
```

Windows Firewall also sees the client's address arrive at the server's port,
as it would without a proxy: keep the inbound rule that allows the server's
port. Only the listening port should be reachable from the internet; keeping
the server's own port closed to the outside is the job of the router or the
cloud firewall.

## Tested

On Vultr, Windows Server 2019 (10.0.17763) and Windows Server 2025
(10.0.26100), two cores, Windows Firewall and Microsoft Defender real-time
protection on, HAProxy 3.0 as the proxy:

- The server sees the client's address with PROXY protocol version 1 and 2,
  whether the proxy connects to the machine's public or private address.
- 1,000 and 2,000 simultaneous connections, repeated, with a test server whose
  accept queue was as small as 16: every connection established.
- With `ipv6_support = true` and a server bound to `::`: the server sees the client's
  IPv6 address, 1,000 simultaneous connections all established, and 300 MB
  echoed intact at 120 to 145 Mbit/s each way. On a machine with no IPv6
  route, and with a route that leads nowhere, clients got the fallback address.
- A proxy connecting over IPv6 (Windows Server 2025 only): IPv4 and IPv6
  clients arrived as they do through a proxy connecting over IPv4.
- 500 MB echoed through one connection intact, at 120 to 140 Mbit/s each way.
  A direct connection between the same machines managed 380 Mbit/s: every
  packet passes through this program twice, which set the ceiling for one
  connection on these two-core machines.
- As a service: starts with Windows, comes back within seconds of being killed,
  and leaves the network as it was once removed.

On Windows 10 Home 22H2 (10.0.19045) and Windows 11 Home (10.0.26300), as
virtual machines with Windows Firewall and Microsoft Defender real-time
protection on:

- On both: the server sees the client's address with PROXY protocol version
  1 and 2; the service starts with Windows; the firewall warning appears
  when Windows Firewall's question is cancelled or left unanswered, and
  clears once the program is allowed.
- On Windows 11 Home: started from a downloaded zip, in a folder whose path
  has Chinese characters and a space.
- On Windows 10 Home: a block rule for another kind of network, or a
  firewall that is switched off, brings no warning.

Version 0.1.1 on Windows Server 2025 (10.0.26100) on Google Cloud, Windows
Firewall and Microsoft Defender real-time protection on: with no firewall
rule for the program, connections did not arrive and the program gave no
warning; once the two commands under [Windows Firewall](#windows-firewall)
were run, the server saw the client's address with PROXY protocol version 1
and 2, started as a program and as a service.

Not tested with memory integrity on.

## Limitations

- TCP only.
- The server must run on the same machine.
- x64 only: WinDivert has no ARM64 build.
- A machine with no IPv4 route cannot serve IPv4 clients, nor IPv6 clients on
  a port without `ipv6_support = true`: their connections are closed and
  logged.

## Building

The Rust version is pinned in `mise.toml`.

```
cargo test
cargo build --release --target x86_64-pc-windows-gnu
```

Cross-compiling from macOS or Linux needs the MinGW-w64 linker
(`x86_64-w64-mingw32-gcc`).

## License

MIT; see [LICENSE](LICENSE). The source is at
<https://github.com/denpaio/win-mmproxy>.

WinDivert, which the program runs with, is a separate work
under its own license (LGPLv3 or GPLv2); see <https://reqrypt.org/windivert.html>.
