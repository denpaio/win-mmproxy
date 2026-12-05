# win-mmproxy

A PROXY protocol gateway for Windows that preserves the real client IP.

A TCP server behind a load balancer or a DDoS protection service sees every
connection come from the proxy, so per-address limits, bans and logs stop
working. The [PROXY protocol](https://www.haproxy.org/download/3.2/doc/proxy-protocol.txt)
carries the client's address across the proxy, but the server has to understand
it, and most game servers do not. win-mmproxy sits next to such a server on
Windows, reads the header for it, and hands over the connection so that the
server sees the client's own address, with no change to the server.

It does the job [mmproxy](https://github.com/cloudflare/mmproxy) and
[go-mmproxy](https://github.com/path-network/go-mmproxy) do on Linux. It shares
no code with them and works differently, because Windows has no transparent
sockets: see [How it works](#how-it-works).

> **Status: early.** Tested on Windows Server 2019 and Windows Server 2025
> with Windows Firewall and Microsoft Defender on, against a test server; see
> [Tested](#tested). Not yet run in front of real players, on Windows 10 or 11,
> or with third-party security software.

## Requirements

- Windows 10 or Windows Server 2016 and later, x64.
- Administrator rights. Windows asks for them when the program starts.
- `WinDivert.dll` and `WinDivert64.sys` from
  [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2),
  in the same folder as `win-mmproxy.exe`.
- A game server on the same machine that listens on all addresses (`0.0.0.0`)
  or on the machine's own address, not only on `127.0.0.1`.

## Quick start

1. Put `win-mmproxy.exe`, `WinDivert.dll` and `WinDivert64.sys` in one folder.
2. Double-click `win-mmproxy.exe`. The first run creates `win-mmproxy.toml`
   beside it and stops.
3. Open `win-mmproxy.toml` in Notepad and fill in two things:

   ```toml
   # The addresses your proxy connects from.
   trusted_proxies = ["203.0.113.10"]

   [[forward]]
   listen = 8443   # the port win-mmproxy listens on
   target = 443    # the game server's port
   ```

4. Start `win-mmproxy.exe` again and leave the window open.
5. Point the proxy at the listening port (`8443` above) with the PROXY
   protocol switched on, version 1 or 2.

While it runs, the window shows what is happening. Addresses here are examples:

```
[2026-12-05 02:14:24] win-mmproxy 0.1.0 starting.
[2026-12-05 02:14:24] Listening on port 8443, forwarding to port 443.
[2026-12-05 02:14:24] Running. Accepting PROXY protocol connections from 1 trusted source(s). Press Ctrl+C to stop.
[2026-12-05 02:14:31] Player 198.51.100.24 -> port 443, via 203.0.113.10
[2026-12-05 02:14:38] Player 2001:db8:aaaa:1::5 (shown to the game server as 100.116.6.34) -> port 443, via 203.0.113.10
[2026-12-05 02:15:02] Closed a connection from 203.0.113.10: no PROXY protocol header arrived in time. Is PROXY protocol switched on at the proxy?
[2026-12-05 02:15:10] Refused 192.0.2.77 (not in trusted_proxies).
```

A message that repeats, such as a refused address during a flood, is shown at
most once every ten seconds, with a count of the ones left out.

Only the listening port needs to be reachable from outside. Stop forwarding the
game server's own port on your router: a player who connects to it directly
bypasses the proxy.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `trusted_proxies` | none, required | Addresses or networks allowed to connect. Anyone else is dropped before a byte is read. |
| `[[forward]]` | none, required | One block per game port: `listen`, the port win-mmproxy listens on, and `target`, the game server's port. Add `ipv6_support = true` for a game server that accepts IPv6; see below. |
| `language` | `"auto"` | `"auto"` follows Windows; `"en"` or `"zh-TW"` to choose. |
| `ipv6_fallback` | `"100.64.0.0/10"` | Where IPv6 players are mapped; see below. |
| `header_timeout_seconds` | `5` | How long to wait for the PROXY protocol header. |
| `log_connections` | `true` | Log one line per connection. |
| `connections_per_second` | `250` | The most new connections handed to each game port each second; see below. |

`trusted_proxies` has no default on purpose. Whoever can reach the listening
port can claim to be any player, so the program does not start until the list
is filled in.

Write every other setting above the first `[[forward]]`: TOML reads each line
below a `[[forward]]` line as part of that block.

### Pacing new connections

The connection from win-mmproxy to the game server is local, so its handshake
takes no time. Left alone, a few hundred players arriving together are handed
over within milliseconds, faster than a server takes connections off its accept
queue. Once that queue is full, Windows drops the rest without answering, and
each dropped connection waits seconds for a retry.

`connections_per_second` spreads the hand-over out, as a real network would. A
player beyond the rate waits a moment instead of being dropped: at the default
of 250, a thousand players arriving in the same instant are all connected
within four seconds. Lower it for a server that accepts connections slowly.
Each `[[forward]]` block is paced on its own. A connection whose turn is more
than ten seconds away is closed instead of queued.

### IPv6 players

The proxy may connect to win-mmproxy over IPv4 or IPv6, whichever the machine
has; list its IPv6 network in `trusted_proxies` like any other. Which of the two
it uses says nothing about the player: the PROXY protocol header carries an
IPv4 or an IPv6 player's address over either.

A game server that only speaks IPv4 cannot be shown an IPv6 address. A player
who reaches the proxy over IPv6 is shown under a stand-in IPv4 address taken
from `ipv6_fallback`. The stand-in is derived from the player's /64, so the same
household gets the same address every time and per-address limits and bans keep
working. Two households can land on the same stand-in, since the pool is far
smaller than IPv6; the log records which player is behind which stand-in.

The default pool, `100.64.0.0/10`, is the range carriers use for their own
address translation, so no player reaches a server from it over the internet.
Tailscale assigns addresses from the same range: on a machine that runs it,
set `ipv6_fallback` to another range that no player can come from, such as
`198.18.0.0/15`.

A game server that accepts IPv6 connections on its port, one bound to `::`,
can be shown the player's own IPv6 address instead:

```toml
[[forward]]
listen = 8443
target = 443
ipv6_support = true
```

This needs working IPv6 on the machine itself: the server's answers are
addressed to the player, and Windows has to have a route for them before they
can be turned back. On a machine without one, or when the IPv6 connection to
the game server fails, the player gets the stand-in address and the log says
why; after a failure IPv6 is tried again a minute later. Check first that the
game server, its ban list and its database store an IPv6 address correctly.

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
   header naming the player.
2. win-mmproxy opens a second connection to the game server, from the machine's
   own address.
3. [WinDivert](https://reqrypt.org/windivert.html) intercepts the packets of
   that second connection. On the way to the server their source address is
   rewritten to the player's; the server's replies, addressed to the player,
   are turned back to win-mmproxy.

The server's socket therefore reports the player as its peer, while the bytes
still travel through win-mmproxy and the proxy.

## Windows Firewall

Windows Firewall sees the player's address arrive at the game server's port, as
it would without a proxy. Keep the inbound rule that allows the game server's
port, and add one for the listening port. Only the listening port should be
reachable from the internet; keeping the game server's own port closed to the
outside is the job of the router or the cloud firewall.

## Tested

On Vultr, Windows Server 2019 (10.0.17763) and Windows Server 2025
(10.0.26100), two cores, Windows Firewall and Microsoft Defender real-time
protection on, HAProxy 3.0 as the proxy:

- The server sees the player's address with PROXY protocol version 1 and 2,
  whether the proxy connects to the machine's public or private address.
- 1,000 and 2,000 simultaneous connections, repeated, with a test server whose
  accept queue was as small as 16: every connection established.
- With `ipv6_support = true` and a server bound to `::`: the server sees the player's
  IPv6 address, 1,000 simultaneous connections all established, and 300 MB
  echoed intact at 120 to 145 Mbit/s each way. On a machine with no IPv6
  route, and with a route that leads nowhere, players got the stand-in.
- A proxy connecting over IPv6 (Windows Server 2025 only): IPv4 and IPv6
  players arrived as they do through a proxy connecting over IPv4.
- 500 MB echoed through one connection intact, at 120 to 140 Mbit/s each way.
  A direct connection between the same machines managed 380 Mbit/s: every
  packet passes through this program twice, so it is the bottleneck above
  roughly 100 Mbit/s.
- As a service: starts with Windows, comes back within seconds of being killed,
  and leaves the network as it was once removed.

## Limitations

- TCP only.
- The game server must run on the same machine.
- x64 only: WinDivert has no ARM64 build.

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

WinDivert, which a release ships alongside the program, is a separate work
under its own license (LGPLv3 or GPLv2); see <https://reqrypt.org/windivert.html>.
