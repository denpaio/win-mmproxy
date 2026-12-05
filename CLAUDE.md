# win-mmproxy

> **Editing this file:** Consider the whole document before changing it — the right section, the right wording, the most essential form for every sentence. **Length limit: 200 lines** — trim or consolidate before adding.

win-mmproxy is a PROXY protocol gateway for Windows, written in Rust: it accepts connections from trusted proxies, reads the PROXY protocol header (version 1 or 2) and relays each connection to a server on the same machine. WinDivert rewrites the relayed connection's packets so that the server sees the client's address as its peer, with no change to the server.

`README.md` is the user's guide: how it works, the settings and what has been tested.

## Commands

```
cargo test
cargo clippy --all-targets
cargo clippy --target x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

- The Rust version is pinned in `mise.toml` and repeated as `rust-version` in `Cargo.toml`; change both together.
- Code under `#[cfg(windows)]` — all of `src/divert.rs` and `src/service.rs`, and branches elsewhere — is not compiled on another system, so there the first two commands never see it. The third type-checks and lints it; only a run on Windows tests it.
- The release build needs the MinGW-w64 linker (`x86_64-w64-mingw32-gcc`) and writes `target/x86_64-pc-windows-gnu/release/win-mmproxy.exe`.

## Source map

- `src/main.rs` — the command line (`install`, `uninstall`, `--version`, `--config`), loading the settings (a missing file is created from the template), start-up and shutdown.
- `src/config.rs` — the settings file `win-mmproxy.toml`: parsing, defaults, validation and the wording of each error.
- `src/templates/` — the settings file written on first run, one per language.
- `src/proxy_protocol.rs` — the parser for the PROXY protocol header, versions 1 and 2.
- `src/proxy.rs` — accepts connections from the proxies, refuses untrusted ones, reads the header, paces new connections and relays to the server.
- `src/nat.rs` — the table of relayed connections and the rewriting of their packets' addresses and checksums; it compiles on every system, so its tests run anywhere.
- `src/divert.rs` — Windows only: loads `WinDivert.dll`, intercepts the packets and passes them on as `nat.rs` rewrote them.
- `src/service.rs` — Windows only: running as a Windows service, installing and removing it.
- `src/cidr.rs` — networks in CIDR notation (`trusted_proxies`, `ipv6_fallback`) and the mapping of an IPv6 client to a fallback address.
- `src/log.rs` — console and log-file output, and the `text!` and `say!` macros that pick a message's language.
- `src/platform.rs` — what differs between Windows and the systems the tests run on: the program's folder, timestamps, the system language, console set-up.
- `build.rs` — embeds the manifest that makes Windows ask for administrator rights.

## Conventions

- **Written from scratch.** The program shares no code with mmproxy, go-mmproxy or any other tool, and adopts no convention from one — a format, a name, a default — unless the reason for it can be stated: a choice nobody can explain reads as copied once someone sets the two side by side. Example values in docs and templates pass the same test; the example ports are `listen = 8443` and `target = 443`, a pair a reader recognises at a glance.
- **No private person's address.** Never write, anywhere in the repository or in a commit message, an address that identifies a private person or a machine that is not ours to name — a home IP, a user's server: once pushed it stays in the history. For a new example prefer `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24` or `2001:db8::/32`, the blocks reserved for documentation; well-known public addresses, such as a public DNS resolver's, and the project owner's own public range are acceptable in tests. Loopback, private ranges and `100.64.0.0/10`, the `ipv6_fallback` default, appear only as what they are.
- **Spell it `PROXY protocol`,** lower-case p, as the HAProxy specification does.
- **One word per thing, in settings, messages and docs.** The upstream that sends the header is the "proxy" (zh-TW 「代理伺服器」), the party whose address the header carries the "client" (「用戶端」) and the program win-mmproxy relays to the "server" (「伺服器」); a second word for any of them sends the reader looking for a second thing. The server's port is the "target": a `[[forward]]` block pairs `listen` and `target`, so each port says which side it is. The IPv4 address that stands for an IPv6 client is its "fallback address", after the setting `ipv6_fallback`, and zh-TW leaves "fallback" untranslated (「fallback 位址」; maintainer's ruling, 2026-12-06). By the same day's ruling a message names a setting's effect in the setting's own words, never a paraphrase of what the setting does: `ipv6_support` is "IPv6 support" (「IPv6 支援」). Never "player" or "game server", in either language (maintainer's ruling, 2026-12-06), since the mechanism suits any TCP server, not only game servers: the code and its comments, the messages, the templates and the README stay neutral, and the README names game servers only as the main example of servers without PROXY protocol support. Game wording belongs to the project owner's customer material, kept outside this repository.
- **Every user-facing message exists in English and zh-TW.** `text!` and `say!` take both strings. Whoever runs the program diagnoses from its window or its log, in the language of their Windows.
- **The connection log line reads from outside to inside** (maintainer's ruling, 2026-12-06): client, proxy, listen port, target port, then the client's fallback address, if any — `198.51.100.24 connected via 203.0.113.10 to port 8443, forwarded to port 443` and `2001:db8:aaaa:1::5 connected via 203.0.113.10 to port 8443, forwarded to port 443 as fallback 100.116.6.34`. That order outranks idiomatic English word order, and the zh-TW line keeps it: 「… 經由 … 連到 port 8443，轉送到 port 443，fallback 為 …」.
- **A mistyped or misplaced setting gets an error of its own that names it,** never a generic syntax error: the file is edited by hand, and TOML reads every line below a `[[forward]]` line as part of that block.
- **The settings templates stay short:** one line per optional setting, its comment trailing on that line, the two languages changed together. The template is the file a user edits; the README's Settings table is where a setting is explained.
- **WinDivert is called through its DLL.** `src/divert.rs` declares the few functions it needs, following `include/windivert.h` of WinDivert 2.2.2, instead of depending on a third-party Rust binding: the one available on 2026-12-04 was one person's project, its latest release a beta. `WinDivert.dll` and `WinDivert64.sys` are not committed; they are WinDivert's own binaries, which a user takes from its release (README, Requirements).
- **Commits go straight to `main`, with no PR, until the repository has CI or reviewers** (maintainer's ruling, 2026-12-05): before then nothing checks a PR and nobody reviews it. Messages follow Conventional Commits.
- **A commit says what has not run on Windows.** Packet rewriting and the service can be verified only there, so a change to either states in its commit message that it is untested on Windows, until it has run there.
