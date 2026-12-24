# win-mmproxy

> **Editing this file:** Consider the whole document before changing it — the right section, the right wording, the most essential form for every sentence. **Length limit: 30,000 characters (`wc -m`)** — over it, first delete what is stale or derivable from the code, then move task-specific detail to a file read on demand; never abbreviate or join lines to fit.

win-mmproxy is a PROXY protocol gateway for Windows, written in Rust: it accepts connections from trusted proxies, reads the PROXY protocol header (version 1 or 2) and relays each connection to a server on the same machine. WinDivert rewrites the relayed connection's packets so that the server sees the client's address as its peer, with no change to the server.

`README.md` is the user's guide: how it works, the settings and what has been tested.

## Commands

```
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --target x86_64-pc-windows-gnu -- -D warnings
cargo build --locked --release --target x86_64-pc-windows-gnu
```

- CI (`.github/workflows/ci.yml`) runs these same commands; change both together.
- The Rust version is pinned in `mise.toml` and repeated as `rust-version` in `Cargo.toml`; change both together.
- Code under `#[cfg(windows)]` — all of `src/divert.rs` and `src/service.rs`, and branches elsewhere — is not compiled on another system, so there `cargo test` and the first `cargo clippy` never see it. The second `cargo clippy` type-checks and lints it; only a run on Windows tests it.
- The release build needs the MinGW-w64 linker (`x86_64-w64-mingw32-gcc`) and writes `target/x86_64-pc-windows-gnu/release/win-mmproxy.exe`.

## Source map

- `src/main.rs` — the command line (`install`, `uninstall`, `--version`, `--config`), loading the settings (a missing file is created from the template), start-up and shutdown.
- `src/config.rs` — the settings file `win-mmproxy.toml`: parsing, defaults, validation and the wording of each error.
- `src/templates/` — the settings file the program writes when it finds none, one per language.
- `src/proxy_protocol.rs` — the parser for the PROXY protocol header, versions 1 and 2.
- `src/proxy.rs` — accepts connections from the proxies, refuses untrusted ones, reads the header, paces new connections and relays to the server.
- `src/nat.rs` — the table of relayed connections and the rewriting of their packets' addresses and checksums; it compiles on every system, so its tests run anywhere.
- `src/divert.rs` — Windows only: loads `WinDivert.dll`, intercepts the packets and passes them on as `nat.rs` rewrote them.
- `src/service.rs` — Windows only: running as a Windows service, installing and removing it.
- `src/firewall.rs` — tells whether a Windows Firewall rule blocks this program, for `main.rs` to warn about; it never changes a rule. Reading the rules is Windows only; judging them compiles on every system, so its tests run anywhere.
- `src/cidr.rs` — networks in CIDR notation (`trusted_proxies`, `ipv6_fallback`) and the mapping of an IPv6 client to a fallback address.
- `src/log.rs` — console and log-file output, written by a thread of its own so that a message never holds up a connection: a line that finds the queue full is dropped and counted. Also the macros that pick a message's language: `text!`, `say!` and, for a message a flood would repeat, `say_limited!`.
- `src/platform.rs` — the program's folder, and what differs between Windows and the systems the tests run on: timestamps, the system language, console set-up, the signals that stop the program, and raising it to ordinary priority if it was started below that.
- `src/fuzz.rs` — tests only: generated input for the header parser, the NAT table, the settings file and the fallback addresses, the same on every run unless `FUZZ_SEED` changes it. `FUZZ_ROUNDS` sets each test's rounds, 20,000 by default; the settings test runs a tenth of them.
- `build.rs` — embeds the manifest that makes Windows ask for administrator rights.

## Conventions

- **Written from scratch.** The program shares no code with mmproxy, go-mmproxy or any other tool, and adopts no convention from one — a format, a name, a default — unless the reason for it can be stated: a choice nobody can explain reads as copied once someone sets the two side by side. Example values in docs and templates pass the same test; their example ports are `listen = 8443` and `target = 443`, a pair a reader recognises at a glance.
- **No private person's address.** Never write, anywhere in the repository or in a commit message, an address that identifies a private person or a machine that is not ours to name — a home IP, a user's server: once pushed it stays in the history. For a new example prefer `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24` or `2001:db8::/32`, the blocks reserved for documentation; well-known public addresses, such as a public DNS resolver's, and the project owner's own public addresses are acceptable in tests, and the line sources of the owner's proxy service also stand in the README's Quick start example (**The repository describes only what is in it** below). Loopback, private ranges and `100.64.0.0/10`, the `ipv6_fallback` default, appear only as what they are.
- **Spell it `PROXY protocol`,** lower-case p, as the HAProxy specification does.
- **One word per thing, in settings, messages and docs.** The upstream that sends the header is the "proxy" (Traditional Chinese 「代理伺服器」, Japanese 「プロキシ」), the party whose address the header carries the "client" (「用戶端」, 「クライアント」) and the program win-mmproxy relays to the "server" (「伺服器」, 「サーバー」); a second word for any of them sends the reader looking for a second thing. `win-mmproxy.toml` is the "settings file" (「設定檔」, 「設定ファイル」); a port stays "port" in Traditional Chinese and is 「ポート」 in Japanese. The server's port is the "target": a `[[forward]]` block pairs `listen` and `target`, so each port says which side it is. The IPv4 address that stands for an IPv6 client is its "fallback address", after the setting `ipv6_fallback`; Traditional Chinese leaves "fallback" untranslated (「fallback 位址」; maintainer's ruling, 2026-12-06) and Japanese follows it (「fallback アドレス」). By the same day's ruling a message names a setting's effect in the setting's own words, never a paraphrase of what the setting does: `ipv6_support` is "IPv6 support" (「IPv6 支援」, 「IPv6 サポート」). Never "player" or "game server", in any language (maintainer's ruling, 2026-12-06), since the mechanism suits any TCP server, not only game servers: the code and its comments, the messages, the templates and the README stay neutral, and the README names game servers only as the main example of servers without PROXY protocol support. Game wording belongs to the project owner's customer material, which stays outside this repository.
- **Every user-facing message exists in English, Traditional Chinese and Japanese,** the third added by the maintainer's ruling of 2026-12-07. `text!` and `say!` take the three literals, in that order. Whoever runs the program diagnoses from its window or its log, in the language of their Windows.
- **Traditional Chinese is tagged `zh-Hant`, never `zh-TW`** (maintainer's ruling, 2026-12-08): `language = "zh-Hant"` in the settings file and `win-mmproxy.zh-Hant.toml` in `src/templates/`. The tag names the script, not a region: the website of the setup guide the README links tags its Traditional Chinese pages the same way, and under `language = "auto"` the program shows the Traditional Chinese messages on a Windows whose language is Chinese, whatever the region. `language = "zh-TW"` is refused as an unsupported value, never read as a second spelling, which the test `bad_values_are_named` in `src/config.rs` asserts.
- **The connection log line reads from outside to inside** (maintainer's ruling, 2026-12-06): client, proxy, listen port, target port, then the client's fallback address, if any — `198.51.100.24 connected via 203.0.113.10 to port 8443, forwarded to port 443` and `2001:db8:aaaa:1::5 connected via 203.0.113.10 to port 8443, forwarded to port 443 as fallback 100.116.6.34`. That order outranks idiomatic English word order, and the Traditional Chinese and Japanese lines keep it: 「… 經由 … 連到 port 8443，轉送到 port 443，fallback 為 …」 and 「… が … 経由でポート 8443 に接続、ポート 443 に転送、fallback は …」.
- **A mistyped or misplaced setting gets an error of its own that names it,** never a generic syntax error: the file is edited by hand, and TOML reads every line below a `[[forward]]` line as part of that block.
- **The settings templates stay short:** one line per optional setting, its comment trailing on that line, the three languages changed together. They are the files a user edits; the README's Settings table is where a setting is explained. The `[[forward]]` block is written live, not commented out, with the example ports, and no comment tells the reader to edit it (maintainer's ruling, 2026-12-08): a sentence telling the user to change something reads wrong once they have changed it. What keeps an unedited template from starting is its empty `trusted_proxies`, which the test `templates_need_filling_in_and_then_work` in `src/config.rs` asserts.
- **The repository describes only what is in it, never a release built from it** (maintainer's ruling, 2026-12-08). No tracked file — the README, this file, code, a comment — and no commit message explains or mentions what a release contains: how many zips it has, a settings file bundled with one, the proxy service such a file is prepared for. The README keeps one download link to the GitHub Releases page and says nothing of what is found there. Packaging scripts and bundled settings files are never committed, so no test or other tracked file may depend on them. Denpa Network, the project owner's proxy service, may be named in the README, and in a commit that touches it, only as the README's example — the Quick start example lists its three public line sources, and the README links its illustrated setup guide — never to describe a release.
- **WinDivert is called through its DLL.** `src/divert.rs` declares the few functions it needs, following `include/windivert.h` of WinDivert 2.2.2, instead of depending on a third-party Rust binding: the one available on 2026-12-04 was one person's project, its latest release a beta. `WinDivert.dll` and `WinDivert64.sys` are not committed; they are WinDivert's own binaries, taken from its release (README, Requirements).
- **Commits go straight to `main`, with no PR.** CI checks them only after the push, so a red run is fixed at once. Messages follow Conventional Commits.
- **A commit says what has not run on Windows.** Packet rewriting and the service can be verified only there, so a change to either states in its commit message that it is untested on Windows, until it has run there.
