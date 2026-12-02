<div align="center">

```
        /'___\  /'___\           /'___\
       /\ \__/ /\ \__/  __  __  /\ \__/
       \ \ ,__\\ \ ,__\/\ \/\ \ \ \ ,__\
        \ \ \_/ \ \ \_/\ \ \_\ \ \ \ \_/
         \ \_\   \ \_\  \ \____/  \ \_\
          \/_/    \/_/   \/___/    \/_/   rusty
```

# rusty-ffuf

**[ffuf](https://github.com/ffuf/ffuf), the web fuzzer, rewritten in Rust.**
Same flags, same output, same results: up to **10× faster** than stock ffuf on Windows, using **less than half the memory**.

![Rust](https://img.shields.io/badge/rust-stable-orange?logo=rust)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Parity](https://img.shields.io/badge/parity_with_ffuf-22%2F22_scenarios-brightgreen)
![Features](https://img.shields.io/badge/feature_checks-19%2F19-brightgreen)

</div>

---

## Standing on the shoulders of ffuf

This project is a port of **[ffuf](https://github.com/ffuf/ffuf)** by **[Joona Hoikkala (@joohoi)](https://github.com/joohoi)** and the [ffuf contributors](https://github.com/ffuf/ffuf/graphs/contributors). Every flag, the output formats, the matcher and filter semantics, autocalibration, FFUFHASH, pre/postflight requests and the interactive console come from their design. If ffuf has helped you find bugs, [star it](https://github.com/ffuf/ffuf) and consider [sponsoring the author](https://github.com/sponsors/joohoi).

rusty-ffuf ports ffuf at commit [`8d65e03`](https://github.com/ffuf/ffuf/commit/8d65e03) (v2.3.0 + 7 commits). It is an independent project, not affiliated with or endorsed by the ffuf maintainers, and released under the same MIT license.

---

## Why

| | stock ffuf | **rusty-ffuf** |
|---|---|---|
| 100k requests, `-t 200` | 23.2 s · 4,313 req/s | **2.4 s · 41,619 req/s** |
| 1M-word list | 224 s · 162 MB peak | **24 s · 87 MB peak** |
| `-maxtime 5` vs a hung server | runs for **120 s** | stops at **5.1 s** |
| 40 × decompression bomb (512 MiB each) | 233 MB peak | **82 MB peak** |
| Results vs ground truth (100k) | 4,632 / 4,632 | 4,632 / 4,632 |

<sub>Windows 10, 2× Xeon E5-2650 v2, local target, medians of 5 runs. Full method and every number: <a href="https://github.com/mahbub2649/ffuf-vs-rusty-ffuf-benchmark">ffuf-vs-rusty-ffuf-benchmark</a>.</sub>

> **The honest footnote.** Most of the gap against *stock* ffuf comes from one line: ffuf waits on a 1 µs `time.Ticker` before every request, even when `-rate` isn't set. On Windows that caps it at roughly 4,400 req/s. With that line patched, Go ffuf reaches similar throughput (and wins on the 1M-word run). There, rusty-ffuf's edge is efficiency: **about half the CPU and less than half the memory** for the same work. The bench repo publishes both comparisons.

## Install

### Download (Windows x64)

Grab `rusty-ffuf_0.1.0_windows_amd64.zip` from the [latest release](https://github.com/mahbub2649/rusty-ffuf/releases/latest), check it against `checksums.txt`, unzip, and run:

```cmd
certutil -hashfile rusty-ffuf_0.1.0_windows_amd64.zip SHA256
ffuf.exe -V
```

Only a Windows build is published for now. On Linux or macOS, build from source.

### Build from source

```bash
git clone https://github.com/mahbub2649/rusty-ffuf
cd rusty-ffuf
cargo build --release
./target/release/ffuf -V
```

The binary is called `ffuf`, so it drops in wherever you already use ffuf. Requires a stable Rust toolchain; no C compiler, OpenSSL or CMake needed (TLS is pure-Rust `rustls` + `ring`).

## Usage

If you know ffuf, you already know rusty-ffuf:

```bash
# hidden paths, junk auto-filtered
ffuf -w wordlist.txt -u https://target/FUZZ -ac

# everything except 404, with extensions, coloured + verbose
ffuf -w wordlist.txt -u https://target/FUZZ -mc all -fc 404 -e .php,.bak -c -v

# virtual hosts
ffuf -w subdomains.txt -u https://target/ -H "Host: FUZZ.target" -ac

# POST body, two wordlists in clusterbomb mode
ffuf -w users.txt:USER -w pass.txt:PASS -u https://target/login \
     -X POST -d "user=USER&pass=PASS" -fr "invalid"

# polite scan with an HTML report
ffuf -w wordlist.txt -u https://target/FUZZ -ac -rate 50 -maxtime 600 -o report.html -of html
```

Run `ffuf -h` for every option. Existing `~/.ffufrc` config files, wordlists, scraper rules and autocalibration strategies work unchanged. New to fuzzing? The [beginner tutorial](https://github.com/mahbub2649/ffuf-vs-rusty-ffuf-benchmark/blob/main/noob-tutorial.html) walks through it step by step.

> ⚠️ Only fuzz systems you own or are explicitly authorised to test. rusty-ffuf sends tens of thousands of requests per second when unthrottled, so use `-rate` on anything that isn't a lab.

## Everything ffuf does, ported

| Area | Supported |
|---|---|
| **Requests** | `-u -X -H -b -d -r -x -replay-proxy -timeout -raw -sni -http2 -cc -ck -ignore-body -request -request-proto` |
| **Inputs** | wordlists (`file:KEYWORD`, comma lists, stdin), `-input-cmd`, `clusterbomb` / `pitchfork` / `sniper`, `-e -D -ic`, all 26 `-enc` encoders + `.tmpl` |
| **Matchers & filters** | status, size, words, lines, regex (with keyword substitution), time · `and` / `or` modes |
| **Smart stuff** | `-ac -acc -acs -ach -ack` autocalibration · recursion (default + greedy, depth) · scraper rules (regex + CSS) |
| **Pre/postflight** | `-preflight`, `-preflight-var` (regex), `-preflight-var-auto` (form / meta / cookie / header), per-request or per-thread, host-pinning protection |
| **Control** | `-t -rate -p -maxtime -maxtime-job -sf -se -sa` · interactive console (Enter to pause, change filters / rate / queue live) |
| **Output** | terminal, `-json`, `-s` · `-o` as json / ejson / html / md / csv / ecsv / all · `-od` · `-audit-log` · `-debug-log` |
| **History** | FFUFHASH payloads and `-search` to map a hash back to the exact request |
| **Network** | HTTP/1.1, HTTP/2 (ALPN), TLS (no verification, like ffuf), custom SNI, client certs, HTTP/HTTPS/SOCKS5 proxies, `HTTP(S)_PROXY` / `NO_PROXY` |

Payloads go on the wire byte for byte, as in ffuf: `../../etc/passwd` is **not** normalised away, existing `%2e%2e` escapes are kept, and non-UTF-8 wordlist bytes are percent-encoded verbatim.

## Verified, not just claimed

The companion **[ffuf-vs-rusty-ffuf-benchmark](https://github.com/mahbub2649/ffuf-vs-rusty-ffuf-benchmark)** repo runs ffuf and rusty-ffuf side by side against a deterministic test server with a known ground truth:

- **Parity:** 22 scenarios (filters, matchers, every input mode, raw requests, encoders, gzip, redirects, both recursion strategies, autocalibration). Result sets are **identical**.
- **Features:** 19 checks (TLS, HTTP/2, SNI, proxies, every output format, audit and debug logs, `-search`, config files, preflight, input commands, `-rate`, `-p`, stop conditions). **19/19 pass** on both.
- **Reliability:** request integrity, flaky server (10% connection resets), hung server, timeouts, decompression bomb, dead target, wire fidelity.
- **Performance:** 11 scenarios × 5 runs, with wall time, CPU and peak memory from OS process accounting, each run cross-checked against the server's request counter.

Plus `cargo test` for the unit tests.

## Where it differs from ffuf (on purpose)

1. **No hidden throughput cap.** A rate limiter only exists when you pass `-rate`.
2. **`-maxtime` / `-maxtime-job` always fire.** A watchdog enforces them and cancels in-flight requests, even when every worker is stuck on a hung target. ffuf only checks between dispatches.
3. **Sturdier retries.** As in Go's transport, idempotent requests are retried when a kept-alive connection drops. rusty-ffuf also covers a drop in the middle of the response body.
4. **Crash isolation.** A request that triggers a bug is logged and counted as an error; the scan keeps going.
5. **Small upstream bugs not carried over:** `-acc` implies `-ac` as documented · both default autocalibration strategies are written on first run · keywords are re-enabled across recursion jobs · CSV input columns follow header order · word filters are saved in FFUFHASH history · `-t 0` is rejected instead of hanging.
6. **TLS 1.2+ only** (rustls). Servers that speak only TLS 1.0/1.1 aren't supported.

## How it's built

```
src/
├── main.rs           CLI, help, -search, job assembly
├── options.rs        Go-compatible flag parser, TOML config, validation
├── engine.rs         worker pool, rate limiter, watchdog, recursion, autocalibration
├── runner.rs         request building, body limits & decoding, redirects, retries, pre/postflight
├── net.rs            hyper connector: TCP, rustls, SNI, client certs, CONNECT / SOCKS5 / env proxies
├── filter.rs         matchers & filters (Arc snapshots, precompiled regex)
├── input.rs          wordlists (single packed buffer), commands, iteration modes
├── output.rs         terminal + json / ejson / html / md / csv / ecsv, audit log
├── encoders.rs       pencode port        ├── flight.rs   form/meta/cookie/header extraction
├── history.rs        FFUFHASH            ├── interactive.rs  live console
└── request.rs        requests, sniper templates, redirects
```

Some of the decisions behind the numbers:

- **A worker pool instead of a dispatcher.** `-t` long-lived async tasks each pull their own next input, so there's no serial launch loop to bottleneck and no per-request task spawn.
- **Right-sized runtime.** Tokio uses up to 8 OS threads (16 when `-t` > 50). More threads only burned CPU on parking and waking in measurements. Override with `TOKIO_WORKER_THREADS`.
- **Cheap hot path.** Filter sets are immutable `Arc` snapshots (ffuf copies maps per response), regexes are compiled once (ffuf recompiles per response), byte counting is SIMD (`memchr`), and a 1M-word list is one allocation instead of a million.
- **hyper, not reqwest.** reqwest normalises URLs through the `url` crate, which would silently rewrite `../` payloads. A custom hyper connector keeps request targets exactly as written.

## Contributing

Issues and PRs are welcome. Behaviour changes should keep `cargo test` green and the bench parity suite at 22/22. If you find a difference from upstream ffuf that isn't listed above, it's a bug: please open an issue with the command that shows it.

## License

MIT, the same as ffuf. See [LICENSE](LICENSE), which keeps the original ffuf copyright notice (© 2021 Joona Hoikkala) alongside the port's.
