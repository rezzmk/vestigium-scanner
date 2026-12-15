# vestigium

[![CI](https://github.com/rezzmk/vestigium-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/rezzmk/vestigium-scanner/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

![vestigium --dry-run: what each source would receive, with no network requests](docs/demo.gif)

<sub>Recorded from <code>docs/demo.tape</code> with <a href="https://github.com/charmbracelet/vhs">vhs</a>.</sub>

Assemble an email address's public digital footprint from every source
reachable, and correlate the results into a single timeline.

```
vestigium check someone@example.com
```

Free sources work with no configuration at all. Paid sources activate when
their API key is present and report themselves unavailable otherwise — a
report never renders "we asked and found nothing" the same way as "we never
managed to ask".

## What makes this different

Most email OSINT tools query a few services and print the results as separate
lists. Two things here are deliberate:

**Correlation.** Sources disagree about what a breach is even called.
LeakCheck reports `Magairports.com`, XposedOrNot reports
`ManchesterAirportsGroup`, and HIBP calls it "Manchester Airports Group".
vestigium normalizes those names, re-keys each one against HIBP's free breach
catalogue, and folds them into one entry per real-world incident carrying the
sources that corroborated it and a confidence level. On a heavily-exposed test
address this collapsed 320 raw hits into 312 distinct breaches, 134 of them
confirmed by two or more independent sources.

**Honest source accounting.** Every run ends with a ledger showing exactly what
each source did: answered with findings, answered with nothing, was unavailable
for want of a key, was throttled, or failed. Sources you excluded yourself with
`--only`/`--skip`/`--free-only` are listed separately from genuine coverage
gaps, and the reference-data line tells you whether catalogue enrichment was
actually available — because a failed catalogue load would otherwise look
identical to "no breach happened to be in it".

## Install

```
cargo build --release      # ./target/release/vestigium, no runtime deps
```

## Sources

| Source | Needs | What it gives |
| --- | --- | --- |
| `xposedornot` | nothing | per-breach detail, risk score, password-storage breakdown |
| `leakcheck` | nothing | breach names and exposed data categories (no values) |
| `gravatar` | nothing | real name, location, self-declared linked accounts |
| `github` | nothing (token raises limits) | accounts and commits bearing the address |
| `dns` | nothing | MX provider, SPF/DMARC, MTA-STS, TLS-RPT, DKIM and BIMI posture, disposable/role checks |
| `wmn` | nothing, `--deep` | where the derived username is registered, ~670 sites |
| `hibp` | key | authoritative breaches, pastes, stealer logs |
| `leakcheck-pro` | key | full records including passwords, attributed per breach |
| `dehashed` | key | passwords, hashes, usernames, phones, addresses |
| `hunter` | key | deliverability, plus public web pages the address was crawled from |
| `emailrep` | key | reputation, plus services the address is registered with |
| `local` | `--local-dir` | breach dumps you already hold, searched on disk |

`vestigium sources` prints this with live configuration status.

Free sources give breach **metadata**. Actual password values only come from a
paid credential API or a corpus you already hold — there is no free source for
them, and this tool will not download, scrape, or help locate dumps.

## Configuration

Keys resolve from `VESTIGIUM_<NAME>_KEY` environment variables first, then
`~/.config/vestigium/config.toml`:

```toml
[keys]
hibp = "..."
leakcheck = "..."
dehashed = "..."
hunter = "..."
emailrep = "..."
github = "..."

user_agent = "vestigium/0.1.0"
cache_ttl_secs = 86400
```

`vestigium config` shows what is resolved and where each key came from. Key
values are never printed. Keep the file owner-only (`chmod 600`); vestigium
warns on every run if a file holding keys is readable by other users.

## Credentials are masked by default

A recovered password renders as its shape, not its content:

```
Tr•••••••&3 (11 ch, a-z+A-Z+0-9+sym) · seen 3,196 times in Pwned Passwords · reused across 2 records
```

Pass `--reveal` for cleartext. JSON output omits cleartext entirely unless
`--reveal` is also given, so redirecting to a file cannot silently persist a
credential. Prevalence comes from the Pwned Passwords range API via
k-anonymity — only a five-character hash prefix leaves the machine. Responses
from sources that return cleartext are never written to the on-disk cache.

## Self-audit reports

```
vestigium check you@example.com --format markdown -o audit.md
vestigium check you@example.com --format html -o audit.html
vestigium check you@example.com --format sarif -o audit.sarif
```

The document formats open with **what to do**: a prioritized list of actions
(rotate exposed passwords, stop reuse, clean a device that leaked to a stealer,
set a carrier PIN after a phone leak, enforce DMARC…), each with steps and the
breaches or checks that triggered it. The evidence follows: the timeline,
masked credentials, supporting findings and source coverage.

- **Markdown** has checklist steps that you can paste into a ticket.
- **HTML** is a single self-contained file that loads nothing from the network,
  with every value escaped.
- **SARIF 2.1.0** gives one rule per action (`VEST001`…) and one result per piece of
  evidence, with stable fingerprints, for GitHub code scanning or any
  SARIF-aware dashboard. It never carries credential values, even with
  `--reveal`.

Every format masks credentials unless `--reveal` is given, and `-o` writes the
file owner-only (0600).

## Tracking exposure over time

Scan a list of addresses you own, then compare against the previous run:

```
vestigium batch team.txt --out-dir scans/2026-12-15 --format markdown
vestigium diff scans/2026-12-01 scans/2026-12-15
```

`team.txt` has one address per line; blank lines and `#` comments are
ignored. `batch` writes `<address>.json` (masked, the input for `diff`) and
optionally a second format per address, into a 0700 directory. It also prints
a one-line summary per address.

`diff` takes two reports or two `batch` directories and lists what appeared
and what is no longer reported. An address that is new to the later
directory counts as entirely new exposure. Exit codes are built for
automation:

| Code | Meaning |
|---|---|
| 0 | nothing new (per `--fail-on`) |
| 1 | new exposure: `--fail-on any` (default), `breach` or `credential` |
| 2 | error: unreadable report, schema mismatch, different addresses |

`diff` also warns when a source that answered last time did not answer this
time. In that case "no change" is weaker evidence than it looks.

A scheduled GitHub Actions job could look like the one below. It keeps the
previous scans in the Actions cache. Anyone with read access to the
repository can read that cache, and the reports describe real exposure, so
keep the repository private and pass API keys as secrets (`VESTIGIUM_*_KEY`).

```yaml
on:
  schedule: [{ cron: "0 6 * * 1" }]
jobs:
  exposure:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo install --locked --git https://github.com/rezzmk/vestigium-scanner
      - uses: actions/cache/restore@v4        # last run's scans
        with: { path: scans, key: "scans-${{ github.run_id }}", restore-keys: scans- }
      - run: |
          [ -d scans ] && mv scans previous
          vestigium batch team.txt --out-dir scans --free-only
          if [ -d previous ]; then vestigium diff previous scans; fi
      - uses: actions/cache/save@v4
        if: always()
        with: { path: scans, key: "scans-${{ github.run_id }}" }
```

## Seeing what you disclose before you disclose it

```
vestigium check someone@example.com --dry-run
```

Lists which sources would run and exactly what each receives — the full address,
an MD5 hash of it, the domain only, or nothing at all — and makes **zero**
network requests. That guarantee is structural: `--dry-run` builds an HTTP
client that refuses to touch the network, and a test asserts it.

## Useful flags

```
--format <FMT>         terminal (default), json, markdown, html or sarif
-o, --output <FILE>    write the report to a file (0600) instead of stdout
--json                 shorthand for --format json (schema-versioned)
--reveal               print credentials in cleartext
--deep                 include the request-heavy username sweep
--free-only            skip every source that needs a paid key
--only / --skip        restrict or exclude sources by id
--local-dir <DIR>      also search a local corpus (repeatable)
--no-cache             ignore cached responses
--dry-run              show the disclosure surface, make no requests
```

Responses are cached for 24h under `~/.cache/vestigium` (0600, in a 0700
directory) so repeated runs do not hammer rate-limited free APIs.
`vestigium purge` clears it.

## Deliberate omissions

**SMTP `RCPT TO` probing.** Catch-all and greylisting configurations make
mailbox-existence probing unreliable, and it gets the source IP blocklisted.
MX/SPF/DMARC inspection covers the useful part without touching the target's
mail server.

**Hand-written per-site account checks.** The `holehe` approach rots — roughly
a third of its modules still work. The `wmn` source uses WhatsMyName's
maintained JSON dataset instead, so coverage tracks upstream.

## Scope of use

Use this on addresses you own or are authorised to investigate. Every query is
logged by the service receiving it. A username match reported by `--deep` is
not proof of identity: handle collisions are common, which is why those findings
are rendered at low confidence and labelled as such.

## Development

```
cargo test     # parsers against real captured payloads, correlation,
               # masking in every output format, cache, and HTTP degradation
               # (429 + retry-after, 5xx retry, 404, malformed JSON)
```

Source parsers are tested against payloads captured from the live APIs,
including each one's "not found" shape — both XposedOrNot and LeakCheck answer
HTTP 200 for a clean address, so status codes alone would be misleading.

## Install

Prebuilt binaries for Linux (x86_64, static musl), macOS (Apple Silicon and
Intel) and Windows are attached to each
[release](https://github.com/rezzmk/vestigium-scanner/releases), each with a
`.sha256` file. To build from source:

```
cargo install --locked --git https://github.com/rezzmk/vestigium-scanner
```

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities privately,
especially anything that leaks a credential.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in this work,
as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.
