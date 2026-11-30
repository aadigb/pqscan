# pqscan

Is your bank quantum-safe?

One handshake. A straight answer.

![pqscan home: is your bank quantum-safe, and 62.5 percent of finished Tranco handshakes negotiated a hybrid](docs/hero.png)

**30 Nov 2026:** 77 of 114 curated banks, exchanges, agencies, and schools negotiated a hybrid. On the Tranco top 500 (list 648JX, 29 Nov 2026), 222 of 355 finished handshakes did too (62.5%). Chase did not.

pqscan connects to port 443 and reports the key exchange the handshake actually negotiated. A yes is a hybrid post-quantum group on that one edge. A no is classical, so traffic from that visit could be decrypted later if a large enough quantum computer is ever built. The grade is not a model.

## How it works

Paste a hostname, or a URL (`https://chase.com/login` is fine). pqscan does the TLS handshakes, grades the result, and links a permalink with a share card. The wall is the daily scan of a fixed list. Nothing you look up is written to disk.

## How to run

Go 1.27 or newer:

```bash
go test ./...
go run ./cmd/pqscan
```

Open http://localhost:8080. `go test -short ./...` skips the two live handshakes. Deploy notes are further down. This repo does not deploy itself.

## How grading works

| Grade | Meaning |
| --- | --- |
| A | Browser-like client got a hybrid. TLS 1.0 and 1.1 did not complete. |
| B | Browser-like client got a hybrid, and TLS 1.0 or 1.1 still completed. |
| C | A hybrid worked only when it was the only thing offered. |
| D | TLS 1.3, classical key exchange. |
| F | The best finished handshake was older than TLS 1.3. |

A failed handshake is not a grade.

## Limitations

One IP, one edge, one network location, port 443, key exchange only. Another city, app, or mail server can differ. Not a security audit. Certificates are still classical almost everywhere; that signature does not decrypt recorded traffic.

## Corrections

If a result is wrong, open an issue: https://github.com/aadigb/pqscan/issues/new

There is no model in the verdict. The optional Explain button is off unless you set an API key, and it is not allowed to change the grade.

## What it checks

Every check is a real handshake. Nothing is inferred from a vendor list.

| Probe | What is offered | What it answers |
| --- | --- | --- |
| Browser-like | `X25519MLKEM768`, `X25519`, `P-256`, `P-384`, ALPN `h2` | Did a normal client get a hybrid? |
| Post-quantum only | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | Can the server do a hybrid at all? |
| Legacy | TLS 1.0, then TLS 1.1, Go's default cipher suites | Does this edge still answer old TLS? |
| Certificate | Leaf signature and public key | Still classical, almost everywhere |
| Each hybrid alone | One of the three hybrids, by itself | Which hybrids this edge will actually negotiate |
| Key share | Hybrid groups advertised, only an X25519 key share sent | Did the server HelloRetryRequest, or pick X25519 immediately? |

Go 1.26+ implements all three hybrids in `crypto/tls`. This repo is built with Go 1.27.

The browser-like offer is the hybrid Chrome has shipped since late 2024, plus the classical groups a browser still sends. It is **not** a byte-for-byte Chrome ClientHello. Go picks the key share from its own preference order, which puts `X25519MLKEM768` first when that group is enabled. If the server drops that ClientHello (some old stacks reset on the large hybrid key share), pqscan retries **once** without the hybrid. That is the same idea as a browser's fallback, and the retry is reported. A dropped hybrid offer is not graded as quantum-safe.

Old TLS probes do not offer RC4 or export ciphers. A server that only speaks those will look like it rejected TLS 1.0.

A failed handshake is not a grade and is not counted as classical. The "accepted alone" line and the key-share note are extra measurements. If either one cannot be parsed, it is left off the page rather than filled in.

## Doomsday clock

For a site that is **not** quantum-safe, the page says recorded traffic could be readable **around 2035–2040**. That is an estimate, labeled as one, and it is not a measurement of the server.

It comes from the [Global Risk Institute Quantum Threat Timeline Report 2025](https://globalriskinstitute.org/mp-files/pdf-quantum-threat-timeline-report-2025.pdf/) (evolutionQ, 26 experts). The survey question is the chance a quantum computer can factor RSA-2048 in under 24 hours:

- pessimistic reading of their bins: about **28%** within 10 years, about **51%** at 15 years
- optimistic reading: about **49%** within a decade
- the report also says a cryptographically relevant machine **by 2035** is now a widespread view

2035 is the year the report names. 2040 is the report year (2025) plus that 15-year mark. The report does not print "2040"; the page says so. The survey is about RSA-2048, not this site's curve. A separate year for X25519 or P-256 is not invented.

Two policy dates are shown next to the estimate so they are not confused with it:

- [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) (October 2026): quantum-vulnerable key establishment, including elliptic-curve Diffie-Hellman, is deprecated after 2030 and disallowed after 2035.
- [NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF), document header October 2026 version 2.2: for national security systems, equipment that cannot do CNSA 2.0 is phased out by 31 December 2030, and CNSA 2.0 is mandated by 31 December 2031.

A site that negotiated a hybrid says it is protected against harvest-now-decrypt-later **for the key exchange**. No year is shown.

## Leaderboard

`data/targets.json` is a curated list of large US banks, crypto exchanges, big tech, US government sites, and universities, including `uci.edu`. A few rows use `www` because the bare domain does not present a trusted certificate (`www.ssa.gov`, `www.energy.gov`, `www.noaa.gov`, `www.caltech.edu`, `www.comerica.com`). X handles in that file were checked against live X profiles on 30 Nov 2026. Accounts that were missing, suspended, or not the organization have no handle, and the nag button is omitted for them.

`cmd/scan` handshakes the list and writes:

- `data/leaderboard.json` — latest result per host, plus the percent quantum-safe in each category
- `data/history.json` — one row per host per UTC day

The home page is the wall of shame and the wall of fame. `/changes` lists real flips between saved scans. The first scan has nothing to flip; the page says that instead of inventing a history.

Each permalink is `/check/<host>`. The Open Graph image is `/og/<host>.png` ("chase.com is NOT quantum-safe"). Share on X uses an intent link. "Nag your bank" posts `@handle why isn't <host> quantum-safe yet? <permalink>` only when the handle is in the list and the result is not quantum-safe.

### The internet's switch

A second pass handshakes the **Tranco top 500** (pay-level domains). [Tranco](https://tranco-list.eu/) combines Chrome CrUX, Farsight, Majestic, Cloudflare Radar, and Cisco Umbrella. The scan records the list id and date.

Five hundred, not one thousand: the curated list already does four handshakes per host, and a daily job that also waits on a long tail of slow sites should finish in one runner. The page says "top 500". If the bare domain does not finish, the scan tries `www.` once before counting it as unfinished. The percentage is among hosts that **finished** a handshake. Failures are counted beside it and are not called classical. The homepage is "Still classical" and "Already hybrid".

The scan committed in this repo (Tranco list `648JX`, 2026-11-29) finished **355 of 500**. **222 of those 355** negotiated a hybrid (62.5%). **25** of the 355 finished only after a `www.` retry (14 hybrid, 11 classical). **145** still did not finish and are not counted as classical. 114 of those 145 still had no host record on the bare name or on `www`.

`data/switch.json` is the latest counter. `data/switch_history.json` is one point per day for the sparkline. A single point is drawn as a dot.

The committed JSON files are from a real run of `cmd/scan` in this environment. Re-run the scanner to replace them. Do not hand-edit grades.

## News

Under a finished result, pqscan reads [Google News RSS](https://news.google.com/rss/search) for `"<name>" (security OR breach OR encryption OR hack OR cyber)`. If that returns nothing relevant, it tries the [GDELT DOC API](https://api.gdeltproject.org/), then the same two feeds for recent post-quantum news. Items need a title, an http(s) link, a source, and a date. Nothing is filled in when a field is missing.

Company stories are kept only when the title looks like a security story. The fallback feed is labeled as general post-quantum news so it is not attributed to the company.

Results are cached in memory for three hours. The server refreshes the curated names in the background on startup and every three hours. User lookups are not written to disk.

Google's RSS terms restrict how that feed may be used. If you run this publicly, read them and switch the fetcher off if you need to.

## Explain (optional, off by default)

Set `SURPLUS_API_KEY` to show an "Explain this" button. The server calls the OpenAI-compatible API at `https://api.surplusintelligence.ai/v1` with `github.com/openai/openai-go` (`option.WithBaseURL`). The model defaults to `claude-sonnet-4.6` and can be changed with `SURPLUS_MODEL`.

The key stays on the server. The prompt contains the finished scan fields and the news headlines only, and it tells the model the grade is already decided. Outputs are cached in memory by domain plus result, rate-limited, and dropped with the process. If the call fails, the page says explain is unavailable. It never invents a grade.

Without the key, the button is not shown. A line says explain is off.

## Safety

- Public hostnames only. Raw IPs, localhost, single-label names, and suffixes such as `.local`, `.internal`, `.home`, `.corp` are refused.
- DNS answers that include any non-public address are refused (private, loopback, link-local, CGNAT, documentation, reserved, IPv6 ULA).
- The TCP connection is pinned to the address that passed that check, so a rebinding answer cannot swap in a private IP at dial time. The dialer checks the IP again.
- 8 checks per minute per client IP, 60 per minute overall. Explain is tighter.
- Successful checks are cached in memory for 15 minutes. Errors for 2 minutes. Nothing else is stored.
- User lookups are not written to the access log; the path is redacted.

Behind Fly or Render, set `TRUSTED_PROXY=1` so rate limits use `Fly-Client-IP` or the first `X-Forwarded-For` hop. Leave it unset when the process is exposed directly.

## Run locally

Go 1.27 or newer:

```bash
go test ./...          # includes live handshakes to cloudflare.com and tls-v1-2.badssl.com
go test -short ./...   # no network
go run ./cmd/scan -tranco-n 500
go run ./cmd/pqscan
```

Open http://localhost:8080. The form runs a live check. Wall cards open the daily result.

Environment is in `.env.example`. `PUBLIC_URL` is optional; without it, permalinks and Open Graph URLs use the request host.

## Deploy on Vercel

The site is one Go function. `api/index.go` exports `Handler`, and `vercel.json` rewrites every path to it. Templates, static files, and the committed scan JSON are compiled in with `go:embed`. The function does not write to disk.

Create the Vercel project from this GitHub repo after the config is on `main`. Leave the framework preset on Other. The Go preset looks for a long-running server in `main.go` and will not use this function.

| Setting | Value |
| --- | --- |
| Framework preset | Other |
| Root directory | repository root (`.`) |
| Build command | empty. Leave the install command empty too. Vercel builds `api/index.go` itself. The Go version comes from the `go` line in `go.mod` (`1.27.4`). |
| Output / install | leave empty |
| Environment variables | `PUBLIC_URL` = the production URL, no trailing slash. `TRUSTED_PROXY` = `1` (also turned on automatically when Vercel sets `VERCEL=1`). Leave `SURPLUS_API_KEY` unset so Explain stays off. |

`vercel.json` sets `maxDuration` to 60 seconds. A single check uses an 8 second handshake budget plus at most a few seconds for news, inside a 20 second request limit, so it finishes inside the function. A list of many hostnames that are not already in the saved scan can still run long; that page is the one that can hit the limit.

The in-memory cache and the per-IP rate limit live in the function instance. A cold start has an empty cache, and two instances do not share counters. That is expected. Nothing about a lookup is written down.

The daily GitHub Action scans and commits `data/*.json` to `main`. If the Vercel project deploys that branch, the push rebuilds the function with the new JSON. The scanner itself does not run on Vercel: it is too long and it has to write the files.

`go run ./cmd/pqscan` is unchanged. It reads `data/` from disk and listens on `PORT` (default 8080).

### What does not work on Vercel

- `cmd/scan` and any other write to the scan JSON. Use the GitHub Action.
- A shared rate limit or cache across instances.
- The background news warmer. News is fetched when a result page asks, then kept in that instance.
- Explain, unless you later set `SURPLUS_API_KEY`. The key is optional and stays off the browser.
- A bulk list of hosts the scan has never seen, if they are all slow. One check is sized to finish; twenty cold handshakes might not.

### Fly.io

One container is enough: the Go process serves the pages, the API, and the images. The leaderboard is the JSON baked into the image, so a new daily scan shows up after the next deploy.

```bash
# Install flyctl, then from this directory:
fly launch --no-deploy   # keep the fly.toml in the repo, or let Fly write one
fly secrets set PUBLIC_URL=https://<your-app>.fly.dev TRUSTED_PROXY=1
# optional:
fly secrets set SURPLUS_API_KEY=inf_... SURPLUS_MODEL=claude-sonnet-4.6
fly deploy
```

`fly.toml` expects the app name `pqscan`, 256 MB, and `/healthz`. Rename the app if that name is taken.

### Render

`render.yaml` is a Docker web service on the free plan. In the dashboard, create the service from the repo, set `PUBLIC_URL` to the Render URL, leave `TRUSTED_PROXY` at `1`, and set `SURPLUS_API_KEY` only if you want Explain. Do not put the key in the file.

### Daily scan

`.github/workflows/scan.yml` runs at 11:15 UTC and on demand. It needs `contents: write` so it can commit `data/leaderboard.json`, `data/history.json`, `data/switch.json`, and `data/switch_history.json`. If Tranco cannot be downloaded, the curated files are still written and the previous counter is left alone. The workflow exits non-zero in that case so a fake percentage is not committed.

On Vercel, that push to `main` starts a new production deploy. The function compiles the JSON in, so the new numbers show up when the deploy finishes. A Fly or Render service still needs its own redeploy after the commit.

## Layout

Pages are server-rendered so the Open Graph tags are in the first HTML response. Static files live in `internal/web` and are embedded in the binary. The Open Graph card is drawn with the [Inter](https://github.com/rsms/inter) font, which is under the SIL Open Font License (`internal/og/fonts/OFL.txt`).

## License

MIT. See `LICENSE`. The Inter font files keep their own license.
