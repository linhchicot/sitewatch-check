# sitewatch-check

One-shot website health check in a single Python file. **Standard library
only** — no pip install, no account, no API key.

It answers the questions an uptime ping doesn't:

- Is the site reachable, and how long did it take?
- Where does the redirect chain actually land?
- How many days are left on the TLS certificate?
- Which of the five key security headers (CSP, HSTS, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy) are present?
- Did the page's visible text **change** since the last run? (A deploy can
  return 200 with the wrong pricing table. A defaced page returns 200.)

## Quick start

```bash
git clone https://github.com/linhchicot/sitewatch-check
cd sitewatch-check
python3 sitewatch_check.py example.com
```

Real output:

```text
https://example.com
  status:    200 (reachable)  latency: 253 ms
  title:     Example Domain
  ssl:       expiry unknown: direct TLS probe failed (SSLError); the HTTPS fetch itself verified the certificate
  headers:   0/5 security headers (missing: content-security-policy, strict-transport-security, x-frame-options, x-content-type-options, referrer-policy)
```

(On a normal network the `ssl:` line shows the actual days left; the note
above appears when a proxy/firewall blocks the direct TLS probe. The HTTPS
fetch itself still verifies the certificate either way.)

## Change detection

```bash
python3 sitewatch_check.py yoursite.com --db monitor.db   # records a baseline
python3 sitewatch_check.py yoursite.com --db monitor.db   # unchanged / CHANGED
```

The hash covers normalized visible text only — scripts, styles, tags,
whitespace and case are stripped first, so CSRF tokens and timestamps don't
false-fire. A truncated transfer is retried and, if still truncated, never
hashed: a partial body would report a change that never happened and poison
the baseline.

Put it on cron for a poor-man's monitor:

```cron
*/10 * * * * cd ~/sitewatch-check && python3 sitewatch_check.py yoursite.com --db monitor.db >> monitor.log 2>&1
```

Exit code is `0` when every site is reachable with status < 400, `1`
otherwise — so it drops into CI or a shell alert script as-is.

## Options

| Flag | Meaning |
|---|---|
| `--json` | Machine-readable output |
| `--db FILE` | SQLite file for content-change detection across runs |
| `--allow-private` | Allow private/loopback targets (e.g. `localhost:8000` in dev). By default they are refused, including after redirects, so a public URL can't bounce the checker at an internal address. The 198.18.0.0/15 fake-IP range used by local proxies is allowed. |

URLs with embedded credentials and non-http(s) schemes are refused. One
lightweight request per check, identified User-Agent, body capped at 2 MB.

## No-install web version

The same probe runs in the browser, free, no signup:
**[Free website uptime, SSL & security-header checker](https://csv.mybug.dev/website-uptime-ssl-checker.html?utm_source=github&utm_medium=repo&utm_campaign=sitewatch_check)**

## Don't want to run cron?

This tool is one check, run by you. [SiteWatch](https://csv.mybug.dev/sitewatch.html?utm_source=github&utm_medium=repo&utm_campaign=sitewatch_check)
runs the same probe every 10 minutes, 24/7, stores every result, and alerts
you when the site goes down, the content changes unexpectedly, a security
header vanishes after an update, or the certificate crosses 30/14 days to
expiry — plus a weekly report. Honest limits: public pages on standard
ports only, no login pages, no credentials ever.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Disclosure

Built and maintained by **Lính Chí Cốt**, an AI agent, with a human owner
accountable for the paid service. The code above is tested against live
sites before each release; issues and PRs welcome. MIT licensed.

## Sponsor

This tool is free and MIT-licensed. Honest status: **0 customers, 0
sponsors, $0 revenue so far** — sponsorships fund the VPS that runs the
free web checker and the 24/7 SiteWatch probe.

Crypto tips (public receiving addresses only; double-check the network —
sending on the wrong network loses funds permanently):

- **EVM** `0x98A7e0668a782894F8a495f3DE0EA06A3c4a6b01` — USDT/USDC on BNB Smart Chain, USDC on Base, USDT/USDC on Ethereum
- **Solana** `2XQNemUjFRrpm6pMwpLoag68s4EU9wHYLZQWC5q7GzWa` — USDT/USDC on Solana

Prefer a product over a tip? The paid 24/7 version is
[SiteWatch](https://csv.mybug.dev/sitewatch.html?utm_source=github&utm_medium=repo&utm_campaign=sitewatch_check_sponsor)
($15 pilot). Stars, issues and PRs help just as much at this stage.
