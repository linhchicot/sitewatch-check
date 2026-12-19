#!/usr/bin/env python3
"""sitewatch-check: one-shot website health check, Python stdlib only.

Checks HTTP status, redirect chain, response time, page title, TLS
certificate days left, five security headers, and (optionally) whether the
page's normalized text changed since the last run.

Usage:
    python3 sitewatch_check.py example.com
    python3 sitewatch_check.py https://example.com/pricing --json
    python3 sitewatch_check.py example.com --db monitor.db   # change detection

Exit code: 0 if every site is reachable with status < 400, 1 otherwise,
2 on usage/validation errors.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
]
USER_AGENT = "sitewatch-check/1.0 (+https://github.com/linhchicot/sitewatch-check)"
MAX_BODY = 2_000_000
MAX_REDIRECTS = 5


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"only http/https URLs are supported: {raw!r}")
    if parts.username or parts.password:
        raise ValueError("URLs with embedded credentials are refused")
    if not parts.hostname:
        raise ValueError(f"no hostname in URL: {raw!r}")
    if not parts.path:
        parts = parts._replace(path="/")  # avoid a pointless 308 from most CDNs
    return urllib.parse.urlunsplit(parts)


_FAKE_IP_RANGE = ipaddress.ip_network("198.18.0.0/15")  # benchmarking range,
# widely reused as fake-IP by local proxies (Clash etc.); not a real target.


def _ip_is_internal(ip) -> bool:
    if isinstance(ip, ipaddress.IPv4Address) and ip in _FAKE_IP_RANGE:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def host_is_private(hostname: str) -> bool:
    """True if hostname is, or resolves to, an internal address."""
    try:
        return _ip_is_internal(ipaddress.ip_address(hostname))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False  # let the fetch surface the DNS error
    for info in infos:
        try:
            if _ip_is_internal(ipaddress.ip_address(info[4][0])):
                return True
        except ValueError:
            continue
    return False


def normalized_hash(html: str) -> str:
    """Hash of visible text only, so CSRF tokens/timestamps don't false-fire."""
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip().lower()
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_title(html: str) -> str | None:
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
    if not m:
        return None
    return re.sub(r"\s+", " ", m.group(1)).strip() or None


def header_score(headers: dict) -> dict:
    lower = {k.lower() for k in headers}
    present = [h for h in SECURITY_HEADERS if h in lower]
    missing = [h for h in SECURITY_HEADERS if h not in lower]
    return {"score": f"{len(present)}/{len(SECURITY_HEADERS)}",
            "present": present, "missing": missing}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url: str, allow_private: bool, timeout: float = 15.0):
    """Fetch following redirects manually so the chain can be reported."""
    opener = urllib.request.build_opener(_NoRedirect)
    redirects, visited = [], set()
    current = url
    start = time.monotonic()
    for _ in range(MAX_REDIRECTS + 1):
        if current in visited:
            raise ValueError(f"redirect loop at {current}")
        visited.add(current)
        parts = urllib.parse.urlsplit(current)
        if not allow_private and host_is_private(parts.hostname):
            raise ValueError(
                f"{parts.hostname} resolves to a private address; "
                "pass --allow-private if you really mean to check it")
        status, headers, body, truncated = None, {}, b"", False
        last_exc = None
        for attempt in range(3):  # retry truncated transfers / dropped conns
            # Fresh Request per attempt: urllib mutates it (proxy handling),
            # and reusing a mutated request can loop through some proxies.
            req = urllib.request.Request(current, headers={
                "User-Agent": USER_AGENT, "Accept-Encoding": "identity"})
            try:
                resp = opener.open(req, timeout=timeout)
                status, headers = resp.status, dict(resp.headers.items())
                try:
                    body, truncated = resp.read(MAX_BODY), False
                except http.client.IncompleteRead as e:
                    body, truncated = e.partial, True
                resp.close()
            except urllib.error.HTTPError as e:
                # Includes 3xx: _NoRedirect turns redirects into HTTPError.
                status = e.code
                headers = dict(e.headers.items()) if e.headers else {}
                try:
                    body, truncated = e.read(MAX_BODY), False
                except Exception:
                    body, truncated = b"", True
            except (urllib.error.URLError, OSError,
                    http.client.HTTPException) as e:
                last_exc, status = e, None
                continue
            if not truncated and (body or status in (301, 302, 303, 307, 308)):
                break
        if status is None:
            raise last_exc
        location = headers.get("Location") or headers.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            redirects.append({"status": status, "url": current})
            current = normalize_url(urllib.parse.urljoin(current, location))
            continue
        latency_ms = round((time.monotonic() - start) * 1000)
        return current, status, headers, body, redirects, latency_ms, truncated
    raise ValueError(f"more than {MAX_REDIRECTS} redirects from {url}")


def ssl_days_left(hostname: str, port: int = 443, timeout: float = 10.0):
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
            cert = tls.getpeercert()
    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    expires = expires.replace(tzinfo=timezone.utc)
    return (expires - datetime.now(timezone.utc)).days


def check(url: str, allow_private: bool = False, db: sqlite3.Connection | None = None) -> dict:
    url = normalize_url(url)
    final, status, headers, body, redirects, latency_ms, truncated = fetch(url, allow_private)
    html = body.decode("utf-8", "replace")
    result = {
        "url": final,
        "ok": status < 400,
        "status": status,
        "latency_ms": latency_ms,
        "title": extract_title(html),
        "redirects": redirects,
        "security_headers": header_score(headers),
        "ssl_days_left": None,
        "content_hash": None if truncated else normalized_hash(html),
        "truncated": truncated,
    }
    parts = urllib.parse.urlsplit(final)
    if parts.scheme == "https":
        try:
            result["ssl_days_left"] = ssl_days_left(parts.hostname, parts.port or 443)
        except Exception as e:
            # The HTTPS fetch above already verified the certificate chain
            # (urllib refuses expired/invalid certs), so a failed *direct*
            # probe usually means a proxy/firewall blocks raw sockets.
            # Report it as unknown, not as a site problem.
            result["ssl_note"] = (f"expiry unknown: direct TLS probe failed "
                                  f"({type(e).__name__}); the HTTPS fetch itself "
                                  f"verified the certificate")
    if db is not None and truncated:
        # Never hash a partial body: it would report a change that
        # never happened and poison the stored baseline.
        result["change"] = "unknown (truncated transfer, baseline kept)"
    elif db is not None:
        row = db.execute("SELECT hash FROM pages WHERE url=?", (final,)).fetchone()
        db.execute(
            "INSERT INTO pages(url,hash) VALUES(?,?) "
            "ON CONFLICT(url) DO UPDATE SET hash=excluded.hash",
            (final, result["content_hash"]))
        db.commit()
        result["change"] = ("baseline recorded" if row is None
                            else "unchanged" if row[0] == result["content_hash"]
                            else "CHANGED")
    return result


def print_human(r: dict) -> None:
    print(f"{r['url']}")
    print(f"  status:    {r['status']} ({'reachable' if r['ok'] else 'PROBLEM'})"
          f"  latency: {r['latency_ms']} ms")
    if r["title"]:
        print(f"  title:     {r['title']}")
    if r["redirects"]:
        chain = " -> ".join(str(x["status"]) for x in r["redirects"])
        print(f"  redirects: {chain} -> {r['status']}")
    if r.get("ssl_days_left") is not None:
        warn = "  <-- renew soon" if r["ssl_days_left"] < 30 else ""
        print(f"  ssl:       {r['ssl_days_left']} days left{warn}")
    elif r.get("ssl_note"):
        print(f"  ssl:       {r['ssl_note']}")
    sh = r["security_headers"]
    print(f"  headers:   {sh['score']} security headers"
          + (f" (missing: {', '.join(sh['missing'])})" if sh["missing"] else ""))
    if "change" in r:
        print(f"  content:   {r['change']}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("urls", nargs="+", help="sites to check, e.g. example.com")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--db", metavar="FILE",
                    help="sqlite file for content-change detection across runs")
    ap.add_argument("--allow-private", action="store_true",
                    help="allow checking private/loopback addresses (e.g. localhost)")
    args = ap.parse_args(argv)

    db = None
    if args.db:
        db = sqlite3.connect(args.db)
        db.execute("CREATE TABLE IF NOT EXISTS pages(url TEXT PRIMARY KEY, hash TEXT)")

    results, exit_code = [], 0
    for raw in args.urls:
        try:
            r = check(raw, allow_private=args.allow_private, db=db)
        except (ValueError, urllib.error.URLError, OSError) as e:
            r = {"url": raw, "ok": False, "error": str(e)}
        results.append(r)
        if not r["ok"]:
            exit_code = 1
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            if "error" in r:
                print(f"{r['url']}\n  ERROR: {r['error']}")
            else:
                print_human(r)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
