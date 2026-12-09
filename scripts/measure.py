"""Daily measurement of a fixed panel of popular domains.

Per domain, at most: two DNS TXT lookups (_dmarc and apex), one HEAD on the
home page (following up to three redirects), and one HEAD on
/.well-known/security.txt. No page body is downloaded. Only aggregate
counts leave this script: no per-domain result is written anywhere.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import http.client
import json
import os
import socket
import ssl
import sys
from urllib.parse import urlsplit

import dns.resolver

UA = "website-security-index/1.0 (+https://github.com/AttackScout/website-security-index)"
TIMEOUT = 8
METRICS = ["dmarc_any", "dmarc_reject", "spf", "https", "hsts", "csp", "tls13", "security_txt"]


def txt(resolver, name):
    try:
        return [b"".join(r.strings).decode("utf-8", "replace") for r in resolver.resolve(name, "TXT", lifetime=TIMEOUT)]
    except Exception:
        return []


def head(host, path):
    """One HEAD request over HTTPS. Returns (status, headers, location, tls_version) or None."""
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, 443, timeout=TIMEOUT, context=ctx)
    try:
        conn.request("HEAD", path, headers={"User-Agent": UA, "Accept": "*/*"})
        res = conn.getresponse()
        version = conn.sock.version() if conn.sock else None
        headers = {k.lower(): v for k, v in res.getheaders()}
        return res.status, headers, headers.get("location", ""), version
    except (OSError, ssl.SSLError, http.client.HTTPException, socket.timeout):
        return None
    finally:
        conn.close()


def home(domain):
    """HEAD on https://domain/, following up to three redirects on https."""
    host, path = domain, "/"
    first_tls = None
    for _ in range(4):
        r = head(host, path)
        if r is None:
            return None
        status, headers, location, version = r
        first_tls = first_tls or version
        if 300 <= status < 400 and location:
            u = urlsplit(location if "://" in location else f"https://{host}{location}")
            if u.scheme != "https" or not u.hostname:
                return None
            host, path = u.hostname, (u.path or "/") + (f"?{u.query}" if u.query else "")
            continue
        return {"status": status, "headers": headers, "tls": first_tls, "host": host}
    return None


def classify(dmarc_records, spf_records, page, sec):
    """Turns raw observations into booleans. Pure function."""
    dmarc = next((r for r in dmarc_records if r.strip().lower().startswith("v=dmarc1")), "")
    policy = ""
    for part in dmarc.split(";"):
        k, _, v = part.strip().partition("=")
        if k.strip().lower() == "p":
            policy = v.strip().lower()
    out = {
        "dmarc_any": bool(dmarc),
        "dmarc_reject": policy == "reject",
        "spf": any(r.strip().lower().startswith("v=spf1") for r in spf_records),
        "https": page is not None and page["status"] < 500,
    }
    h = page["headers"] if out["https"] else {}
    max_age = 0
    for part in h.get("strict-transport-security", "").split(";"):
        k, _, v = part.strip().partition("=")
        if k.lower() == "max-age" and v.strip().strip('"').isdigit():
            max_age = int(v.strip().strip('"'))
    out["hsts"] = max_age > 0
    out["csp"] = bool(h.get("content-security-policy"))
    out["tls13"] = out["https"] and page["tls"] == "TLSv1.3"
    out["security_txt"] = bool(sec) and sec[0] == 200 and "text/plain" in sec[1].get("content-type", "")
    return out


def measure(domain, resolver):
    page = home(domain)
    sec = None
    if page is not None:
        r = head(page["host"], "/.well-known/security.txt")
        sec = (r[0], r[1]) if r else None
    return classify(txt(resolver, f"_dmarc.{domain}"), txt(resolver, domain), page, sec)


def aggregate(results):
    n = len(results)
    https = [r for r in results if r["https"]]
    agg = {"domains": n, "https_answering": len(https)}
    for m in ["dmarc_any", "dmarc_reject", "spf", "https"]:
        agg[m] = round(100 * sum(r[m] for r in results) / n, 1) if n else 0.0
    # Web metrics are shares of the domains whose home page answered over HTTPS.
    for m in ["hsts", "csp", "tls13", "security_txt"]:
        agg[m] = round(100 * sum(r[m] for r in https) / len(https), 1) if https else 0.0
    return agg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--panel", default="data/panel.txt")
    ap.add_argument("--history", default="data/history.csv")
    ap.add_argument("--workers", type=int, default=24)
    ap.add_argument("--date", default=dt.date.today().isoformat())
    a = ap.parse_args()
    domains = [d.strip() for d in open(a.panel, encoding="utf-8") if d.strip() and not d.startswith("#")]
    resolver = dns.resolver.Resolver()
    resolver.timeout = resolver.lifetime = TIMEOUT
    with cf.ThreadPoolExecutor(a.workers) as ex:
        results = list(ex.map(lambda d: measure(d, resolver), domains))
    agg = aggregate(results)
    agg = {"date": a.date, **agg}
    cols = ["date", "domains", "https_answering"] + METRICS
    rows = []
    if os.path.exists(a.history):
        rows = [r for r in csv.DictReader(open(a.history, encoding="utf-8")) if r["date"] != a.date]
    rows.append({k: agg[k] for k in cols})
    rows.sort(key=lambda r: r["date"])
    with open(a.history, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    with open("data/latest.json", "w", encoding="utf-8") as f:
        json.dump(agg, f, indent=2)
        f.write("\n")
    print(json.dumps(agg))


if __name__ == "__main__":
    sys.exit(main())
