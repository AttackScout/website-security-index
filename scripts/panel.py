"""Builds the fixed panel from a Tranco list (https://tranco-list.eu).

The panel stays the same from day to day so that trends compare like with
like. It is rebuilt only by hand, and the list ID is written in the file.
"""
from __future__ import annotations

import json
import sys
import urllib.request

SIZE = 1000
UA = "website-security-index/1.0 (+https://github.com/AttackScout/website-security-index)"


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8")


def main():
    meta = json.loads(get("https://tranco-list.eu/api/lists/date/latest"))
    list_id = meta["list_id"]
    rows = get(f"https://tranco-list.eu/download/{list_id}/{SIZE}").splitlines()
    domains = [r.split(",", 1)[1].strip().lower() for r in rows if "," in r][:SIZE]
    if len(domains) != SIZE:
        sys.exit(f"expected {SIZE} domains, got {len(domains)}")
    with open("data/panel.txt", "w", encoding="utf-8") as f:
        f.write(f"# Tranco list {list_id} (https://tranco-list.eu/list/{list_id}/{SIZE}), top {SIZE}, created {meta['created_on'][:10]}\n")
        f.write("\n".join(domains) + "\n")
    print(f"panel: {len(domains)} domains from Tranco list {list_id}")


if __name__ == "__main__":
    main()
