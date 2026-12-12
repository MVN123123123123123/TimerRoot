#!/usr/bin/env python3
"""Fetch the Linux stable ChangeLogs for releases newer than each ACK branch.

Writes timerroot-port/kernel-intel/stable/ChangeLog-<series>.<sub> and prints
the summary: which ACK branch sits at which stable release, how many releases
behind it is, and the release date of the newest stable of each series.

The Android Common Kernel branches do not simply replay stable: they merge a
stable release, then cherry-pick selected fixes ("UPSTREAM:"/"BACKPORT:"/
"FROMGIT:" prefixes). So the branch's SUBLEVEL is a floor, not a picture of
what is patched — use tools/ack-gap/match.py for that.
"""
from __future__ import annotations

import concurrent.futures
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE = ROOT / "timerroot-port" / "kernel-intel"
CDN = "https://cdn.kernel.org/pub/linux/kernel"
ACK = "https://android.googlesource.com/kernel/common"
UA = {"User-Agent": "curl/8.5.0"}

SERIES = {
    "5.15": ("android13-5.15", "v5.x"),
    "6.1": ("android14-6.1", "v6.x"),
    "6.6": ("android15-6.6", "v6.x"),
    "6.12": ("android16-6.12", "v6.x"),
    "6.18": ("android17-6.18", "v6.x"),
}


def get(url: str, timeout: int = 90) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def versions(series: str) -> list[str]:
    html = get(f"{CDN}/{SERIES[series][1]}/").decode("utf-8", "replace")
    pat = re.compile(rf"ChangeLog-{re.escape(series)}\.(\d+)")
    return sorted({m.group(1) for m in pat.finditer(html)}, key=int)


def sublevel(branch: str) -> int:
    import base64

    text = base64.b64decode(get(f"{ACK}/+/refs/heads/{branch}/Makefile?format=TEXT")).decode()
    return int(re.search(r"^SUBLEVEL = (\d+)", text, re.M).group(1))


def fetch(series: str, sub: str) -> tuple[str, int]:
    path = CACHE / "stable" / f"ChangeLog-{series}.{sub}"
    if path.exists():
        return path.name, path.stat().st_size
    data = get(f"{CDN}/{SERIES[series][1]}/ChangeLog-{series}.{sub}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data.decode("utf-8", "replace"))
    return path.name, len(data)


def main() -> int:
    jobs = []
    for series, (branch, _) in SERIES.items():
        base = sublevel(branch)
        latest = int(versions(series)[-1])
        gap = [v for v in versions(series) if int(v) > base]
        print(f"{series}: ACK {branch} at {series}.{base}, stable {series}.{latest} "
              f"({len(gap)} releases / {int(latest) - base} patches behind)")
        jobs.extend((series, v) for v in gap)
    if not jobs:
        return 0
    print(f"fetching {len(jobs)} ChangeLogs")
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for name, size in pool.map(lambda a: fetch(*a), jobs):
            print(f"  {name} {size // 1024} KiB", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
