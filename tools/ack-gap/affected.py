#!/usr/bin/env python3
"""Decide, per CVE, which ACK branch kernel versions are actually affected.

The CNA record carries the answer directly: `affected[].versions[]` holds
semver ranges ("0 to <6.12.118" affected, "6.12.118 and up" unaffected) plus
the git-introduced commit. Evaluating those ranges against each branch's real
version (5.15.223, 6.1.182, 6.6.144, 6.12.97, 6.18.39) says whether the branch
*can* be vulnerable — independently of whether Google happened to cherry-pick
a fix under another name.

Then intersect with the gap list: affected per the CNA range AND no fix on the
branch = a live hole.

  python3 tools/ack-gap/affected.py
  python3 tools/ack-gap/affected.py --cve CVE-2026-143558
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE = ROOT / "timerroot-port" / "kernel-intel"
VULNS = pathlib.Path("/tmp/opencode/vulns")

BRANCHES = {
    "android13-5.15": (5, 15, 223),
    "android14-6.1": (6, 1, 182),
    "android15-6.6": (6, 6, 144),
    "android16-6.12": (6, 12, 97),
    "android17-6.18": (6, 18, 39),
}


def parse_ver(v: str) -> tuple[int, ...] | None:
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", v.strip())
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)


def wildcard_match(spec: str, ver: tuple[int, ...]) -> bool:
    """`lessThanOrEqual: 6.12.*` means "any 6.12 release"."""
    m = re.match(r"^(\d+)\.(\d+)\.\*$", spec)
    if not m:
        return False
    return ver[0] == int(m.group(1)) and ver[1] == int(m.group(2))


def affected_for(record: dict, ver: tuple[int, ...]) -> bool | None:
    """True/False from the CNA semver ranges, None when the data says nothing.

    The CNA emits ranges as ranges with an explicit start ("7.1" affected) plus
    complements ("0 to <7.1" unaffected) plus per-series "unaffected from the
    fix" bounds ("6.12.121 and up, 6.12.*"). The bounds carry no versionType
    when they are the simple "introduced in X" form, so key off the shape of
    the version string (a 40-hex sha is a git range, semver otherwise).
    """
    verdict: bool | None = None
    affected = record.get("affected") or record.get("containers", {}).get("cna", {}).get("affected") or []
    for aff in affected:
        for v in aff.get("versions") or []:
            if v.get("versionType") == "git":
                continue
            start = v.get("version")
            if not start or parse_ver(start) is None:
                continue
            if ver < parse_ver(start):
                continue
            end_inc = v.get("lessThanOrEqual")
            end_exc = v.get("lessThan")
            if end_exc and parse_ver(end_exc) and ver >= parse_ver(end_exc):
                continue
            if end_inc:
                ev = parse_ver(end_inc)
                if ev:
                    if "*" in end_inc:
                        if ver > (ev[0], ev[1], 10**9):
                            continue
                    elif ver > ev:
                        continue
                elif end_inc.strip() == "*":
                    pass
            status = v.get("status")
            if status == "affected":
                verdict = True
            elif status == "unaffected" and verdict is None:
                verdict = False
    return verdict


def load_vulns() -> list[dict]:
    out = []
    for y in ("2026", "2025"):
        d = VULNS / "cve" / "published" / y
        if not d.exists():
            continue
        for f in sorted(d.glob("CVE-*.json")):
            try:
                out.append(json.loads(f.read_text()))
            except (OSError, ValueError):
                continue
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cve")
    ap.add_argument("--json-out")
    a = ap.parse_args(argv)

    gaps = {r["id"]: r for r in json.loads((CACHE / "cve-gaps.json").read_text())}
    if a.cve:
        recs = [json.loads((VULNS / "cve" / "published" / "2026" / f"{a.cve}.json").read_text())]
    else:
        recs = load_vulns()

    rows = []
    for rec in recs:
        cid = rec.get("cveMetadata", {}).get("cveId", "")
        # Only CVEs whose fix landed after the branch's base are decidable
        # here: for anything older, the stable merge already carried it and
        # there is no gap row to check.
        gap = gaps.get(cid)
        if gap is None:
            continue
        live = []
        for branch, ver in BRANCHES.items():
            if branch not in gap["missing"]:
                continue
            if affected_for(rec, ver):
                live.append(branch)
        if not live:
            continue
        rows.append(
            {
                "id": cid,
                "live": live,
                "files": gap.get("files", []),
                "title": gap.get("title", ""),
                "score": gap.get("gap_score", 0),
                "sha": gap.get("sha", ""),
                "release": gap.get("release", ""),
                "body": (gap.get("body") or "")[:4000],
            }
        )
    rows.sort(key=lambda r: (-len(r["live"]), -r["score"]))
    if a.json_out:
        pathlib.Path(a.json_out).write_text(json.dumps(rows, indent=1))
    if a.cve:
        print(json.dumps(rows, indent=1))
        return 0
    print(f"{len(rows)} CVEs live on at least one ACK branch")
    for r in rows:
        br = ",".join(b.split("-")[1] for b in r["live"])
        print(f"{len(r['live'])} {br:24s} {r['id']:16s} {r['title'][:78]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(__import__("sys").argv[1:]))
