#!/usr/bin/env python3
"""Fetch the fix patch for one or more CVE gaps.

  python3 tools/ack-gap/patch.py CVE-2026-99942 CVE-2026-99040
  python3 tools/ack-gap/patch.py --sha 221d4fc53dc6

Patches come from git.kernel.org's stable tree (`/patch/?id=`), cached under
timerroot-port/kernel-intel/patches/<sha>.patch. `--stat` prints the diffstat
and the fix commit's message instead of the whole diff.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE = ROOT / "timerroot-port" / "kernel-intel"
BASE = "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git"
UA = {"User-Agent": "curl/8.5.0"}


def fetch(sha: str) -> str:
    path = CACHE / "patches" / f"{sha}.patch"
    if path.exists():
        return path.read_text()
    req = urllib.request.Request(f"{BASE}/patch/?id={sha}", headers=UA)
    text = urllib.request.urlopen(req, timeout=90).read().decode("utf-8", "replace")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return text


def cve_to_shas(ids: list[str]) -> dict[str, list[str]]:
    rows = json.loads((CACHE / "cve-gaps.json").read_text())
    idx = {r["id"]: r for r in rows}
    out = {}
    for cid in ids:
        row = idx.get(cid)
        if not row:
            print(f"{cid}: not in cve-gaps.json", file=sys.stderr)
            continue
        out[cid] = [v["sha"] for v in row["variants"]]
    return out


def summarize(text: str, limit: int = 0) -> str:
    if not limit:
        return text
    lines = text.splitlines()
    # header message, then the hunk headers only
    head, diff = [], []
    for i, line in enumerate(lines):
        if line.startswith("diff --git"):
            diff = lines[i:]
            break
        head.append(line)
    keep = [l for l in diff if l.startswith(("diff --git", "@@", "---", "+++"))]
    return "\n".join(head + keep)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cves", nargs="*")
    ap.add_argument("--sha")
    ap.add_argument("--stat", action="store_true")
    a = ap.parse_args(argv)

    targets: list[tuple[str, str]] = []
    if a.sha:
        targets.append((a.sha[:16], a.sha))
    for cid, shas in cve_to_shas(a.cves).items():
        for sha in shas:
            targets.append((cid, sha))

    for label, sha in targets:
        try:
            text = fetch(sha)
        except Exception as exc:  # noqa: BLE001 - network edge
            print(f"== {label} {sha}: {exc}", file=sys.stderr)
            continue
        print(f"===== {label} {sha} =====")
        print(summarize(text, 60) if a.stat else text)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
