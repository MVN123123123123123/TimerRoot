#!/usr/bin/env python3
"""Shortlist ACK gaps that an unprivileged Android process can reach.

Two inputs: cve-gaps.json (fix + branch coverage + score) and gaps.json (all
stable commits in the window). Prints candidates whose touched files live in a
subsystem reachable from an app or the shell user — kernel/, mm/, ipc/, fs/
(specific files), net/ (specific families), security/, drivers/android/.

Each row: score, CVE (if any), files, title. `--files` prints the paths so a
wrong classification is visible instead of hidden behind a rank.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE = ROOT / "timerroot-port" / "kernel-intel"

REACH = re.compile(
    r"^("
    r"kernel/(time|futex|sched|fork\.c|exit\.c|cred\.c|sys\.c|signal\.c|pid\.c|"
    r"nsproxy\.c|ucount\.c|task_work\.c|workqueue\.c|locking|rcu|bpf|events|"
    r"seccomp\.c|ptrace\.c|groups\.c|capability\.c|kcmp\.c|printk|module)|"
    r"mm/|ipc/|"
    r"fs/(exec\.c|proc|eventpoll\.c|signalfd\.c|timerfd\.c|eventfd\.c|pipe\.c|"
    r"splice\.c|read_write\.c|open\.c|stat\.c|dcache\.c|namei\.c|file\.c|"
    r"fs_struct\.c|namespace\.c|super\.c|inode\.c|libfs\.c|anon_inodes\.c|"
    r"fuse|overlayfs|erofs|ext4|aio\.c|io_uring|xattr\.c|ioctl\.c|utimes\.c|"
    r"d_path\.c|remap_range\.c|statfs\.c|userfaultfd\.c|dnotify|notify|"
    r"posix_acl|binfmt_|fcntl\.c|select\.c|poll\.c|splice\.c|fhandle\.c)|"
    r"security/|"
    r"net/(unix|socket\.c|core|ipv4/(udp|af_inet|tcp)|ipv6/(udp|af_inet6)|"
    r"netlink/af_netlink|vmw_vsock)|"
    r"drivers/android/|drivers/dma-buf/"
    r")"
)
HOTWORD = re.compile(
    r"use-after-free|uaf|out-of-bounds|double free|double-free|type confusion|"
    r"dangling|refcount|freed|corrupt|overflow|race|reorder|lifetime",
    re.I,
)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--files", action="store_true")
    ap.add_argument("--min-branches", type=int, default=4)
    ap.add_argument("--cve", action="store_true", help="only CVE-mapped gaps")
    ap.add_argument("--limit", type=int, default=200)
    a = ap.parse_args(argv)

    rows = json.loads((CACHE / "cve-gaps.json").read_text()) if a.cve else json.loads(
        (CACHE / "gaps.json").read_text()
    )
    out = []
    for r in rows:
        if len(r["missing"]) < a.min_branches:
            continue
        files = r.get("files") or []
        if a.cve:
            hit = [f for f in files if REACH.search(f)]
            if not hit:
                continue
        else:
            hit = [f for f in files if REACH.search(f)] if files else []
            if not hit:
                continue
            if not HOTWORD.search(r["subject"] + " " + r["body"][:2000]):
                continue
        r["hit"] = hit
        out.append(r)
    if a.cve:
        out.sort(key=lambda r: (-len(r["missing"]), -r["gap_score"]))
    else:
        out.sort(key=lambda r: (-len(r["missing"]), -r["score"]))
    for r in out[: a.limit]:
        cid = r.get("id", "-")
        title = r.get("title") or r["subject"]
        print(f"{len(r['missing'])}br {cid:16s} {r['release']:9s} {title[:96]}")
        if a.files:
            for f in r["hit"]:
                print(f"        {f}")
    print(f"\n{len(out)} candidates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(__import__("sys").argv[1:]))
