#!/usr/bin/env python3
"""Find stable fixes that the Android Common Kernel has not taken yet.

Inputs (all optional to re-derive, all cached):
  timerroot-port/kernel-intel/stable/ChangeLog-*   from fetch_changelogs.py
  /tmp/opencode/ack/<branch>                       blobless clones of ACK

For every commit in a stable release newer than the ACK branch's SUBLEVEL the
script decides "taken" or "not taken" by three independent tests:

  sha      the ACK branch contains the very same commit id (UPSTREAM: cherry-picks
           keep the upstream object id),
  subject  a commit on the branch has the same subject once the cherry-pick
           prefixes are stripped (BACKPORT:/FROMGIT:/UPSTREAM:/FROMLIST:/CHROMIUM:),
  trailer  a commit on the branch mentions the upstream sha in its body,
           which is how long-lived BACKPORTs record their origin.

Anything failing all three is a *gap*: a fix the branch does not have. That is
the exploitable window a future-proof Chillet's Laboratory port lives in — but only if the
bug is reachable without privileges, which is what the score decides.

`--area` narrows to the subsystems an unprivileged process can actually reach
and prints the patch text for review.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE = ROOT / "timerroot-port" / "kernel-intel"
WORKTREES = pathlib.Path("/tmp/opencode/ack")

SERIES = {
    "5.15": "android13-5.15",
    "6.1": "android14-6.1",
    "6.6": "android15-6.6",
    "6.12": "android16-6.12",
    "6.18": "android17-6.18",
}

PREFIX = re.compile(
    r"^(?:UPSTREAM|BACKPORT|BACKPORT-FROMGIT|FROMGIT|FROMLIST|CHROMIUM|ANDROID|FIXUP|NETWORKING)[:!]\s*",
    re.I,
)


def sublevel(text: str) -> int:
    return int(re.search(r"^SUBLEVEL = (\d+)", text, re.M).group(1))


def branch_meta(branch: str) -> dict:
    """Commit ids, subjects and the sha-mention index for one ACK branch."""
    path = CACHE / "ack" / f"{branch}.json"
    if path.exists():
        return json.loads(path.read_text())
    repo = WORKTREES / branch
    if not repo.exists():
        raise SystemExit(f"missing clone {repo}; see tools/ack-gap/README.md")
    raw = subprocess.run(
        ["git", "-C", str(repo), "log", "--format=%H%x1f%s%x1f%B%x1e",
         "refs/heads/" + branch],
        capture_output=True, text=True, check=True,
    ).stdout
    makeup = subprocess.run(
        ["git", "-C", str(repo), "show", f"refs/heads/{branch}:Makefile"],
        capture_output=True, text=True, check=True,
    ).stdout
    base = sublevel(makeup)
    shas, subjects, mentions = {}, {}, {}
    for rec in raw.split("\x1e"):
        rec = rec.strip("\n")
        if not rec:
            continue
        sha, subject, body = rec.split("\x1f", 2)
        norm = PREFIX.sub("", subject.strip())
        # A subject that itself starts with "BACKPORT:" sometimes nests twice.
        norm = PREFIX.sub("", norm).strip().casefold()
        norm = re.sub(r"\s+", " ", norm)
        shas[sha] = subject
        subjects.setdefault(norm, sha)
        for m in re.finditer(r"\b([0-9a-f]{12,40})\b", body):
            mentions.setdefault(m.group(1)[:12], sha)
    meta = {"branch": branch, "base": base, "shas": shas,
            "subjects": subjects, "mentions": mentions}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(meta))
    return meta


ENTRY_RE = re.compile(
    r"^commit ([0-9a-f]{40})\nAuthor:\s*(.*?)\nDate:\s*(.*?)\n\n(.*?)(?=\ncommit [0-9a-f]{40}\n|\Z)",
    re.S | re.M,
)


def parse_changelog(path: pathlib.Path) -> list[dict]:
    out = []
    for m in ENTRY_RE.finditer(path.read_text()):
        sha, author, date, body = m.groups()
        body = "\n".join(
            line[4:] if line.startswith("    ") else line for line in body.splitlines()
        ).strip()
        subject = body.splitlines()[0].strip() if body else ""
        out.append({"sha": sha, "author": author.strip(), "date": date.strip(),
                    "subject": subject, "body": body})
    return out


def taken(meta: dict, entry: dict) -> str | None:
    if entry["sha"] in meta["shas"]:
        return "sha"
    norm = re.sub(r"\s+", " ", PREFIX.sub("", entry["subject"]).strip()).casefold()
    hit = meta["subjects"].get(norm)
    if hit:
        return "subject " + hit[:12]
    hit = meta["mentions"].get(entry["sha"][:12])
    if hit:
        return "trailer " + hit[:12]
    return None


def collect(verbose: bool = False) -> list[dict]:
    gaps: dict[str, dict] = {}
    for series, branch in SERIES.items():
        meta = branch_meta(branch)
        base = meta["base"]
        files = sorted(
            CACHE.glob(f"stable/ChangeLog-{series}.*"),
            key=lambda p: int(p.name.rsplit(".", 1)[1]),
        )
        n_total = n_taken = 0
        for path in files:
            sub = int(path.name.rsplit(".", 1)[1])
            if sub <= base:
                continue
            for e in parse_changelog(path):
                n_total += 1
                e["series"] = series
                e["release"] = f"{series}.{sub}"
                key = e["sha"]
                row = gaps.setdefault(key, {**e, "taken": {}, "missing": []})
                row["taken"][branch] = taken(meta, e)
                if row["taken"][branch] is None:
                    row["missing"].append(branch)
                else:
                    n_taken += 1
        print(f"{series} {branch}: base {series}.{base}, {n_total} stable commits, "
              f"{n_taken} taken, {n_total - n_taken} missing", file=sys.stderr)
    return [g for g in gaps.values() if g["missing"]]


# --- exploitability ----------------------------------------------------------
# Reachable from an unprivileged Android process (uid 2000 shell, or an app):
# no CAP_SYS_ADMIN, no CAP_NET_ADMIN, no unprivileged userns (Android sets
# kernel.unprivileged_userns_clone=0 and denies the userns_create LSM hook).
HOT = {
    "posix-timers": 10, "posix_cpu_timer": 10, "clock_thread_cputime": 9,
    "itimer": 6, "hrtimer": 8, "timerfd": 8, "timer": 4,
    "futex": 9, "epoll": 8, "eventpoll": 8, "signalfd": 7, "eventfd": 6,
    "pipe": 7, "splice": 6, "sendfile": 5, "vmsplice": 6,
    "exec": 8, "fork": 8, "exit": 7, "wait": 6, "ptrace": 6, "seccomp": 6,
    "cred": 9, "capabilit": 8, "setuid": 9, "key": 8, "keyring": 8,
    "sysvipc": 7, "shm": 6, "msg": 6, "sem": 6, "mqueue": 5,
    "memfd": 7, "shmem": 6, "tmpfs": 6, "hugetlb": 5, "mm/": 6,
    "slab": 6, "kmalloc": 5, "page_alloc": 5, "buddy": 4, "vma": 8,
    "uprobe": 5, "perf": 2, "signal": 7, "sched": 6, "cgroup": 3,
    "io_uring": 7, "aio": 4, "binder": 9, "ashmem": 5, "dma-buf": 7,
    "dma_heap": 7, "fuse": 8, "overlayfs": 3, "erofs": 4, "ext4": 4,
    "unix": 7, "af_unix": 8, "socket": 6, "udp": 6, "tcp": 5,
    "netlink": 3, "net/": 3, "tty": 5, "pty": 5, "n_tty": 5, "vt": 2,
    "setxattr": 5, "xattr": 4, "statx": 4, "proc/": 5, "sysfs": 4,
    "namespace": 4, "mount": 2, "userns": 1, "nft": 1, "netfilter": 1,
    "xfrm": 1, "packet": 1, "bluetooth": 1, "wifi": 1, "usb": 1, "gpu": 1,
}
COLD = {
    "netfilter": -8, "nftables": -8, "nft_": -8, "xfrm": -6, "packet": -5,
    "tc ": -5, "bridge": -4, "vhost": -5, "kvm": -5, "xen": -5,
    "drm": -6, "gpu": -6, "infiniband": -8, "rdma": -8, "scsi": -5,
    "nvme": -5, "ata": -5, "usb": -6, "mmc": -5, "i2c": -5, "spi": -5,
    "sound": -6, "alsa": -6, "input": -5, "hid": -5, "wifi": -6,
    "cfg80211": -6, "mac80211": -6, "bluetooth": -6, "nfs": -6,
    "cifs": -6, "ceph": -6, "f2fs": -5, "btrfs": -3, "xfs": -3,
    "acpi": -7, "efi": -6, "pci": -8, "watchdog": -6, "clk": -6,
    "regulator": -6, "pinctrl": -6, "gpio": -6, "thermal": -6,
    "power": -4, "cpufreq": -6, "deadlock": -5, "lockdep": -5,
    "memory leak": -6, "spam": -7, "typo": -9, "comment": -8, "docs": -7,
    "selftest": -4, "kunit": -4, "dt-bindings": -8, "MAINTAINERS": -8,
}
CRASH = {
    "use-after-free": 12, "use after free": 12, "uaf": 10,
    "double free": 12, "double-free": 12, "free of": 6,
    "out-of-bounds write": 12, "out of bounds write": 12,
    "slab-out-of-bounds": 11, "oob write": 11, "buffer overflow": 10,
    "stack-out-of-bounds": 9, "wild pointer": 9, "dangling": 8,
    "type confusion": 9, "integer overflow": 7, "overflow": 3,
    "refcount": 8, "reference count": 7, "uninitialized": 6,
    "memory corruption": 10, "info leak": 5, "information leak": 5,
    "kasan": 4, "race": 5, "race condition": 6, "double fetch": 6,
    "leak": -1, "warning": -5, "oops": 2, "panic": 2, "corrupt": 4,
}


def score(row: dict) -> int:
    blob = (row["subject"] + "\n" + row["body"]).casefold()
    s = 0
    for kw, w in CRASH.items():
        if kw in blob:
            s += w
    for kw, w in HOT.items():
        if kw in blob:
            s += w
    for kw, w in COLD.items():
        if kw in blob:
            s += w
    # A fix that is missing on every branch is far more valuable than one
    # Google will pick up next week anyway.
    s += 4 * len(row["missing"])
    return s


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--min-score", type=int, default=0)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--patch", metavar="SHA", help="print the stable patch for one sha")
    a = ap.parse_args(argv)

    if a.patch:
        import urllib.request

        url = f"https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/patch/?id={a.patch}"
        req = urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0"})
        print(urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "replace"))
        return 0

    rows = collect()
    for r in rows:
        r["score"] = score(r)
    rows.sort(key=lambda r: (-r["score"], -len(r["missing"]), r["release"]))
    out = CACHE / "gaps.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, indent=1))
    print(f"{len(rows)} gaps -> {out}", file=sys.stderr)
    if a.json:
        print(json.dumps(rows[: a.top], indent=1))
        return 0
    for r in rows[: a.top]:
        if r["score"] < a.min_score:
            break
        print(f"{r['score']:4d} {r['release']:9s} {len(r['missing'])}br {r['sha'][:12]} "
              f"{r['subject'][:100]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
