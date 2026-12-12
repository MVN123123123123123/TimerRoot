#!/usr/bin/env python3
"""Diff Linux stable releases against Android Common Kernel branches.

The Android Common Kernel (ACK) branches cherry-pick fixes daily, so the
useful window is: a fix that landed in a stable release *after* the version
the ACK branch is based on, and that Google has not cherry-picked itself.

`sync`  pulls the stable ChangeLogs for that window and the ACK branch logs.
`rank`  parses both, reports stable commits with no ACK counterpart, scored
        by how reachable the code is from an unprivileged Android process.
`show`  fetches one commit's patch (diff + full message) for review.

Data is cached under timerroot-port/kernel-intel/ (gitignored).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE = ROOT / "timerroot-port" / "kernel-intel"

ACK_REPO = "https://android.googlesource.com/kernel/common"
CDN = "https://cdn.kernel.org/pub/linux/kernel"
STABLE_GIT = "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git"

# series -> (ACK branch, stable series path on cdn)
SERIES = {
    "5.15": ("android13-5.15", "v5.x"),
    "6.1": ("android14-6.1", "v6.x"),
    "6.6": ("android15-6.6", "v6.x"),
    "6.12": ("android16-6.12", "v6.x"),
    "6.18": ("android17-6.18", "v6.x"),
}

UA = {"User-Agent": "curl/8.5.0"}


def get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def get_json(url: str):
    body = get(url)
    if body.startswith(b")]}'"):
        body = body.split(b"\n", 1)[1]
    return json.loads(body)


def cache_path(*parts: str) -> pathlib.Path:
    p = CACHE.joinpath(*parts)
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def list_versions(series: str) -> list[str]:
    cdn_dir = SERIES[series][1]
    html = get(f"{CDN}/{cdn_dir}/").decode("utf-8", "replace")
    pat = re.compile(rf"ChangeLog-{re.escape(series)}\.(\d+)")
    return sorted({m.group(1) for m in pat.finditer(html)}, key=int)


def ack_sublevel(branch: str) -> int:
    """SUBLEVEL of the branch's Makefile, via gitiles."""
    raw = get(f"{ACK_REPO}/+/refs/heads/{branch}/Makefile?format=TEXT")
    import base64

    text = base64.b64decode(raw).decode()
    m = re.search(r"^SUBLEVEL = (\d+)", text, re.M)
    if not m:
        raise SystemExit(f"no SUBLEVEL in {branch}/Makefile")
    return int(m.group(1))


def branch_log(branch: str) -> list[dict]:
    """Every commit on the branch, newest first, cached."""
    path = cache_path("ack", f"{branch}.json")
    if path.exists():
        return json.loads(path.read_text())
    out: list[dict] = []
    start = None
    while True:
        url = f"{ACK_REPO}/+log/refs/heads/{branch}?format=JSON&n=1000"
        if start:
            url += f"&s={start}"
        data = get_json(url)
        batch = data.get("log", [])
        out.extend(batch)
        nxt = data.get("next")
        if not batch or not nxt:
            break
        start = nxt
        print(f"  {branch}: {len(out)} commits", file=sys.stderr)
    path.write_text(json.dumps(out))
    return out


COMMIT_RE = re.compile(r"^commit ([0-9a-f]{40})$", re.M)


def changelog(series: str, sub: str) -> str:
    path = cache_path("stable", f"ChangeLog-{series}.{sub}")
    if path.exists():
        return path.read_text()
    text = get(f"{CDN}/{SERIES[series][1]}/ChangeLog-{series}.{sub}").decode("utf-8", "replace")
    path.write_text(text)
    return text


ENTRY_RE = re.compile(
    r"^commit ([0-9a-f]{40})\nAuthor:\s*(.*?)\nDate:\s*(.*?)\n\n(.*?)(?=\ncommit [0-9a-f]{40}\n|\Z)",
    re.S | re.M,
)


def parse_changelog(text: str) -> list[dict]:
    out = []
    for m in ENTRY_RE.finditer(text):
        sha, author, date, body = m.groups()
        body = "\n".join(
            line[4:] if line.startswith("    ") else line for line in body.splitlines()
        )
        lines = body.strip().splitlines()
        subject = lines[0].strip() if lines else ""
        out.append(
            {
                "sha": sha,
                "author": author.strip(),
                "date": date.strip(),
                "subject": subject,
                "body": body.strip(),
            }
        )
    return out


MARKERS = (
    "UPSTREAM:",
    "BACKPORT:",
    "FROMGIT:",
    "FROMLIST:",
    "ANDROID:",
    "CHROMIUM:",
    "FIXUP:",
    "Revert \"",
)


def norm_subject(s: str) -> str:
    prev = None
    while prev != s:
        prev = s
        s = s.strip()
        for m in MARKERS:
            if s.startswith(m):
                s = s[len(m) :].strip()
        if s.startswith("BACKPORT:"):
            s = s[len("BACKPORT:") :].strip()
    return re.sub(r"\s+", " ", s).casefold()


def cmd_sync(args) -> int:
    CACHE.mkdir(parents=True, exist_ok=True)
    for series, (branch, _) in SERIES.items():
        base = ack_sublevel(branch)
        versions = [v for v in list_versions(series) if int(v) > base]
        print(f"{series} {branch}: base {series}.{base}, {len(versions)} newer releases")
        for v in versions:
            changelog(series, v)
        log = branch_log(branch)
        print(f"  {branch}: {len(log)} commits cached")
    return 0


# --- ranking -----------------------------------------------------------------

# Reachability from an unprivileged Android process. Anything that needs
# CAP_SYS_ADMIN / CAP_NET_ADMIN or an unprivileged user namespace is out:
# Android turns unprivileged userns off (kernel.unprivileged_userns_clone=0,
# and since 5.15 also the ANDROID_KABI / SELinux `userns` guard), so
# nftables, netfilter, tc, and most topology / device hotplug paths are only
# reachable through a vendor daemon, not from an app.
GOOD_AREAS = {
    "posix-timers": 6, "sched": 3, "kernel/time": 6, "hrtimer": 6,
    "kernel/futex": 6, "futex": 6, "fs/eventpoll": 6, "epoll": 6,
    "signalfd": 5, "timerfd": 5, "eventfd": 4, "pipe": 4,
    "kernel/exit": 5, "fork": 5, "exec": 6, "signal": 5,
    "kernel/cred": 6, "credentials": 6, "key": 5, "keys/": 5,
    "ipc/": 5, "msg": 4, "shm": 4, "sem": 4,
    "tmpfs": 4, "shmem": 4, "memfd": 5, "proc": 4, "sysfs": 3,
    "ptrace": 4, "seccomp": 4, "prctl": 4, "capabilities": 5,
    "fuse": 6, "erofs": 3, "ext4": 3, "overlayfs": 2, "fs/namespace": 2,
    "io_uring": 5, "aio": 3, "block": 2, "binder": 6, "ashmem": 4,
    "dma-buf": 5, "dma_heap": 5, "ion": 3,
    "tty": 3, "pty": 3, "n_tty": 3, "vt": 1, "console": 1,
    "net/unix": 5, "af_unix": 5, "net/socket": 4, "net/ipv4": 3,
    "net/ipv6": 3, "net/core": 3, "udp": 4, "tcp": 3, "packet": 1,
    "netlink": 2, "netfilter": 1, "nftables": 1, "xfrm": 1,
    "bluetooth": 2, "wifi": 2, "cfg80211": 1, "mac80211": 1,
    "usb": 1, "gpu": 1, "drm": 1, "sound": 1, "alsa": 2,
    "input": 2, "hid": 2, "i2c": 1, "spi": 1, "mmc": 1,
    "virtio": 2, "vsock": 3, "9p": 2, "nfs": 1, "cifs": 1,
}

BAD_AREAS = {
    "netfilter": -6, "nftables": -6, "xfrm": -5, "packet": -4,
    "tc": -4, "bridge": -3, "wireguard": -2, "vhost": -3,
    "kvm": -3, "xen": -3, "hyperv": -3, "drm": -4, "gpu": -4,
    "infiniband": -5, "rdma": -5, "scsi": -3, "nvme": -3,
    "ata": -3, "usb": -4, "mmc": -3, "i2c": -3, "spi": -3,
    "sound": -3, "alsa": -3, "input": -3, "hid": -3,
    "wifi": -4, "cfg80211": -4, "mac80211": -4, "bluetooth": -4,
    "net/wireless": -4, "ethernet": -3, "phy": -3, "can": -3,
    "mtd": -3, "ubi": -3, "jffs2": -3, "nfs": -3, "cifs": -4,
    "ceph": -4, "f2fs": -2, "btrfs": -1, "xfs": -1,
    "platform": -2, "acpi": -4, "efi": -3, "pci": -5,
    "watchdog": -3, "clk": -3, "regulator": -3, "pinctrl": -3,
    "gpio": -3, "thermal": -3, "power": -2, "cpufreq": -3,
}

CRASH = [
    ("use-after-free", 10), ("use after free", 10), ("uaf", 8),
    ("double free", 10), ("double-free", 10),
    ("out-of-bounds write", 10), ("out of bounds write", 10),
    ("slab-out-of-bounds", 9), ("oob write", 9), ("buffer overflow", 8),
    ("stack overflow", 6), ("integer overflow", 6), ("overflow", 3),
    ("type confusion", 8), ("wild pointer", 7), ("dangling", 7),
    ("refcount", 6), ("reference count", 5), ("use of uninitialized", 5),
    ("uninitialized", 4), ("memory corruption", 8), ("memory leak", 0),
    ("info leak", 5), ("information leak", 5), ("kasan", 3),
    ("race", 4), ("deadlock", -3), ("warning", -3), ("spam", -5),
    ("lockdep", -4), ("comment", -8), ("typo", -8), ("docs", -6),
    ("build", -3), ("compiler", -3), ("selftest", -1),
]

# Files that only exist inside a driver or a subsystem the GKI kernel either
# does not build or that an app cannot reach.
SKIP_PATH = re.compile(
    r"^(drivers/(gpu|drm|net/wireless|net/ethernet|usb|mmc|i2c|spi|hid|input|"
    r"scsi|nvme|ata|md|leds|hwmon|pci|acpi|firmware|staging|media|sound|"
    r"iio|phy|regulator|clk|pinctrl|gpio|thermal|powercap|cpufreq|opp|"
    r"watchdog|rtc|mailbox|remoteproc|rpmsg|soc|edac|hwtracing|perf|"
    r"virtio|vhost|infiniband|thunderbolt|fpga|memory|firmware)|"
    r"arch/|tools/|Documentation/|samples/|scripts/)"
)


def score(entry: dict) -> int:
    blob = (entry["subject"] + "\n" + entry["body"][:4000]).casefold()
    s = 0
    for kw, w in CRASH:
        if kw in blob:
            s += w
    for area, w in GOOD_AREAS.items():
        if area in blob:
            s += w
    for area, w in BAD_AREAS.items():
        if area in blob:
            s += w
    return s


def cmd_rank(args) -> int:
    rows = []
    for series, (branch, _) in SERIES.items():
        base = ack_sublevel(branch)
        ack = branch_log(branch)
        have = {norm_subject(c["message"].splitlines()[0]) for c in ack if c.get("message")}
        base_blob = json.dumps(ack).casefold()
        versions = sorted(
            [v for v in list_versions(series) if int(v) > base], key=int
        )
        total = 0
        missed = 0
        for v in versions:
            for e in parse_changelog(changelog(series, v)):
                total += 1
                ns = norm_subject(e["subject"])
                if ns in have or e["sha"] in base_blob:
                    continue
                missed += 1
                e["series"] = series
                e["release"] = f"{series}.{v}"
                e["branch"] = branch
                e["score"] = score(e)
                rows.append(e)
        print(
            f"{series} ({branch}, base {series}.{base}): {total} stable commits in window, "
            f"{missed} with no ACK match",
            file=sys.stderr,
        )
    rows.sort(key=lambda r: -r["score"])
    out = cache_path("ranked.json")
    out.write_text(json.dumps(rows, indent=1))
    print(f"wrote {out} ({len(rows)} rows)")
    for r in rows[: args.top]:
        print(f"{r['score']:4d} {r['release']:10s} {r['sha'][:12]} {r['subject'][:96]}")
    return 0


def cmd_show(args) -> int:
    url = f"{STABLE_GIT}/patch/?id={args.sha}"
    print(get(url).decode("utf-8", "replace"))
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sync")
    r = sub.add_parser("rank")
    r.add_argument("--top", type=int, default=60)
    s = sub.add_parser("show")
    s.add_argument("sha")
    a = ap.parse_args(argv)
    return {"sync": cmd_sync, "rank": cmd_rank, "show": cmd_show}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
