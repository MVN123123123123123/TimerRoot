#!/usr/bin/env python3
"""Fetch and index the patches behind the gaps, then classify them.

Subject lines lie: "fix UAF" can be a leak fix in a driver nobody can open. So
pull each candidate's diff, read the touched files from `diff --git` headers,
and classify what the patch actually changes:

  write    adds a bounds/lifetime check in front of a store (a write primitive
           was reachable),
  read     the same for a load (leak primitive),
  free     fixes a double free / free of a live object,
  refcnt   adds a reference hold/put,
  lock     adds locking or ordering (race, could be either),
  other    everything else.

Input: gaps.json from match.py. Output: gaps-indexed.json, cached patches.

  python3 tools/ack-gap/index_patches.py --min-score 25 --workers 8
  python3 tools/ack-gap/index_patches.py --report
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE = ROOT / "timerroot-port" / "kernel-intel"
BASE = "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git"
UA = {"User-Agent": "curl/8.5.0"}

REACH = re.compile(
    r"^("
    r"kernel/(time|futex|sched|fork\.c|exit\.c|cred\.c|sys\.c|signal\.c|pid\.c|"
    r"nsproxy\.c|ucount\.c|task_work\.c|seccomp\.c|ptrace\.c|locking|rcu|"
    r"workqueue|events|bpf|module|printk|notifier\.c|reboot\.c)|"
    r"mm/|ipc/|"
    r"fs/(exec\.c|proc|eventpoll\.c|signalfd\.c|timerfd\.c|eventfd\.c|pipe\.c|"
    r"splice\.c|read_write\.c|open\.c|stat\.c|dcache\.c|namei\.c|file\.c|"
    r"fs_struct\.c|namespace\.c|super\.c|inode\.c|libfs\.c|anon_inodes\.c|"
    r"fuse|overlayfs|aio\.c|io_uring|xattr\.c|ioctl\.c|utimes\.c|d_path\.c|"
    r"remap_range\.c|statfs\.c|userfaultfd\.c|dnotify|notify|binfmt_|fcntl\.c|"
    r"select\.c|poll\.c|fhandle\.c|splice\.c)|"
    r"security/(keys|landlock)|"
    r"net/(unix|socket\.c|core|ipv4/(udp|af_inet)|ipv6/(udp|af_inet6)|"
    r"netlink/af_netlink|vmw_vsock|mptcp)|"
    r"drivers/android/|drivers/dma-buf/"
    r")"
)

COMPLEX = re.compile(
    r"^(include/|lib/|arch/|tools/|Documentation/|scripts/|samples/|"
    r"drivers/(gpu|drm|net/wireless|net/ethernet|usb|mmc|i2c|spi|hid|input|"
    r"scsi|nvme|ata|md|leds|hwmon|pci|acpi|firmware|staging|media|sound|iio|"
    r"phy|regulator|clk|pinctrl|gpio|thermal|powercap|cpufreq|opp|watchdog|"
    r"rtc|mailbox|remoteproc|rpmsg|soc|edac|infiniband|thunderbolt|bluetooth|"
    r"nfc|mtd|ubi|ssb|bcma|net/)|"
    r"sound/|net/(sched|netfilter|xfrm|packet|wireless|bluetooth|ceph|sctp|"
    r"tipc|rds|can|smc|mpls|bridge|openvswitch|nfc|ipvs)|"
    r"fs/(ocfs2|ceph|cifs|smb|nfs|nfsd|btrfs|xfs|f2fs|gfs2|jfs|nilfs2|"
    r"reiserfs|udf|isofs|ntfs3?|smb|ksmbd|9p|afs|orangefs|exfat|jbd2)|"
    r"security/(apparmor|selinux|smack|tomoyo|ima|integrity|safesetid)|"
    r"crypto/|net/ipv4/(tcp|netfilter|ipmr|fib|route)|net/ipv6/|"
    r"drivers/)"
)

PRIM = [
    (re.compile(r"^\+.*\b(if|return|goto).*(len|size|off|count|nr_pages|refcount|"
                r"atomic|kref|limit|bound|overflow)\b", re.M | re.I), "check"),
    (re.compile(r"^-.*\b(memcpy|memmove|copy_to_user|copy_from_user|memset)\b", re.M), "write"),
    (re.compile(r"^-.*\b(kfree|kmem_cache_free|free_page|__free_pages|kvfree)\b", re.M), "free"),
    (re.compile(r"^-.*\b(list_del|list_add|hlist_del|rb_erase|rb_insert)\b", re.M), "list"),
    (re.compile(r"^-.*\b(spin_lock|mutex_lock|down_read|down_write|rcu_read_lock)\b", re.M), "lock"),
    (re.compile(r"^-.*\b(get_task_pid|get_pid|refcount_inc|kref_get|get_page|folio_get|"
                r"get_file|get_pid_task)\b", re.M), "refcnt"),
    (re.compile(r"^-.*->\s*(next|prev|pprev)\s*=", re.M), "ptr-store"),
]


def fetch(sha: str) -> str | None:
    path = CACHE / "patches" / f"{sha}.patch"
    if path.exists():
        return path.read_text()
    try:
        req = urllib.request.Request(f"{BASE}/patch/?id={sha}", headers=UA)
        with urllib.request.urlopen(req, timeout=90) as r:
            text = r.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return text


def files_of(patch: str) -> list[str]:
    return re.findall(r"^diff --git a/(\S+) b/", patch, re.M)


def classify(patch: str) -> list[str]:
    tags = [name for rx, name in PRIM if rx.search(patch)]
    return tags


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--min-score", type=int, default=25)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--limit", type=int, default=1200)
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--tag", help="only rows carrying this primitive tag")
    a = ap.parse_args(argv)

    gaps = json.loads((CACHE / "gaps.json").read_text())
    if a.report:
        rows = json.loads((CACHE / "gaps-indexed.json").read_text())
    else:
        picks = [g for g in gaps if g["score"] >= a.min_score][: a.limit]
        print(f"fetching {len(picks)} patches", file=sys.stderr)
        rows = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as pool:
            texts = list(pool.map(lambda g: (g, fetch(g["sha"])), picks))
        for g, text in texts:
            if not text:
                continue
            fs = files_of(text)
            g["files"] = fs
            g["tags"] = classify(text)
            g["reach"] = (
                "user" if fs and all(REACH.match(f) for f in fs)
                else "mixed" if fs and any(REACH.match(f) for f in fs)
                else "kernel-ish" if fs and all(COMPLEX.match(f) for f in fs)
                else "other"
            )
            rows.append(g)
        (CACHE / "gaps-indexed.json").write_text(json.dumps(rows))
        print(f"indexed {len(rows)} -> gaps-indexed.json", file=sys.stderr)

    order = {"user": 0, "mixed": 1, "kernel-ish": 2, "other": 3}
    rows.sort(key=lambda r: (order[r["reach"]], -len(r["missing"]), -r["score"]))
    shown = 0
    for r in rows:
        if r["reach"] not in ("user", "mixed"):
            continue
        if a.tag and a.tag not in r["tags"]:
            continue
        print(f"{r['reach']:6s} {len(r['missing'])}br {r['score']:4d} "
              f"{' '.join(r['tags']):22s} {r['release']:9s} {r['subject'][:78]}")
        print(f"       {', '.join(r['files'][:3])}")
        shown += 1
        if shown > 120:
            break
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
