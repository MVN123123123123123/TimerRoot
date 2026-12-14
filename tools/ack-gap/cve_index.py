#!/usr/bin/env python3
"""Index kernel CNA CVE records and intersect them with the ACK gap list.

The Linux kernel CNA publishes one directory per year in
https://git.kernel.org/pub/scm/linux/security/vulns.git under
cve/published/<year>/CVE-<year>-<id>{,.json,.dyad}. The .json carries the
description, the affected version ranges and the fix commit ids; the .dyad
file carries the vulnerable:fixed commit pairs per release branch.

Join those fix ids with match.py's "this fix is not on the ACK branch" list
and you get the shortlist that matters: a security-grade bug, with a public
fix, that the Android Common Kernel does not carry.

  python3 tools/ack-gap/cve_index.py --repo /tmp/opencode/vulns --years 2025 2026
  python3 tools/ack-gap/cve_index.py --join
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
CACHE = ROOT / "timerroot-port" / "kernel-intel"

# Directories whose fixes an unprivileged Android process can reach. A bug
# outside these needs a privileged caller (root daemon, modem, wifi firmware),
# which is not the Chillet's Laboratory model.
REACHABLE = {
    "kernel/fork.c", "kernel/exit.c", "kernel/exec_domain.c", "kernel/cred.c",
    "kernel/sys.c", "kernel/signal.c", "kernel/posix-timers.c",
    "kernel/time/posix-cpu-timers.c", "kernel/time/posix-clock.c",
    "kernel/time/itimer.c", "kernel/time/hrtimer.c", "kernel/time/timer.c",
    "kernel/time/posix-stubs.c", "kernel/time/clockevents.c",
    "kernel/futex/", "kernel/futex.c", "kernel/sched/", "kernel/events/",
    "kernel/kcmp.c", "kernel/seccomp.c", "kernel/ptrace.c", "kernel/pid.c",
    "kernel/pid_namespace.c", "kernel/nsproxy.c", "kernel/utsname.c",
    "kernel/groups.c", "kernel/capability.c", "kernel/ucount.c",
    "kernel/sys_ni.c", "kernel/bpf/", "kernel/task_work.c",
    "kernel/notifier.c", "kernel/reboot.c", "kernel/cgroup/",
    "kernel/module/", "kernel/kallsyms.c", "kernel/printk/",
    "kernel/locking/", "kernel/rcu/", "kernel/workqueue.c",
    "mm/", "ipc/", "fs/exec.c", "fs/proc/", "fs/eventpoll.c",
    "fs/signalfd.c", "fs/timerfd.c", "fs/eventfd.c", "fs/pipe.c",
    "fs/splice.c", "fs/read_write.c", "fs/open.c", "fs/stat.c",
    "fs/dcache.c", "fs/namei.c", "fs/file.c", "fs/fs_struct.c",
    "fs/namespace.c", "fs/pnode.c", "fs/mount.h", "fs/super.c",
    "fs/inode.c", "fs/libfs.c", "fs/sysfs/", "fs/tmpfs", "mm/shmem.c",
    "fs/anon_inodes.c", "fs/fuse/", "fs/overlayfs/", "fs/erofs/",
    "fs/ext4/", "fs/userfaultfd.c", "fs/io_uring.c", "io_uring/",
    "fs/aio.c", "fs/xattr.c", "fs/statfs.c", "fs/ioctl.c",
    "fs/compat", "fs/utimes.c", "fs/remap_range.c", "fs/d_path.c",
    "drivers/android/binder", "drivers/staging/android/",
    "drivers/dma-buf/", "drivers/dma-buf/heaps/",
    "net/unix/", "net/socket.c", "net/core/sock.c", "net/core/skbuff.c",
    "net/core/datagram.c", "net/core/stream.c", "net/core/scm.c",
    "net/ipv4/udp.c", "net/ipv6/udp.c", "net/ipv4/af_inet.c",
    "net/netlink/af_netlink.c", "net/packet/af_packet.c",
    "net/sched/", "net/netfilter/", "net/xfrm/", "net/vmw_vsock/",
    "security/", "crypto/", "lib/", "include/", "arch/arm64/",
    "drivers/tty/", "drivers/vhost/", "virt/",
}
UNREACHABLE = re.compile(
    r"^(drivers/(gpu|drm|net/wireless|net/ethernet|net/usb|usb|mmc|i2c|spi|"
    r"hid|input|scsi|nvme|ata|md|leds|hwmon|pci|acpi|firmware|staging/(?!android)|"
    r"media|sound|iio|phy|regulator|clk|pinctrl|gpio|thermal|powercap|cpufreq|"
    r"opp|watchdog|rtc|mailbox|remoteproc|rpmsg|soc|edac|infiniband|thunderbolt|"
    r"bluetooth|nfc|mtd|ubi|net/wireless|ssb|bcma)|"
    r"arch/(?!arm64)|sound/|Documentation/|tools/|scripts/|samples/)"
)

ID_RE = re.compile(r"^CVE-\d{4}-\d+$")
BOILER = "In the Linux kernel, the following vulnerability has been resolved:"


def subject_of(desc: str) -> str:
    """The real subject line under the CNA boilerplate."""
    text = desc.strip()
    if text.startswith(BOILER):
        text = text[len(BOILER):]
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line
    return ""
SHA_RE = re.compile(r"/stable/c/([0-9a-f]{40})")


def parse_year(dirpath: pathlib.Path) -> list[dict]:
    out = []
    for jsonfile in sorted(dirpath.glob("CVE-*.json")):
        cid = jsonfile.stem
        if not ID_RE.match(cid):
            continue
        try:
            doc = json.loads(jsonfile.read_text())
        except (OSError, ValueError):
            continue
        cna = doc.get("containers", {}).get("cna", {})
        desc = "\n".join(
            d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang") == "en"
        )
        files: set[str] = set()
        fixes: set[str] = set()
        introduced: set[str] = set()
        for aff in cna.get("affected", []):
            files.update(aff.get("programFiles", []) or [])
            for v in aff.get("versions", []) or []:
                if v.get("status") == "affected" and v.get("versionType") == "git":
                    introduced.add(v.get("version", ""))
        for ref in cna.get("references", []) or []:
            m = SHA_RE.search(ref.get("url", ""))
            if m:
                fixes.add(m.group(1))
        dyad = jsonfile.with_suffix(".dyad")
        if dyad.exists():
            for line in dyad.read_text().splitlines():
                if line.startswith("#") or not line.strip():
                    continue
                parts = line.split(":")
                if len(parts) >= 4:
                    fixes.add(parts[3])
        out.append(
            {
                "id": cid,
                "title": cna.get("title", "") or subject_of(desc),
                "desc": desc,
                "files": sorted(files),
                "fixes": sorted(fixes),
                "introduced": sorted(i for i in introduced if i),
            }
        )
    return out


def reachability(entry: dict) -> str:
    files = entry["files"]
    if not files:
        return "unknown"
    if any(UNREACHABLE.match(f) for f in files) and not any(
        f.startswith(("mm/", "fs/", "net/", "kernel/", "ipc/", "security/"))
        for f in files
    ):
        return "driver"
    if any(f in REACHABLE or any(f.startswith(r) for r in REACHABLE if r.endswith("/"))
           or any(f.startswith(r) for r in REACHABLE if r.endswith(".c") and f == r)
           for f in files):
        return "user"
    return "unclear"


def build(repo: pathlib.Path, years: list[str]) -> list[dict]:
    entries: list[dict] = []
    for y in years:
        d = repo / "cve" / "published" / y
        if not d.exists():
            print(f"skip missing {d}", file=sys.stderr)
            continue
        part = parse_year(d)
        print(f"{y}: {len(part)} CVE records", file=sys.stderr)
        entries.extend(part)
    for e in entries:
        e["reach"] = reachability(e)
    out = CACHE / "cve-index.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(entries))
    print(f"wrote {out} ({len(entries)} records)", file=sys.stderr)
    return entries


def join(args) -> int:
    lts = pathlib.Path(args.lts) if args.lts else None
    cves = json.loads(lts.read_text()) if lts else json.loads(
        (CACHE / "cve-index.json").read_text()
    )
    gaps = json.loads((CACHE / "gaps.json").read_text())
    fix_meta = {}
    for g in gaps:
        fix_meta[g["sha"]] = g
    rows = []
    for c in cves:
        hits = [fix_meta[s] for s in c["fixes"] if s in fix_meta]
        if not hits:
            continue
        missing: list[str] = []
        for h in hits:
            for b in h["missing"]:
                if b not in missing:
                    missing.append(b)
        gap = max(hits, key=lambda h: h["score"])
        rows.append(
            {
                "id": c["id"],
                "reach": c["reach"],
                "files": c["files"],
                "title": c["title"],
                "missing": missing,
                "release": gap["release"],
                "sha": gap["sha"],
                "body": c["desc"],
                "gap_score": gap["score"],
                "variants": [{"sha": h["sha"], "release": h["release"],
                              "missing": h["missing"]} for h in hits],
            }
        )
    order = {"user": 0, "unclear": 1, "driver": 2, "unknown": 3}
    rows.sort(key=lambda r: (order[r["reach"]], -len(r["missing"]), -r["gap_score"]))
    out = CACHE / "cve-gaps.json"
    out.write_text(json.dumps(rows, indent=1))
    print(f"{len(rows)} CVE gaps -> {out}", file=sys.stderr)
    for r in rows[: args.top]:
        print(f"{r['reach']:8s} {len(r['missing'])}br {r['id']:16s} {r['title'][:88]}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=pathlib.Path)
    ap.add_argument("--years", nargs="+", default=["2026"])
    ap.add_argument("--join", action="store_true")
    ap.add_argument("--lts", help="custom cve-index.json")
    ap.add_argument("--top", type=int, default=60)
    a = ap.parse_args(argv)
    if a.join:
        return join(a)
    if not a.repo:
        raise SystemExit("--repo required to build the index")
    build(a.repo, a.years)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
