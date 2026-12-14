# Unsupported profiles — do not run these

Two different factories land here. Both look identical from the outside —
`hit=1`, `reaped`, `write mode=zero`, `resuid=0/0/2000` unchanged on all six
plants — and neither is fixable from the conf.

## A. No `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`

The factory kernel's embedded config lacks `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`
(and `HAVE_POSIX_CPU_TIMERS_TASK_WORK`). Without it, a fired posix CPU timer is
expired inline from the tick/IRQ path and `posix_cpu_timers_exit{,_group}` only
performs a plain `cleanup_timers()` dequeue, so the exit path never runs
`rb_erase` on the node the spray reclaimed. The gate is the extracted config.

## B. Exec path dequeues the timers before the new mm exists

The kernel calls `posix_cpu_timers_exit()` in `begin_new_exec()` *before* it
installs the new mm, so the dequeue walks the old signal's timer queue and the
`rb_erase` the payload depends on never touches the reclaimed page. Check it
with `check_exec_order()` in `scripts/derive_conf.py` (also run by
`--inspect`), which compares the `posix_cpu_timers_exit` call offset against
`exec_mmap`/`membarrier_exec_mmap`:

```
mars  6.18.21-…-ab16881216   posix_cpu_timers_exit +0xb0  <  new mm +0x1cc   FAIL
CPH2785 6.18.21-…-g96f274a16f90            +0x440  >  +0x400            PASS
```

Every other kernel in the tree keeps the dequeue after the mm install; of the
123 vmlinux images in `timerroot-port/work/xi/`, `mars` is the only one that
does not.

Both classes produce the same transcript:

```
free_seen=1 burst hit=1 ... write mode=zero ... left child uid=2000   (x6)
```

The reclaim succeeds, the write is issued, the uid never changes. No conf
change, constant re-derivation, plant mode or retry helps: it would take a
different vulnerability.

| profile | device | cause |
|---|---|---|
| `5.10.236-…-ab14313284` | garnet (Redmi Note 13 Pro 5G / POCO X6 5G) | A |
| `5.15.194-…-ab15212794` | vermeer (Redmi K70 / POCO F6 Pro) | A |
| `5.15.194-…-ab15936612` | zircon (Redmi Note 13 Pro+ 5G) | A |
| `5.15.194-…-ab15004895` | zephyr (Redmi Note 17 4G) | A |
| `samsung-a15xzh-5.15.189` | Galaxy A15 5G (a15xzh) | A |
| `samsung-s23-5.15.197` | Galaxy S23 | A |
| `samsung-s23fe-5.10.240` | Galaxy S23 FE | A |
| `6.18.21-android17-5-g5489049a8442-ab16881216-4k` | OPPO Find X10 Pro Max (PMX110, `mars`) | B |

These files are deliberately **not** packaged into the APK (`app/build.gradle`
excludes this directory) and **not** picked up by a `mass.py` sweep, so nobody
picks one from the app or a default run and waits 15 minutes for six failed
plants.

To reproduce the block deliberately — for the evidence of record, or to
re-check a kernel after a vendor update — name the file explicitly:

```bash
python3 timerroot-port/work/qemu/mass.py --include-unsupported \
  --only 5.15.194-android13-8-00019-gf4321180a397-ab15212794
```

`mkinitramfs.sh` still copies these confs into the test initramfs for exactly
that reason; the QEMU image is a harness, not a shipped artifact.

If a vendor kernel with one of these release strings is ever rebuilt with
`CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`, or with the exec path reordered so the
timer dequeue follows the mm install, re-derive its conf and move it back to
`conf/` (or `conf/samsung/` for the Samsung ones). The gates are the extracted
config and `check_exec_order()`, never the kernel version alone.
