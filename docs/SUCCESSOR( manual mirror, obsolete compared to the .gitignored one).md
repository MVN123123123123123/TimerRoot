# Chillet's Laboratory successor candidate — December 2026

Scope: find a new Linux kernel bug that can replace the Chillet's Laboratory
temporary-root primitive (CVE-2026-98260, POSIX CPU timer UAF) now that
ACK carries the fix. "Future-proof" = present on the *current* ACK
branch tips, reachable from an unprivileged process on stock Android
without CAP_NET_ADMIN / CAP_SYS_ADMIN / unprivileged userns / writable
net sysctls, and ideally present on more than one ACK branch.

All ACK/stable data below was gathered 2026-12-11/12 from
`android.googlesource.com/kernel/common` branch tips and
`cdn.kernel.org` stable ChangeLogs. The AF_UNIX GC candidates in
sections 2 and 3 were added on 2026-12-12 after the reproductions
described there.

## Recommendation in one line

**CVE-2026-53361 (AF_UNIX GC `gc_in_progress` desync) is the first
drop-in successor.** It is a public, unprivileged, no-userns,
`CONFIG_UNIX=y` race that is present on the 6.1.172 `lynx` phone and
absent from the `android14-6.1` tip (fixed only in 6.1.183), and it
already has a kernelCTF exploit that turns the resulting `skb` UAF into
forged `pipe_buffer`s and arbitrary physical read/write. The kernelCTF
trigger was rebuilt against the lab 6.1.182 KASAN kernel and won on the
**first attempt** (KASAN use-after-free in `unix_stream_recv_urg`,
object freed by `__unix_gc`). The same subsystem's CVE-2026-80521
(`unix_vertex` UAF, fixed 6.1.189) is a second, independent 6.1 ACK gap
with a public 6.12 exploit. CVE-2026-53361 is a 6.1-only gap (the other
branches are at or past its fixes), while CVE-2026-80521 is still
missing from all four SCC-capable ACK branches; together they cover
the operator's 6.1 phone now and give a broader fallback. CVE-2026-143173 and CVE-2026-99730 remain
weaker alternates: reachable, but with a hard race and a stale
lock/atomic primitive, not a controlled write. For 6.12/6.18 devices,
CVE-2026-143568 (OOB PTE write) remains the strongest primitive in the
gap.

---

## 1. Methodology: ACK-vs-stable gap

ACK merges stable releases contiguously, so any fix in a release
`<= branch SUBLEVEL` is present. Only fixes in releases *newer* than the
branch tip are candidate gaps. Current tips and stable heads:

| ACK branch      | Tip      | Stable head | Gap |
|-----------------|----------|-------------|-----|
| android13-5.15  | 5.15.223 | 5.15.227    | 4   |
| android14-6.1   | 6.1.182  | 6.1.194     | 12  |
| android15-6.6   | 6.6.144  | 6.6.164     | 20  |
| android16-6.12  | 6.12.97  | 6.12.121    | 24  |
| android17-6.18  | 6.18.39  | 6.18.67     | 28  |

Gap triage produced 7,067 CVEs live on at least one ACK branch
(`live.json`). Each was filtered for Android reachability
(seccomp allowlist / capabilities / GKI config) and for primitive
quality. The candidates below are what survived.

---

## 2. Primary candidate — CVE-2026-53361 (net/unix GC)

### 2.1 The bug

AF_UNIX's SCC garbage collector relies on `gc_in_progress` to tell
`unix_peek_fpl()` that a GC walk is in progress, so that `MSG_PEEK`
invalidates the walk's final refcount check through `unix_peek_seq`:

```c
void unix_peek_fpl(struct scm_fp_list *fpl)
{
        if (!fpl || !fpl->count_unix)   /* no sockets peeked */
                return;
        if (!READ_ONCE(gc_in_progress)) /* GC not running */
                return;
        /* Invalidate the final refcnt check in unix_vertex_dead(). */
        raw_write_seqcount_barrier(&unix_peek_seq);
}
```

`unix_gc()` sets `gc_in_progress = true` and queues `unix_gc_work`; the
worker (`__unix_gc()`) clears the flag when it finishes. `queue_work()`
deduplicates only while the work is pending, and the PENDING bit is
cleared before the worker function runs, so a second `unix_gc()` can
queue a second work while the first one is executing. The first worker
then clears the flag after the second work is already queued, and the
second `__unix_gc()` runs with `gc_in_progress == false`. Its
`unix_peek_fpl()` calls return early, the seqcount barrier is skipped,
and a `MSG_PEEK` that peeks the victim socket after
`unix_vertex_dead(victim)` but before the receiver is checked no longer
defers the SCC. The GC purges the still-alive victim's receive queue:
a `struct sk_buff` UAF that the attacker can re-hit with `MSG_OOB`.

Introduced by `8b90a9f819dc` (backported to 6.1.141); fixed by
`20aa894d475bd8086b25c1113ec4ca70f70c7a98` in stable 6.1.183, upstream
`d82ba05263c69fa2437fe93e4e561cc40f4c03af` ("af_unix: Set
gc_in_progress to true in unix_gc()", Kuniyuki Iwashima, reported by
Igor Ushakov).

### 2.2 Upstream / ACK evidence

- `android14-6.1` tip `e0651235617f` (6.1.182) still lacks the
  `WRITE_ONCE(gc_in_progress, true)` that the fix adds at the top of
  `__unix_gc()`; the tip's `net/unix/garbage.c` was checked directly,
  and the fix first appears in stable 6.1.183, after the branch tip.
- Fix release 6.1.183, one release after the ACK tip. The same fix is
  already in the other branches (fixed releases 6.6.144, 6.12.95,
  6.18.38; the ACK tips 6.6.144 / 6.12.97 / 6.18.39 are at or past
  them). 5.15 never got the SCC GC. This is a **6.1-only ACK gap**,
  exactly the operator's phone generation.
- The phone runs 6.1.172 (2026-10 build), after the 6.1.141 backport
  and before 6.1.183, so it is vulnerable. CVE-2026-53361 is not gated
  by Android hardening: it needs only `CONFIG_UNIX=y` (always set),
  `socketpair()` and `sendmsg(SCM_RIGHTS)`.

### 2.3 Public exploit

kernelCTF submission `exp533` (`CVE-2026-53361_lts`, tested on
lts-6.12.93, "~99% across 100 runs"; requirements: no capabilities, no
user namespaces, `CONFIG_UNIX`). The chain is:

`gc_in_progress` desync -> `MSG_PEEK`+close race wins -> the victim's
skb is freed by GC -> `scm_fp_list` UAF -> `scm_fp_dup()` calls
`get_file()` on the wrong files -> an alive `pipe`'s `f_count` is
undercounted -> the pipe and its `pipe_buffer` array are freed while
still referenced -> the `pipe_buffer` array is reclaimed by an skb
fragment -> forged `pipe_buffer`s give arbitrary page read/write ->
scan RAM for the `core_pattern` `ctl_table`, flip its mode, write a
handler, crash a child.

The exploit relies on `scm_fp_list` being in `kmalloc-cg-4096` with the
SLUB freelist pointer at offset 2048 (the 252nd `fp[]` slot), so a
freed list can be peeked and `kmemdup`'d without touching the encoded
pointer. On 6.1 the layout is the same: 40-byte header + 253 `fp[]` =
2064 bytes, so `fp[251]` sits at 2048. `SLAB_FREELIST_HARDENED` (set
on the phone) stores the pointer at `object_size/2`, exactly 2048 for
4096 and 96 for the `pipe_inode_info` cache (192), so the same
constants carry over.

### 2.4 Lab validation (2026-12-12)

Two milestones were reached on a native x86_64 KVM lab kernel built
from the same 6.1.182 source generation (PREEMPT, SMP=2, 4K pages,
memcg on, 4 GB): first the public trigger's skb UAF, then a full
end-to-end run `uid 2000 -> uid 0` through the project's own chain.

#### 2.4.1 Trigger (kernelCTF binary)

The kernelCTF trigger was rebuilt as a static arm64 binary for the
6.1.182 KASAN lab kernel: `__builtin_ia32_pause()` replaced with
`yield`, and the kernelXDK target database stubbed out (no target
entry is needed for `--vuln-trigger`). It ran as **uid 2000** in QEMU
(`-M virt -cpu max -smp 8 -m 4096`, 6.1.182 + KASAN + PREEMPT, 4K
pages). The first attempt, about one second after the harness started
(3.1 s kernel time), printed `[+] Receive queue is purged` and fired:

```
[    3.123105] BUG: KASAN: use-after-free in unix_stream_recv_urg+0x104/0x3a4
[    3.124100] Read of size 8 at addr ffff0000c788a788 by task exploit53361/151
...
[    3.132919]  __unix_gc+0xfc8/0xfe0
...
[    3.129856]  __alloc_skb+0x154/0x5d4
[    3.130293]  queue_oob+0x98/0x370
[    3.130416]  unix_stream_sendmsg+0x4e8/0x600
```

The freed object is an `skbuff_head_cache` entry freed by
`kfree_skbmem()` from `__unix_gc()`, then dereferenced by the
`MSG_OOB` recv. This is the CVE-2026-53361 primitive on the same
source generation as the phone (6.1.182 ACK tip; the phone's 6.1.172
has the same vulnerable functions).

#### 2.4.2 Full chain to uid 0 (ported exploit)

The project's own x86_64 port (`exploit61.cc`) was retuned from the
6.12 constants to the 6.1 `scm_fp_list` layout (2064-byte kmalloc-cg
object, victim keeps **253** pipes, reclaim spray uses **252-fd**
messages so `fp[252]` is undercounted) and run as uid 2000. With a
lab-only `unx_sleep_ms` between `kmemdup()` and the `get_file()` loop
(to let the GC free and the reclaim land deterministically) and
`gc_delay=20000`, attempt #1 completed the whole chain:

```
[+] Receive queue is purged
[T] n=253 purged=1 gc=20000 ... di=252 ... dc=253 fc=253 same=0 gccpu=0 fcpu=1
[HIT] n=253 fifo=253 evfd=0 other=0
[STEP9] alias=513 rc=65536 errno=0
[LEAK] socket 0 reclaimed the page (attempt 0)
[LEAK] page=0xffffea000407ebc0 ops=0xffffffff8e21d900
[CRED] vmemmap=0xffffea0000000000 leaked_pfn=0x101faf ranges=3
[CRED] candidate pfn=0x101d52 offset 0x908 usage=1
[CRED] current uid=0 euid=0 gid=0
[ROOT] uid=0 euid=0 gid=0
```

That is the complete desired path: dead-SCC purge -> undercounted
`pipe->f_count` -> `pipe_buffer` UAF -> skb-fragment reclaim of the
buffer array -> arbitrary physical read/write -> zero the eight
`struct cred` uids -> `uid=0`, all as an unprivileged uid 2000 process.

Two fixes made this run possible and are worth keeping:

- **`/proc/iomem` is unreadable for uid 2000 on modern kernels** (all
  lines return `00000000-00000000`), so the first parser "succeeded"
  with a bogus `[0,1)` range and poisoned the vmemmap base. The parser
  must skip `end <= start` and fall back to `/proc/zoneinfo`
  (`start_pfn`/`present`, per zone) for the RAM ranges. The lab result
  above uses the fixed parser and is layout-independent of KASLR.
- The process must reach `privesc_root()` (fork/park) rather than
  `exit()` after `[LEAK]`; otherwise `filp_close` warns about the
  forged pipe (`f_op=pipefifo_fops`, file count 0) and the process
  tears down state it still needs.

The remaining gap between this deterministic lab run and the phone is
the timing primitive: `unx_sleep_ms` is kernel instrumentation and
cannot be used on a stock device. On the lab the GC's free of the
253-fd list lands ~500-560 us after `__unix_gc` unlocks, the reclaim
lands ~20 us later, and the `scm_fp_dup` loop must be stretched across
that free->reclaim gap. A same-CPU timerfd burst freezes the GC too
(the purging worker can run on the recv CPU), so the production
primitive must either start the peek just before the free and stretch
the loop with a yielding storm, or force the purging GC onto the other
CPU. This is the sole unsolved piece; every stage after it is proven.

### 2.5 Android portability

- **Config.** Phone `config-6.1.172-lynx`: `CONFIG_UNIX=y`,
  `CONFIG_MEMCG=y`, `CONFIG_MEMCG_KMEM=y`,
  `CONFIG_SLAB_FREELIST_HARDENED=y`, `CONFIG_SLAB_FREELIST_RANDOM=y`,
  `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, `INIT_ON_FREE` off,
  `CONFIG_WATCH_QUEUE` off. The kernelCTF exploit was tested on its
  "mitigation" image, which also has the hardened freelist, so this is
  not new territory.
- **kmalloc-cg.** `GFP_KERNEL_ACCOUNT` selects `kmalloc-cg-*` when the
  memcg kmem controller is online; if Android's cgroup v2 hierarchy
  does not enable the memory controller for the shell's cgroup, the
  same allocations land in the plain cache. Both sides of the reclaim
  use `GFP_KERNEL_ACCOUNT`, so the exploit is symmetric either way and
  the `cg` suffix in its comments is not load-bearing.
- **SELinux.** The kernelCTF ending writes
  `/proc/sys/kernel/core_pattern`, whose Android type is
  `usermodehelper`; `domain.te` has
  `neverallow { domain -init } usermodehelper:file { append write }`.
  Flipping the ctl_table mode to 0666 is therefore not enough on
  Android: the write is denied by SELinux, not by DAC. The physical
  read/write primitive does not need that file at all. Two
  Android-native endings:
  - zero the eight `uid/gid` words of the process's `struct cred`
    (eight consecutive `2000`s) and set `cap_permitted/effective` to
    `~0` -- the project's existing "real cred" path. This yields
    `uid=0` in `u:r:shell:s0`; no KASLR is needed because the scan
    walks `struct page` pointers, not virtual addresses.
  - for full KernelSU root, reuse the port's fake-cred/`libksud.so`
    stage after locating the needed symbols, or find `selinux_state`
    by scanning for its `enforcing`/`initialized` pattern and clear it.
- **File descriptors.** `RLIMIT_NOFILE` must allow 251 pipes, 600
  socketpairs, 900 timerfds and the reclaim fds (~2.8k). The exploit
  raises the soft limit to the hard limit (10000); Android shell/adbd
  usually permits this, but check `ulimit -Hn` on the device.
- **arm64.** The only source change needed for the trigger is
  `__builtin_ia32_pause()` -> `asm volatile("yield")`; the rest of the
  race code is portable POSIX/C++17.
- **Core pattern without the proc write.** The `ctl_table` scan also
  yields `core_pattern.data`; writing the handler through a forged
  `pipe_buffer` would need the physical page behind that virtual
  address. The cred scan needs no address translation and is the
  simpler ending.

### 2.6 Residual risks

- The trigger is a timing race, but the kernelCTF build reports ~99%
  and our lab runs won on the first attempt; the exploit forks an
  attempt per delay tuple and sweeps `gc_delay` / `scm_fp_dup_delay`.
- The third race (`scm_fp_dup` vs `unix_destruct_scm`) is the delicate
  one. The deterministic lab run above exercises the full chain, but
  only with the lab-only sleep; the production userspace stall that
  replaces it is not yet solved (see 2.4.2).
- `INIT_ON_ALLOC` zeroes the `scm_fp_list` header/fp slots on
  allocation, which is harmless: the freelist pointer is written on
  free, and `INIT_ON_FREE` is off.
- The full chain now runs on 6.1.182 (x86_64 lab) through `uid=0`; the
  same source has been ported to the 6.1 arm64 layout but has not yet
  been run on the phone image. The immediate next steps are the
  userspace stall and an arm64/phone run with the `lynx` `struct cred`
  offsets (`uid@4`, caps@48/56/64/72, `atomic_t usage`).

## 3. Second 6.1-only AF_UNIX gap — CVE-2026-80521 (`unix_vertex` UAF)

### 3.1 The bug

`unix_del_edge()` moves a zero-outdegree `struct unix_vertex` to the
message-private list and later `unix_free_vertices()` frees it, but
before the fix it did not unlink `vertex->scc_entry` from the
persistent SCC ring:

```c
if (!vertex->out_degree) {
        edge->predecessor->vertex = NULL;
        list_move_tail(&vertex->entry, &fpl->vertices);
        /* fix adds: list_del(&vertex->scc_entry); */
}
```

A blocked send publishes new `B -> A` edges in `unix_add_edges()`
before its skb is queued; a racing GC classifies the old `A <-> B`
cycle as dead and frees A's vertex, while B survives with an
off-queue skb and a stale `scc_entry` pointer to the freed A. A later
GC that takes `unix_walk_scc_fast()` walks the stale ring: a
`kmalloc-96` UAF.

### 3.2 Evidence and exploit

- Fixed by `2b6c2842692d08e7acaf32d1eb47f95def35f3fe` in 6.1.189,
  upstream `594d905195024b228c962627ae5ae7c17bd582a4` ("af_unix: Unlink
  scc_entry in unix_del_edge()", reported by Kyle Zeng). The stable
  fixes are 6.1.189, 6.6.158, 6.12.111 and 6.18.53; all four are ahead
  of the ACK tips (6.1.182, 6.6.144, 6.12.97, 6.18.39), so this is a
  gap on **every SCC-capable ACK branch** (5.15 never got the SCC GC).
  That makes it more durable than 53361.
- kernelCTF `exp557` (`CVE-2026-80521_lts`, lts-6.12.95): no
  capabilities, no user namespaces, only `CONFIG_UNIX` and
  `SCM_RIGHTS`. It reclaims the freed vertex with another private
  vertex, turns the missing vertex into `kfree()` of the static page
  containing the AF_UNIX protos, reclaims that page, redirects
  `unix_dgram_proto.close` to `esp6_destroy()`, and reaches
  `call_usermodehelper_exec_work()` with a fake `crypto_tfm`.
- The phone has `CONFIG_XFRM=y`, `CONFIG_INET6_ESP=y` and
  `CONFIG_INET_ESP=y`, so the public callback exists in the image.

### 3.3 Why it is second

- It needs much more precise grooming: `kmalloc-96` reclaim, an
  order-2 edge-array hole (64 tmpfs xattrs of exactly 12,144 bytes),
  direct-map prefetch KASLR, and a static `.data` page free/reclaim
  with protocol repair.
- The public chain is 6.12-tuned and has not been validated on 6.1
  here.
- Its value is independence and breadth: same subsystem, different fix
  release (6.1.189 vs 6.1.183), and it is missing from the 6.6/6.12/6.18
  ACK tips as well. If 53361 is cherry-picked or reaches ACK, 80521
  remains open there. Keep it as the backup for the same 6.1 phone and
  as the primary option for 6.6/6.12/6.18 devices.

## 4. Alternate — CVE-2026-143173 (fs/aio.c)

### 4.1 The bug

`exit_aio()` (called from `__mmput()` when the last user of an mm goes
away) kills every `kioctx` in one pass and waits for all of them with a
single on-stack `struct ctx_rq_wait`:

```c
struct ctx_rq_wait { struct completion comp; atomic_t count; };

atomic_set(&wait.count, table->nr);     /* 4 for a fresh table */
for (i = 0; i < table->nr; ++i)
        kill_ioctx(mm, ctx, &wait);     /* ctx->rq_wait = &wait */
if (!atomic_sub_and_test(skipped, &wait.count))
        wait_for_completion(&wait.comp);
```

`free_ioctx_reqs()` (the percpu_ref release callback) does
`atomic_dec_and_test(&ctx->rq_wait->count)` and only then
`complete(&ctx->rq_wait->comp)`. With a full table `skipped == 0`, so if
the last callback has already decremented the count to zero but has not
yet reached `complete()`, `atomic_sub_and_test(0)` sees zero and
`exit_aio()` skips the wait and returns. The callback then runs
`complete()` against the completion that lived on `exit_aio()`'s stack
frame. That frame can have been reused, so `complete()` performs:

```c
raw_spin_lock_irqsave(&x->wait.lock, flags);   /* 0 -> 1 at stale slot */
if (x->done != UINT_MAX) x->done++;            /* 32-bit inc at stale slot */
swake_up_locked(&x->wait);                     /* walks x->wait.task_list */
raw_spin_unlock_irqrestore(&x->wait.lock, flags); /* 1 -> 0 */
```

### 4.2 Upstream / stable / ACK evidence

- Upstream fix: `ac4b449b39e605123c12ea10042cafc9b6f39603`
  ("aio: don't let exit_aio() return before complete() is done",
  Christian Brauner, 2026-10-30). Two-line change:
  `table->nr` -> `table->nr + 1` and `atomic_sub_and_test(skipped, ...)`
  -> `atomic_sub_and_test(skipped + 1, ...)`.
- Present in the newest stable on **all five** branches:
  - 5.15.227 `59bb5ecfd2fc`
  - 6.1.194  `6ef8f8029976`
  - 6.6.164  `d550d1cc2ba1`
  - 6.12.120 `16bcb0f36332`
  - 6.18.66  `eac299891060`
- Absent from **all five** ACK tips. Checked directly in the trees
  (`git show HEAD:fs/aio.c`):

```
android13-5.15  vuln: atomic_sub_and_test(skipped, &wait.count)  no "table->nr + 1"
android14-6.1   vuln
android15-6.6   vuln
android16-6.12  vuln
android17-6.18  vuln
```

  `git log --grep="exit_aio() return before complete"` is empty on every
  branch. The fix is ~12 stable releases ahead of the 6.1 tip, which is
  the normal ACK merge-lag window.

### 4.3 Reachability on the target

Trigger: four `io_setup()` calls (which make `table->nr == 4` and fill
all slots), then `exit()` or `execve()` without `io_destroy()`. No
`io_submit()` is needed. The race window is narrow: the last
`free_ioctx_reqs()` callback must be between its `atomic_dec_and_test()`
and `complete()` *and* `exit_aio()` must reach `atomic_sub_and_test()`
after that decrement. It is a two-column interleaving, so the callback
and the check must run on different CPUs.

Reachability facts, all verified:

- `config-6.1.172-lynx`: `CONFIG_AIO=y` (also `CONFIG_AIO=y` in every
  GKI defconfig 6.1/6.6/6.12/6.18).
- `SECCOMP_ALLOWLIST_COMMON.TXT` (bionic, android16-release) allows
  `io_setup`, `io_destroy`, `io_submit`, `io_getevents`, `io_cancel` for
  `all` ABIs. So both apps and shell can call `io_setup`.
- shell/adbd has no seccomp stanza at all, so it is unfiltered.
- No capability, user namespace, net namespace, or sysctl involved.
- `exit_aio` is reached from `execve` in-line: `exec_mmap()` ->
  `mmput(old_mm)` -> `__mmput()` -> `exit_aio(mm)` for a single-threaded
  process (`mm_users == 1`), and from normal task exit via `mmput`.
  The `complete()` therefore races the same task's continued execve
  stack, which is the frame-reuse angle.

### 4.4 Primitive assessment (honest)

This is a **stack-frame use-after-free**, not a slab UAF like Chillet's Laboratory.
The values written are constrained:

1. `x->done++` — a 32-bit increment at the stale stack offset.
2. `x->wait.lock` acquire/release — writes 1 then 0 to a raw spinlock at
   the stale offset.
3. If the stale `wait.task_list` is non-empty, `swake_up_locked()` does
   `wake_up_process(curr->task)` and then `list_del_init(&curr->task_list)`;
   controlled list pointers turn that into a write-what-where, but only
   after `wake_up_process()` dereferences `curr->task` as a real
   `task_struct` — which needs a valid task pointer (an infoleak).

The most realistic paths to a root primitive:

- **Stale-frame data corruption.** After `exit_aio()` returns, `execve`
  continues on the same kernel stack. Re-groom the stale slot with a
  syscall that copies user bytes into a stack buffer at the same depth,
  then let `complete()` overwrite it. This yields only 0/1/+1 writes,
  so the target must be a length/flag/refcount, not a pointer.
- **Saved-register / saved-LR overlap.** Align a live frame whose saved
  return address or saved callee-saved register sits at the stale
  offset. The 0/1 and +1 writes then corrupt control data. This needs
  precise stack-depth grooming and is KASLR-sensitive.
- **Fake swait list.** Requires a controlled kernel buffer at a known
  address plus a valid `task_struct` pointer; a full chain, not a
  drop-in primitive.

Verdict: the bug is a clean, durable, trivially reachable **UAF**, but
turning it into the Chillet's Laboratory controlled 64-bit write is research-grade.
It should be treated as a *reachable trigger + weak write* until a
weaponization is demonstrated. If the goal requires a strong write
primitive immediately, use the alternates in section 5.

### 4.5 Harness result (2026-12-11)

A QEMU/arm64 KASAN 6.1.182 harness was built under
`timerroot-port/kernel-intel/aio-harness/` (4x `io_setup`, then exit,
run as uid 2000). It produced two results:

- **Natural race: not observed.** 42,352 full-table attempts (all four
  contexts created every time, `aio-max-nr` raised in the lab, 64 async
  workers, 8 vCPUs, KASAN/PREEMPT/HZ=1000) gave zero hits. An earlier
  53,891-attempt run was invalid because most children only got some of
  the four contexts (`skipped != 0`, so `complete()` is never called).
  The full-table condition is mandatory and is easy to get wrong.
- **Interleaving is real.** A throw-away orchestration kernel (pin the
  kill loop to CPU 0, migrate to CPU 1 for the check, hold the CPU-0
  callback until the check has run) fired
  `AIO_RACE_HIT: exit_aio skipped wait with done==0`, and 20 ms later
  `complete()` faulted in `queued_spin_lock_slowpath` from
  `free_ioctx_reqs` on the dead frame (KASAN wild access, kernel panic).
  So the watchdog/detector and the `complete()`-on-stale-frame primitive
  are both real.

Why the natural rate is so low: the RCU callbacks run on the CPU that
queued them (the CPU where `exit_aio()` called `kill_ioctx()`), so a
same-CPU `schedule()` cannot reproduce the race. The exiting task must
migrate between the kill loop and the check, *and* the last callback
must be descheduled in the `dec -> complete()` gap, which is a handful
of instructions.  Zero hits in 42,352 full-table attempts puts the 95%
upper bound at roughly 7e-5 per attempt; a natural campaign is
realistically 1e6-1e7 attempts, and even then the won race is a
spinlock/`done++` write to a stale stack frame (a panic on the exit path
because `VMAP_STACK` unmaps the freed stack; potentially live-stack
corruption only on the `execve` path).

### 4.6 Phone test plan

1. Build the exploit/trigger as an arm64 static binary.
2. `adb push` and run as **UID 2000** (`su 2000` or
   `setpriv --reuid=2000 --regid=2000 --clear-groups`), per AGENTS.md
   rule 3. shell is unfiltered, so `io_setup` is available.
3. Trigger loop: fork -> 4x `io_setup` -> `execve("/system/bin/true")`
   (or `_exit`) without `io_destroy`, repeat.
4. Detect with KASAN only if a KASAN kernel is available; otherwise
   watch for the `complete()`-on-stale-stack symptom under a debug
   build. On the stock 6.1.172 `lynx` image the bug is silent, so a
   QEMU/KASAN run against the same source is the practical detection
   path.
5. QEMU: boot a 6.1.172-based kernel (or ACK 6.1.182 with KASAN) with
   the trigger as init/uid 2000 and iterate.

---

## 5. Stronger-primitive alternates (different device generations)

### 5.1 CVE-2026-143568 — mm/filemap fault-around OOB PTE write

- Fix `02f21fa5697e` (6.1.194), `0e232fc482ae` (6.6.164),
  `aa524b07c984` (6.12.121), `e2205802df0a` (6.18.67). Not in 5.15
  (5.15 has no multi-index page-cache entries; `XA_STATE_ORDER` absent).
- Bug: `filemap_map_pages()` does
  `vmf->pte += xas.xa_index - last_pgoff`. When `xas_find()` steps back
  after a multi-index entry split, the unsigned difference wraps and the
  loop writes a PTE (`set_pte_range`) outside the page table it locked.
  This is a genuine **out-of-bounds page-table write**, the strongest
  write primitive in the whole gap.
- Reachability: needs large folios in the page cache. On 6.12/6.18 GKI
  `CONFIG_READ_ONLY_THP_FOR_FS=y`, so file-backed read-only THP is
  available. On the 6.1.172 `lynx` config it is **`# CONFIG_READ_ONLY_THP_FOR_FS
  is not set`**, and shmem THP defaults to `SHMEM_HUGE_NEVER`, so it is
  **not reliably reachable on the 6.1.172 phone**.
- Use for Android 16/17 (6.12/6.18) targets. The Dec-2026 Pixel 11
  family (`cubs`/`grizzly`/`kodiak`/`yogi` etc.) runs 6.12.81 and has
  `READ_ONLY_THP_FOR_FS=y`.

### 5.2 CVE-2026-98788 — futex private hash use-after-free on resize

- Fix `f4446ad7a5ca` (6.18.67) only; live only on android17-6.18.
- `__futex_pivot_hash()` publishes `mm->futex_phash` before
  `mm->futex_batches`, so `futex_ref_drop()` can free the old hash while
  a reader still holds it. Stale `futex_hash_bucket`/plist nodes in a
  freed slab — the same "stale list node in a freed slab" flavour as
  Chillet's Laboratory, and the strongest *slab* primitive here.
- Reachable unprivileged via `futex` + `PR_FUTEX_HASH` (`78`);
  `CONFIG_FUTEX_PRIVATE_HASH` defaults `y` (`init/Kconfig`).
- Not present in 6.1/6.6/6.12 code; therefore not testable on the
  operator's 6.1.172 phone. Best fit once 6.18 devices are the target.

### 5.3 CVE-2026-99730 — mm/filemap retry-cleanup UAF (live on 6.1)

- Fix `97156a6c355c` (upstream), 6.1.193 `80c954830d5a`; live on all five
  ACK tips and on the 6.1.172 phone.
- Bug: a fatal signal interrupting the killable folio-lock wait in
  `lock_folio_maybe_drop_mmap()` drops the mmap lock without pinning the
  file; `filemap_fault()` still releases `mapping->invalidate_lock`, and
  a concurrent `munmap()`/mm teardown can free the inode's
  `address_space` first.  Primitive is an `up_read()` on a freed
  `address_space` (an atomic decrement at a fixed slab offset), which is
  a better object class than a stack frame.
- Reachability: user `mmap()` + page fault on a page whose folio is
  locked (writeback), fatal `SIGKILL`, concurrent mm teardown. No
  capability or config gate; `FAULT_FLAG_KILLABLE` is the normal user
  fault path.
- Caveat: the inode/`address_space` free is RCU-delayed, so the
  faulting task must be preempted between `mmap_read_unlock()` and the
  stale unlock.  It has the same "off the CPU long enough" shape as
  143173 and has not been harnessed yet.

### 5.4 Network alternatives (all five branches, unprivileged sockets)

- **CVE-2026-99288** — `inet: reject unhashed sockets during established
  lookups` (fix 6.1.193 `1ab6de9bf42a`, all five). SLAB_TYPESAFE_BY_RCU
  `struct request_sock` reuse race; a SYN-cookie request-socket reuse
  makes `tcp_v4_rcv` dereference a NULL `rsk_listener`.
  - **It is a remote pre-auth DoS, not RCE.** The advisory's own FAQ:
    "So is this a TCP RCE? Not yet. and basically, no. So far I have only
    written a very limited, lab-specific exploit that targets VM servers."
    The second ("full child socket ABA") flow is a remote UAF but is
    described as "generally hard to trigger without using special
    techniques" and has no public implementation.
  - **The published trigger cannot run as shell/app.** It needs
    `CAP_NET_RAW` (raw IP + `AF_PACKET`) to send crafted SYN/RST/ACK and
    IPv4 fragments. On a production Android build, AOSP `adbd`
    (`packages/modules/adb/daemon/main.cpp`) clears the effective,
    permitted and inheritable capability sets and keeps only
    `CAP_SETUID|CAP_SETGID|CAP_SYS_NICE` in the bounding set, so uid 2000
    has no `CAP_NET_RAW`; apps never do. The raw-packet path is therefore
    closed.
  - **It is not even easy with raw sockets.** The advisory quotes 5 s-2 min
    against a KVM guest (vCPU preemption) but ~14 hours against a quiet
    bare-metal server. An independent lab (h0rn3t/noisytcp-lab) measured
    99.99% ABA reuse and a lookup returning a pooled request socket ~1x
    per attempt, yet **never reproduced the NULL panic** in ~10 M attempts
    on bare metal, including ~1.5 M with an emulated 8-16 us hardirq
    freeze. The final step needs preemption inside a ~2 ns window.
  - Net: not a successor for local root. Keep it only as a durable
    remote-DoS data point.
- **CVE-2026-143202** — `udp: do not use a cross-family sk_rx_dst in
  early demux` (fix 6.1.194 `1fa34b05ae50`, all five). Dual-stack UDP
  socket caches an IPv4 dst in `sk_rx_dst` and an IPv6 path uses it,
  leaving a non-refcounted socket that outlives its RCU grace period.
  Only bites when XFRM input is in play, so it depends on an IPsec
  policy being configured on the device.

---

## 6. Rejected / downgraded (kept for the record)

| CVE | Why not |
|-----|---------|
| CVE-2026-98256 signal/exec race | code introduced only in >=6.15 (not 6.12) |
| CVE-2026-143150 TFO reqsk UAF | needs `tcp_fastopen` server sysctl / CAP_NET_ADMIN |
| CVE-2026-99270 reqsk_timer_handler | needs reuseport migration sysctl/BPF |
| CVE-2026-99460 MPTCP msk | `CONFIG_MPTCP` absent from GKI |
| CVE-2026-99138/99139 TCP_CC_INFO | needs BPF struct_ops congestion control |
| CVE-2026-90003 futex rcuwait | PREEMPT_RT only |
| CVE-2026-99662/99661 GUP | callers OrangeFS/RapidIO, no app syscall |
| CVE-2026-99514 landlock, 99650/98507 KSM/anon_vma | UAF with DoS/hang effect, hard reclaim |
| CVE-2026-98981/98985/98992 mount | capability-gated |
| CVE-2026-98862/74512 audit, 74637/98790/139214/89791 perf | capability-gated |
| CVE-2026-72323 igmp | needs netns |
| CVE-2026-98374 TCP hint | read-UAF, DoS |
| CVE-2026-143559/143558/143557 folio refcount | ~2^32 refs, impractical |
| CVE-2026-98777/98778 binder TF_UPDATE_TXN | fd leak / wrong-fd close |
| CVE-2026-139064 mqueue | resource leak only |
| CVE-2026-143532 SO_REUSEPORT bind cache | logic bug, no corruption |
| CVE-2026-99566/99567 assoc_array | BUG_ON (DoS) |
| CVE-2026-143153 saved_syn | needs BPF sock_ops (privileged) |
| CVE-2026-99203 pipe fasync, 99175 fsnotify, 143219 dst, 99804 io-wq | UAF read/DoS or hard reclaim |
| KEYS 99226/99225/99040/99224/143183/143479 | read-UAF / NULL / cap-gated / hardening |
| CVE-2026-99829 aio ring NULL deref | NULL deref (DoS) |
| CVE-2026-142868 aio poll recursion | spinlock recursion (DoS) |
| CVE-2026-99169 futex mm reuse | misattributed wakeup, no corruption |

---

## 7. Suggested next steps

1. **CVE-2026-53361 is the one to weaponize now.** Port the kernelCTF
   exploit to 6.1: drop kernelXDK (hardcode `sizeof(struct page)=0x40`,
   `struct pipe_buffer` 0x28 with page@0 / offset@8 / len@12 / ops@16 /
   flags@24), replace the x86 pause with `yield`, and replace the
   `core_pattern` proc write (SELinux-blocked) with the physical scan
   for `struct cred` (eight consecutive `2000`s) plus
   `cap_permitted/effective = ~0`. Validate the full chain on the
   6.1.182 lab image first, then on the 7a profile.
2. Keep CVE-2026-80521 (same AF_UNIX GC, fixed 6.1.189) as the second
   independent 6.1 gap. Its public 6.12 exploit is more complex
   (`kmalloc-96` reclaim, static `.data` page free, `esp6_destroy`
   callback), but the phone has `CONFIG_INET6_ESP=y`, so it is a viable
   fallback if 53361 is backported into ACK ahead of the phone update.
3. CVE-2026-143173: do **not** spend a root campaign on the natural race
   yet. It produced no hits in 42,352 full-table attempts (95% upper bound
   ~7e-5) and the won race panics on the exit path (`VMAP_STACK` unmaps
   the freed stack). If it is pursued, the only promising shape is the
   `execve` path with a phase-aligned preemption after the kill loop plus
   stack grooming, and it needs a ~1e6-1e7 attempt budget.
4. CVE-2026-99288 is closed as a root path: it is a remote pre-auth DoS,
   needs `CAP_NET_RAW` (unavailable to shell/app), and the author reports
   no RCE. Do not spend local-root effort on it.
5. CVE-2026-99730 (`mm/filemap` retry cleanup): the stale operation is
   `up_read()` on an inode-embedded `address_space`, i.e. an atomic
   decrement in a freed `inode_cache` object. It is the better object
   class of the two weak UAFs, but the faulting task must survive an RCU
   grace period after the mmap lock is dropped. Only pursue if the AF_UNIX
   path stalls.
6. For 6.12/6.18 devices (Pixel 11 / Android 16/17), pursue 143568 (OOB
   PTE write) and 98788 (futex phash), which have far better primitives.
7. Keep CVE-2026-143202 (UDP `sk_rx_dst`) as a fallback only if XFRM
   input is configured on the target; without an IPsec policy it is not
   reachable.
