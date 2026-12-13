# exp557 -> lynx 6.1.172 port notes

Source: kernelCTF `exp557` (`CVE-2026-80521_lts`, target `lts-6.12.95`),
`exploit.c` 3284 lines + `xdk_kaslr.c`. Copied here 2026-12-13.
Target: Pixel 7a `lynx`, `6.1.172-android14-11`, 4K pages, one zone,
build `CP4A.261105.040.A1`, uid 2000 shell.

## Verdict (2026-12-13): closed on 6.1

The trigger needs a partial SCC free, and 6.1 cannot produce one.
`unix_vertex_dead()` demands `file_count(sk_socket->file) == out_degree`,
so a dead socket has no fd and no running syscall on it. 6.12 gets the
window from `unix_attach_fds()` moving the fpl into the unqueued skb
(`7c349ed09031`, 6.10); 6.1 still `scm_fp_dup()`s it, so during that
window the fds are referenced twice against one `out_degree` count. The
lab says the same: `out/qd4.log` shows `refs=505 deg=253` mid-send and
`refs=253 deg=253` only after `sendmsg()` returns. The embryo/accept
shape fails for the same reason: an accept needs the listener's fd, and
that fd is itself a reference. See `../SUCCESSOR.md` 3.5.

Do not port further and do not run this on the phone. Everything below
is kept for a 6.12/6.18 target, where the chain applies as written.

## Live path (shipped Makefile)

    main
      ensure_process_keyring()            <- keyctl, must go
      leak_xdk_kaslr_base()               <- x86 asm
      xdk_leak_direct_map_base()          <- x86 asm
      fork per attempt:
        exhaust_normal_zone()             <- x86 DMA32 tuning
        groom_kmalloc96_slabs()
        obtain_data_page_alias(kbase)
          run_stage2_process(...)         <- race, edge hole, stall
          ... -> create_root_trigger_socket(kbase)   (96-byte bind)
          ... -> dgram close -> esp6_destroy -> call_usermodehelper

Dead code in this build (declared, never called): `spray_vertex_keys`,
`exploit_dangling_vertices`, `prefill_kmalloc96`, `prefill_kmalloc_cg64`,
`leak_kbase`, `spray_vertex_addresses`. They are the older
key/msg_msg/SysV strategy. Only `create_root_trigger_socket` uses a
96-byte `bind()`; the keys are not needed by the live chain.

## Target probe (uid 2000, 2026-12-13)

| need | phone | action |
|---|---|---|
| `CONFIG_UNIX=y` | yes | none |
| `CONFIG_INET6_ESP=y` | yes | `esp6_destroy` present |
| cBPF `SO_ATTACH_FILTER` | 2048 insns OK | possible edge hole |
| `CONFIG_TMPFS_XATTR` | **no** | xattr hole path `EOPNOTSUPP` |
| `CONFIG_SYSVIPC` | **no** | msg helpers dead anyway |
| `add_key` | **EACCES** | keys dead anyway |
| tmpfs writable by shell | `/tmp`, 1777 shell | binfmt probe file OK |
| `/proc/<pid>/wchan` | prints `pipe_read` | stage-2 sync OK |
| `/proc/<pid>/stack` | openable | maybe useful |
| `/proc/slabinfo`, `zoneinfo` | readable | geometry checks |
| kallsyms / BTF / vmallocinfo / pagemap PFN | denied | no leak from here |
| zones | only `Normal` 7.6 GB, `DMA32 present=0` | drop DMA32 pressure |

## Port work

1. `xdk_kaslr.c`: rewrite for arm64 - `prfm pldl1keep` + `cntvct_el0`
   (with `isb`), and scan `KIMAGE_VADDR` (0xffff800080000000 range) and
   the linear map at `0xffffff8000000000` (VA_BITS=39) instead of the
   x86 constants. Validate a majority vote on the lab arm64 first.
2. Order-2 edge hole: replace the tmpfs xattr holder with a pipe ring
   (`F_SETPIPE_SZ` 256 slots = 10,240 B -> order-2 `kmalloc_large`,
   the 53361 Step 7 geometry). `release_edge_filter_holes` becomes
   "shrink/close the pipe", with the same RCU-free wait if needed.
3. Pressure profile: the LTS numbers exhaust the x86 DMA32 fallback.
   On the phone there is one Normal zone; a phone-scaled `mmap`
   pressure plus compaction is the thing to measure, not a MiB constant
   copied from a 4 GB x86 box.
4. Re-derive from the phone BTF/vmlinux: `struct proto` offsets
   (`PROTO_CLOSE`, `PROTO_OBJ_SIZE`, ...), `struct sock` offsets
   (`LEAK_SK_*`, `SK_STATE_CHANGE`), `unix_sock` size (the malformed
   socket reclaim), `struct unix_vertex` (72 B) and `struct unix_edge`.
5. Keep the race geometry as is first: `FIRST_GC_DELAY_US`,
   `STAGE1_RETRIES`, `EXPLOIT_ATTEMPTS`, the `futex` gates and the
   `mmap` stall do not depend on x86.
6. The final trigger (`bind()` 96-byte sockaddr, `dgram` close,
   `esp6_destroy`) is already shell-reachable; it only needs the offsets
   and `kbase` right.

## First milestone

`exploit.c` + arm64 `xdk_kaslr.c` builds static with the NDK, leaks a
plausible `kbase`/`direct_map_base` on the lab 6.1.182 arm64 VM, and
reaches stage 1 (stale vertex) without touching the real phone.
Do not start phone attempts before a Stage 1 win exists on the lab.

Stage 1 never came, and the Verdict above says why: on 6.1 the vertex
that would have to die always keeps one extra file reference.

## Port to blazer 6.12.81

Target: Pixel 10 Pro `blazer`, `6.12.81-android16-6-ge0dafbce8d5c-ab16588451-4k`.
`frankel`/`mustang`/`rango` ship a byte-identical 4K `Image`, so one
profile covers the series. 6.12.81 predates the 6.12.111 fix, so the
partial-SCC window is live here — but the technique is not: blazer
boots with `init_on_free=1`, which zeroes the freed vertex the stage-2
reclaim needs (see Verdict).

Image-relative offsets (base `0xffffffc080000000`, slide 2 MiB aligned):

| symbol | offset |
|---|---|
| `unix_stream_proto` | `0x27e4788` |
| `unix_dgram_proto` | `0x27e45c0` |
| `unix_gc_work` | `0x27e4a08` |
| `unix_vertex_max_scc_index` | `0x27e4a28` |
| `unix_unvisited_vertices` | `0x27e4a30` |
| `unix_visited_vertices` | `0x27e4a40` |
| `unix_vertex_grouped_index` | `0x27e4a50` |
| `unix_table` | `0x27e4a58` |
| `unix_close` | `0x1201d74` |
| `call_usermodehelper_exec_work` | `0x4f1108` |
| `tracing_mark_write` | `0x5dee78` |

The freed `.data` page is `kbase + 0x27e4000`. `unix_graph_grouped`,
`maybe_cyclic` and `gc_in_progress` live in `.bss`, outside it.

### KASLR: trace_marker

No x86 prefetch leak. tracefs is mounted `gid=3012` and shell is in that
group (`allow shell debugfs_tracing:file rw_file_perms`), so uid 2000
writes `trace_marker`. The resulting `TRACE_PRINT` record, read back from
`per_cpu/cpu0/trace_pipe_raw`, carries `_THIS_IP_` inside
`tracing_mark_write()` at record offset 0x18, i.e. `kbase + 0x5df01c`.
The leak works as uid 2000 in the lab. `kbase = ip - 0x5df01c`, checked
for 2 MiB alignment.

### Endgame: workqueue UMH

The reference chain's two indirect calls both fail blazer's KCFI
(`CONFIG_CFI_CLANG=y`, permissive off): `unix_dgram_proto.close` expects
`0x36196f65` but `esp6_destroy` is `0x38b80b9e`, and the
`crypto_tfm->exit` trampoline is a different type again. Instead the
freed page becomes a fake `struct subprocess_info` at `unix_gc_work`:

- `work.func = call_usermodehelper_exec_work`, whose `work_func_t` KCFI
  word `0xa607748c` matches what `process_scheduled_works` checks.
- `unix_release_sock()` ends with `unix_gc()` when `unix_tot_inflight`
  is nonzero, which `queue_work()`s `&unix_gc_work`; a plain dgram close
  drives it.
- The `subprocess_info` fields from `0xa28` on collide with the GC list
  heads, so they may only be written after the work is queued; the
  userspace page alias rewrites them immediately after `close()`.
- `wait=0` means `user_mode_thread()` runs the helper and a successful
  `kernel_execve` never returns, so the non-slab page is never `kfree()`d.
  The helper path must exist.

Both `unix_proto`s are repaired (`close=unix_close`, `inuse_idx=0`,
`slab=0`, `obj_size=0x480`, `owner=0`) before the trigger.

### Caveats

- Stage 1's `.data`-page `kfree()` always `WARN`s in `free_large_kmalloc`,
  so `panic_on_warn` must be 0; read it at runtime and abort if set.
- `init_on_free=1` (blazer's cmdline) breaks stage 2, as the Verdict
  below records. `init_on_free=0` is what the public chain assumes.
- The page also holds the `unix_table` sysctl array; repairing only the
  protos and GC heads leaves that sysctl stale. Avoid touching it.
- A kernel-domain UMH exec cannot run a shell on Android: kernel.te has
  `neverallow kernel *:file { entrypoint execute_no_trans }`, and the
  only `domain_auto_trans(kernel, ...)` targets are `init` and
  `snapuserd`. Reaching `u:r:shell:s0` needs a second stage.

### Verdict

The partial-SCC window is live in this build, but the public chain does
not apply.

`unix_walk_scc_fast()` enters at
`list_add(&scc, &vertex->scc_entry)` in `__unix_gc+0xcc`, which checks
`vertex->scc_entry.next->prev == &vertex->scc_entry`. exp557 makes that
`next` be the freed `unix_vertex`; the check then reads its stale
`scc_entry.prev`. blazer `kfree()`s that 96-byte object with
`init_on_free=1`, so the link is zero. A replacement private vertex
has `scc_entry` zeroed (`unix_prepare_fpl()` links only `entry`) or a
self-loop (`unix_add_edge()`); a user-controlled 96-byte takeover would
need `B`'s heap address, which is not leaked. The walk BUGs either way.

QEMU, same binary and args, only the boot parameter changed:

| boot | result |
|---|---|
| `init_on_free=1` | `list_add corruption ... next->prev ... was 0000000000000000`, `kernel BUG at lib/list_debug.c:31`, `__unix_gc+0xcc` |
| `init_on_free=0` | `list_add` passes; later `list_move_tail` faults at `dead000000000122` (poisoned `entry` from a mistimed attempt) |

The same build also fails a second, independent gate: blazer's KCFI
rejects the esp6/crypto trampoline, and the workqueue-UMH substitute
executes only in the kernel domain, so `u:r:shell:s0` is not reachable.
A 6.12/6.18 port therefore needs an OEM device without
`init_on_free=1` **and** a creds-writing endgame; neither exists today.
