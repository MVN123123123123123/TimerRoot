# Porting Chillet's Laboratory to a new kernel

> **Research use only.** Use this only on hardware you own or are explicitly
> allowed to modify.

This is the human-readable porting guide: what to find, why it matters, and
where the traps are. The full agent-grade procedure with disassembly recipes,
scripts and diagnostics is in [SKILL.md](../SKILL.md). The evidence for every
port already in the tree is in [PORT_LOG.md](../PORT_LOG.md). For how a
finished profile is packaged into the app see
[Building](building.md#adding-a-kernel-profile).

---

## The idea in one minute

The exploit binary is the same for every device. Everything that depends on a
particular kernel build lives in one small text file under `conf/`, called a
**profile**:

```
conf/cve-2026-98260/6.6.118-android15-8-g0908354dac1b-ab16143355-4k.conf
```

The directory names the CVE the profile exploits. `conf/cve-2026-98260/` holds
the POSIX CPU timer profiles this document is about; `conf/cve-2026-145930/`
holds the kTLS (DirtyWrap) ones. Every profile carries an `exploit = "…"` key so
the merged binary knows which endgame to run.

The app picks the profile at runtime by comparing `uname -r`, plus the page
size when two builds share a release string. If nothing matches, it refuses to
run. That refusal is a safety feature: a profile built for a different kernel
corrupts memory instead of failing cleanly.

**Porting = writing one new profile file.** No C or Java changes, and no
"adapting" the exploit source for a new phone.

Per build you only have to derive:

1. two code addresses (`timer_site`, `copy_process_low21`),
2. six symbol addresses (from the kernel's symbol table),
3. structure sizes and field offsets (mostly from BTF),
4. one SELinux offset that is *calculated*, not looked up.

Everything else is predictable from the kernel family (5.15, 6.1, 6.6, 6.12,
6.18) and is copied from the nearest profile — then checked against BTF and
the disassembly anyway.

### Words you will meet

| Term | Plain meaning |
|---|---|
| banner / release | The `uname -r` string, e.g. `6.6.118-android15-8-g…-ab…-4k`. It identifies one kernel build. |
| vmlinux | The uncompressed kernel with its symbol table. Addresses come from here. |
| kallsyms | The kernel's own symbol list; `nm vmlinux` reads it. |
| BTF | Debug type information in the kernel. It gives `sizeof(struct cred)` and field offsets. |
| slab / cache | The kernel's fixed-size object allocator. The exploit reuses one freed slab page, so object size and page order matter. |
| profile / conf | The HOCON file under `conf/cve-2026-98260/<exploit>/` holding every number for one build. |
| gate | One check in the porting procedure (F1–F16). A gate only passes when it was actually run and logged. |

---

## Before you start

- **The factory image of the exact build** (`boot.img`, and usually
  `vendor_boot.img`, `dtbo.img`, `init_boot.img`). Never derive constants from
  the running phone, a custom ROM, a "same SoC" device, or a patched kernel.
- **A `vmlinux` with symbols and BTF.** Android boot images carry a compressed
  `Image`; unpack and decompress it, then use `vmlinux-to-elf` when `nm` on
  the bare file is empty.
- **Basic tools:** `unpack_bootimg`, an LZ4 unwrap, `vmlinux-to-elf`, `nm`,
  `llvm-objdump`, `bpftool`, `sha256sum`.
- **A way to test:** `qemu-system-aarch64` with the factory `Image`, plus a
  real device for the final gates. The harness lives in a separate port
  workspace outside this repository.
- **A place to record evidence:** add a section to
  [PORT_LOG.md](../PORT_LOG.md) for every gate you pass.

OTA zips are about 10 GB. Read them with HTTP range requests instead of
downloading them whole, and keep the extracted images outside the repository.

---

## The six steps and the gates

| Step | What you do | Gate |
|---|---|---|
| 0 | Identify the build, page size and vulnerability | F1 |
| 1 | Extract the factory `vmlinux`, BTF and config | F2 |
| 2 | Derive the addresses, sizes and offsets | F3–F5 |
| 3 | Write `conf/cve-2026-98260/<release>.conf` | F6 |
| 4 | Validate it without touching a kernel | F6 |
| 5 | Prove it in QEMU against the factory Image | F7–F11, F14 |
| 6 | Prove it on the device | F12–F16 |

What the gate names mean:

| Gate | Check |
|---|---|
| F1 | The vulnerable call order is still present |
| F2 | Factory artifacts extracted and hashed |
| F3 | `timer_site` and `copy_process_low21` derived |
| F4 | Slab/cred/task geometry derived |
| F5 | Six symbols and the SELinux blob order derived |
| F6 | Profile passes static validation and refuses a foreign banner |
| F7–F11 | QEMU: `target`, `ids`, `probe`, `leak`, root verify |
| F12–F13 | Device: SELinux permissive and KernelSU load |
| F14 | Mass QEMU run over every profile that has a factory Image |
| F15–F16 | Hardware reliability and the supported-device table |

Commit one gate at a time (`port: F1 <banner>`, `port: F2 <banner>`, …) and log
every gate. The log is the record that the procedure was followed.

---

## Step 0 — Identify the build and confirm the bug

Read the identity off the device:

```sh
adb shell uname -r
adb shell getprop ro.build.fingerprint ro.product.device ro.build.id
adb shell getconf PAGESIZE
```

### What makes two builds different

- **A near-miss banner is a different port.** A different `ab` suffix, `-11-`
  versus `-8-`, or a different vendor build means different addresses even on
  the same family and release number. Sibling phones of the same model can
  also differ in a single address. Always derive per build.
- **16K is a second profile.** Some builds ship a 4K and a 16K kernel under
  one release string. They are selected by page size.
- **A boot image hash is not kernel identity.** An OTA can change the build
  number, the AVB signature and the `vendor_boot` ramdisk while shipping the
  same `Image`. Compare the decompressed `Image`. If the `Image` is identical,
  the kernel is already ported; the old conf still needs a new `release` string
  because `uname -r` changed.
- **An identical embedded config is not an identical binary.** Two Images can
  embed byte-identical configs and still have most symbols at different
  addresses. Use the config for geometry (`sizeof` values, field order, which
  LSM contributes a cred blob, `pcp_free`); never for an address.
- **A monthly can split a family, or rebuild it without moving a constant.**
  Hash the `Image` of every device in the family before reusing last month's
  profile. In December 2026 the Pixel 6.1 family split (`stallion` moved to its
  own kernel while the other fourteen stayed together), and both December
  6.12.81 builds kept their November `timer_site`, `copy_process_low21` and
  `selinux_state` while changing only the banner. A new conf is still required;
  the derivation is just a diff against the nearest one.

### When one banner hides two kernels

Two devices can report the same `uname -r` and need different constants. The
app's profile ranking decides how to ship them: a top-level profile in the
exploit directory is an exact match, a `conf/cve-2026-98260/dirty/*.conf` is a
fallback scanned later. While a generic
top-level profile for that banner exists, a pinned dirty profile for the same
banner can never win automatically — it is only reachable by a manual pick.

There are two cases, and they are not equally dangerous:

- **Addresses differ.** Ship *no* generic profile for that banner. Put every
  variant in `conf/cve-2026-98260/dirty/<banner>-<model>.conf`, pinned by `device_model`,
  `android_release` and `sdk_int`. A device whose pin misses gets no automatic
  profile and the user picks manually — that is the safe failure.
- **Only `task_alloc_bytes` differs.** That value is a match key in the task
  scan, not a write target: a wrong value makes the scan find nothing and stop,
  never write to a bad address. One generic profile can serve both, because
  the scan also takes the size `task_struct_cachep` really serves on the boot.
  The two Xiaomi 6.6.118 builds are the live example: `dada` on OS4 carries
  `0x14c0`, `klimt` boots the same banner without the vendor parameter and
  allocates `0x12c0`.

### Check that the bug is still present (F1)

Disassemble `begin_new_exec()` in the new `vmlinux` and read the call order:

```
vulnerable:  … -> posix_cpu_timers_exit -> exit_itimers
fixed:       posix_cpu_timers_exit moved after de_thread()/exit_itimers()
```

That order *is* the exploit: the stale timer node is left in a freed slab page,
and the page is still reachable when the exploit reclaims it. If the order is
fixed, **stop — there is no port**.

`exec_mmap` and `exec_task_namespaces` are inlined on some families, so the
sequence you see can be shorter. What decides is `posix_cpu_timers_exit` still
preceding `exit_itimers`.

The stronger test, and the one to actually run: `posix_cpu_timers_exit` must
also come **after the new mm is installed**. A build can dequeue the process
timers before `exec_mmap()`, in which case the dequeue walks the old signal's
timer queue, the `rb_erase` the payload needs never reaches the reclaimed page,
and every plant fails with `hit=1`, `write mode=zero`, `resuid=0/0/2000`
unchanged. That transcript is identical to a kernel without
`CONFIG_POSIX_CPU_TIMERS_TASK_WORK`, so the transcript alone cannot tell you
which case you have.

`check_exec_order()` in `scripts/derive_conf.py` does this comparison and runs
on every derive, including `--inspect`; it refuses to write a conf when the
dequeue comes first. When `exec_mmap` is inlined, it uses
`membarrier_exec_mmap` (called right after `tsk->mm = mm`) as the new-mm
marker. Such a build goes to `conf/cve-2026-98260/unsupported/` with cause B, not
into the exploit directory.

Log the banner, fingerprint, page size, call sequence and `check_exec_order()`
verdict.

---

## Step 1 — Collect the factory artifacts (F2)

From the factory image of that exact build:

1. Get `boot.img` (plus `init_boot.img` on Android 13+, `vendor_boot.img` and
   `dtbo.img`). To audit unprivileged slabinfo access, also keep the matching
   system image: Pixel factory boot ramdisks contain recovery-style init files,
   not the platform `system/etc/init/hw/init.rc` that changes slabinfo's mode.
2. Unpack `boot.img` and extract the raw kernel `Image`.

   Two different sizes get called "the kernel": the arm64 `Image` header
   carries `image_size` **including `.bss`**; the boot header carries
   `kernel_size`, the member as shipped. The gap is normal, not truncation. A
   `kernel_size` equal to the member's file size means the image is intact.

   Some boot images store an **LZ4-legacy compressed** kernel. Decompress it
   before the config scan, BTF scan or any disassembly; a "no config" result on
   the compressed file is expected.
3. Extract the symbols, BTF and embedded kernel config:

   ```sh
   nm vmlinux | wc -l                         # must be non-zero; else vmlinux-to-elf
   objcopy --dump-section .BTF=btf.bin vmlinux
   sha256sum boot.img vmlinux btf.bin
   ```

   `objcopy --dump-section` only works when the ELF has section headers. A
   `vmlinux-to-elf` reconstruction has only `.kernel`, `.bss` and `.symtab`, so
   it fails there. The BTF is still in the raw `Image`: find the header magic
   `9f eb 01 00 18 00 00 00` at a 4-byte-aligned offset, read the header
   lengths, and write out `hdr_len + type_len + str_len` bytes as `btf.bin`.

   The `Image` also embeds its config: search for `IKCFG_ST`, take the gzip
   stream up to `IKCFG_ED`, and decompress it. That file settles questions
   kallsyms cannot: `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`, 4K versus 16K pages,
   the real `CONFIG_LSM`, and which `CONFIG_SECURITY_*` options are enabled.

### Stop checks before deriving anything

**Read `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` now.** It decides whether F11 can
ever land. It is `default y` when `CONFIG_POSIX_TIMERS` and
`CONFIG_HAVE_POSIX_CPU_TIMERS_TASK_WORK` are set, and arm64 selects the
`HAVE_` symbol only from 6.1 onward:

- 6.1+ arm64: always present.
- 5.10/5.15 arm64: present only if the vendor opted in.

If both keys are absent, **stop**: F7–F10 can pass, but F11 never will. The
fired timer is expired inline in tick/IRQ context, so the exit path never
dequeues the stale node. Put the profile in `conf/cve-2026-98260/unsupported/` and call it
*unsupported by configuration*. Do not retry the plant or bisect the binary.
The factory kernels already known this way (the 5.10/5.15 Redmi builds and
several Samsung ones) are listed in `conf/cve-2026-98260/unsupported/README.md`.

**Pass `derive_conf.py` the `vendor_boot.img`, not an extracted directory.**
`android_arch_task_struct_size` (which sets the `task_struct` vendor extension)
lives only in the vendor image, in the vendor `dtb`/bootconfig trailer. A
warning that the key was not found means the derivation is incomplete, not
that the kernel lacks the extension. The key may be in the **dtb only** with a
clean bootconfig, so grep the extracted `dtb` too before concluding it is
unset.

### Runtime facts from the phone (observations, not derivations)

```sh
adb shell cat /proc/slabinfo | grep -E 'posix_timers_cache|cred_jar|task_struct'
```

These show the object sizes and slab order the kernel actually uses. If the
phone cannot boot yet, QEMU reproduces the same lines from the factory Image.
Record the hashes, the symbol count and the three slabinfo lines.

### Where the factory artifacts come from

| Vendor | Where and what to know |
|---|---|
| **Pixel** | Factory zip on `developers.google.com/android/images`. The page only publishes links after the download terms are accepted, so send the `devsite_wall_acks` cookie; otherwise you get the consent HTML. The inner `image-*.zip` is stored, so `boot.img` and friends are readable by range requests. Grab `vendor_boot.img` in the same pass. |
| **Xiaomi / Redmi / POCO** | The HyperOS **full** OTA (`*-ota_full-*.zip`); only it carries `payload.bin`. Read the payload manifest by range and reassemble `boot`, `vendor_boot` and `dtbo`. Take the build the phone actually runs; the banner, not the model name, is the identity. Many devices share one GKI payload, so hash the `Image` before calling it a new port. |
| **Honor / MagicOS** | The CDN under `update.hihonorcdn.com` is anonymous but has no index. Sweep opaque ids (`v{id}/f1/full/filelist.xml`), and identify a package by its `VERSION.mbn`, not its filename. Base, cust and preload are three separate zips. One `base` serves every SKU of a board (DNP `11.0.0.127` covers DNP-N39 and DNP-N09), so the model code a device reports may appear in **no** package name — the cust zip carries the SKU, the base is generic `update_full_base.zip`. The `blversion` check API is not a catalogue and needs HnPKI for old builds. |
| **Samsung** | FUS over SMART 2.0 + HTTP Range + AES-ECB for S- and A-series; no mirrors and no full package download. A-series model names have **three** digits after `SM-A` (`SM-A055F`), and a 403 from the firmware discovery service means "this model/CSC pair is not served", not "retry". Pull `vendor_boot.img.lz4` too: its bootconfig carries `android_arch_task_struct_size` (512 on the 6.12/6.18 A-series). Android 17 does not imply a 6.x kernel on the A line — check the banner. |
| **OPPO / OnePlus / realme** | The `update/v3` check returns the newest letter (`A`/`C`/`F` = Android 15/16/17), then range-read `payload.bin`. It is not authoritative for every model; when it only serves an old generation, look the device up in Oxygen Updater by its **region-suffixed** product name and use its signed CDN link. Match the User-Agent to the source: Oxygen Updater's CDN wants a browser UA, OPPO's own links want the OPPO UA. realme budget SKUs usually need the Oxygen Updater fallback. |
| **vivo / iQOO** | The China-only `vgc` service needs an exact **shipped** version string as a seed; a sibling model's string is rejected. From one valid seed, walk forward a few hops to the newest. The service is rate-limited, delta-only builds cannot be rebuilt, and overseas SKUs are not on it at all. vivo's GPL project list maps a public model name to its kernel branch. |

For a list of Xiaomi code points, the port workspace's helper reads
XiaomiFirmwareUpdater's `latest.yml`, ranks by Android release before build
date, and keeps a device only if the decompressed banner is 6.1 or newer. It
also stages `vendor_boot`/`dtbo`, which is what `derive_conf.py` wants.

---

## Step 2 — Derive the numbers (F3–F5)

This is the real work. Verify every value by the **surrounding instruction
sequence**, never by symbol name alone.

### 2.1 The two code addresses

- **`timer_site`** — the *return address* (`bl` + 4) of the
  `bl kmem_cache_alloc[_noprof]` that allocates a `posix_timers_cache` object.
  It lives in `do_timer_create` (5.15–6.6) or `alloc_posix_timer` (6.12+).
  Newer kernels have a second, similar call bracketed by `current->alloc_tag`
  swaps; that is the profiling path, not the one you want. The return address
  matters because the planted fake node is what the reload at that address
  sees.

  The twin is easy to mistake for a second site: both load `x0` from the same
  cache and pass the same size. The tell is the `ldr xN,[x24,#0x50]` / `str`
  before the call and the restore after it. Collect every candidate and drop
  the tagged one.

- **`copy_process_low21`** — the low 21 bits of the return address of the
  `task_struct` allocation from `copy_process()`, or from a standalone
  `dup_task_struct()` where that function exists. The conf records that 21-bit
  tail, but the exploit matches its **page offset** (`& 0xfff`) plus the
  `task_alloc_bytes` size, because only the page offset survives the KASLR
  slide (the 6.18 slide's low 21 bits follow the physical load address).
  Which of the two holds the `bl` varies inside one family, and the
  alloc-tag twin problem applies here too.

Both addresses need the `posix_timers_cache` variable. On an LTO build that
name can disappear from kallsyms: the variable is `static __ro_after_init`, so
the compiler may fold it into an anonymous `__timer_data.N` slot. `nm` then
finds nothing while the primitive is perfectly intact. Recover the address
from `posixtimer_init`, its only writer:

```asm
bl   __kmem_cache_create_args          ; size 0x180, align 0x40
adrp x9, <page>
str  x0, [x9, #<imm>]                  ; posix_timers_cache = cache
```

`derive_conf.py` does this automatically (`find_posix_timers_cache`) and logs
when the symbol was recovered from that store.

### 2.2 The six symbols

Read these from `nm vmlinux` and re-check them by hand:

```
selinux_state   panic_on_warn   root_user
init_user_ns    init_ucounts    init_groups
```

`selinux_state` must be the **base of the struct**, so the exploit's `-7`
store lands on the `enforcing` byte (BTF should put `enforcing` at bit 0).

Before quoting a "static read" of any symbol, check that its bytes are really
in the file. A `vmlinux-to-elf` reconstruction's second `LOAD` segment (`.bss`)
has `FileSiz 0`, so symbols above its start exist only in a booted kernel.
Slicing `va - _text` past the end does not raise — it returns section bytes
that look like data. Test with `symbol - _text < len(Image)` (or `FileSiz` from
`llvm-readelf -lW`) before writing the claim. On some builds the `.bss`
boundary is around `_text + 0x221da00`: data symbols read back, while
`selinux_state`, `posix_timers_cache` and `task_struct_cachep` do not. Their
addresses come from `nm` and the disassembly; only the booted kernel confirms
their contents.

### 2.3 Sizes and offsets from BTF

BTF gives the structure layouts; slabinfo confirms how the allocator rounds
them:

- `sizeof(k_itimer)` → `timer_alloc`; `offsetof(k_itimer, it)` →
  `timer_node_off`.
- `sizeof(struct cred)` → `cred_req` / `cred_size`, its rounded slab object →
  `cred_alloc`; the offsets of `uid`, `euid`, capabilities, `security`, `user`,
  `user_ns`, `ucounts`, `group_info`.
- `sizeof(struct task_struct)` and the offset of its `cred` field →
  `task_cred_off`.

Read `cred_req` from the `mov w1, #…` at `cred_init`, not from BTF. The
`cred.usage` field is 4 bytes on most 5.15/6.1 builds and 8 bytes on 6.6+, but
it is a **per-build** property: a vendor kernel can backport the 64-bit
`atomic_long_t usage` while keeping the older field set, which moves `uid` from
`0x4` to `0x8`. Let `cred_uid_off` follow the width, and **never copy `fake_*`
offsets between two layouts**.

There is a real case where BTF lied about the size: the BTF record said
`struct cred` was `0xb0`, but `cred_init` allocated `0xb8` and the live
`prepare_creds` trace said `bytes_req=0xb8`. The profile's cred scan then
matched nothing and only `leak` failed, with `recs=0`. `derive_conf.py` now
reads the `cred_init` immediate and reports a disagreement, but confirm with
the trace and slabinfo anyway; use BTF only for member offsets.

### 2.4 `task_alloc_bytes`

Start with `sizeof(task_struct)` from BTF. A firmware parameter
`android_arch_task_struct_size` can add an extension, but only **if it is
set** — look in the vendor `dtb`/bootconfig of `vendor_boot.img`/`dtbo.img`.
Known settings range from none to 512, 784 and 1024 bytes.

**Whether the hook exists is a config fact, not a version.** It compiles in
iff the embedded config has `CONFIG_ARCH_WANTS_DYNAMIC_TASK_STRUCT=y` and
`CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y`; the cap is
`CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX`. It appears on some 6.1.157/6.1.172
builds and is absent on some 6.1.138/6.1.162 ones, so "6.6+" is wrong in both
directions. Confirm with `nm`, but decide with the config.

A payload with **no `vendor_boot` partition at all** cannot set the extension;
then `task_alloc_bytes` is the BTF `sizeof(task_struct)`. A supplied
`boot.img` with no `vendor_boot` beside it is *not* the same evidence — the
partitions merely are not in hand, and the kernel may well carry the hook.
Say plainly whether the value is known or unknown.

The kernel's own `__setup` table registers the parameter name, so `strings` on
`Image` or `boot.img` matches `android_arch_task_struct_size` on **every** build
with the hook, with or without a value. Only `key=value` is evidence: in the
cmdline, the bootconfig text, or a `dtb`. Honor 400 Pro hits that decoy — hook
compiled in, no parameter anywhere, `sizeof(task_struct)` `0x12c0` confirmed by
slabinfo (`task_struct` object 4800, order 3, no rounding).

Which value to record depends on what the scan will compare against. On the
device the scan also accepts whatever object size `task_struct_cachep` serves
(its `/proc/slabinfo` row), so a conf value that disagrees with the boot's
vendor extension still matches — that is what lets one 6.6.118 profile serve
`dada` (`0x14c0`) and `klimt` (`0x12c0`). Besides that it matches the conf
value, the conf value `+ 0x310`, and blazer's padded `0x1640`, so both
conventions work; what must not happen is a *third* value with no arithmetic
behind it. In practice the tree follows the nearest conf:

- 6.12 Pixels write `sizeof(task_struct) + extension` (`0x1750` for the
  784-byte extension; others are `0x1640`, `0x1840`, or `0x1440` with none);
- 6.1 Pixels keep the factory `sizeof(task_struct)` (`0x12c0`) and let the
  scan's `+ 0x310` arm cover the phone's `784`. A bare QEMU boot sets no such
  parameter and matches `0x12c0` directly.

### 2.5 `selinux_blob_off` — the one that is not a lookup

This is the offset of the SELinux security blob inside the combined LSM cred
blob. It is assigned at boot in **LSM registration order** (the runtime
`CONFIG_LSM=` order), with each contributor aligned to 8 bytes:

```
for each LSM in registration order:
    offset = ALIGN(total, 8)
    total += that LSM's cred blob size
```

Landlock is the usual surprise: on some 6.12 builds it registers an 8-byte
cred blob and on 6.18 an 11-byte one (rounded to 16), pushing SELinux to `0x8`
or `0x10`.

The `CONFIG_LSM` string is **not** the registration order. It lists every LSM
the kernel *supports*, including ones whose `CONFIG_SECURITY_<X>` is off and
which therefore appear nowhere in `__start_lsm_info`. Reconstruct the order
from the kernel's LSM info section, and cross-check against the Image's
embedded config: `# CONFIG_SECURITY_LANDLOCK is not set` means landlock's blob
does not exist even though `landlock` is the first name in `CONFIG_LSM`.
Getting this wrong corrupts the child's SELinux SID.

### 2.6 Family shortcuts

These are starting points, not substitutes for the checks above. Confirm
against BTF and the disassembly.

| Family | Text base | Timer allocation | `timer_alloc` | `timer_node_off` | `sizeof(task_struct)` |
|---|---|---|---|---|---|
| 5.15 | `0xffffffc008000000` | `do_timer_create` → `kmem_cache_alloc` | `0x108` | `0x78` | `0x1200` |
| 6.1 | `0xffffffc008000000` | `do_timer_create` → `kmem_cache_alloc` | `0x108` | `0x78` | `0x12c0` |
| 6.6 | `0xffffffc080000000` | `do_timer_create` → `kmem_cache_alloc` | `0x108` | `0x78` | `0x12c0` |
| 6.12 | `0xffffffc080000000` | `alloc_posix_timer` → `kmem_cache_alloc_noprof` | `0x100` | `0x78` | `0x1440` |
| 6.18 | `0xffffffc080000000` | `alloc_posix_timer` → `kmem_cache_alloc_noprof` | `0x180` | `0xe0` | `0x1280` |

| Family | `cred` / `usage` | uid / euid | caps | security / user / user_ns / ucounts / group | `task_cred_off` | `selinux_blob_off` | `pcp_free` |
|---|---|---|---|---|---|---|---|
| 5.15 | `0xb0` / 4B | `0x4` / `0x14` | `0x28` | `0x78`/`0x80`/`0x88`/`0x90`/`0x98` | `0x798` | `0x0` | `1` |
| 6.1 | `0xb0` / 4B | `0x4` / `0x14` | `0x28` | `0x78`/`0x80`/`0x88`/`0x90`/`0x98` | `0x838` | `0x0` | `1` |
| 6.6 | `0xb8` / 8B | `0x8` / `0x18` | `0x30` | `0x80`/`0x88`/`0x90`/`0x98`/`0xa0` | `0x820` | `0x0` | derive |
| 6.12 | `0xb8` / 8B | `0x8` / `0x18` | `0x30` | `0x80`/`0x88`/`0x90`/`0x98`/`0xa0` | `0x900` | `0x0` or `0x8` | derive |
| 6.18 | `0xb8` / 8B | `0x8` / `0x18` | `0x30` | `0x80`/`0x88`/`0x90`/`0x98`/`0xa0` | `0x908` | `0x10` | derive |

Family-invariant defaults: `cred_alloc = ALIGN(cred_req, 64)`,
`fake_cred_off = 0x18`, `alloc_req_off = 0x10` (`0x18` on 6.18, which adds a
`name` field), `slab_order = 1` and `slab_size = 8192` at 4K,
`selinux_sid_kernel = 1`, full capabilities `0x1ffffffffff` unless
`CAP_LAST_CAP` changed.

A 16K build keeps the family values but overrides `page_size = 16384`,
`page_shift = 14`, `slab_order = 0`, `slab_size = 16384`,
`linear_min`/`linear_max`, and normally `pcp_free = 0` (the order-0 reclaim is
gated on a page event instead of the PCP/slabinfo path). The direct-map window
is `0xffffff0000000000`–`0xffffffc000000000` on 4K and
`0xffff000000000000`–`0xffffc00000000000` on 16K/64K; confirm against an
existing profile in the same family and the ELF's load segments.

On 6.12+ the allocation can live in `alloc_posix_timer()` **or** in
`do_timer_create()`, depending on the build. Find the actual call; the function
name in the table is only a hint.

Log the address plus a disassembly snippet, the 6/6 symbols and the LSM order.

### 2.7 `scripts/derive_conf.py` — the mechanical part

`scripts/derive_conf.py` automates §2.1–§2.5 and refuses to write a profile
when a critical constant cannot be established. It is a starting point for a
port, **not** a substitute for the gates: F1 and F6–F16 still have to be run
and logged.

```sh
vmlinux-to-elf Image vmlinux.elf
scripts/derive_conf.py \
  --vmlinux vmlinux.elf --image Image \
  --vendor-boot vendor_boot.img \
  --slab-order 1 \
  --device "OPPO Reno 16F" \
  --output conf/cve-2026-98260/<banner>.conf
```

For Samsung, pass `--samsung` and the exact device identity. The script emits
`release_prefix`, `samsung_mode`, the pinned manager package and
`defex_creds_hash`; it cross-checks the named `creds_fast_hash` symbol against
the direct pid-indexed table in `get_task_creds` and refuses a mismatch:

```sh
scripts/derive_conf.py \
  --image Image --vendor-boot vendor_boot.img.lz4 \
  --samsung --device "Galaxy S24 FE" --device-model SM-S721B \
  --android-release 17 --slab-order 1
```

For vivo, pass `--vivo` to also emit the optional vendor guard fields
(`vr_tp_sys_exit_funcs`, `sig_enforce`, `module_blacklist`, `kptr_restrict`,
`perf_event_paranoid`, and the `hooks_defend` fields when that module is in
the vendor ramdisk). The script also auto-detects `vr.ko` when
`--vendor-boot` is supplied. The tracepoint offset comes from BTF, so it is
`0x48` on 6.6/6.12 and `0x40` on 6.1.

`--image` accepts a raw Image, a gzip/LZ4 kernel, or an Android `boot.img`;
`--boot-img` is an explicit alternative. `--vmlinux` may be omitted and is
reconstructed with `vmlinux-to-elf`. Compressed `vendor_boot.img.lz4` is
unpacked automatically; an unreadable supplied vendor image is an error, never
a silent zero extension.

Older Samsung kernels without BTF can still be investigated with
`--inspect-samsung`. It prints the banner, page size, allocation sites,
kallsyms and DEFEX address, then reports that full derivation needs the legacy
layout checked by hand. It does not write a profile.

What it derives, and from where:

| Value | Source |
|---|---|
| `release` / Samsung `release_prefix` | the full `Linux version` banner inside the Image |
| `defex_creds_hash` | kallsyms `creds_fast_hash`, cross-checked against `get_task_creds` |
| `page_size`, `page_shift`, `linear_min`/`linear_max` | `file Image` and the direct-map window |
| `ksu_kmi` | inferred from the banner |
| `timer_site` | the cache allocation site whose `x0` comes from `posix_timers_cache`, skipping the alloc-tag twin |
| `copy_process_low21` | the same, for `task_struct_cachep` |
| `timer_alloc`, `timer_node_off`, all `cred_*`, `task_cred_off`, `alloc_req_off` | BTF (`k_itimer`, `cred`, `task_struct`, the alloc trace event) |
| `selinux_blob_off` | replaying `lsm_set_blob_size` over the LSM info section, using only LSMs actually registered |
| `task_alloc_bytes` | BTF `sizeof(task_struct)` plus `android_arch_task_struct_size` (not rounded) |
| `pcp_free` | `1` on 5.10/5.15/6.1; let the QEMU run decide on 6.6+ |

Things it deliberately does **not** guess:

- **`slab_order`/`slab_size`.** SLUB derives the order from the device's
  possible-CPU count, so it is a hardware fact. The script emits a placeholder
  and warns; pass `--slab-order` once `/proc/slabinfo` answers. Pixel 11 on 4K
  is order 0, not the family default 1.
- **`task_alloc_bytes`** is not rounded to 64: the scanner compares against the
  literal `bytes_req`, so the vendor extension has to be added unrounded
  (`0x1440 + 0x310 = 0x1750`).
- **F1.** Whether the Image still dequeues the timers after the new mm is
  installed decides if the port exists at all.
- **Samsung identity and DEFEX.** The script does not shorten the banner or
  guess `creds_hash + 0x40000`; it uses the recovered table address and fails
  if the symbol and disassembly disagree. Pass `--device-model` when sibling
  models share a banner.
- **The device run.** Everything up to F6 is static.

If a symbol, call site or BTF struct is missing, the script exits non-zero
without writing the file. That is the correct outcome: a profile with
`timer_site = 0x0` is not a draft, it is a memory-corruption bug waiting for a
user.

---

## Step 3 — Write the profile (F6)

Copy the closest existing profile, rename it to the exact banner, and change
what differs. The format is HOCON (`key = value`, `#` or `//` comments). The
loader pre-fills the 6.6/6.12 layout defaults, so a profile only needs to state
what is different — an omitted key is not a draft, it inherits the default.

A profile must set, at minimum:

- **identity:** `release` (exact banner; a `-4k` suffix is ignored) or
  `release_prefix` (prefix match at `-` boundaries), `ksu_kmi`, and
  `page_size`/`page_shift` for non-4K builds,
- **slab:** `slab_order`, `slab_size`, `linear_min`, `linear_max`,
- **sites:** `timer_site`, `timer_alloc`, `copy_process_low21`,
- **credentials and task:** `cred_req` / `cred_alloc` / `cred_size`,
  `cred_uid_off`, `cred_euid_off`, `cred_cap_off`, `cred_security_off`,
  `task_cred_off`, `task_alloc_bytes`,
- **symbols:** the six from §2.2,
- **SELinux:** `selinux_blob_off`, `selinux_sid_kernel`,
- **conditional:** `pcp_free = 1`, `timer_node_off` (6.18), `alloc_req_off`
  (6.18), `fullcap` when it changed, `fake_cred_off` only if re-derived.

Keep `fake_cred_off` at `0x18` unless you re-derive it: it follows from the
`rb_erase` geometry (which node fields the write touches), not from the cred
layout.

`cred_euid_off` must be `cred_uid_off + 0x10` on every layout so far; the
zero endgame's second write zeroes `euid`+`egid` at that offset. `--selfcheck`
rejects a profile where it is not.

Start the file with a `# Device: ...` line naming the models the profile
covers. The app's profile picker reads it as the profile's label, so a profile
without one shows up as its bare file name. A long model list may wrap onto the
following comment line; keep it ending in `,` or `/` on the wrapped line and
stop at the next field (`# Kernel: ...`). Put `# TimerUAF kernel profile:
<device>` first only for profiles that predate that convention — it is the
fallback label.

Keep the derivation notes as comments at the top: hashes, call sites, BTF
sizes, LSM order. That is what makes a profile reviewable.

### Static invariants

`--selfcheck` asserts, among others:

- `slab_size == page_size << slab_order`,
- `timer_site` is a 4-byte-aligned text address and `copy_process_low21` fits
  in 21 bits. The run-time match does **not** use those 21 bits: it matches the
  page offset (`& 0xfff`) plus the allocation size, because a 6.18 arm64 boot
  folds its physical load address into the slide's low bits. `--selfcheck`
  logs both effective offsets,
- `cred_uid_off` matches the `usage` width (4 or 8), `cred_euid_off ==
  cred_uid_off + 0x10` (the two zero-write words), `fake_cred_off == 0x18`,
- `cred_req < cred_alloc`, and the fake credential fits in the slab,
- `fake_caps_off >= 0x28`, so the capability overlay cannot collide with
  `securebits`,
- `alloc_req_off` is `0x10` or `0x18` (6.18's `name` field),
- `linear_min < linear_max <= timer_site`: the direct-map window must be below
  the kernel image. At run time the voted base must land inside that window
  and is mapped back to the image with the KASLR slide.

### Kernels `uname -r` cannot identify

A vendor `-maybe-dirty` build, or several models sharing one Samsung release,
is still usable: the user picks the profile under **Settings -> Kernel
profile**, and that pin overrides the identity gate and the Samsung-mode
toggle — the conf's own `samsung_mode` decides the endgame. The binary still
enforces release and page size when it loads the profile. **Import profile**
does the same for a conf that is not bundled, so trying a port usually does
not need an APK rebuild.

---

## Step 4 — Validate before touching a kernel (F6)

Run these on the host or with a manually built binary — they never access the
kernel:

```sh
timer --conf conf/cve-2026-98260/<release>.conf target
timer --conf conf/cve-2026-98260/<release>.conf selfcheck
```

`target` must print the expected `kernel=`, `profile=` and `timer_site=`.
`selfcheck` exits non-zero on any invariant failure. Then:

- hand a **deliberately wrong banner** to the binary and confirm it is refused
  before any kernel access,
- run `tools/selftest/run.sh`: it re-validates every shipped profile against
  the loader's required fields, checks the app's profile-selection rules, and
  exercises the log-bundle classifier and scrubber against Android stubs.

If the port workspace has `validate_conf.py`, run it too: it re-derives every
constant from the factory `vmlinux` + BTF and diffs the result against your
profile.

**Gate F6 is:** 0 validator errors, 0 `selfcheck` failures, correct `target`
output, wrong banner refused, and `tools/selftest/run.sh` passing.

The app always starts the binary as `timer --conf <profile> --protocol 3`
(`--samsung` too for Samsung profiles). The binary refuses to run without a
profile and prints `OLD_APP_DETECTED` / `TIMER_PROTOCOL=3` if an older app
starts it. A rebuilt binary must keep those literal markers, or the app will
not select it at all.

---

## Step 5 — Prove it in QEMU (F7–F11, F14)

Boot the **unmodified factory Image** at the same page size. The harness lives
in the separate port workspace: an initramfs with busybox, the shipped binary
and every profile; a runner that boots each profile and checks F7–F11; and a
helper that raises the file-descriptor limit and then drops to **uid 2000**
before launching the exploit.

The uid drop is not cosmetic. In a root-run QEMU the child is already uid 0, so
F11 passes without the exploit having worked. The initramfs also has to make
tracefs writable by uid 2000 and make `/proc/slabinfo` readable, because the
exploit writes tracefs control files and a `pcp_free = 1` profile uses the
slabinfo object count as its free signal.

**Ship the committed binary, every build.** The initramfs builder installs
`p7a/timer_p7a` by name and prints its sha256, so a hand-copied experiment left
in the initramfs can never silently become the thing every gate is measured
against. Confirm that printed hash equals `sha256sum p7a/timer_p7a`; a
transcript recorded before the initramfs gained that hash may have run a
different `timer`. `TIMER_BIN=<path>` is for a deliberate instrumented build;
the hash still prints, so it cannot be mistaken for the shipped binary.

**F11 evidence older than the uid-2000 rule is void.** The rule was recorded on
2026-11-22 and the harness gained the privilege drop on 2026-11-21. Any older
F11 transcript is a root run: `resuid=0/0/0` proves nothing and the exploit
may never have fired. Treat such a profile as "F7–F10 done, F11 never run" and
re-run it. A pre-rule pass that a current run fails is expected and is not a
regression control.

### Boot parameters

- pass `android_arch_task_struct_size=<value>` if the firmware sets it,
- pin `slub_min_order=<slab_order>` so SLUB picks the phone's geometry instead
  of choosing from the VM's CPU count,
- leave the memory size at the harness default. Raising it is not a fix for a
  16K profile, and it can break one: a 16K order-0 profile relies on memory
  pressure to push the freed page out of the buddy allocator before the spray
  catches it. At 6144 MB every plant can log `free_seen=0 burst hit=0`, while
  the default 3072 MB passes.
- do **not** raise the socket buffer sysctls unless the spray starves. The
  current binary waits for `mm_page_free` before spending its send budget, so
  the default queues are enough. Only add them when `send ok` collapses early
  with `err` climbing into the millions.

The conf's `slab_order` / `slab_size` are a **hint**. SLUB derives the real
order from the phone's possible-CPU count, which can differ from the QEMU boot.
The binary reads `/proc/slabinfo` first when it can and logs either
`slab geometry confirmed by slabinfo` or
`slab geometry mismatch … using slabinfo geometry`. Record the
`[base] … order=… size=…` line as a finding.

Do not trust the page-event vote by itself. It only sees slabs created inside
its capture window, so a warm cache (a second run in the same boot) allocates
almost nothing and the vote can collapse to the wrong order — halving
`slab_size` and putting the fake cred in the other half of the block. The
current binary drains free objects before measuring and rejects a victim whose
offset is not a multiple of `timer_alloc`.

### Run the gates in order

| Gate | Command | What you want to see |
|---|---|---|
| F7 | `timer target` | correct `kernel=`, `pagesize=`, `profile=` and `timer_site=`, exit 0. Do not gate on `target=lynx`: the binary prints that constant for every profile |
| F8 | `timer ids` | page event ids in 1..1024, no `dmesg` noise; safe to repeat |
| F9 | `timer probe` | page-base votes agree, no `victim index missing`; safe to repeat |
| F10 | `timer leak` | credential leak on 8/10 or better |
| F11 | `timer` / `timer shell` | `child report uid=0 euid=0`, `setuid(0)=0`, `resuid=0/0/2000`, `ROOT_SHELL_OK` |
| F14 | mass runner | every profile with a workspace factory Image passes F7–F11 |

Only F11 arms the spray. The zero endgame writes two words in place
(`uid`+`gid`, then `euid`+`egid`), so the child wakes with `euid=0` and skips
`setuid(0)`; the report still says `setuid(0)=0` because that is the state it
has. Do this on vendor builds: a BBK root guard kills a task that raises euid
through `setuid`, silently (`child report missing`, `child exit status=0`).
A shell-uid run keeps the saved uid at 2000, so `resuid=0/0/2000` is still the
pass shape. F12–F13 cannot run here: the QEMU initramfs has no SELinux policy
and no KernelSU, so those gates need the device.

Keep one F11 transcript per passing profile as
`f11-pass.log`, alongside the failing attempts. The uid-2000 line, the
`pcp reclaim go` line and `resuid=0/0/2000` must all be recoverable for the
exact binary that produced them.

### Reading a transcript

- **`hit=1` proves the reclaim, never the write.** The payload write also needs
  the exit path to run `rb_erase` on the armed node after the page was
  recycled. A transcript can show `free_seen=1 burst hit=1`, `reaping`, a clean
  `write mode=zero` and `EXIT status=0` while the target word never changes.
  For the zero-write the proof is `resuid=0/0/2000`; for `permissive` it is the
  readback (`sysctl_perf_event_paranoid` `2` → `0`).
- **Do not trust a `pcp_free = 1` transcript without a
  `pcp reclaim go (slab N -> M, Xms)` line.** If it is missing, the slabinfo
  gate did not run, the burst spent its budget blind, and `hit=1` means
  something other than what you think. Check the initramfs hash and the conf's
  `pcp_free` first.
- **`no call_site has page offset …`** means the text layout is different. The
  page offset is KASLR-invariant, so this is not a bad slide. Take the observed
  `offset`, match it against known builds for that family, and port that
  `boot.img`; never widen the match to make a device calibrate. The same
  captured address is the slide anchor.
- **`… do use page offset …, but they come from N distinct call_sites with no
  clear majority`** is the other case: the profile's site *is* in the image,
  but a second allocation with the same size shares its page offset and the
  vote tied. Confirm `timer_site` on the disassembly (the `x0` loaded from
  `posix_timers_cache`) and identify the other site. Do not lower the size
  filter to break the tie — the plant would land on an object that is not the
  victim.
- **A bad `[ids]` line is not a profile fault.** If `page_free` is outside
  1..1024 (classically `1701669690`), the discover loop could not have produced
  it; it is uninitialised memory. Re-run the whole profile with a longer settle
  before `ids`. Do not add guest memory and do not retry F11. A *swapped* but
  valid pair (`page_alloc`/`page_free` the wrong way round) is also a discovery
  bug, fixed in the current binary: re-run under less memory pressure instead
  of re-deriving the profile.
- **`plant n left child uid=…; retrying`** is a normal recoverable miss: the
  slab free landed after the burst. A fresh pool retry handles it. Six
  failures point at spray/timing, not at the cred offsets.
- **`the trace holds no kmem_cache_alloc record`** means the trace event was
  not recording. The binary retries through the event's own `enable` file; if
  it persists, check the tracefs instance.
- **`[!] cannot pin to cpu`** means the shell cpuset excludes the trigger CPU.
  The binary traces an allowed CPU instead; record which one.

If a Samsung kernel calls the Knox hypervisor (`smc`/`hvc` in `uh_call`, RKP
page-table or read-only-cred paths, the DEFEX signature gate), it will not boot
in QEMU. Boot a **throwaway patched copy** (a "shim") instead, and never derive
a single constant from it. Try the unmodified Image first; some Samsung builds
boot fine.

The shim is a ladder, not a fixed patch set. Apply only the levels a build
actually needs and re-boot after each:

1. `_uh_call`: `hvc #0`/`smc #0` → `mov x0,xzr`, so hypervisor calls report
   success instead of trapping.
2. `__create_pgd_mapping`: both `blr x8` → `bl early_pgtable_alloc`, replacing
   the RKP read-only page-table allocator pointer.
3. `start_kernel`: the `kdp_enable` store → `0`, taking the stock
   `get_cred()`/`copy_creds()` path instead of `prepare_ro_creds()`.
4. `defex_load_rules`: skip the signed rules file, which cannot validate
   without the hypervisor and panics when it fails.
5. **KDP vfsmount fills — 6.1 Snapdragon only.** Those builds keep a separate
   hypervisor-owned vfsmount at `struct mount + 0x160`; with the hypervisor
   calls turned into no-ops the object stays zeroed and the first `mnt_sb`
   load faults. Replace each thin helper's `bl _uh_call` with the equivalent
   store (`mnt_root`, `mnt_sb`, `mnt_flags`, `mnt_userns`, owner pointer).
6. **A-series 6.6.118 KPTI.** Their KPTI temp page tables come from
   `rkp_ro_alloc_phys`, whose whole body is a hypervisor call, not a pointer
   the level-2 patch can redirect. Rewrite that wrapper into a
   `memblock_phys_alloc_range(0x1000, 0x1000, 0, BOOTMEM_DEFAULT)` call,
   which is what the early allocator does anyway.

Patch sites are re-derived per Image from the reconstructed ELF's symbols and
disassembly, never hardcoded, and a mismatch against the expected original
word is a hard abort. The Exynos 6.1 Images boot with level 4 alone, the
Exynos 6.12 Images with level 3, and the S26 Snapdragon builds with 1+3+4.

Run the mass gate on a host that is not oversubscribed: on a 12-core machine
use `-j 2`. Oversubscription makes bursts miss their window and reproduces a
pre-existing race panic. Each page size gets its own pass; a 16K build cannot
borrow the 4K result.

---

## Step 6 — Prove it on the device (F12–F16)

The runtime contract matters as much as the constants:

- Run from **`adb shell`** only, as `shell` (uid 2000, `u:r:shell:s0`) — never
  `su`, never a terminal app. The exploit needs `/sys/kernel/tracing`.
- Let the phone settle **2–3 minutes** after boot before the first run.
- `dmesg -C` before every run, and pull `/data/local/tmp/timer_last.log` after
  any panic.
- **One variable per run**, and reboot between attempts. A failed plant parks a
  process holding a fake credential page; killing it can panic the kernel.

Build the binary for the phone with the NDK (below), then stage it:

```sh
adb push timer /data/local/tmp/timer
adb shell chmod 755 /data/local/tmp/timer
```

For a byte-identical match with the CI asset, use NDK 29 through
`scripts/build-timer.sh` and pass the two debug-path flags so the DWARF paths
match the runner:

```sh
NDK=/opt/android-sdk/ndk/29.0.14206865
NDK=$NDK scripts/build-timer.sh -o timer \
  -fdebug-compilation-dir=/home/runner/work/chillets-laboratory/chillets-laboratory \
  -fdebug-prefix-map=$NDK=/usr/local/lib/android/sdk/ndk/29.0.14206865
```

A host build (`aarch64-linux-gnu-gcc -static -O2 -pthread p7a/timer_p7a.c`) is
fine for checking the timer C code on the host, but it is not the binary to run
on Android.

The app accepts only binaries carrying `TIMER_PROTOCOL=3`
(`TIMER_SAMSUNG=1` for Samsung-capable builds, and a `TIMER_EXPLOITS=` list)
and always passes `--conf <profile> --protocol 3`. `--list-exploits` prints
that list.

The shell service can keep an older binary across an APK update. The beta
channel force-refreshes the rolling asset; if a fix appears not to take effect,
compare the staged binary's hash with the built one before touching the
profile. Stable builds keep the ten newest distinct replaced binaries in
`/data/local/tmp/timer-backups`; **Settings -> Binary backups -> Restore**
switches back to one without a PC, and a restore saves the current binary
first. The app also writes a shell-uid device spec to
`/data/local/tmp/timer-debug.log` before each run; **Settings -> Export logs**
packs it with `timer_last.log` and the rest into one zip for a GitHub issue.

Then, on the device:

1. re-run `leak` and verify (F10/F11), then `timer shell` for a root shell.
   From `adb shell` the verify child reports `resuid=0/0/2000`; the `shell`
   mode is the real root shell.
2. `timer permissive` → `getenforce` reports `Permissive` (F12).
3. `timer fake` → uid 0 worker, KernelSU loaded, `su -c id` shows
   `u:r:ksu:s0` (F13).
4. cold boot, settle, then repeat the full chain. The full F15 bar is 10/10
   cold boots and a success rate measured over **200 runs**.
5. change the device's table entry from `verified in QEMU` / `untested` to
   `tested` once the full chain has run on hardware (F16). A single successful
   run, such as a KernelSU manager screenshot showing `Working`, is enough for
   `tested` when the reliability numbers are not available; record in
   `PORT_LOG.md` which evidence was captured and which F12/F15 checks are
   still missing.

Report the measured rate when you have it, not the hoped-for one.

`timer fake` finds the manager before it plants: it asks `cmd package path`
for each package in `KSU_MANAGER_PACKAGES[]`, checks for an executable
`lib/arm64*/libksud.so`, and bakes `KSUD`/`PKG`/`APK` into
`/data/local/tmp/ksu_stage.sh`. The fake-cred worker has a negative real uid
and no usable caps, so it cannot run `pm` or list `/data/app` itself. A new
manager goes in that array and in the `PKGS` list of `write_ksu_script()`.

---

## DirtyWrap profiles in brief

`conf/cve-2026-145930/` holds the kTLS profiles (CVE-2026-145930, the
`sk_msg_clone()` page-cache write). That exploit carries no per-build
addresses, so a profile is much shorter than a timer one and has no BTF or
disassembly step:

```
exploit   = "cve-2026-145930"
release   = "<uname -r>"
ksu_kmi   = "android15-6.6"          # or android16-6.12
page_size = 4096
tls_module   = "tls"
tls_vermagic = "<vermagic from tls.ko>"
tls_size     = <bytes>
tls_sha256   = "<sha256 of tls.ko>"
```

What actually gates a port is `CONFIG_TLS`: the target must accept
`setsockopt(TCP_ULP, "tls")`, and the `tls.ko` that gets `insmod`ed has to be
the `system_dlkm` copy built for that exact banner (the kernel checks
`vermagic` even on a signed module, hence the pin). Extract `system_dlkm` from
the factory OTA for the build; a targeted module from a sibling build with the
same banner works only when its `vermagic` line is byte-identical.

There is nothing else to derive, so validation is: `insmod tls.ko` returns 0
and the merged binary's own `setup` mode prints `payload=1028 changed=960` as
uid 2000 in QEMU on that banner:

```sh
insmod tls.ko
timer --conf conf/cve-2026-145930/<release>.conf setup
```

Stage 1 (netd re-exec, root shell, SELinux, KernelSU) has no analogue in the
timer gates and only runs on a device with an Android userspace. The merged
binary does not embed a `ksud`: it copies the app-staged pair from
`/data/local/tmp/w/ksud`, else the installed manager's own
`lib/arm64*/libksud.so`. With neither, KernelSU is skipped - not fatal, SELinux
is still made permissive.

## Samsung profiles in brief

Samsung profiles live in `conf/cve-2026-98260/samsung/` and need a few extra fields:

- `release_prefix` must be the **full banner** — sibling builds share the
  numeric release but differ in the firmware suffix and every address;
- `defex_creds_hash` (from kallsyms) lets the chain clear Samsung's per-pid
  credential table; the loader refuses a Samsung profile without it;
- `samsung_package` pins the manager package (`me.weishu.kernelsu`); the
  loader refuses Samsung mode with any other package. Which KernelSU family
  the pair is built for is the user's choice in the app, not a conf field.

Generate these with `derive_conf.py --samsung`; use `--device-model` and
`--android-release` for models whose numeric banner is shared. For BTF-less
legacy Images, `--inspect-samsung` reports the same DEFEX/site/symbol evidence
without writing an unsafe partial profile.

### KernelSU pair per build

The Samsung chain late-loads a KernelSU `ksud` whose embedded module is built
for one exact `vermagic` and for one manager certificate: `EXPECTED_SIZE`/
`EXPECTED_HASH` in `kernel/manager/apk_sign.c` are compiled in, and both
published families use the package `me.weishu.kernelsu`. Nothing ships in the
APK; `scripts/ksu_build.py` builds the pairs and publishes them (manifest
`kernelsu.json` plus `ksud-*` and `kernelsu-*.ko`) to the dedicated `ksu`
release tag. They are kept off the app's `bingchiling`/`beta` releases: 276
files would bury the four assets those pages exist for, and the pair does not
depend on the channel, so both APKs read one manifest.

- `--manager upstream` is KernelSU v3.2.5 plus
  `scripts/patches/KernelSU-v3.2.5-samsung-kdp-rkp-defex.patch` (KDP/DEFEX
  credential handling, RKP-safe hook install, sucompat kprobes) and
  `scripts/patches/KernelSU-v3.2.5-android17-6.18.patch` (the 6.18 `policydb`
  config fixup and `__init`/`__exit` section annotations).
- `--manager samsung` is diabl0w/KernelSU `samsung-v2.2` unpatched; its tree
  already carries both.
- The module release is written into `include/generated/utsrelease.h` and
  `include/config/kernel.release` directly and both are touched to
  `2031-01-01`; the source `Makefile` is never edited.
- `KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION=<commits>` overrides the version:
  a shallow or foreign checkout otherwise reports `0.0.0`, and the diabl0w
  no-git branch hardcodes `-DKSU_VERSION=16`.
- The module is stripped, `.BTF` is removed, and every undefined symbol is
  checked against the target's kallsyms-reconstructed ELF (`vmlinux-to-elf`)
  before publishing. That audit needs the factory `Image` in
  `timerroot-port/samsung/<device>/`, which is gitignored, so builds run on a
  workstation and not in CI.
- After the module changes, `ksud` must be rebuilt too: it embeds
  `<kmi>_kernelsu.ko` via `rust-embed` and `late-load` loads only that copy.
- Artifact names are `<model>-<banner>-<manager>`; profiles that share a
  banner share one file. A conf without `device_model` takes the model from
  the factory `metadata.json` instead of publishing an `unknown-*` name.
- `--prune` deletes published `ksud-*`/`kernelsu-*.ko` assets the new manifest
  no longer names, which is what removes a stale name after a rename.

The endgame is a five-plant chain: DEFEX hash → fake cred → SELinux state →
uid/euid repair → init-domain switch. Misses are expected and must be
recoverable; the pool holding a landed fake cred is pinned, and later stages
run on a fresh pool. In the `fake` child, `fork()` before any `setuid()`:
`task->cred` is fake while `task->real_cred` is original, and `commit_creds()`
will `BUG_ON` on the mismatch. `copy_creds()` gives the worker a matching pair
and a real SELinux blob.

The uid/euid repair is required on the plain `fake` path too, not only under
`--samsung`. With a 4-byte `cred.usage`, `uid` sits at `cred+0x4` and the
64-bit word `rb_set_parent_color()` stores at `cred+0` leaves `uid` holding
the high 32 bits of a kernel pointer; `execve` treats that as a setuid
transition and zeroes the permitted/effective capabilities, so
`ksud late-load` exits 0 and loads nothing.

---

## vivo profiles in brief

vivo/iQOO profiles add optional vendor guard fields; a zero/absent field
skips that gate, so non-vivo profiles behave exactly as before:

- `vr_tp_sys_exit_funcs` (`__tracepoint_sys_exit + BTF tracepoint.funcs`):
  `vr.ko`'s sys_exit probe silently kills the uid-0 child before it reports
  (`child report missing`, exit status 0). The binary zeroes this pointer
  before planting uid/euid, so plain `shell` mode works.
- `sig_enforce`, `module_blacklist`, `kptr_restrict`, `perf_event_paranoid`:
  cleared by the `CVE_KSU_MODE=1` KernelSU/LKM endgame before `finit_module`.
- `module_notify_list`, `modules`, `load_module`: emitted only for profiles
  whose vendor boot has `hooks_defend.ko` (X Fold5), for the tracefs reader
  and notifier-head check.

Generate with `derive_conf.py --vivo` (or just pass `--vendor-boot`; `vr.ko`
is detected automatically). The `struct tracepoint.funcs` offset comes from
BTF (`0x48` on 6.6/6.12, `0x40` on 6.1). The KSU env entry points are
`CVE_KSU_MODE=1`, `CVE_KSU_KO`, `CVE_KSU_PATCHED`, `CVE_KSU_SYMS` and
`CVE_KREL`; the `kopatch` subcommand patches the LKM for the leaked slide.

---

## Rules you must not break

1. **Never run a non-matching banner.** The conf gate is a safety net, not a
   formality.
2. **Never kill a parked process.** Reboot instead.
3. **Never derive constants from the running device or a QEMU shim** — factory
   `boot.img` only.
4. **Read `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` before deriving anything.** If
   it is absent, F11 cannot land: stop at F10 and mark the release unsupported
   by configuration.
5. **Never mix fake-cred offsets between 4-byte and 8-byte `usage` layouts.**
6. **Never arm the victim timer in a probe.**
7. **Never edit a constant without a source comment** saying where it came
   from.
8. **QEMU before hardware. Always.** 16K gets its own pass.
9. **One gate per commit**, and log every gate.
10. **Do not break** `target=lynx` or the `argv[0] == ""` re-exec branch.
11. **Report the measured rate**, not the hoped-for one.
12. **Never qualify F11 from a root QEMU run** — drop to uid 2000 first; a
    child that starts as root proves nothing.
13. **Never trust a stale binary** — check `TIMER_PROTOCOL=3` and the built
    asset's hash before blaming a profile for a missing fix, and use **Binary
    backups** to return to the last binary that worked.
14. **Never widen the `timer_site` match to make a device calibrate.** The
    captured address is the slide anchor; a profile whose site is off writes
    the endgame to the wrong kernel address. Port the image instead. The match
    is the page offset (`& 0xfff`) plus the allocation size, not the low 21
    bits — on 6.18 those follow the image's physical load address, so a
    perfectly good profile would stop matching on a differently placed boot.
15. **Keep the diagnostic wording, or update the classifier with it.** The app
    reads a failed run by matching literal `logf()` strings from the table in
    [SKILL.md §11](../SKILL.md#11-diagnostics); renaming a line there turns the
    diagnosis of that failure into `unknown_failure`, and the run no longer
    arms the log-bundle prompt on its own. A new failure mode adds a signature
    too, with the certainty its cause implies: a wrong constant is
    `DETERMINISTIC`, a failed write `STRONG`, a lost race `RACY`.
16. **Use `--force` to see a run past the profile gates, never to make one
    pass.** With it on, a release or page-size mismatch, a Samsung profile's
    missing `defex_creds_hash` or wrong manager are logged as `[force] ...`
    and the run continues. It cannot skip a missing required field, a
    `slab_size` that is not `page_size << slab_order`, or a non-power-of-two
    size, because those describe no coherent plant at all. Enable it in
    Settings under Kernel profile; the run is classified as `profile_forced`,
    so a forced test never masquerades as a genuine mismatch.
17. **Never `logf()` a value that identifies the person holding the phone.** A
    failed run can end up in a log bundle attached to a **public** GitHub
    issue. Addresses, uids, errnos, slab geometry, `call_site` values and the
    probe's own `getprop`/`uname` dump are exactly what a report is for and are
    fine. A serial, an IMEI/MEID, a MAC, `androidboot.serialno=`, a path under
    `/data/data`, or anything a user typed is not. The log scrubber catches the
    shapes it recognises, which is a backstop; the first fix is to not print
    the value.

If something goes wrong, [SKILL.md §11](../SKILL.md#11-diagnostics) maps the
log lines (`victim not captured`, `bad base`, `fake cred spills`, …) to their
causes. `base calibration failed` in particular is no longer opaque: the lines
immediately above it say whether the trace event was off, the object size was
different, or the profile's call site belongs to another image.

---

## Definition of done

- [ ] F1–F16 logged in `PORT_LOG.md` (F12+ may be pending with a device plan).
- [ ] Profile in `conf/cve-2026-98260/`; validator 0 errors; `--selfcheck` 0 failures; wrong
      banner refused; `tools/selftest/run.sh` passes.
- [ ] QEMU F7–F11 green against the factory Image, for each page size that
      exists, run as uid 2000 with `resuid=0/0/2000` + `ROOT_SHELL_OK`.
      A kernel without `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` cannot reach F11:
      log it as *unsupported by configuration* and stop at F10 instead.
- [ ] Binary carries `TIMER_PROTOCOL=3` and is started with
      `--conf … --protocol 3`.
- [ ] Device: `woke uid=0`, `getenforce=Permissive`, `u:r:ksu:s0`; the full
      F15 bar is 10/10 cold boots and a measured rate over 200 runs. A single
      successful run can mark the row `tested`, but the missing checks stay
      recorded.
- [ ] Stable for 10 minutes, clean `dmesg`, no reboot.
- [ ] [Supported devices](supported-devices.md) updated: `verified in QEMU`
      becomes `tested` after the full chain runs on hardware; the row says
      whether 10/10 + 200 runs were measured.

---

## Going deeper

- [SKILL.md](../SKILL.md) — the full procedure with scripts, disassembly
  patterns, cross-checks, Samsung details and diagnostics.
- [PORT_LOG.md](../PORT_LOG.md) — worked examples for every kernel family
  already in the tree.
- [Building](building.md#adding-a-kernel-profile) — how a profile is bundled
  into the app.
- [Supported devices](supported-devices.md) — what `verified in QEMU` and
  `tested` mean for users.
