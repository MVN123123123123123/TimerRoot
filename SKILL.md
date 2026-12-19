---
name: timerroot-kernel-port
description: Port the Chillet's Laboratory exploit (CVE-2026-98260, POSIX CPU timer UAF) to a new arm64 Android/GKI kernel. Re-derive the per-build constants from the factory vmlinux (kallsyms + BTF), write a conf/ profile, validate it statically, then prove it in QEMU and on the device. Use when asked to port, retarget, add a profile for, or re-derive Chillet's Laboratory for another kernel build.
version: 4.3
applies_to: [arm64]
reference_impl: MVN123123123123123/chillets-laboratory, p7a/timer_p7a.c
---

# Chillet's Laboratory Port

> For the short, human-readable version of this procedure — the six steps, the
> numbers you need and why — see [Porting a kernel](docs/porting.md). This file
> is the full, agent-grade reference.

## 0. What porting actually is

The exploit is build-specific in a small, enumerable way. Most of the geometry
is **predictable from the kernel family** (see the cheat sheet in §2); per
build you only have to derive four things:

1. `timer_site` and `copy_process_low21` — two code addresses,
2. six kallsyms symbols,
3. the cred/task/slab sizes (mostly family-predictable, confirm from BTF),
4. `selinux_blob_off` (LSM order, the one that is *not* a lookup).

Everything lands in a **conf file** (`conf/cve-2026-98260/<release>.conf`, HOCON
syntax; the directory names the exploit, and a conf declares it too).
No source edits are needed for a new profile: the binary loads the conf,
asserts the invariants in `--selfcheck`, and refuses a foreign banner before
touching the kernel.

### The primitive (read once, then forget it)

1. A child `execve`s `/proc/self/exe` with `argv[0]=""`; `exec_thread` creates
   `NTIMERS` `CLOCK_THREAD_CPUTIME_ID` timers, `VICTIM_IDX` armed with a
   3600 s `SIGEV_SIGNAL` expiry.
2. `execve` tears down the thread group; `posix_cpu_timers_exit` leaves a
   **stale `timerqueue_node` in the freed `posix_timers_cache` slab**.
3. Spray threads reclaim that slab page with `SOCKBUF`-sized socket writes
   carrying a forged node.
4. On reap, `rb_erase` takes the left-child-only path:
   `*target = node[0]`, `*(node[0]+8) = dest`, then `node[0x20]` is cleared.
5. `node[0]` is the payload → **write a controlled 64-bit value to a
   controlled address**, plus two fixed side-writes.

Everything else is bookkeeping. A wrong constant corrupts kernel state with
no error return — every gate below exists to catch that before the write.

---

## 1. The flow

| Step | What | Gate |
|---|---|---|
| 0 | Identify banner, confirm the bug is still present | F1 |
| 1 | Pull factory `boot.img` + vmlinux + BTF from the OTA | F2 |
| 2 | Derive the per-build constants | F3–F5 |
| 3 | Write `conf/cve-2026-98260/<release>.conf` | F6 |
| 4 | Static validation: `validate_conf.py`, `--selfcheck`, wrong banner | F6 |
| 5 | QEMU against the factory Image: `target`/`ids`/`probe`/`leak`/verify | F7–F11 (F14) |
| 6 | Device: re-run F10/F11, then `permissive` → `fake` → 200 runs | F12–F16 |

Commit one gate per commit, as `port: Fn <banner>`. Log every gate in
`PORT_LOG.md` — that file is the record that the procedure was followed.

---

## 2. Family cheat sheet — look here before deriving anything

Almost every geometry constant is a function of the kernel family. Derive the
per-build items in §5 and take the rest from this table (still confirm against
BTF — the table is a prior, not a substitute).

| | **5.15** | **6.1** | **6.6** | **6.12** | **6.18** |
|---|---|---|---|---|---|
| text base | `0xffffffc008000000` (`__pi_`) | `0xffffffc008000000` (`__pi_`) | `0xffffffc080000000` | `0xffffffc080000000` | `0xffffffc080000000` |
| timer alloc fn | `do_timer_create` → `kmem_cache_alloc` | same | same (non-`_noprof` name) | `alloc_posix_timer` → `kmem_cache_alloc_noprof` | `alloc_posix_timer` → `kmem_cache_alloc_noprof` |
| `timer_alloc` (sizeof k_itimer) | `0x108` | `0x108` | `0x108` | `0x100` | `0x180` |
| `timer_node_off` | `0x78` | `0x78` | `0x78` | `0x78` | **`0xe0`** (k_itimer grew `rcuref`) |
| task alloc fn | `dup_task_struct` → `kmem_cache_alloc` (no `_node` here) | `dup_task_struct` → `kmem_cache_alloc_node` | inlined in `copy_process` → `kmem_cache_alloc_node_noprof` | inlined → `_noprof` | either `dup_task_struct` or inlined in `copy_process` → `_noprof` |
| `sizeof(task_struct)` | `0x1200` | `0x12c0` | `0x12c0` | `0x1440` | `0x1280` |
| vendor ext present | no (`arch_task_struct_size` absent) | `CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE` decides, **not the version**: present on 6.1.157/6.1.172, absent on 6.1.138/6.1.162 (41 images checked). That is the hook; the **value** is usually unset, and then the size is BTF `0x12c0` | setup exists, factory images don't set it | yes (`=512`/`784`/`1024`) | yes (`=1024`) |
| `sizeof(cred)` / `usage` width | `0xb0` / 4B | `0xb0` / 4B | `0xb8` / 8B | `0xb8` / 8B | `0xb8` / 8B |
| `cred` uid / euid | `0x4` / `0x14` | `0x4` / `0x14` | `0x8` / `0x18` | `0x8` / `0x18` | `0x8` / `0x18` |
| `cred` securebits / caps | `0x24` / `0x28` | `0x24` / `0x28` | `0x28` / `0x30` | `0x28` / `0x30` | `0x28` / `0x30` |
| `cred` security / user / user_ns / ucounts / group | `0x78`/`0x80`/`0x88`/`0x90`/`0x98` | same | `0x80`/`0x88`/`0x90`/`0x98`/`0xa0` | same | same |
| `cred_req` → `cred_alloc` | `0xb0` → `0xc0` | `0xb0` → `0xc0` | `0xb8` → `0xc0` | `0xb8` → `0xc0` | `0xb8` → `0xc0` |
| `task_cred_off` | `0x798` | `0x838` | `0x820` | `0x900` | `0x908` |
| `selinux_blob_off` | `0x0` | `0x0` | `0x0` (no landlock cred blob) | `0x8` **if** landlock registers one, else `0x0` | `0x10` (landlock 11 → `ALIGN(11,8)=16`) |
| `pcp_free` | `1` | `1` | derive (§6) | derive (§6) | derive (§6) |

Read the `usage` width from BTF and `sizeof(cred)` from `cred_init`, not from
the column: the row is a prior. vivo's `6.1.172-android14-11-maybe-dirty`
keeps the 6.1 field set with an **8-byte** `atomic_long_t usage` (so `uid` is
at `0x8`, not `0x4`), and its `sizeof(cred)` is `0xb8`.

That last number is why the table cannot be trusted over the Image: this
kernel's BTF says `struct cred` is `0xb0`, but `cred_init` does
`mov w1, #0xb8` and the live `prepare_creds` trace allocates
`bytes_req=0xb8 bytes_alloc=0xc0`. With `cred_req = 0xb0` the cred scan
matched nothing and F10 failed with `recs=0` while every other gate passed.
A stale BTF is rare but real; always read `cred_req` off `cred_init`, not off
the BTF size, and check the offset math of the members you do take from BTF
against the trace (`bytes_req`, `slabinfo` object size).

Family-invariant: `cred_alloc = ALIGN(cred_req, 64)`; `fake_cred_off = 0x18`
(it is a property of the `rb_erase` geometry, not of the cred layout);
`alloc_req_off = 0x10` (6.18 adds `name`, so it becomes `0x18` — both are
accepted by `--selfcheck`); `slab_order = 1`, `slab_size = 8192` at 4K;
`fullcap = 0x1ffffffffff` unless `CAP_LAST_CAP` changed;
`selinux_sid_kernel = 1`.

Runtime correction: `slab_order`/`slab_size` in the conf are a **hint**, and
`/proc/slabinfo` is the **authority when the shell can read it**. SLUB derives
the real order from the device's possible-CPU count, so a phone can differ from
the QEMU boot used to validate the profile. `posix_timers_cache`'s
`pagesperslab` column states the order outright (`2` pages → order 1 → 8K).

Do **not** assume slabinfo is world-readable. The Linux kernels inspected here
create it as `root:root 0400`; Android userspace commonly relaxes it later to
`root:log 0440`. A normal `adb shell` can then read it only if `adbd` grants the
shell supplementary group `log` (gid 1007) **and** the enforcing SELinux policy
labels `/slabinfo` as `proc_slabinfo` and allows `shell` to read that type.
These are independent requirements; neither a `ueventd.rc` rule nor a matching
`init.rc` rule proves the complete access chain. Audit `boot`, `init_boot`
(Android 13+), `vendor_boot`, and the matching system image; call incomplete
sets **inconclusive**. See
[the factory-image audit](docs/slabinfo-access-audit.md).

When slabinfo is readable, `calibrate_base()` reads it first and logs either
`[+] slab geometry confirmed by slabinfo: order=… size=… obj=… per=…` or
`[!] slab geometry mismatch: conf order=… slabinfo order=… (…); using slabinfo
geometry`. Record that line. When DAC, groups, or SELinux deny access, the
binary falls back to deriving the order from the periodicity of captured timer
addresses (`derive_order_from_ptrs`), which needs neither slabinfo nor root.

Do **not** rely on the page-event vote alone. It pairs a slab with the
`mm_page_alloc` that created it, so it only sees slabs allocated inside the
capture window — and a warm cache (any second run in one boot) serves
`timer_create()` from free objects in existing slabs and allocates almost
nothing. The observed signature is a working cold run voting
`count=483 order=1` and every later run voting `count=31 order=0`, which
halves `SLAB_SIZE` and breaks the attack in two independent ways:

- the fake cred is built at `V & 0x0fff`, half a slab away from the node the
  kernel will actually erase (the object sits at `0x19c8`, not `0x09c8`), so
  the stale node is never overwritten and the child keeps its old uid even
  though the plant reports `hit=1`/`reaped`;
- the spray sends 4K skbuffs, so a 4K page alloc at the head of the freed 8K
  block only ever covers the first half — the half without the node.

`calibrate_base()` therefore drains the free objects reported by slabinfo
before measuring, restoring the cold profile. `run_plant()` additionally
rejects a victim whose in-slab offset is not a multiple of `timer_alloc` and
retries, so a wrong geometry fails loudly instead of writing elsewhere.

16K-page builds keep the same family values but override `page_size = 16384`,
`page_shift = 14`, `slab_order = 0`, `slab_size = 16384`, and a different
`linear_min`/`linear_max` — and they are a **separate profile**, selected by
page size because the release string is identical (see F6).

---

## 3. Step 0 — Identify and qualify (F1)

```sh
adb shell uname -r
adb shell getprop ro.build.fingerprint ro.product.device ro.build.id
adb shell getconf PAGESIZE
```

- Near-miss banners are **different ports**: `-11-` ≠ `-8-`, a different `ab`
  suffix is a different kernel, and `-4k` suffix presence varies by vendor.
  Sibling devices shipping the *same* release string may still carry different
  text layouts (the two 6.1 Redmis differ only in `timer_site`; the S25 family
  vs S26 FE differ everywhere). Verify per build, never per family. This
  includes two devices on one GKI tag with different vendor defconfigs: the
  `do_timer_create` call site moves, so the 6.6.118 family alone has four
  different `timer_site` values. `uname -r` matching is necessary, not
  sufficient — a run that dies at `base calibration failed` with
  `site=0 count=0` prints the captured call sites, and those decide.
- 16K devices print a page size of 16384 — that is a second profile.

**Vulnerability check — do not skip this.** Disassemble `begin_new_exec` in
the new vmlinux and check the call order. The fix moves
`posix_cpu_timers_exit()` past `de_thread()`; the vulnerable order still has
`exit_itimers()` after it:

```
vulnerable:   … exec_mmap → [exec_task_namespaces] → posix_cpu_timers_exit → exit_itimers
fixed:        posix_cpu_timers_exit comes after de_thread/exit_itimers
```

The order *is* the exploit: the stale node is queued, the mm/nsproxy are
replaced, `posix_cpu_timers_exit` is the last user of the pids, and the
reclaimed slab is still reachable. If the order is fixed, stop — no port.

The order that actually matters is **`posix_cpu_timers_exit` after the new mm
is installed**. `exit_itimers()` coming later is not sufficient on its own:
a kernel that dequeues the process timers before `exec_mmap()`/
`membarrier_exec_mmap()` walks the *old* signal's timer queue, and the
`rb_erase` the payload depends on never reaches the reclaimed page. That
build fails every plant with `hit=1`, `reaped`, `write mode=zero`,
`resuid=0/0/2000` unchanged — the same transcript as a kernel without
`CONFIG_POSIX_CPU_TIMERS_TASK_WORK`, and equally unfixable from the conf.

`check_exec_order()` in `scripts/derive_conf.py` (run by every derive and by
`--inspect`) compares the two call offsets and refuses to write a conf when
the dequeue comes first. `exec_mmap` is inlined in most 6.18 builds, so the
new-mm marker falls back to `membarrier_exec_mmap`, which `exec_mmap()` calls
immediately after `tsk->mm = mm`.

```
mars    6.18.21-…-ab16881216  posix_cpu_timers_exit +0xb0  < new mm +0x1cc   FAIL
CPH2785 6.18.21-…-g96f274a16f90                    +0x440 >          +0x400  PASS
```

Gate: banner + fingerprint + page size + `check_exec_order()` output (and the
disassembled call sequence) in `PORT_LOG.md`.

---

## 4. Step 1 — Factory artifacts (F2)

From the **factory image of that exact build** — never the running device,
never a custom ROM, never a "same SoC" kernel. OTA zips are ~10 GB; read them
with HTTP range requests and never download whole. The tooling lives outside
the repo in the separate, gitignored port tree (`timerroot-port/`; on this
machine `/mnt/integral/timerroot-port/`, tooling in `work/xi/` and the QEMU
harness in `work/qemu/` — PORT_LOG.md uses the absolute paths). Keep extracted
`boot.img`/`vmlinux` there too.

| tool | purpose |
|---|---|
| `get_hdr.py` / `fetch_part.py` | `payload.bin` header + one partition via range workers |
| `fetchvb.sh`, `fetchdtbo_all.sh` | same for `vendor_boot` / `dtbo` (needed in step 2) |
| `timerroot-port/pixel/fetch_boot.py` | Pixel: `boot.img` + `kernel_16k` + `vendor_boot.img` + `init_boot.img` + `dtbo.img` out of the factory zip by HTTP range |
| `timerroot-port/xiaomi/fetch_xi.py` | Xiaomi/Redmi/POCO: all three partitions in one pass from a HyperOS **full** OTA, plus a per-device `manifest.json` with hashes |
| `timerroot-port/xiaomi/fetch_latest_boot.py` | Xiaomi/Redmi/POCO: newest `boot.img` for a whole device list, build chosen from the miui-updates-tracker `latest.yml`, kernel banner checked against the 6.1 floor |
| `timerroot-port/xiaomi/{summarize,verify_payloads}.py` | index the fetched banners and prove which devices share a byte-identical `Image` |
| `timerroot-port/fetch_boot.py` | OPPO/OnePlus/realme + vivo: update-check resolve, then `boot`/`init_boot`/`vendor_boot`/`dtbo` by range |
| `timerroot-port/honor/honor.py` | Honor/MagicOS: sweep the anonymous hihonorcdn id space, resolve a build string to its base/cust/preload zips, extract the same four partitions plus `Image`, `btf.bin` and the embedded kernel config. One `base` serves every SKU of a board, so the reported model code can be absent from every package name — DNP `11.0.0.127` is `DNP-N39`/`DNP-N09` cust zips under a generic `update_full_base.zip`, and the device calls itself `DNP-NX9` |
| `timerroot-port/samsung/sam_fetch_a.py` | Galaxy A-series: FOTA-discover every `SM-A{y}{x}{d}{L}` SKU, then pull `boot.img.lz4` + `vendor_boot.img.lz4` from the AP tar over SMART 2.0 + range + AES-ECB; `fetch_a_all.py` batches it, `fetch_a_vendor.py` backfills vendor_boot, `--android`/`--min-kernel` filter, `unpack_a.py` builds `MANIFEST_A.md` |

Google's image page only emits the `dl.google.com` URLs after the download
terms are accepted, so a plain `requests.get` sees a consent page. Send the
acknowledgement cookie with the request (or open the page once in a browser
and reuse its cookie jar); factory ZIPs otherwise serve `Range` normally.
Pixel images are ~10-15 GB but the inner `image-*.zip` is **stored**, so
`boot.img` and friends come out of a few dozen ranged reads. Always pull
`vendor_boot.img` in the same pass — the vendor command line
(`android_arch_task_struct_size=`, `slub_min_order=`) lives in it and changes
`task_alloc_bytes` and `slab_order`.

Xiaomi ships one GKI payload across a generation, so a new device often lands
on a profile that already exists: of the 70 Xiaomi/Redmi/POCO images now in
`timerroot-port/latest-boot-images/`, only 23 distinct kernels appear — the
8-device `6.1.157-g14047afecd8b` group is one payload shared by `chenfeng`,
`flourite`, `houji`, `manet`, `peridot`, `ruyi`, `shennong` and `zorn`.
Hash the *decompressed* `Image` before treating a release-string match as the
same port — `verify_payloads.py` does exactly that. Only the **full** OTA
(`*-ota_full-*.zip`) carries a `payload.bin`; recovery incrementals do not.
To sweep many code points at once, `fetch_latest_boot.py` reads
XiaomiFirmwareUpdater's `miui-updates-tracker` `data/latest.yml` (newest
stable recovery package per regional variant), prefers the highest Android
release over the newest calendar date, and keeps a device only if the
decompressed kernel banner is 6.1 or newer. `--stage` also pulls
`vendor_boot`/`dtbo` into `work/xi/<cn>_os<N>-boot` ready for
`derive_conf.py`.

Keep `init_boot.img` too on Android 13+; init moved there. For an access audit,
decode the policy in `vendor_boot`, inspect `adbd`'s compiled groups, disassemble
the factory kernel's `slab_proc_init`, and read the **matching** system
`init.rc`. Never infer the final DAC mode from `ueventd.rc` alone. If any
artifact is missing, record the access chain as inconclusive rather than
assuming the common `0440 root:log` configuration.

```sh
nm vmlinux | wc -l                       # symbols must exist; else vmlinux-to-elf
objcopy --dump-section .BTF=btf.bin vmlinux
sha256sum boot.img vmlinux btf.bin
```

**Two numbers look like the kernel size and only one is.** The arm64 Image
header at +8 carries `image_size` (including `.bss`), the boot header at +8
carries `kernel_size` (the member as shipped). On the Pixel 6.1.172 pair they
are `0x22c0000` and `0x221da00` — a 665,088-byte difference that is not
truncation. A `boot.img` whose `kernel_size` equals its kernel member's file
size is intact; do not go looking for the missing bytes.

**Count the AVB blocks, do not assume one.** After the kernel comes a tail of
*multiple* `AVB0` structs. `g1c369adfa332` has three, in `0x221f000..0x2223240`
(and the second's `0x8c0` bytes are followed by 11,904 zero bytes before the
third):
`0x221f000` (RSA-4096/SHA-256, signed, descriptor `boot` over `[0, 0x221f000)`),
`0x221f8c0` (same key, descriptor **`generic_kernel`** over the kernel member
alone), and `0x2223000` (the `AVBf` footer target, algorithm `NONE`, one
descriptor and the `security_patch` property). The Pixel build of the same
release signs its footer too, so "the footer is unsigned" is not a rule. Each
header is 256 bytes of big-endian `u32`/`u64`; `auth` and `aux` sizes follow
`algorithm`, and the pubkey lives in the **aux** block, not the auth one.

Verify with `pow(sig, 65537, n) == PKCS1-v1_5(SHA256(header || aux))` — the
header is hashed **verbatim**, not with the digest field zeroed:
`hash_offset` is an offset into the *auth* block, so treating it as a header
offset scribbles 32 bytes over the `AVB0` magic and every block "fails". That
mistake makes all 64 GKI-signed images in the tree look invalid, which is the
tell.

The hash descriptor's variable fields are **packed, with no per-field
padding**: `AvbHashDescriptor` is 16-byte parent + 8 `image_size` + 32
`hash_algorithm` + 4×4 lengths/flags + 60 `reserved` = **116 bytes of fixed
body**, then `partition_name`, `salt` and `digest` run back to back, and only
the descriptor's total `num_bytes_following` is rounded up to 8. Padding each
string to 8 individually shifts salt and digest by four bytes and yields a
digest that looks like a plausible hash and never matches. Read the dump
before writing the parser: on `g1c369adfa332` block #1 has
`name@0x74 salt@0x78 digest@0x7c` (name 4, salt 4, digest 32, 156 bytes then
padded to 160), and the footer block has `name 4, salt 32, digest 32` for
exactly 184.

The salts are also worth reading rather than assuming empty: both signed
blocks use `d00df00d` and the footer's `boot` descriptor uses a 64-byte salt.
A `salt_len` you never parsed is a silent wrong-region hash.

`vmlinux-to-elf` output carries no section headers for `.BTF`, so `objcopy
--dump-section .BTF=…` fails with `Unable to recognise the architecture of the
input file`. The BTF is still in the raw `Image`: scan for the header magic
`9f eb 01 00 18 00 00 00` (offset must be 4-byte aligned), read
`hdr_len|type_off|type_len|str_off|str_len` from the `<HBBIIIII` struct there,
and dump `hdr_len + type_len + str_len` bytes. `bpftool btf dump file btf.bin
format raw` then works. The Image also embeds its own config (`IKCFG_ST`
followed by gzip); decompress it — `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`,
`CONFIG_ARM64_4K_PAGES`, the real `CONFIG_LSM` and each `# CONFIG_SECURITY_* is
not set` line are all there and settle questions that the `CONFIG_LSM` string
alone cannot.

**Read `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` before deriving anything.** It is
the cheapest possible stop and it decides whether F11 can land at all:

```python
data = open('kernel.raw', 'rb').read()          # decompress LZ4 first
i, j = data.rfind(b'IKCFG_ST'), data.rfind(b'IKCFG_ED')
cfg  = gzip.decompress(data[i + 8:j]).decode()
print([l for l in cfg.splitlines()
       if l.startswith('CONFIG_POSIX_CPU_TIMERS_TASK_WORK')])
```

Four arm64 vendor kernels hit so far have the key **absent** while
`CONFIG_POSIX_TIMERS=y` is present: the two 5.15.194 Redmi Note 13 payloads
(`vermeer`, `zircon`), the 5.15.194 Redmi Note 17 4G (`zephyr`) and the
5.10.236 Redmi Note 13 Pro 5G (`garnet`). On those, every gate F7–F10 passes
and F11 fails all six plants with `burst hit=1`, a clean `write mode=zero`,
and `left child uid=2000` — the spray reclaims the page but the stale
`rb_erase` never runs on it. See §11 "Config-gated erase" for why, and treat
the release as **unsupported by configuration**, not as a derivation bug:
retrying, changing constants, or picking different plant modes will not help.

The same transcript has a second cause that has nothing to do with the config:
an `exec_task_namespaces`/`posix_cpu_timers_exit` order that dequeues the
process timers before the new mm exists (`mars`, 6.18.21-ab16881216). Before
blaming the config, run `check_exec_order()` — it distinguishes the two in one
call and both are marked unsupported.

Cheat sheet: `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` is `default y if
CONFIG_POSIX_TIMERS && CONFIG_HAVE_POSIX_CPU_TIMERS_TASK_WORK`, and arm64 only
`select`s `HAVE_POSIX_CPU_TIMERS_TASK_WORK` from **6.1** onward. So a 6.1+
arm64 build always has it; a 5.10/5.15 arm64 build has it only if the vendor
opted in. Absent `HAVE_POSIX_CPU_TIMERS_TASK_WORK` in the extracted config is
the same stop signal as an absent `..._TASK_WORK`.

**Pass the `vendor_boot.img`, never an extracted `-vb/` directory.**
`android_arch_task_struct_size` sits in the vendor `dtb`/bootconfig trailer
and only that key tells you the `task_struct` vendor extension (athens `1024`
→ `0x1840`, haotian `512` → `0x14c0`). `derive_conf.py` used to run
`unpack_bootimg` on whatever it was given and return `0` when that failed, so
a directory argument silently produced the same value as a kernel with no
extension. It now reads the key out of the directory as well and prints
`[!] android_arch_task_struct_size not in … — pass the vendor_boot.img`
instead of a silent zero. Treat that warning as a hard stop: re-derive with
the `.img` before writing the conf. Samsung's `vendor_boot.img.lz4` is
decompressed automatically; a supplied image that cannot be unpacked is now a
derivation error, not a zero extension.

The key can be in the **dtb and nowhere else**. Honor's MagicPad 4 ships a
306-byte `bootconfig` with no such key while its `dtb` carries
`android_arch_task_struct_size=512` once per DT node, so a `strings` scan of
`bootconfig` alone "proves" no extension and loses `0x200` of
`task_alloc_bytes`. Grep the extracted `dtb` too before writing the conf.

**A bare `strings` hit is not a value.** The kernel registers the parameter in
its `__setup` table, so `android_arch_task_struct_size` appears as a NUL-
terminated literal inside `Image` and `boot.img` on every build that has the
hook, set or not. Honor 400 Pro is exactly that case: `CONFIG_GKI_DYNAMIC_TASK_
STRUCT_SIZE=y`, one hit at `0x1fd03c8` in `boot.img` — inside a run of
`reset_devices`, `debug`, `quiet`, `loglevel` — and no `=value` in the cmdline,
the bootconfig or the dtb. The extension is 0, `task_alloc_bytes` is the BTF
`0x12c0`, and the booted kernel's slabinfo agrees (`task_struct` object `4800`,
order 3, no rounding). Only `key=value` counts, and only in those three places.

Also grab, from the running device (these are runtime facts, allowed):

```sh
adb shell cat /proc/slabinfo | grep -E 'posix_timers_cache|cred_jar|task_struct'
```

`posix_timers_cache` gives `object_size` (= `timer_alloc`), `cred_jar` gives
`cred_req`/`cred_alloc`, `task_struct` gives `task_alloc_bytes`. If the device
isn't bootable yet, QEMU reproduces these lines from the factory Image (F14).

Gate: vmlinux with symbols, `btf.bin`, slabinfo lines, hashes recorded.

---

## 5. Step 2 — Derive the per-build constants (F3–F5)

Five numbers per build; use `derive.py` / `sitecheck.py` and verify by
disassembly, **by surrounding instruction sequence, never by symbol name
alone**. `scripts/derive_conf.py` does all of step 2 mechanically and refuses
to write a conf if a symbol, call site or BTF struct is missing — but it is a
starting point, not the gate (§2.7 of `docs/porting.md`). It accepts a raw or
compressed Image/boot.img directly and reconstructs vmlinux with
`vmlinux-to-elf` when `--vmlinux` is omitted. For Samsung, add `--samsung`;
full derivation also emits the release prefix, manager pin and DEFEX table.
`--inspect-samsung` prints the BTF-independent evidence for legacy kernels and
never writes a partial conf.

### `timer_site` (F3)

The `posix_timers_cache` object is allocated in `do_timer_create()` (5.15–6.6)
or `alloc_posix_timer()` (6.12+). Find the `bl kmem_cache_alloc[_noprof]`
whose `x0` is fed by `adrp`+`ldr` from the global that the init function
(`init_posix_timers`, sometimes emitted as `__initstub__kmod_posix_timers__…`;
6.18 folds it into `posixtimer_init`) stores the `kmem_cache_create` return
value into. `sitecheck.py` does that dataflow and separates the real site from
the `current->alloc_tag` profiling path (6.12/6.18 have a second `bl`
bracketed by alloc-tag swaps — not it).

There can be **two** such candidates in one function and the second one is not
a different alloc: `do_timer_create` on `hongkong` has the plain site at
`0xffffffc0802111a0` and an alloc-tag twin at `0xffffffc08021155c`, both
loading `x0` from the same `posix_timers_cache` and both passing `w1=#0xdc0`.
The twin is recognisable by the `ldr xN,[x24,#0x50]` / `str` before the call
and the restore `str x21,[x24,#0x50]` after it. `find_cache_alloc_site()`
drops the tagged candidate whenever a second one exists and returns the plain
site; treat the built-in cachep read of `posix_timers_cache` as insufficient
evidence on its own.

**That global may have no name.** It is `static __ro_after_init`, and an LTO
build can fold it into an anonymous `__timer_data.N` kallsyms slot, so
`nm | grep posix_timers_cache` returns nothing on a kernel whose primitive is
intact (OPPO A6 Pro 5G, `6.18.21-…-ga78682d7ab51`, slot `__timer_data.2`).
Recover it from the init function's store instead:

```asm
bl   __kmem_cache_create_args
adrp x9, <page>
str  x0, [x9, #<imm>]        ; posix_timers_cache = cache
```

`derive_conf.py` does this on its own and logs `[+] posix_timers_cache
recovered from posixtimer_init cache-create store: 0x…`. Only if that store is
also absent is the variable genuinely unreachable.

`timer_site` is the **return address** (`bl` + 4): the caller reloads `x0`
there, and that reload is what the planted fake node sees.

The trace is scanned for the call site, but only its **page offset** (`& 0xfff`)
is invariant: the arm64 KASLR slide's low 21 bits follow the image's physical
load address on 6.18 (`early_map_kernel()` in `arch/arm64/kernel/pi/map_kernel.c`
sets `kaslr_offset = pa_base % MIN_KIMG_ALIGN` and ORs in the 2 MB-aligned seed).
So a site that never matches means either a different image (vendor builds share
a GKI release string but not the vendor defconfig; the `do_timer_create` call
site moves with it — the 6.6.118 family already has `0x195d48`, `0x195d50`,
`0x195d94` and `0x1a4dfc`) or a size collision. That is the `SM-A066B` failure:
`configured timer_site` had low21 `0x13bec`, the observed site `0x1bbbec`, slide
`0x12195a8000` (not 2 MB aligned).

The scan therefore matches `site & 0xfff` plus `bytes_req == bytes_alloc`
(and votes among the matching exact sites, refusing a tie), so a same-size,
same-page-offset call site in another function cannot be picked by mistake. The
full captured `site` is still the slide anchor: `g_slide = site0 - timer_site`
keeps the low bits the slide actually had. `timer_site_low21` is still derived
for conf compatibility but no scan matches it. When nothing matches, the binary
prints the sites it did capture (`observed call_site=… offset=… count=…`); port
that device, do not relax the filter.

### `copy_process_low21` (F3)

The `task_struct` allocation is
`kmem_cache_alloc[_node][_noprof](task_struct_cachep, …)`, reached from
`copy_process()` directly (inlined `dup_task_struct`) or through a
standalone `dup_task_struct` — read the return address from inside whichever
body actually holds the `bl`. Take the low 21 bits of the return address
(`bl` + 4) — the conf records that 21-bit tail, but the exploit matches its
**page offset** (`& 0xfff`) plus the `task_alloc_bytes` size, for the same
6.18 reason as `timer_site`.

**Which of the two it is can differ inside one family.** The four 6.18.21
Xiaomi payloads split both ways: `hongkong`/`madrid` keep a standalone
`dup_task_struct` (`low21 0xf4c10`), while `dijun`, `tornado` and the 6.12.69
`prague` inline it into `copy_process` (`0x1f2ec8`, `0x14d98`, `0xdda1c`). Both
also carry a second alloc-tag-twin `bl` that allocates the same cachep, so a
scan that just takes "the first `kmem_cache_alloc_node_noprof` in
`copy_process`" can pin the wrong return address. Collect every candidate,
drop the one bracketed by `current->alloc_tag` save/restore, and confirm the
survivor against the trace at F9.

### Six symbols (F5)

`selinux_state`, `panic_on_warn`, `root_user`, `init_user_ns`,
`init_ucounts`, `init_groups` — from `nm vmlinux`, re-verified by hand once.
For `selinux_state` you need the **struct base**, such that the `-7` store
lands on `enforcing`: BTF must put `enforcing` at bit 0 of the struct, and
`selinux_state - 8` should be `avc_latest_notif_update.notif_lock` (if the
nearest preceding symbol is far away, the store lands in padding — record
that, as zephyr does).

**Check a value's section before claiming you read it.** A `vmlinux-to-elf`
reconstruction has two `LOAD`s: the file-backed `.kernel` (`FileSiz == MemSiz`,
the whole `Image`) and a second for `.bss` with **`FileSiz 0`**. `_text`
`0xffffffc008000000` … `.bss` start is in the file; anything above it is not.
On `g1c369adfa332` that split is at `0xffffffc00a21da00`: `panic_on_warn`
(`0x……a02ac0c`, reads 0), `root_user` (`0x……a0505c0`, `usage` reads 1),
`init_user_ns`, `init_ucounts`, `init_groups` and `cap_last_cap` are in the
Image and read back; `selinux_state 0xffffffc00a27c848`,
`posix_timers_cache 0xffffffc00a2500a0` and `task_struct_cachep
0xffffffc00a227a18` are **past the end of the file**. Slicing the ELF at
`va - _text` there does not fail — it silently reads whatever section bytes
follow `.kernel`, which is how a "static read confirms the Pixel value"
claim gets written about a kernel that has no such data on disk. Confirm
with `llvm-readelf -lW`: `FileSiz` on the segment, and `symbol - _text <
len(Image)`. Cache-pointer contents only exist in the booted kernel — F7's
slabinfo is the confirmation, not the file.

### `selinux_blob_off` (F5)

Not a lookup: it is the offset of `task_security_struct` inside the aggregate
LSM cred blob, assigned by `lsm_set_blob_sizes()` in **runtime
`CONFIG_LSM=` registration order**, not link order:

```
for each lsm in registration order:
    ALIGN(total, 8) -> blob offset
    total += lsm_blob_sizes.lbs_cred
```

`blobsim2.py` reconstructs the order from `__start_lsm_info`/`__end_lsm_info`
plus the built-in `CONFIG_LSM` string and each LSM's `lbs_cred`. Landlock's
cred blob (8 bytes on 6.12, 11 → 16 on 6.18) is the usual surprise; deriving
from the `landlock,lockdown,…` string alone corrupts the child's SID.

**The `CONFIG_LSM` string is not the registration order.** It names every LSM
the kernel *supports*, not the ones compiled in; an LSM that is absent from
`__start_lsm_info`..`__end_lsm_info` contributes nothing no matter what the
string says, because `CONFIG_SECURITY_<X>` is off. Settle it from the Image's
embedded config (`IKCFG_ST`, see §4): grep `# CONFIG_SECURITY_LANDLOCK is not
set`, `…_YAMA`, `…_LOCKDOWN_LSM`, `…_SAFESETID`, `…_SMACK`, `…_TOMOYO`,
`…_APPARMOR`. OPPO/OnePlus 6.6.118 (CPH2653) is exactly this trap — the string
lists all ten LSMs, but only `capability, selinux, bpf, integrity` are in the
info section, so SELinux is the first cred-blob contributor and the offset is
`0x0`, not `0x8`.

### `task_alloc_bytes` (F4)

Start from BTF `sizeof(task_struct)`, then check whether the kernel has the
hook at all. **The hook is a config symbol, not a version.** It exists iff
`CONFIG_ARCH_WANTS_DYNAMIC_TASK_STRUCT=y` /
`CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y` are in the embedded `IKCFG_ST`
config, and the cap is `CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX` (512, 1024 or
1280 depending on the build) — not a fixed `0x400`/`0x500` per family. Checked
across 41 extracted images in the port tree: present/absent tracks those two
symbols in **every** case, and it is present on 6.1.157/6.1.172 and absent on
6.1.138/6.1.162, so "6.6+" is wrong in both directions.

```sh
grep -E 'GKI_(DYNAMIC_TASK_STRUCT_SIZE|TASK_STRUCT_VENDOR_SIZE_MAX)' <ikconfig>
nm vmlinux | grep task_struct_vendor_size_setup      # confirms it, not the identity
```

When it is present it parses `android_arch_task_struct_size` from the command
line. Whether that parameter is **set** is a firmware fact — grep the vendor
`dtb`/bootconfig in `vendor_boot.img`/`dtbo.img`, and `task_alloc_bytes =
sizeof(task_struct) + that value`. Known outcomes: many images do not set it
(Xiaomi's `klimt`/`chagall` 6.6 pair, the Samsung 6.1 kernels), but Xiaomi
`haotian` 6.6.118 does (512); 6.12 sets 512–1024; every late-2026 Pixel family
(6.1 and 6.12) sets 784; the Xiaomi 6.18.21 18-series sets 1024, while OPPO's
6.18.21 A6 Pro 5G sets **512** — so 6.18 is not a fixed value either. Read
it, do not infer it from the version.

`scan_task_allocs()` matches the conf value, the conf value `+ 0x310`, and
`0x1640` (blazer's padded `task_struct`), **and** whatever object size
`task_struct_cachep` reports in `/proc/slabinfo` on the running boot — that
last one is authoritative, because the vendor extension is a boot parameter
the firmware may or may not actually set. So a conf value that disagrees with
the device's runtime size is not fatal: the Xiaomi 6.6.118 pair proves it,
one profile (`task_alloc_bytes 0x14c0`) serving `dada` on OS4 and `klimt`
booting without the parameter (`0x12c0`). The Pixel confs follow two
conventions and both are correct: the 6.12 profiles carry
`sizeof(task_struct) + 0x310 = 0x1750`, the 6.1 profiles carry the factory
`0x12c0` (QEMU, which sets no vendor parameter, matches that one). Copy the
convention of the nearest conf in the same family instead of inventing a
value.

**A payload can have no `vendor_boot` at all.** `gale` (Redmi 13C / POCO C65,
`6.6.30-…-g6b55ce738535`, OS2.0.214.0.VGPEUXM) ships the legacy pre-GKI layout
— `boot`, `dtbo`, `md1img`, `preloader`, no `vendor_boot` partition — and its
vmlinux has no `task_struct_vendor_size_setup`. There is no
`android_arch_task_struct_size` to find and `task_alloc_bytes` is the BTF
`sizeof(task_struct)` `0x12c0`. That is not the silent-zero trap in §5: the trap
is a kernel that *has* the hook and an unread parameter. Distinguish them by
the config's `CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE` (confirmed by the symbol),
not by the fact that the key is missing.

**A missing `vendor_boot` in hand is weaker evidence than a missing
partition.** `timerroot-port/boot.img` (the `g1c369adfa332` 6.1.172 build)
arrived with no vendor partitions beside it at all, yet its kernel *does*
carry the hook (`CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y`,
`CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX=1024`). The parameter's value is
unknown there, not absent-and-therefore-zero: the profile records the factory
`sizeof(task_struct)` and the docs say re-derive when a `vendor_boot` turns
up. Say which of the two situations you are in.

### Sanity cross-checks

- `copy_process_low21 == <ret> & 0x1fffff` must agree, and both recorded sites
  must be page-offset-unique among the image's same-size allocations: the scan
  matches `site & 0xfff` plus the size, so a second call site that shares both
  the page offset **and** the allocation size on the same kernel would be a
  genuine ambiguity. `timer_site_low21` is derived, never matched.
- `timer_alloc` is the `mov w1, #…` size at the cache creation; BTF
  `sizeof(k_itimer)` must match it.
- `cred_req` is the `mov w1, #…` at `cred_init`; `cred_alloc = ALIGN(,64)`.
- `alloc_req_off` = `bytes_req − call_site` in the trace event; on 5.15 the
  event is `trace_event_raw_kmem_alloc`, not `…_kmem_cache_alloc`.

Gate: address + disassembly snippet + 6/6 symbols + blob order logged; run
`evidence.py` to regenerate the tables straight from vmlinux + BTF.

---

## 6. Step 3 — Write the conf (F6)

Create `conf/cve-2026-98260/<release>.conf` (copy the closest existing profile
and diff). Samsung goes in `conf/cve-2026-98260/samsung/` (§9). Format is HOCON (`key = value`,
`#`/`//` comments); the loader `conf_defaults()` pre-fills every field with
the 6.6/6.12-layout defaults, so **you only write what differs**. A conf that
omits a key is not a draft — it inherits the default. Required to set on
every profile:

- `exploit = "cve-2026-98260"`: the merged binary's dispatcher reads this key
  before any loader runs and picks the endgame from it. A conf without it is
  treated as a timer one (that is what every profile written before the
  multi-exploit layout says).

- identity: `release` (exact banner, `-4k` suffix insensitive) or
  `release_prefix` (prefix match, cut at `-` boundaries — use the full banner
  when sibling builds share a release string, §9), `ksu_kmi`,
  `page_size`/`page_shift` (non-4K),
- slab: `slab_order`, `slab_size` (must satisfy
  `slab_size == page_size << slab_order`), `linear_min`, `linear_max`,
- sites: `timer_site`, `timer_alloc`, `copy_process_low21`,
- cred/task: `cred_req`/`cred_alloc`/`cred_size`, `cred_uid_off`,
  `cred_euid_off`, `cred_cap_off`, `cred_security_off` (+ the other
  `cred_*_off` on a 4-byte-`usage` layout), `task_cred_off`,
  `task_alloc_bytes`,
- symbols: `selinux_state`, `panic_on_warn`, `root_user`, `init_user_ns`,
  `init_ucounts`, `init_groups`,
- selinux: `selinux_blob_off`, `selinux_sid_kernel`,
- conditional: `pcp_free = 1`, `timer_node_off` (≠ `0x78`), `timer_alloc`
  (≠ `0x108`), `alloc_req_off` (≠ `0x10`), `fullcap` (≠ default),
  `fake_cred_off` (never unless you re-derived §10 and it is not `0x18`).

Start the file with `# Device: <models>`: the app's profile picker reads that
comment as the profile's label (a wrapped list continues while the text ends
in `,` or `/`). Without it the picker shows the bare file name.

A kernel that `uname -r` cannot identify — a `-maybe-dirty` vendor build, or
the several Exynos models sharing `6.1.162-android14-11` — is still usable: the
user picks the profile under **Settings -> Kernel profile**, and that pin
overrides the `device_model`/`android_release`/`sdk_int` gate and the Samsung
mode toggle: the conf's own `samsung_mode` decides the endgame. Every
difference is logged, not refused. The binary still enforces release and page
size in `load_conf()`, so a pick that cannot load fails there. That, plus
**Import profile**, means a conf change or a new port no longer needs an APK
rebuild to be tried.

`pcp_free`: set `1` when the kernel frees the order-1 slab through the PCP
lists (no `mm_page_free` events); the reclaim then gates on `/proc/slabinfo`
instead. Known `1` on 5.15 and 6.1; for 6.6+ let the QEMU run tell you — if
`leak` never fires while slabinfo free counts rise, it's `pcp_free`.

**Invariants** (asserted by `--selfcheck`; F6 gate = 0 failures):

- `slab_size == page_size << slab_order`.
- `timer_site` is a 4-byte-aligned text address and `copy_process_low21` fits
  in 21 bits; the runtime match is the page offset (`& 0xfff`) plus the
  allocation size, because the KASLR slide's low 21 bits follow the physical
  load address on 6.18. `--selfcheck` logs both effective offsets.
- `cred_uid_off == usage width` (4 or 8); `fake_cred_off == 0x18`.
- `fake_caps_off >= 0x28` (the `c[]` overlay clears `c[5]` only when
  `FAKE_CAPS_OFF/8 > 5`, else it collides with securebits).
- `fake_cred_off + cred_size <= slab_size - timer_node_off`, and the
  worst-case object offset `(V & SLAB_OFF_MASK) + node + cred_end <=
  slab_size`. Spilling is allowed — `run_plant()` retries — but it must be
  the designed retry, not an accident; record it either way.
- `cred_req < cred_alloc`; `alloc_req_off` is `0x10` (pre-6.18) or `0x18`
  (`name` field on 6.18).
- `linear_min < linear_max` bounds the **direct map**: the runtime
  `calibrate_base()` vote must land in `[linear_min, linear_max]`, and the
  kernel image is mapped *above* it — so `--selfcheck` asserts
  `linear_min < linear_max <= timer_site`. `timer_site` inside the window is
  a bad profile, not a good vote; the slide (`site0 - timer_site`) converts
  the direct-map vote back to the image before any write.
- Samsung: `defex_creds_hash` present (§9).

Then run `validate_conf.py` — it re-derives every constant from the factory
vmlinux + BTF and diffs against the conf — and `tools/selftest/run.sh`, which
checks the app's selection rules, re-validates every shipped profile against
the loader's required fields, and drives `RunDiagnostics`/`LogBundle` against
host stubs: prompt thresholds, the scrubber, and the zip contents. **Gate:
0 errors, `--selfcheck` 0 failures, `target` prints the profile, and a
deliberately wrong banner is refused before any kernel access.**

---

## 7. Step 4 — QEMU (F7–F11, F14)

Boot the factory Image (never a rebuilt one) in `qemu-system-aarch64` at the
same page size and run the gates in order. Harness: `work/qemu/` in the port
tree — `initramfs/` (busybox + shipped aarch64 `timer` + every `conf/`),
`mkinitramfs.sh`, `mass.py` (boots each conf, checks F7–F11 and writes
`logs/mass-*.json`), `runhigh` (raises `RLIMIT_NOFILE` to 65536 — the spray
opens 2048 socketpairs = 4096 fds — then **drops to uid/gid 2000** before
exec'ing `timer`). The uid drop is mandatory: a root run starts with an
already-uid-0 child, so F11 would pass without the exploit firing. `init` also
makes tracefs writable by shell; it is not a substitute for the uid drop.

Boot parameters are derived, not guessed:

- `android_arch_task_struct_size=<vendor ext>` — without it `task_struct`
  stays stock. The scan also takes the runtime `task_struct_cachep` size from
  `/proc/slabinfo`, so a conf with the extension still matches a phone that
  does not set it; a conf without it matches a phone that does.
- `slub_min_order=<slab_order>` — SLUB picks the order from online CPU count;
  a 4-vCPU VM would get order 0. This pins the phone's geometry.
- 4K/16K Pixel pairs share a release string; `mass.py` selects by page size.
- Socket buffers: the shipped `base/init` does **not** raise
  `net.core.{wmem,rmem}_max`, and that is correct for the current binary.
  `spray_thread()` waits for the parent's `mm_page_free` before spending its
  send budget, so the default 212 992-byte queues cover the burst; each pass
  log shows `send ok` in the thousands with `err=0` (6.1/6.12) or a large
  `ok` with a later `err` climb (6.6), which is expected. Raising the sysctls
  to 1 MB was needed by the old flat-out burst and is the thing to try only
  if `send ok` stalls almost immediately. 16 MB sysctls also fail (RAM
  exhaustion in an 8 GB guest).

Gates (each prints its evidence in the log):

- **F7** `timer target` → correct `kernel=`/`pagesize=`/`profile=`/`timer_site=`,
  exit 0. `target=lynx` is a fixed legacy marker printed for **every** profile
  (the app keys its play-store check off it), so it is not evidence: a gate
  that only looks for `target=lynx` and a `timer_site=` value passes even
  when the wrong Image booted. Compare `kernel=` and `pagesize=` against the
  conf as well — `mass.py`'s `gate_target()` now does.
- **F8** `timer ids` → page event ids, no `dmesg` noise; safe without reboot.
  On many builds the two are adjacent, with `mm_page_free` immediately before
  `mm_page_alloc` (318/320 on 6.18.21); a line that prints them the other way
  round is a discovery bug, not a profile problem — see the swapped-`[ids]`
  row in Diagnostics.
- **F9** `timer probe` → `[probe] pair pfn` agrees with `base`, `mod264`
  dominance consistent with `timer_alloc`, no `victim index missing`; safe to
  re-run (no victim armed).
- **F10** `timer leak` → `[cred] … hello=52445931`, `[+] child=… cred=…` on
  ≥8/10.
- **F11** `timer` (verify) and `timer shell` → `child report uid=0`,
  `setuid(0)=0`, `resuid=0/0/2000`, `ROOT_SHELL_OK`. The planted words are
  `uid`+`gid` and `euid`+`egid`, so the report reads `euid=0` and the parent
  adds `setuid(0) not issued: euid was planted`. A shell-uid run keeps the
  **saved** uid at 2000 — the plant does not touch it — so `0/0/2000` is a
  pass and `0/0/0` is the signature of a root harness (or of a fake cred,
  which carries suid 0 too). The gate checks real uid 0, effective uid 0 and
  the root shell; old transcripts showing `0/0/0` are not evidence for the
  current binary.

  **F11 evidence predating the uid-2000 rule is void.** The rule was recorded
  in `AGENTS.md` on 2026-11-22 and the harness gained the privilege drop on
  2026-11-21 23:37 (`runhigh.c` mtime). Any older F11 transcript is a **root**
  run: the child starts at uid 0, so `resuid=0/0/0` proves nothing and the
  exploit may never have fired. Such a profile is "F7–F10 done, F11 never
  run", and a pre-rule pass that a current run fails is *expected* — it is not
  a regression control, so do not bisect the binary against it.

  **Verify the drop actually happened before you read the report line.** The
  line is `child report uid=0 euid=0 …` on a real uid-2000 run (the plant
  writes both real and effective uid). A run that still wakes with
  `euid=2000` means the `euid` plant did not land and the exploit fell back
  to `setuid(0)`; the parent logs `[!] euid plant missed; fell back to
  setuid(0)`. A `gate_verify()` that pattern-matches `resuid=0/0/0` reports
  `FAIL(no-report)` for a run in which the exploit worked. Grep the
  transcript for `runhigh: uid=2000 euid=2000 gid=2000` first; if it says
  `uid=0`, the drop is missing (an older `runhigh` in the port tree only
  raised `RLIMIT_NOFILE`) and the whole gate is void. Accept `uid=0 euid=0`
  as a wake value only alongside that `runhigh` line. `mass.py` now refuses a
  root harness outright (`FAIL(root-harness)`) and always writes the passing
  transcript to `logs/<release>.f11-pass.log`, because a bare JSON `PASS`
  cell cannot be audited for any of this.

  **`hit=1` proves the reclaim, not the write.** `scan_reclaim()` sets `hit`
  when a spray thread's `page_alloc` took the victim pfn after a `page_free`.
  That is necessary and not sufficient: the write also needs the exit path to
  run `rb_erase` on the armed node afterwards. A run can log `free_seen=1
  burst hit=1`, `reaping`, a clean `write mode=zero` and
  `EXIT status=0` while the target word is untouched. So never read
  `hit=1`/`permissive done`/`EXIT status=0` as "the primitive works" — the
  only proof is the readback (`resuid=0/…` for the zero-write, or the
  `sysctl_perf_event_paranoid` flip for `permissive`). This is how the four
  config-blocked profiles look: every plant reports a hit, none lands. A thin
  burst is the other cause: read `send ok` in the `burst hit=1` line. On the
  6.18.21 profiles a landing attempt shows 5 000–6 000, while 2 000–3 000
  lands nothing even though the hit, reap and write all report success — the
  erase runs before enough payload copies are in flight. Those profiles are
  a coin flip at the six-attempt budget, so retry the gate before treating a
  `left child uid=2000` as a profile fault.

  **Verify the `pcp reclaim go` line exists before trusting a transcript.**
  `pcp_free = 1` profiles gate the burst on `/proc/slabinfo`
  (`pcp reclaim go (slab N -> M, Xms)`). If that line is missing, the
  initramfs changed, the conf's `pcp_free` is wrong for the kernel, or the
  log is from an older binary — and `hit=1` means something different than
  you think. It is also the first thing to check when a worked-before profile
  suddenly misses.

Known harness artefacts (not profile faults): run `mass.py` at `-j 2` on a
12-core host — oversubscription makes bursts miss their 15 s window
(`burst hit=0 after 15004ms`) and reproduces the pre-existing race panic
(`posix_cpu_timers_exit` → `rb_next`) at ~10%; 0/40 when not oversubscribed.
F11 is the only gate that arms the spray — retry it once and record both
attempts. The plant now verifies its own result: after each `run_plant()` the
parent reads the child's `/proc/<pid>/status` and retries the whole plant
with a fresh pool (up to six attempts, `uid plant attempt n/6`, then
`euid plant attempt n/6`) until the word is actually 0. Two words are
written into the live cred: `uid`+`gid` and `euid`+`egid`. The child then
execs without any credential syscall, which is required on vendor builds
whose root guard kills a task that raises euid through `setuid` (the kill is
silent: no child report, `child exit status=0`, and the run looks like a
lost plant). `r.ok` alone only proves the slab was reclaimed and the zombie
reaped — the free can land after the phase-1 burst, i.e. after the stale
`rb_erase` has already passed, and the page gets recycled without the payload
write landing. `uid plant n left child uid=…; retrying` and
`euid plant n left child euid=…; retrying` are expected; six failures are
not.

Stop before retrying if F8 printed an event id outside 1..1024 — classically
`page_free=1701669690`. The discover loop stores `type` as `u32(...) & 0xffff`
and skips anything `> 1024`, so a value with its high 16 bits set *cannot* have
come from the trace: it is the uninitialised `pairs[np].free_type` of a pfn that
got an alloc record but no matching free record inside the capture window.
`scan_reclaim()` then watches an event that never fires and all six plants miss
for a reason the profile does not control. The canonical binary now zeroes
`free_type` when a pair is created, so an unmatched pfn is simply ineligible
instead of being selected with garbage; on any pre-fix build (`b05a46ff…`)
a repeat means the capture window is too short. Either way, re-run the profile
from the start and record the miss — lengthen the settle before `ids` so the
free lands in the window, and never add guest memory.

`calibrate_base()` runs on every mode before the gates: it votes the linear
base for slab orders 0–3 and can override the conf geometry (see §2). Record
the `[base] … order=… size=…` line; a mismatch against the conf is a finding
even when all gates pass. F14 is the mass run: `mass.py` boots every profile
with a workspace Image, at its own page size, and drives all gates with the
shipped binary; reference results (including the two provenance/environment
exceptions) live in `PORT_LOG.md` §F14 and the JSON logs. Profiles with no
factory artifact cannot be covered and stay `untested`.

Samsung kernels that call the Knox hypervisor (`smc #0`/`hvc #0` in
`uh_call`, RKP page-table/RO-cred paths, DEFEX signature gate) do not boot
unmodified. Build a **throwaway patched copy** with `mkshim.py` (see §9),
boot it via `mass.py --image`, and keep the factory artifacts unmodified.
**No constant is ever derived from the shim.**

The 16K layout needs its own QEMU pass. Gate: all green in QEMU.

---

## 8. Step 5 — Device (F10–F16)

Runtime contract:

- Runs in **`shell`** (uid 2000, `u:r:shell:s0`) because it needs
  `/sys/kernel/tracing`. Test over `adb shell` only — never `su`, never a
  terminal app.
- 2–3 min uptime before the first run; a run at 20 s is not a data point.
- `dmesg -C` before every run; pull `/data/local/tmp/timer_last.log` after
  any panic (every line is `fsync`ed there for that reason).
- **One variable per run.** Never retry on a dirty device — reboot between
  attempts.

Build: `NDK=/opt/android-sdk/ndk/29.0.14206865 scripts/build-timer.sh -o timer`
compiles both endgames (`--without-dirtywrap` builds the timer one only) and
links `p7a/dispatch.c` as the single `main`; it also takes the two
`-fdebug-compilation-dir` / `-fdebug-prefix-map` flags for the exact CI
bytes (see `AGENTS.md`). A host smoke build
(`aarch64-linux-gnu-gcc -static -O2 -pthread p7a/timer_p7a.c -o timer`) checks
the timer C code but is not the Android binary. The shipped binary must carry
`TIMER_PROTOCOL=3`, `TIMER_EXPLOITS=cve-2026-98260,cve-2026-145930` (whatever
it was actually built with) and `TIMER_SAMSUNG=1`: the app scans for them
before picking a profile and starts the binary as
`timer --conf <path> --protocol 3 [--samsung] <mode>`. The dispatcher reads
the conf's `exploit` key to choose the loader; without `--conf`, or with a
lower protocol, the loader refuses with `OLD_APP_DETECTED` /
`TIMER_PROTOCOL=3` instead of planting. A stale binary with a current marker
can survive an APK update in the shell service; the
beta channel force-refreshes the rolling asset for that reason — when a fix
"does not appear" on device, compare the staged binary's SHA-256 with the
built asset before debugging the profile. Stable builds keep the ten newest
distinct replaced binaries in `/data/local/tmp/timer-backups`; **Settings ->
Binary backups -> Restore** rolls back to one and snapshots the current binary
first. The stable update check only reminds about a newer published binary
and never installs it; beta builds skip that check. The app also writes a
shell-uid device spec to `/data/local/tmp/timer-debug.log` before each run
(see `DeviceProbe.java`); **Settings -> Export logs** packs it with
`timer_last.log` and the rest of the run into one zip for a GitHub issue.

- **F10/F11** re-run `leak`/verify on the device, then **F11** `timer shell`
  → root shell. From `adb shell` (uid 2000) the verify child reports
  `resuid=0/0/2000`, not `0/0/0`; the `shell` mode is the real root shell.
- **F12** `timer permissive` → `getenforce` → `Permissive`,
  `[+] permissive done`.
- **F13** `timer fake` → `woke uid=0`, worker `setresgid(0)=0`,
  `KSU_LOADED`, `su -c id` → `u:r:ksu:s0`, `getenforce` stays `Permissive`.
- **F15** hardware: cold boot, settle, run the full chain. The full bar is
  10/10 cold boots plus a rate measured over **200 runs**; record the rate.
  A single successful run (for example a KernelSU manager screenshot showing
  `Working`) is partial F15: record it and leave the 10/10 and 200-run
  numbers open.
- **F16** app: add the device to the supported table as `verified in QEMU`
  (or `untested`) until the full chain has run on hardware, then `tested`.
  Say in the row and `PORT_LOG.md` whether the 10/10 + 200-run bar was met
  or only a single run was captured. `target=` stays `lynx`.

F12–F13 are out of reach in the QEMU initramfs (no SELinux policy, no
KernelSU/ksud) — they need a device. `KSU_MISSING` there is the designed
stop, not a failure.

---

## 9. Samsung mode

Samsung kernels (DEFEX, KDP, Knox RKP) need extra fields and a different
endgame; profiles live in `conf/cve-2026-98260/samsung/samsung-<device>-<release>.conf`.

- **`release_prefix` = the full banner.** Sibling builds share the numeric
  release but differ in the `ab<model>` firmware suffix and every text
  address (`p87b1ce1` S25 vs `abogkiS741BXXS3AZK1` S26 FE).
  `release_prefix_matches()` cuts at `-` boundaries, so a partial prefix can
  cross-match — pin the whole thing.
- **`defex_creds_hash`** (required; the loader refuses a Samsung conf without
  it): Samsung keeps per-pid creds in a fast table indexed for
  `pid <= 0x8000`. `derive_conf.py --samsung` takes the named
  `creds_fast_hash` symbol when present and independently recovers the table
  from `get_task_creds` (`cmp wPid, #0x8, lsl #12`, then
  `adrp`+`add`+`add xTable, xTable, xPid, lsl #3`+`ldr`). If both sources exist
  they must agree; if only disassembly exists, the recovered address is used.
  Do not assume `creds_hash + 0x40000` without checking that shape.
- **`samsung_package`** pins the manager package (`me.weishu.kernelsu`); the
  loader refuses Samsung mode with any other package. Which KernelSU family
  the module pairs with is a user choice in the app, not a conf field.
- **The `ksud` + module pair is per build, not bundled.** Shipping one in the
  APK only works for the kernel it was built on: the module embeds the
  vermagic and the manager certificate. `scripts/ksu_build.py --all --publish`
  builds both families for every auditable banner and publishes them plus
  `kernelsu.json` to their own `ksu` release tag, so neither app release page
  fills up with 276 files; details in
  `docs/porting.md#kernelsu-pair-per-build`. A Samsung profile is not usable
  on a phone until its pair is published.

```sh
scripts/derive_conf.py --image Image --vendor-boot vendor_boot.img.lz4 \
  --samsung --device "Galaxy S24 FE" --device-model SM-S721B \
  --android-release 17 --slab-order 1
```

The generated `release_prefix` is the full factory banner. Pass
`--device-model`/`--android-release` when multiple Exynos models share the
numeric banner; otherwise the app has no identity gate to distinguish their
different text layouts. For a BTF-less 5.10/5.15 Image, use
`--inspect-samsung` to recover the DEFEX/site/symbol evidence, then derive the
legacy struct layout by hand. Full derivation intentionally refuses to write a
profile without BTF.

- **Endgame**: `--samsung fake` runs the five-plant chain — `defex_hash`
  (clear `creds_fast_hash[pid]`) → `fake_cred` → `selinux_state` → uid/euid
  repair → init-domain switch. Per-plant bursts miss roughly half the time, so
  a miss must be **recoverable, not fatal** (`res->retry = 1`; hold and retry
  with a fresh pool). Spray writes use `send(..., MSG_DONTWAIT)`: the peer is
  never drained, so a blocking `write()` parks the spray thread and
  `pthread_join()` hangs once the queue is full — the chain plants twice on
  the same pool, which is why single-plant paths never exposed this.
  `pool_reset()` closes both ends of the previous attempt's socketpairs and
  builds a fresh pool; the one holding the landed fake cred (`pool_a`) is
  pinned, so all later stages run on `pool_b`. Releasing a zero-stage pool is
  safe; releasing the fake-cred pool would free `task->cred`.
- **QEMU shims**: KDP/RKP/DEFEX call the phone's hypervisor. The shim (one
  file, `mkshim.py`) patches `smc #0`/`hvc #0` → `mov x0,xzr` (uh_call
  success), the two `blr x8` early-allocator sites → `bl early_pgtable_alloc`,
  `kdp_enable = 0`, and skips the DEFEX signed-rules gate. On the 6.1
  Snapdragon builds it must also emulate the KDP vfsmount fills: those kernels
  keep a *separate* hypervisor-owned vfsmount at `struct mount + 0x160` and
  every field (`mnt_root`@0, `mnt_sb`@8, `mnt_flags`@0x10, `mnt_userns`@0x18,
  owner back-pointer@0x40) is written by `_uh_call(0x8300_0211/0213/0215/
  0220)`. With no hypervisor the object stays zeroed and `vfs_create_mount`'s
  first `mnt_sb` dereference faults, so each helper's `bl _uh_call` has to
  become the matching store. The failure ladder is documented in
  `PORT_LOG.md` — patch in that order, and apply only the levels a build
  actually needs (the Exynos 6.1 Images boot with the DEFEX skip alone; the
  Exynos 6.12 Images with `kdp_enable = 0`; the 6.6 family with four levels).
  The A-series 6.6.118 A27/A36 builds need one more: their KPTI temp page
  tables come from `rkp_ro_alloc_phys`, a wrapper whose whole body is
  `_uh_call(0x8300_c001, …)`, not from a hypervisor *pointer* the `blr x8`
  patch can redirect. With `x0 = 0` from the neutralised call, every KPTI
  table is NULL and `map_kernel_text_segment` dies in
  `create_kpti_ng_temp_pgd` at `arch/arm64/mm/mmu.c:220`. `mkshim.py` level 6
  rewrites that wrapper into a `memblock_phys_alloc_range(0x1000, 0x1000, 0,
  BOOTMEM_DEFAULT)` call, which is what `early_pgtable_alloc` does anyway.
  `rkp_init` still runs and `[DEFEX] Normal mode` still logs; some Samsung
  Images boot unmodified, so try that first.

---

## 9b. vivo vendor guards (`vr.ko`)

vivo/iQOO kernels ship `vr.ko` in the `vendor_boot` ramdisk. It probes
`__tracepoint_sys_exit` and silently kills a task whose cred becomes uid 0; the
parent sees `child report missing` and `child exit status=0` after both cred
plants landed. Profiles carry optional guard fields (zero or absent skips that
step, so other vendors are unchanged):

- `vr_tp_sys_exit_funcs` = `__tracepoint_sys_exit` + BTF
  `struct tracepoint.funcs` offset (`0x48` on 6.6/6.12, `0x40` on 6.1).
  The binary zeroes it before planting credentials (`vr_neutralize`).
- `sig_enforce`, `module_blacklist`, `kptr_restrict`, `perf_event_paranoid`
  are the module-load gates for the KernelSU/LKM chain.
- `module_notify_list`, `modules`, `load_module` are only emitted when
  `hooks_defend.ko` is present in the vendor ramdisk (X Fold5).

`derive_conf.py --vivo` emits these from the build's own kallsyms/BTF (it also
auto-detects `vr.ko` when `--vendor-boot` is passed). `CVE_KSU_MODE=1` runs
the LKM endgame (patched module + guard clears + `finit_module`); plain
`shell` mode only needs `vr_tp_sys_exit_funcs`.

---

## 10. Endgame layout rules

The fake cred must satisfy all of these, or the erase damages it:

- `node[0x00]` = fake cred address → published as `task->cred`.
- `node[0x08]` = 0 (`rb_right`) → forces the left-only path.
- `node[0x10]` = `dest` → must fall **outside** the cred (`rb_erase` writes
  `dest` there).
- `node[0x20]` is zeroed by `posix_cpu_timers_exit` → must land on a uid/gid
  word that should be 0.
- `cred.euid` must **not** be at the offset the erase writes.

That is why `fake_cred_off = 0x18`: on 6.1 `cred.euid` sits at `+0x10` and
would be clobbered with `high32(dest) = 0xffffff88`. On a new cred layout,
re-check all five rules; the safe answer is almost always
`node[0x10] + 8` with `uid` repaired afterwards.

With a 4-byte `usage`, `uid` sits at `cred+0x4`, so the 64-bit word
`rb_set_parent_color()` stores at `cred+0` leaves `uid` holding the high 32
bits of a kernel pointer (`0xffffff88…`, read back as a negative uid), not 0.
That uid turns `execve` into a setuid transition: `cap_bprm` intersects the
permitted set, the child keeps `CapPrm=CapEff=0`, and `ksud late-load` exits 0
without loading. Repair `uid` and `euid` after the erase on **every** fake-cred
path, not only the Samsung one. The clobber comes from the erase's addresses,
not from the cred layout, so re-deriving offsets will not remove it.

`usage` is set to 1 so `rb_next` stops at the fake cred's NULL parent. Do not
"fix" it to the low 32 bits of the address.

**Never call `setuid()` in the `fake` child.** `task->cred` is the fake while
`task->real_cred` is original; `commit_creds()` `BUG_ON`s on the mismatch.
`fork()` first — `copy_creds()` gives the worker `cred == real_cred` and a
real SELinux blob.

**Do not call `setuid()` in the zero/shell child either when the plant can
write `euid`.** BBK vendor builds (OPPO secureguard, and the same family on
vivo/iQOO) hook the credential syscalls and kill a task that raises euid from
a non-root caller; the kill is silent, so the parent sees
`child report missing` + `child exit status=0` and the run is misread as a
lost plant. The zero endgame therefore writes two words into the live cred
while the child is blocked: `cred+cred_uid_off` (`uid`,`gid`) and
`cred+cred_euid_off` (`euid`,`egid`). The child wakes with euid 0, skips
`setuid(0)`, and `execve` grants the full capability set through
`handle_privileged_root()` because `euid == 0`. The saved uid stays 2000, so
`resuid=0/0/2000` is unchanged. `setuid(0)` remains only as a fallback when
the euid write did not land.

The plant is not proven by a reaped zombie (`r.ok`): if the free lands after
the phase-1 burst, the slab can be recycled again *after* the stale
`rb_erase` passed, so nothing wrote the payload. The parent reads the word it
wrote back from `/proc/<pid>/status` after each plant (real uid for the first
word, effective uid for the second) and retries the whole plant with a fresh
pool, up to six attempts each, until it is 0. A
`uid plant n left child uid=…; retrying` or `euid plant n left child euid=…;
retrying` line is a recoverable miss; six failures point at spray/timing, not
at the cred offsets.

Still hardcoded in the source (re-check per family, do not blindly trust):
`NTIMERS`/`VICTIM_IDX` (4096/2048), `PREFILL_TIMERS`, the `-7` on
`selinux_state` (`enforcing` has been a bool at bit 0 on every build so far;
re-derive as `8 - sizeof(enforcing)` from BTF), and the 32-byte SELinux blob
fill. Everything else that used to be a literal is now a conf key.

---

## 11. Diagnostics

Grep the log; each line maps to one cause.

| Log | Cause | Fix |
|---|---|---|
| `victim not captured` (alone) | in the **plant** path: the scan saw no `kmem_cache_alloc` record for the target pid in that attempt — usually the exec thread had already exited or the burst landed late. The plant loop retries it. In the **probe** path it is preceded by `explain_timer_scan()`, whose line names the real cause | fix whichever line `explain_timer_scan()` printed instead; a bare plant-path miss with no explanation is race noise, so check spray/settle before re-deriving F3 |
| `no call_site has page offset … (conf timer_site=…)` followed by `observed call_site=… offset=…` | the profile's `timer_site` belongs to another image; same `uname -r` is not enough (the page offset is KASLR-invariant, so this is a text-layout difference, not a bad slide) | port that device's boot.img (F3) — the observed `offset` narrows it to a known build; never relax the filter, the same value anchors the slide |
| `… do use page offset …, but they come from N distinct call_sites with no clear majority` | the profile's `timer_site` **is** in this image, but another allocation of the same size shares its page offset, so `vote_site()` cannot pick between them | confirm `timer_site` on the disassembly (the `x0` from `posix_timers_cache`), then check whether the other site is a real same-size allocation; widening the match would plant against the wrong object |
| `N kmem_cache_alloc records …, none with bytes_req == bytes_alloc == …` | the trace works but `posix_timers_cache` has another object size | re-derive `timer_alloc` from `sizeof(struct k_itimer)`; compare `obj=` in the slabinfo line |
| `the trace holds no kmem_cache_alloc record for pid …` | the `kmem:kmem_cache_alloc` event is not recording (tracefs instance without the event, or the enable write was rejected) | the binary now retries through `events/kmem/<event>/enable`; if it persists, check the tracefs instance |
| `[!] kmem:… is not enabled (…)` | the event's `enable` file was **readable** and did not say `1` after both the `rss_stat` trigger and a direct write. A denied read is not this row: tracefs creates `enable` 0440 root on vendor builds and the exploit runs as shell, so the readback is skipped and the capture is the evidence | check that `TR` is the instance the exploit reads and that the event exists; a real refusal means the event is off |
| `[!] cannot pin to cpu N (…)` | the shell cpuset does not contain the trigger CPU; tracing it would read an empty buffer and look like a bad profile | the binary traces an allowed CPU instead; record which one |
| `victim index missing` | `NTIMERS` too low, slab order changed | re-derive geometry |
| `bad base` | `linear_min/max` wrong for the VA layout | fix from the new layout |
| `pair missing` | slab↔page ordering broken | check `slab_order`; try `pcp_free` |
| `fake cred spills` | node offset or cred size wrong | re-derive `timer_node_off` / `cred_size` |
| `burst missed` | spray too slow, device loaded | more `SPRAY_POST`, settle longer |
| `[ids] page_alloc=… page_free=<huge>` (`FAIL(ids=… uninit=0x656d6b3a)`) | on pre-fix builds: `pairs[np].free_type` was never initialised, so a pfn whose free record fell outside the capture window kept stack garbage, and the selection loop accepted it because it only tests `!= alloc_type`. The stored id is masked to 16 bits, so any value with high bits set (e.g. `0x656d6b3a`, whose low half happens to read as `":kme"`) is proof it was never parsed. Fixed in `cdd1e51e…` (`free_type = 0` at pair creation); seen intermittently at 16K pages before that | not a profile defect — re-run the profile with a longer settle before `ids` so the free lands in the window. Do **not** raise the guest memory (that starves the reclaim these profiles need). `mass.py` rejects the value because the discover loop only accepts ids 1..1024 |
| `[ids] page_alloc=A page_free=B` with A and B adjacent but **swapped**, then `[base] made=512 site=<nonzero> slide=… best=0 count=0` and `[+] slab geometry confirmed by slabinfo` | `discover_page_types()` used to take the id pair of the single pfn with the most records. Direct reclaim run in the faulting task's own context frees a page cache page (`common_pid` is that task), the next fault is handed the same pfn, and `munmap` frees it again: three records, free→alloc→free. That pfn outvoted the ~1024 ordinary two-record pfns, so `g_t_page_alloc` held the `mm_page_free` id (318 on 6.18.21; `mm_page_alloc` is 320). The calibration burst only allocates, so `vote_base()` matched nothing. `site` nonzero plus a slabinfo match is what separates it from a wrong `timer_site` | fixed: the pair is voted by how many pfns agree, and `events/kmem/<event>/id` is used when readable (tracefs creates it `0440 root:root`). `[!] page event ids: capture voted … tracefs says …` names a disagreement; re-run the run under less memory pressure instead of editing the profile |
| `no zombie` | killer race lost | check the `CLOCK_THREAD_CPUTIME_ID` path |
| `cred writes did not land` | wrong `cred_uid_off` | re-derive |
| `not euid 0; not running a shell` | neither the euid plant nor the `setuid(0)` fallback produced euid 0 | check `cred_euid_off` in the conf (must be `cred_uid_off + 0x10`) |
| `child died before it could report` + `child exit status=0` | the child was killed inside the credential endgame without a signal exit. On BBK/vivo builds this is a vendor root guard (secureguard family) reacting to a `setuid`-style transition; the current binary avoids it by planting `euid`, so seeing it means the binary is old or the euid plant missed and the fallback ran | use a binary with the two-word endgame; if it persists, the guard is triggered by something else — collect the bundle |
| `KSU_STALE` | module uapi ≠ manager uapi | reboot, matching manager |
| `KSU_MISSING` | no manager / `ksu_kmi` wrong | fix `ksu_kmi` |
| `conf release prefix mismatch` | banner ≠ profile | correct port or new conf — never bypass |
| `[force] conf release mismatch: … - running anyway` | `--force` was on, so the profile's release does not match this kernel and the run continued deliberately. Not a defect in the profile file; the gate did its job and was skipped | turn `--force` off (Settings → Kernel profile) to see the refusal again; a plain `conf release mismatch` with no `[force]` prefix is the real thing |
| `uid plant n left child uid=…; retrying` / `euid plant n left child euid=…; retrying` | reaped but the stale erase missed the payload (free landed late) | expected; fresh-pool retry handles it — check spray/timing if all 6 fail |
| `[!] slab geometry mismatch: conf order=… slabinfo order=…` | SLUB chose a different order than the conf | calibration used the slabinfo geometry; record the finding and, if it is stable, write the real `slab_order`/`slab_size` into the conf |
| `victim offset … is not a multiple of timer_alloc` | `slab_size` is not the kernel's real slab size, so the object sits in the other half of the block | trust `[+] slab geometry confirmed by slabinfo`; if the conf and slabinfo disagree, fix the conf |
| `slabinfo unreadable; address periodicity says order=…` | shell lacks DAC permission/supplementary `log`, or SELinux denies `proc_slabinfo` (the kernel normally creates the file `0400`) | the order was derived from timer addresses; audit the complete access chain and confirm the derived order matches the conf |
| `OLD_APP_DETECTED` / `TIMER_PROTOCOL=3` | app/binary protocol mismatch, or binary started without `--conf` | update app / refresh binary; pass `--conf … --protocol 3`; if a new binary broke it, restore the last working one under **Settings -> Binary backups** |
| `resuid=0/0/0` in QEMU | harness ran as root, so F11 proved nothing | drop to uid 2000 with `runhigh` and re-run |
| `FAIL(no-report)` while the transcript shows `cred writes landed` + `ROOT_SHELL_OK` | the gate still wants `euid=0`, but a uid-only plant wakes with `euid=2000` | fix `gate_verify()` to accept `uid=0 euid=0` or `euid=2000` and require `resuid=0/0/…` |
| F7 passes for a profile whose Image is not the one booted | the gate only checked `target=lynx`, a constant the binary prints for every profile | also compare `kernel=`/`pagesize=` against the conf (current `gate_target()`) |
| `runhigh: uid=0 …` in a transcript claimed as F11 evidence | the port tree's `runhigh` only raised `rlimit`, it never dropped privileges | rebuild `runhigh` so it `setresgid`/`setresuid`s to 2000; the gate now fails such a run outright |
| `no KASLR slide` on `fake` | slide missing before the first endgame write | `calibrate_base()` must store `g_slide` from `site0`; re-run probe |
| `burst hit=1`, clean `write mode=zero`, then `left child uid=2000` on **all six** plants | two causes, same transcript: (a) the kernel has no `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`, so the fired timer is expired inline in tick/irq context, or (b) `begin_new_exec` calls `posix_cpu_timers_exit` **before** the new mm is installed, so the dequeue walks the old signal's queue — in both the exit path never runs `rb_erase` on the reclaimed node, so the reclaim succeeds and the write never happens | not fixable from the conf. Run `check_exec_order()` first (it names the case); either way mark the release unsupported — see "Config-gated erase" and `conf/cve-2026-98260/unsupported/README.md` |
| panic on first touch | any wrong constant | the log names the stage |

### Config-gated erase — `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`

A `burst hit=1` line proves only that a spray thread's `page_alloc` took the
victim pfn. It does **not** prove the write: the payload write needs the exit
path to run `rb_erase` on the armed node *after* the page was recycled.

In upstream `kernel/time/posix-cpu-timers.c`, `run_posix_cpu_timers()` hands
the fired timers to `task_work_add(&tsk->posix_cpu_timers_work, …)` when
`CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`, so expiry runs in task work on the exit
path — the same context that walks and dequeues the stale node. Without that
config, `run_posix_cpu_timers()` calls `handle_posix_cpu_timers()` inline from
the tick/IRQ path, and `posix_cpu_timers_exit{,_group}` only run
`cleanup_timers()` (a plain dequeue). The node the spray reclaimed is then
never part of the erase the exploit needs, so the target word never changes —
which is exactly what the blocked profiles log: `hit=1`, `reaped`, `write
mode=zero`, `resuid=0/0/2000` unchanged on all six plants.

Config arithmetic: `POSIX_CPU_TIMERS_TASK_WORK` is `default y if
POSIX_TIMERS && HAVE_POSIX_CPU_TIMERS_TASK_WORK`, and `arch/arm64/Kconfig`
`select`s `HAVE_POSIX_CPU_TIMERS_TASK_WORK` only from 6.1 (grep the tree:
0 hits in `arch/arm64/Kconfig` for 5.10.236/5.15.194, 1 for 6.1.157/6.6.118).
Therefore:

- **6.1+ arm64** — always present. No concern.
- **5.10/5.15 arm64** — present only if the vendor opted in. Read the key out
  of the embedded `IKCFG_ST` blob (F2) *before* deriving anything.

Four factory kernels found so far are blocked this way:

| release | devices | kernel |
|---|---|---|
| `5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284` | garnet (Redmi Note 13 Pro 5G / POCO X6 5G) | 5.10.236 |
| `5.15.194-android13-8-00019-gf4321180a397-ab15212794` | vermeer (Redmi K70 / POCO F6 Pro) | 5.15.194 |
| `5.15.194-android13-8-00038-g853eb7b6b965-ab15936612` | zircon (Redmi Note 13 Pro+ 5G) | 5.15.194 |
| `5.15.194-android13-8-00015-gf5526d1116e5-ab15004895` | zephyr (Redmi Note 17 4G) | 5.15.194 |

Their profiles are kept, documented and validated (F7–F10 all pass), but F11
stays unfilled and the device row reads *unsupported by configuration*. They
live in `conf/cve-2026-98260/unsupported/` — excluded from the APK and skipped by a default
`mass.py` sweep, so nobody picks one from the app or a full run and waits for
six failed plants; `mass.py --include-unsupported` runs them deliberately. Do
not bisect the binary, re-derive constants, or retry the plant for these: the
reclaim is not the problem.

Beware the stale-transcript objection: a blocked log taken before the harness
`chmod 0444 /proc/slabinfo` step shows `slabinfo unreadable; address
periodicity says order=…` and the `pcp reclaim go (slab -1 -> -1, 0ms)`
fallback, because uid 2000 could not read the file. That older signature still
proved the block, but it invites "the harness was broken". Re-run with the
current canonical `timer` (the sha256 printed for `p7a/timer_p7a`) and the log
gains `slab geometry confirmed by slabinfo: order=1 size=0x2000` plus a real
`slab 8711 -> 4805` delta — and F11 still fails on all six plants. Keep the
post-fix run (`logs/<release>.f11-1.log`/`.f11-2.log` plus the runner summary
`logs/recheck-*.json`, which carries the read slab geometry) as the evidence
of record.

---

## 12. Hard rules

1. **Never run a non-matching banner.** `kernel=` must match the profile; the
   conf gate is the safety net, not a formality.
2. **Never kill a parked process.** The fake cred page is pinned in its
   socket buffers; reaping it panics. Reboot is the only clean stop.
3. **Never derive from the running device** — factory `boot.img` only, and
   never from a QEMU shim.
4. **Never copy fake-cred offsets between 4-byte and 8-byte `usage`
   families**; the whole fake cred shifts by the usage width.
5. **Never arm the victim timer in a probe.**
6. **Never edit a constant without a source comment.**
7. **QEMU before hardware. Always.** 16K gets its own pass.
8. **One gate per commit.**
9. **Don't break `target=lynx`** or the `argv[0]==""` re-exec branch.
10. **Report the measured rate**, not the hoped-for one.
11. **Never qualify F11 from a root QEMU run** — drop to uid 2000 first; a
    child that starts as root proves nothing.
12. **Never trust a stale binary** — check `TIMER_PROTOCOL=3` and the built
    asset's hash before blaming a profile for a missing fix; **Binary
    backups** restores the last binary that worked without a PC.
13. **Read `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` before deriving anything.** If
    it is absent, F11 cannot land on that kernel: stop at F10 and mark the
    release *unsupported by configuration* instead of deriving further or
    retrying the plant.
14. **Keep diagnostic wording stable, or update `FailureClassifier` with it.**
    The app classifies a failed run by matching the literal strings in the
    table in §11, so renaming one of those `logf()` lines silently downgrades
    the diagnosis for that failure to `unknown_failure`, and with it the
    prompt that offers the log bundle. A new failure mode gets a signature
    too, with the certainty its cause implies: a wrong constant is
    `DETERMINISTIC`, a failed write is `STRONG`, and a lost race is `RACY`.
15. **`--force` logs the profile gates and keeps going; it never makes a bad
    profile work.** Use it to try a build on an unported kernel or to exercise
    the failure path with a deliberately wrong profile. It relaxes the
    identity checks — `release`, `release_prefix`, `page_size`, a Samsung
    profile's `defex_creds_hash` and manager package — and logs each one as
    `[force] ... so the run is readable as "ran anyway, this far off"`. It does
    not relax what cannot produce a coherent plant: a missing required field, a
    `slab_size` that is not `page_size << slab_order`, or a non-power-of-two
    size. Expect a forced run with another kernel's offsets to reach
    `no call_site has page offset` and then
    `base calibration failed`; that is the profile being wrong, not a bug in
    the flag. The app exposes it in Settings → Kernel profile and classifies
    such a run as `profile_forced`, so a test is never counted as a real
    mismatch.
16. **A log bundle is a public GitHub attachment, so `logf()` must not print
    anything that identifies the person holding the phone.** When a run fails
    structurally, or a device fails more than six runs without reaching root,
    the app offers to pack every log it keeps — the exploit's `timer.log`,
    `timer_last.log`, `timer-shell.log`, the device probe, `soft_restart.log`,
    `ksu_enforce.log`, the auto-root history, the session log and `logcat` —
    into one zip under `Downloads/ChilletLab`. Nothing is uploaded by the app;
    the user attaches the zip to a new issue themselves. Each file is bounded
    to `RunDiagnostics.MAX_TEXT_CHARS` (120,000 chars, both ends kept when it
    cuts). Addresses, uids, errnos, slab geometry, `call_site` values and the
    full device probe are wanted here — the probe is the reason a port can be
    diagnosed without the phone. A serial, an IMEI, a MAC, an
    `androidboot.serialno=`, a path under `/data/data`, or a user's own
    directory is not. `RunDiagnostics.Scrubber` strips the shapes it can
    recognise, which is a backstop, not a licence: the first fix is to not
    print the value. `--force` runs are classified as `profile_forced` and kept
    out of both the failure count and the prompt: a forced run on the wrong
    profile is a test, and its mismatch is the expected result.

---

## 13. Definition of done

- [ ] F1–F16 logged in `PORT_LOG.md` (F12+ may be pending with a device plan).
- [ ] Conf registered in `conf/`; `validate_conf.py` 0 errors;
      `--selfcheck` 0 failures; wrong banner refused;
      `tools/selftest/run.sh` passes.
- [ ] QEMU F7–F11 green against the factory Image (both page sizes if both
      exist), run as uid 2000, with `resuid=0/0/2000` + `ROOT_SHELL_OK`.
      A kernel without `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` cannot reach F11:
      log it as *unsupported by configuration* and stop at F10 instead.
- [ ] Binary carries `TIMER_PROTOCOL=3` and is started with `--conf … --protocol 3`.
- [ ] Device: `woke uid=0` + `getenforce=Permissive` + `u:r:ksu:s0`; full
      F15 is 10/10 cold boots and a measured rate over 200 runs. A single
      successful run can mark the row `tested`, but the missing checks stay
      recorded.
- [ ] Stable 10 min, `dmesg` clean, no reboot.
- [ ] App table updated: `verified in QEMU` → `tested` after the full chain
      runs on hardware; the row says whether 10/10 + 200 runs were measured.
