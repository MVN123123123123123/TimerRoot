# Porting TimerRoot to a new kernel

> **Research use only.** Use this only on hardware you own or are explicitly
> allowed to modify.

This is the short, human-readable version of the porting procedure. It explains
*what* you have to find and *why*, without the disassembly recipes, scripts and
failure ladders. For the full agent-grade procedure use
[SKILL.md](../SKILL.md); for the evidence of every port already in the tree see
[PORT_LOG.md](../PORT_LOG.md). For how a finished profile gets into the app see
[Building](building.md#adding-a-kernel-profile).

---

## The idea in one minute

The exploit binary is the same for every device. Everything that depends on a
particular kernel build lives in one small text file under `conf/`, called a
**profile**:

```
conf/6.6.118-android15-8-g0908354dac1b-ab16143355-4k.conf
```

The app picks the profile at runtime by comparing `uname -r` (and the page size
when the release string is shared). If nothing matches, it refuses to run — it
never guesses. That refusal is a safety feature: a profile built for a
different kernel corrupts memory instead of failing cleanly.

**Porting = producing one new profile file.** No C or Java changes are needed,
and you never "adapt" the exploit source for a new device.

To write that file you only have to derive a handful of things from the
**factory kernel of that exact build**:

1. two code addresses (where two specific memory allocations happen),
2. six symbol addresses (from the kernel's symbol table),
3. a set of structure sizes and field offsets (from BTF),
4. one SELinux offset that is *calculated*, not looked up.

Most of the rest are predictable from the kernel family (5.15, 6.1, 6.6, 6.12,
6.18) and are just copied from the closest existing profile — but still checked.

### Words you will meet

| Term | Plain meaning |
|---|---|
| banner / release | The `uname -r` string, e.g. `6.6.118-android15-8-g...-ab...-4k`. It identifies one kernel build. |
| vmlinux | The uncompressed kernel with its symbol table. This is where addresses come from. |
| kallsyms | The kernel's own symbol list; `nm vmlinux` is how you read it. |
| BTF | Debug type information embedded in the kernel. It tells you `sizeof(struct cred)` and where each field sits. |
| slab / cache | The kernel's fixed-size object allocator. The exploit reuses one freed slab page, so object sizes and page order matter. |
| profile / conf | The HOCON file in `conf/` holding all the numbers for one build. |
| gate | One check in the porting procedure (F1–F16). A gate is only "pass" when it was actually run and logged. |

---

## What you need before you start

- **The factory image of the exact build** (`boot.img`, often `vendor_boot.img`
  and `dtbo.img`). Never derive constants from the running device, a custom
  ROM, a "same SoC" phone, or a QEMU-patched kernel.
- **A `vmlinux` with symbols and a BTF section.** Android boot images carry a
  compressed `Image`; unpack it, decompress it, and use `vmlinux-to-elf` if
  `nm` on the bare file comes up empty.
- **Basic tools:** `unpack_bootimg`, `extract-vmlinux` (or an LZ4 unwrap),
  `vmlinux-to-elf`, `nm`, `llvm-objdump`, `bpftool`, `sha256sum`.
- **A way to test:** `qemu-system-aarch64` with the factory `Image`, plus a real
  device for the final steps. QEMU uses a small initramfs with the exploit
  binary and all profiles. The tooling is kept in the separate port tree, not
  in this repository.
- **A place to record evidence:** add a section to
  [PORT_LOG.md](../PORT_LOG.md) for every gate you pass.

OTA zips are around 10 GB. Read them with HTTP range requests instead of
downloading them whole, and keep the extracted images outside the repository.

---

## The six steps at a glance

| Step | What you do | Gate |
|---|---|---|
| 0 | Identify the build, page size and vulnerability | F1 |
| 1 | Extract the factory `vmlinux`, BTF and slabinfo | F2 |
| 2 | Derive the addresses and sizes | F3–F5 |
| 3 | Write `conf/<release>.conf` | F6 |
| 4 | Validate it without touching a kernel | F6 |
| 5 | Prove it in QEMU against the factory Image | F7–F11 |
| 6 | Prove it on the device | F12–F16 |

Commit one gate at a time (`port: F1 <banner>`, `port: F2 <banner>`, …) and log
every gate in `PORT_LOG.md`. That log is the record that the procedure was
followed.

---

## Step 0 — Identify the build and confirm the bug

Read the identity off the device:

```sh
adb shell uname -r
adb shell getprop ro.build.fingerprint ro.product.device ro.build.id
adb shell getconf PAGESIZE
```

Three traps:

- **Near-miss banners are different ports.** A different `ab` suffix, `-11-`
  versus `-8-`, or a different vendor build means different addresses even on
  the same family and the same release number. Sibling devices of the same
  model can also differ in a single address. Always derive per build.
- **A 16K page size is a second profile.** Some builds ship both a 4K and a
  16K kernel under the same release string; those are selected by page size.
- **A monthly can split a family, or rebuild it without moving a constant.**
  Hash the raw `Image` of *every* device in the family before reusing last
  month's profile: December 2026 was the first Pixel month where the 6.1 GKI
  family shipped two builds (`stallion` moved to its own kernel while the
  other fourteen kept the shared one), and both December 6.12.81 builds kept
  their November `timer_site`/`copy_process_low21`/`selinux_state` while
  changing the banner — a new conf is still required, but the derivation is a
  diff against the nearest existing one.
- **A `boot.img` hash is not kernel identity.** An OTA can change the build
  number, the AVB signature and the `vendor_boot` ramdisk/dtb while shipping
  the *same* `Image`. `onyx` `OS3.0.303.0.WOLMIXM` → `OS3.0.304.0.WOLMIXM`
  differs in 542 bytes, all in one run inside the `boot.img` vbmeta/AVB
  section, plus a two-byte `vendor_boot` header length; the `Image` and BTF
  are identical. The kernel is the port decision, the file hash is not.
  Compare the decompressed `Image`, then still re-run the CVE checks and the
  gates on *that* Image rather than citing the previous build's run.
- **An identical embedded config is not an identical binary.** A stock GKI
  defconfig build and a vendor build can embed byte-identical `IKCFG_ST`
  content (`timerroot-port/boot.img`, `6.1.172-…-g1c369adfa332-ab16037590`,
  matches the December 2026 Pixel 6.1.172 kernel's config exactly, 7558
  lines, 0 differing) while the two Images differ on 8428 of 8733 full 4K
  pages: 71,938 of the 99,265 symbols they share sit at different addresses.
  Use the config for *geometry* (`sizeof` values, struct field order, which
  LSM contributes a cred blob, `pcp_free`) and never for an address. Two
  builds one commit apart under the same `6.1.172-android14-11-` prefix moved
  `timer_site` by `0x1c`. Derive the addresses every time.
- **One banner can need two profiles, and the second one cannot be generic.**
  Two devices that report the same `uname -r` but resolve to different
  constants cannot share a file, and the app's ranking decides how to ship
  them: a top-level profile is `RANK_EXACT` and a `conf/dirty/` one is
  `RANK_FALLBACK`, with the top level scanned first. So while a generic
  profile for that banner exists, a pinned one for the same banner can never
  win automatically — it is only reachable by a manual pick. Two ways this
  happens, and they are not equally dangerous:

  * **Addresses differ** (vivo `6.1.145-android14-11-maybe-dirty`: PD2528
    and PD2571 ship different `Image`s under one banner, moving
    `timer_site`, `selinux_state`, `root_user`, `init_user_ns`,
    `init_ucounts`, `init_groups` and `panic_on_warn`). A profile for the
    other device writes the endgame to addresses this one does not have, so
    ship **no generic** for that banner: put every variant in
    `conf/dirty/<banner>-<model>.conf`, pinned by `device_model`,
    `android_release` and `sdk_int`. A device whose pin misses gets no
    automatic profile and the user picks manually; that is the safe failure.
  * **Only `task_alloc_bytes` differs** (OPPO `6.18.21-android17-5-o-…`:
    CPH2777 sets `android_arch_task_struct_size=512` in its vendor bootconfig,
    CPH2781's `vendor_boot` has an *empty* bootconfig and sets nothing, on the
    same kernel `Image`). `task_alloc_bytes` is only a match key in
    `scan_task_allocs()`, which accepts `{T, T+0x310, 0x1640}`, so a wrong
    value means the scan finds nothing and stops — never a bad write. The
    largest group can keep the generic profile and the others are pinned.
    Check before splitting, though: `0x1440` and `0x1640` on 6.12 are the same
    profile because `T = 0x1440` already accepts `0x1640`.

  `timerroot-port/install_confs.py` makes this decision from the derived
  constants and writes both kinds; `timerroot-port/verify_port.py` then tests
  each profile against *its own* `Image`, because `mass.py` picks the factory
  Image by banner alone and would grade two profiles of one banner against
  one kernel.

**Check that the bug is still there.** Disassemble `begin_new_exec()` in the
new `vmlinux` and look at the call order:

```
vulnerable:  ... -> posix_cpu_timers_exit() -> exit_itimers()
fixed:       posix_cpu_timers_exit() moved after de_thread()/exit_itimers()
```

That order *is* the exploit: the stale timer node is left in a freed slab page,
and the freed page is still reachable when the exploit reclaims it. If the
order is fixed, **stop — there is no port**.

`exec_mmap` and `exec_task_namespaces` are inlined on some families, so the
sequence you actually see is shorter than the canonical one — that is not a
fix. Seen on the 2026-12 batch:

```
6.1.157 / 6.1.162     exec_mmap -> posix_cpu_timers_exit -> exit_itimers
6.6.30                exec_task_namespaces -> posix_cpu_timers_exit -> exit_itimers
6.12.69               exec_mmap -> exec_task_namespaces -> posix_cpu_timers_exit -> exit_itimers
6.18.21               exec_task_namespaces -> posix_cpu_timers_exit -> exit_itimers
```

What decides is `posix_cpu_timers_exit` still preceding `exit_itimers`.

**The stronger test, and the one to actually run:** `posix_cpu_timers_exit`
must also come *after* the new mm is installed. `exit_itimers()` running later
is not enough on its own — a build can dequeue the process timers before
`exec_mmap()`, in which case the dequeue walks the old signal's timer queue,
the `rb_erase` the payload needs never reaches the reclaimed page, and every
plant fails with `hit=1` / `write mode=zero` / `resuid=0/0/2000` unchanged.
That is byte-for-byte the transcript of a kernel without
`CONFIG_POSIX_CPU_TIMERS_TASK_WORK`, so the transcript alone cannot tell you
which one you have.

`check_exec_order()` in `scripts/derive_conf.py` does this comparison and is
run by every derive (`--inspect` too); it refuses to write a conf when the
dequeue comes first. `exec_mmap` is inlined on most 6.18 builds, so the
new-mm marker falls back to `membarrier_exec_mmap`, called right after
`tsk->mm = mm`. The 2026-12 6.18 batch, both offsets relative to
`begin_new_exec`:

```
mars    6.18.21-...-ab16881216   posix_cpu_timers_exit +0xb0  < new mm +0x1cc   FAIL
CPH2785 6.18.21-...-g96f274a16f90                    +0x440 >          +0x400  PASS
```

Across the 123 vmlinux images in `timerroot-port/work/xi/`, `mars` is the only
one that fails, and it is the only profile that fails F11 in QEMU. Such a
build goes to `conf/unsupported/` with cause B, not into `conf/`.

Log the banner, fingerprint, page size, the call sequence and the
`check_exec_order()` verdict.

---

## Step 1 — Collect the factory artifacts

From the factory image of that exact build:

1. Get `payload.bin` / `boot.img` (and `init_boot.img` on Android 13+,
   `vendor_boot.img`, `dtbo.img` when you need the vendor command line). To audit
   unprivileged slabinfo access, also keep the matching system image: Pixel
   factory boot ramdisks contain recovery-style init files, not the platform
   `system/etc/init/hw/init.rc` that changes slabinfo's DAC mode.
2. Unpack `boot.img` and extract the raw kernel `Image` and the `vmlinux` with
   symbols.

   Two different sizes get called "the kernel": the arm64 `Image` header at
   +8 holds `image_size` **including `.bss`**, the boot header at +8 holds
   `kernel_size`, the member as shipped. On the Pixel 6.1.172 pair those are
   `0x22c0000` and `0x221da00`; the 665,088-byte gap is normal, and a
   `kernel_size` equal to the member's file size means the image is intact.
   The tail is not necessarily one vbmeta either — `timerroot-port/boot.img`
   (`g1c369adfa332`) carries **three** `AVB0` structs after the kernel: two
   RSA-4096/SHA-256-signed ones (descriptors `boot` and `generic_kernel`) and
   the unsigned `AVBf` footer target. Parse each header's
   `algorithm`/`auth`/`aux`/`*_offset` fields and take the pubkey from the
   **aux** block; verify `pow(sig, 65537, n)` against the PKCS#1 v1.5
   SHA-256 of the header concatenated **verbatim** with the aux block. Do not
   zero the hash field first: `hash_offset` indexes the auth block, so using
   it as a header offset overwrites the magic and every block reads INVALID.
   Inside a hash descriptor the variable fields are packed without per-field
   padding — 116 bytes of fixed body, then name, salt, digest back to back,
   with only the descriptor's total rounded to 8. Padding each field to 8
   shifts salt and digest by four bytes and produces hashes that never match.
   None of this changes a conf value — it identifies the payload.
3. Extract the `.BTF` section:

   ```sh
   nm vmlinux | wc -l                         # must be non-zero; else vmlinux-to-elf
   objcopy --dump-section .BTF=btf.bin vmlinux
   sha256sum boot.img vmlinux btf.bin
   ```

   `objcopy --dump-section` only works when the ELF actually has section
   headers. A `vmlinux-to-elf` reconstruction has just `.kernel`/`.bss`/
   `.symtab`, so it fails with `Unable to recognise the architecture of the
   input file`. The BTF section is still in the raw `Image`: find the header
   magic `9f eb 01 00 18 00 00 00` at a 4-byte-aligned offset, read
   `hdr_len`/`type_len`/`str_len` from that `<HBBIIIII` struct, and write out
   the next `hdr_len + type_len + str_len` bytes as `btf.bin`.

   The `Image` also embeds its own kernel config: search for `IKCFG_ST`, take
   the gzip stream up to `IKCFG_ED`, and decompress. That file answers the
   questions kallsyms cannot: `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`,
   `CONFIG_ARM64_4K_PAGES` vs 16K, the real `CONFIG_LSM`, and which
   `CONFIG_SECURITY_*` options are actually enabled.

   Read `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` **now**, before deriving
   anything. It decides whether F11 can ever land. `POSIX_CPU_TIMERS_TASK_WORK`
   is `default y if POSIX_TIMERS && HAVE_POSIX_CPU_TIMERS_TASK_WORK`, and
   arm64 selects `HAVE_POSIX_CPU_TIMERS_TASK_WORK` only from 6.1 onward
   (`arch/arm64/Kconfig`: no hit in 5.10.236/5.15.194, one in
   6.1.157/6.6.118). A 6.1+ arm64 kernel therefore always has it; a
   5.10/5.15 one has it only if the vendor opted in. If both
   `CONFIG_HAVE_POSIX_CPU_TIMERS_TASK_WORK` and
   `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` are absent, **stop**: the profile can
   pass F7–F10 and will never pass F11, because the fired timer is expired
   inline in tick/irq context and the exit path never dequeues the stale node.
   Seven factory kernels are known like this — the 5.15.194 `vermeer` and
   `zircon` (Redmi Note 13 Pro/Pro+), the 5.15.194 `zephyr` (Redmi Note 17 4G),
   the 5.10.236 `garnet` (Redmi Note 13 Pro 5G), and the Samsung 5.15.197
   `s23`, 5.10.240 `s23fe` and 5.15.189 `a15xzh`. Their profiles go in
   `conf/unsupported/` (excluded from the APK, skipped by a default `mass.py`
   sweep) and read *unsupported by configuration*; do not retry the plant or
   bisect. Details and the diagnostic signature are in `SKILL.md` §11.

   When you re-verify such a kernel, re-run it with the current canonical
   `timer` and the slabinfo-readable harness rather than citing an older
   transcript. A pre-fix log shows `slabinfo unreadable` and the
   `slab -1 -> -1` reclaim fallback, which weakens the evidence even though
   the conclusion is a build fact. With the fix the log reads
   `slab geometry confirmed by slabinfo` and a real `slab N -> M` delta, and
   F11 still fails on all six plants — record that run.

   Some `boot.img`s store an **LZ4-legacy compressed** `kernel` instead of a
   raw `Image` (`chagall`, `klimt`, `duchamp`, `degas`, `zircon` in the
   November-2026 Xiaomi batch). `file` says `LZ4 compressed data, legacy`;
   decompress it to `kernel.raw` before the `IKCFG` scan, the BTF scan or any
   disassembly. The `IKCFG_ST` blob sits near the end of the decompressed
   image (around 24-25 MB), so a "no IKCFG" result on the compressed file is
   expected — do not conclude the config is absent from the compressed bytes.

   **Pass `derive_conf.py` the `vendor_boot.img`, not an extracted directory.**
   `android_arch_task_struct_size` (which sets the `task_struct` vendor
   extension) is only in the vendor image; the key lives in the vendor
   `dtb`/bootconfig trailer. An extracted `work/xi2/<dev>-vb/` directory made
   `unpack_bootimg` fail and the old code returned `0` without a word, which
   is *exactly* the value a kernel with no vendor extension legitimately
   produces — so athens and haotian quietly lost `0x400`/`0x200` of
   `task_alloc_bytes` with no error. The script now reads the key out of the
   directory too, and warns when it cannot find it; a `[!]
   android_arch_task_struct_size not in …` line means the derivation is
   incomplete, not that the kernel lacks the extension. Verify
   `task_alloc_bytes` against the `vendor_boot` cmdline before trusting it.

   The key may be in the **dtb only**, with the `bootconfig` text clean: the
   Honor MagicPad 4's `vendor_boot` has a 306-byte bootconfig that does not
   mention it while its `dtb` carries `android_arch_task_struct_size=512` once
   per DT node. Grep the extracted `dtb`, not just `bootconfig`/`vendor
   cmdline`, before concluding the firmware sets no extension.

   A kernel with **no BTF at all** still ports, but every geometry constant
   must then come from disassembly and static data. The 5.10.236 `garnet`
   build is the worked example: `cred` `0xa8` with a 4-byte `usage`, no
   `cred->ucounts` (that field arrived after 5.10, so `cred_ucounts_off` is
   pinned onto the `group_info` slot at `0x90` and `init_ucounts` points at
   `ucounts_hashtable`, which is written but never dereferenced), `task_struct`
   `0x1280` from the `fork_init` literal, and `cred_req = cred_size = 0xa8`
   from `cred_init`. Confirm each against `prepare_creds`, `put_cred_rcu`,
   `getuid`/`geteuid` and `dup_task_struct`.

   BTF has a trap when the banner is derived from it: some builds' strings
   table only carries the literal `Linux version %s (%s)`, so a naive banner
   read returns that format string, not a release. `scripts/derive_conf.py`
   now rejects it; read the banner from `/proc/version`/the `Image` header or
   the OTA manifest instead.

4. Record a few **runtime facts** from the device (these are allowed because
   they are observations, not constants to derive from):

   ```sh
   adb shell cat /proc/slabinfo | grep -E 'posix_timers_cache|cred_jar|task_struct'
   ```

   These show the object sizes and slab order the kernel actually uses. If the
   device cannot boot yet, QEMU reproduces the same lines from the factory
   Image.

Log the hashes, symbol count and the three slabinfo lines.

### Where the factory artifacts come from

- **Pixel** — the factory zip on `developers.google.com/android/images`. The
  page only publishes the `dl.google.com` links after the download terms are
  acknowledged, so send the acknowledgement cookie (`devsite_wall_acks`) with
  the request; without it the page returns the consent HTML instead of the
  build list. The inner `image-*.zip` is stored uncompressed, so `boot.img`
  and friends are readable with HTTP ranges
  (`timerroot-port/pixel/fetch_boot.py`). Fetch `vendor_boot.img` in the same
  pass — its command line carries `android_arch_task_struct_size=` and any
  `slub_min_order=`.
- **Xiaomi / Redmi / POCO** — the HyperOS **full** OTA
  (`<codename>-ota_full-<build>-*.zip` on `bigota.d.miui.com`). Only the full
  OTA carries a `payload.bin`; recovery incrementals do not.
  `timerroot-port/xiaomi/fetch_xi.py` reads the payload manifest with range
  requests and reassembles `boot`, `vendor_boot` and `dtbo` without pulling the
  7-10 GB zip. Take the build the device actually runs — the CN build for
  CN-first models, otherwise the newest global/EEA one — because the banner,
  not the model name, is the identity.

  For a list of code points, `timerroot-port/xiaomi/fetch_latest_boot.py`
  looks each one up in XiaomiFirmwareUpdater's `miui-updates-tracker`
  `data/latest.yml`, which names the newest stable full package per regional
  variant; it ranks by Android release before build date (a lagging region can
  still serve the previous Android release after another has moved on) and
  drops any image whose `Linux version` banner is below 6.1. Its `--stage`
  mode writes `work/xi/<cn>_os<N>-boot/` (`boot.img`, `kernel.raw`,
  `pagesize`, and — where the payload has one — `vendor_boot.img`) plus a
  `-vb/` directory, which is exactly what `scripts/derive_conf.py` wants.
  Some legacy payloads have no `vendor_boot` at all (`gale`, the Redmi 13C /
  POCO C65 `6.6.30`): then there is no
  `android_arch_task_struct_size` and no `task_struct_vendor_size_setup`, so
  `task_alloc_bytes` is the BTF `sizeof(task_struct)`. Confirm that from the
  config's `CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE` and the symbol, not from the
  missing key.
- **Honor / MagicOS** — `timerroot-port/honor/honor.py`. Honor publishes no
  browsable index, but the CDN under `update.hihonorcdn.com/TDS/data/bl/files/`
  is anonymous: `v{id}/f1/full/filelist.xml` names that id's zip and
  `v{id}/f1/full/update_full_base.zip` is the base package (the only one with a
  kernel). Ids are opaque and there is no list endpoint, so they come from
  `honor.py sweep <lo> <hi> <filter>` once per family; an id space of ~80k
  covers the whole catalogue. The `VERSION.mbn` member inside each zip is the
  build string, so a package can be identified without downloading it.

  Build strings are a tuple, not a single number:
  `11.0.0.105(C431E10R103P1H2)` is base `11.0.0.105`, cust `11.0.0.10` (`E10`)
  under `C431`, preload `R103`, hotpatch `P1`, `H2`. Base, cust and preload
  are three separate zips at three separate ids. Beware that a `full_base` zip
  is named the same for every device, so match on `VERSION.mbn`, never on the
  filename; `update_full_cust_<model>_<market>.zip` and
  `update_full_preload_<model>_<market>_R<n>.zip` do carry the model.

  The `blversion/v1/version/check` API is **not** usable as a catalogue: it
  answers only the next hop for a device's current component versions, and for
  a build that is no longer current it demands HnPKI (`keyAttestation` +
  `deviceCertificate` out of `oeminfo`, see rabits/honor-tools) and returns
  HTTP 401 / `errCode 101003731` without it. With plausible-but-unattested
  fields it returns `101003404` ("ota packageInfo is not exist") for every
  device, so a miss there proves nothing about whether a package exists.
  Treat the CDN as the source of truth.

  `honor.py fetch` also unpacks `boot.img` into the raw `Image`, carves
  `btf.bin` out of it and writes the embedded `kernel_config`, because Honor's
  boot images are header v4 with an uncompressed kernel — the BTF carve works
  directly and no vmlinux round-trip is needed.
- **Samsung** — `timerroot-port/samsung/sam_fetch.py` for the S-series and
  `sam_fetch_a.py` for the Galaxy A-series, both straight from FUS over
  SMART 2.0 + HTTP Range + AES-ECB: no SamMobile/Frija mirror and no full
  package download. The per-model folders are listed in
  `timerroot-port/samsung/MANIFEST.md` (S-series) and `MANIFEST_A.md`
  (A-series).

  Device discovery uses `fota-cloud-dn.ospserver.net/firmware/<CSC>/<MODEL>/version.xml`,
  which answers `<latest o="17">` with the newest build and its Android
  version. Two things to know about it: a 403 is **deterministic per
  (model, CSC) pair** — that pair is simply not served — so it means "try the
  next CSC" and never "retry"; and the A-series model name is
  `SM-A{y}{x}{d}{L}` — **three** digits after `SM-A` (`SM-A055F`, `SM-A276B`,
  `SM-A566B`), not two. Building it as `SM-A{y}{x}{L}` probes a matrix that
  does not exist and finds nothing at any concurrency.

  A-series packages are 8-12 GB and the AP tar is gzip (`method=8`), so the
  members can only be walked in order. On most SKUs `boot.img.lz4` is the
  first member and arrives within a second; on the A06 and A07 packages a
  5-6 GB `super.img.lz4` comes first and the stream must be pulled through it
  (~1-8 minutes each). The FUS file server answers **504 on long streams**,
  so the fetch retries from the start rather than dropping the device.
  `sam_fetch_a.py`'s `MAX_SKIP` and its `--android`/`--min-kernel` filters
  cover both.

  Pull `vendor_boot.img.lz4` in the same pass: it follows `boot.img` in the
  tar, carries `android_arch_task_struct_size` in its bootconfig trailer, and
  on the 6.12/6.18 A-series kernels that value is **512** — so
  `vendor_task_ext=512` and `task_alloc_bytes` are not the GKI default.
  `fetch_a_vendor.py` backfills directories fetched before this was known.

  Android 17 does **not** imply a 6.x kernel on the A line. As of Dec 2026 the
  A16 (`SM-A166x`), A17 (`SM-A176x`), A26 (`SM-A266B`/`A266U`), A35
  (`SM-A356x`) and A54 (`SM-A546x`) all ship Android 17 on
  `5.15.197-android13`, and were dropped by the 6.1 floor. Check the banner,
  never the Android version: `a_skus_dropped.json` records that verdict.
- **OPPO / OnePlus** — `timerroot-port/fetch_boot.py`, which asks OPPO's
  `update/v3` check for the newest letter (`A`/`C`/`F` = Android 15/16/17) and
  range-reads `payload.bin`. The check is **not authoritative for every
  model**: an A-series device can answer the same older letter for every
  region and NV while a newer Android generation is already shipping, and the
  `F` probe then returns `responseCode 2004` ("artifactV1Result is empty")
  forever. The OPPO A6 Pro 5G (`CPH2781`) is the worked example — ColorOS 16
  `CPH2781_11.C.63` was the only thing any region would serve, while ColorOS
  17 `CPH2781_11.F.69` existed. When that happens, look the device up in
  Oxygen Updater by its **region-suffixed** product name (`CPH2781IN`,
  `CPH2781PH` — the API also knows it as OPPO F31 5G in some regions) rather
  than the bare model, and take the `download_url` from its
  `mostRecentUpdateData`: it is the vendor CDN object with the signature
  already attached, so the normal `Ota` range read works.
  `ota.oxygen_updater()` / `fetch_boot.OXYGEN` do this.

  The CDN behind those Oxygen Updater links (`gauss-compota-c-<region>.allawnofs.com`,
  behind Akamai) **rejects the OPPO client User-Agent** with a bare
  `403 Forbidden` on every range request, while a plain `Mozilla/5.0` UA gets
  `206` immediately. OPPO's own signed links are the other way round. So the
  UA has to follow the *source* of the URL, not the brand:
  `pending_boot.extract` picks `ota.UA_WEB` for an `oxygenupdater` package and
  `ota.UA_PC` for an `oplus-update-v3` one. Treating a 403 here as "the link
  is expired or region-locked" is the wrong read — check the UA first, since
  re-resolving the link will not change the outcome.

  A device the v3 check only has an old build for is worth retrying through
  Oxygen Updater even when that build fetched fine: the A-series stop at the
  ColorOS 16 `C` letter on v3 (kernel 5.15, below the floor) and only the
  ColorOS 17 `F` build indexed there has a 6.x kernel. `pending_boot.oplus_package`
  falls through to OU when every region misses, and `fetch_oplus` retries a
  below-floor result against the OU build.
- **vivo / iQOO** — `timerroot-port/fetch_boot.py` (`vivo_*`); the same
  `jvq_param` AES-CBC envelope is in `ota.py`. The service is
  `sysupgrade.vivo.com.cn/vgc/v2/getVgcAndPatch.do`, China only, so these are
  CN builds. The package lands on `sysuptxdl.vivo.com.cn/upgrade/oem/files/`
  and its `payload.bin` is range-readable like any other, though vivo often
  ships it as a plain `boot.img` in the zip instead.

  Three things make this service awkward:

  * **The check needs an exact current-version string.** `swVer` is not a
    pattern and not a floor: any string the model never shipped answers
    `{"message":"无更新","retcode":210}` and the same for a *newer* string, so
    there is no asking "what is the newest". A string from a sibling model is
    rejected too — seeds are per-model history. `public_model` (`V2415A`) is
    **not** validated at all, so only the PD code and the seed matter.
  * **One valid seed is enough.** From any shipped version the check answers
    the *next* full package, so walking forward a handful of hops reaches the
    newest (`PD2408` from `15.0.14.2.W10`: → `15.0.26.6` → `16.1.19.14`).
    Version strings are `<android>.<branch>.<build>.<patch>.W10`, and both
    three- and four-part forms occur (`16.1.13.1.W10`, `17.2.13.20.W10`), so a
    sweep has to cover both shapes.
  * **Delta-only generations exist.** The X300/X500 line answers `isFull=1`
    with `retcode 210` for every seed and only serves `isFull=0` BROTLI_BSDIFF
    incrementals, whose `boot` cannot be rebuilt without the exact pre-image.
    That is a property of the build, not of the seed — a seed sweep will not
    open it.

  `pending_boot.py` therefore sweeps seeds (`vivo_seed`), then walks forward
  (`vivo_newest`), and reports "no seed found" separately from "incremental
  only". Sweeping is rate-limited: past a few thousand queries the origin
  starts answering HTTP 520 and single-query latency climbs from 0.25 s to
  1–4 s, so keep the total in flight modest and cache every seed found
  (`work/vivo_seeds.json`) rather than re-sweeping a device. A `PD…F` code is
  the foreign SKU and has no CN package — try the bare code too.

  **Which models the CN service carries.** A seed only exists if that SKU
  ships CN firmware, and the overseas ones do not: `PD2529` (vivo V70),
  `PD2504` (`V60e`), `PD2548` (V70 Elite) answer `retcode 210` to 960 seeds
  across every branch, and the `cy`/`language` envelope fields change nothing
  (tried `CN-ZH`, `IN`, `TH`, `GLO`, `RU`). The global firmware lives behind a
  different service, so those devices have no fetchable boot image here at all
  — record "not on the CN update service" rather than "no seed found".
  `iQOO Z11 Lite`/`T6 Lite` style entries resolve to the CN code fine.

  The model↔kernel table comes from vivo's GPL source portal, which is the
  only public listing of it:

  ```
  POST https://opensource.vivo.com/api/project/getProjectPage
  {"pageNum": 1, "pageSize": 200}
  ```

  It answers 125 `android_<branch>_kernel_<soc>` projects whose `description`
  is a comma-separated device list, so it maps a public name to its kernel
  branch (`vivo S60` → `android_16.0_kernel_MT6881`). That pins the *branch*
  a seed search should try first, and it is worth a look before concluding a
  model is unreachable. It does not carry version strings, and the download
  bucket `sysuptxdl.vivo.com.cn` refuses listing (`AccessDenied` /
  `NoSuchKey`), so seeds still come from the sweep.
- **realme (RMX codes)** — same OPPO envelope, but `update/v3` frequently has
  no artifact for realme budget SKUs (`responseCode 2004`,
  "artifactV1Result is empty", for every region and letter). Oxygen Updater
  indexes those by region-suffixed product name (`RMX5108IN`) and its
  `mostRecentUpdateData` carries the signed CDN link, so
  `pending_boot.oplus_package` falls through to it after `update/v3` misses.

Two checks before deriving anything from a Xiaomi payload:

- **The banner may already be in the tree.** Xiaomi ships one GKI payload
  across a generation, so e.g. the Xiaomi 14 (`houji`) kernel `Image` is
  byte-identical to the Redmi Note 15 Pro+ (`flourite`) one. A byte-identical
  `Image` under the same release means an existing `conf/` is a candidate — but
  its addresses still have to be verified against *this* vmlinux.
- **`vendor_boot`/`dtbo` carry the vendor command line.** An
  `android_arch_task_struct_size=` parameter there changes `task_alloc_bytes`;
  read it before copying that value from a sibling device.

---

## Step 2 — Derive the numbers

This is the real work. Verify every value by **the surrounding instruction
sequence**, never by symbol name alone.

### 2.1 The two code addresses

- **`timer_site`** — the *return address* of the `bl kmem_cache_alloc[_noprof]`
  that allocates a `posix_timers_cache` object. Newer kernels have a second,
  similar call bracketed by `current->alloc_tag` swaps; that is the profiling
  path, not the one you want. The return address (`bl` + 4) matters because the
  planted fake node is what the reload at that address sees.
  The twin is easy to mistake for a distinct site: on `hongkong` both load `x0`
  from the same `posix_timers_cache` and both pass `w1=#0xdc0`, and they sit at
  `0xffffffc0802111a0` and `0xffffffc08021155c`. The tell is the
  `ldr xN,[x24,#0x50]` / `str` before the `bl` and the restore after it. Collect
  every candidate and drop the tagged one; never take the first cachep read.
- **`copy_process_low21`** — the low 21 bits of the return address of the
  `task_struct` allocation from `copy_process()` (or from `dup_task_struct()`
  on kernels where it is a separate function). The exploit searches trace
  records for that 21-bit match.
  Which of the two holds the `bl` varies **inside one family**: the 6.18.21
  Xiaomi 18 Pro keeps a standalone `dup_task_struct` (`0xf4c10`), while
  `dijun`, `tornado` and the 6.12.69 `prague` inline it into `copy_process`
  (`0x1f2ec8`, `0x14d98`, `0xdda1c`). The alloc-tag twin problem applies here
  too — `copy_process` shows two `kmem_cache_alloc_node_noprof` returns, and
  only one is untagged.

  Both addresses need the `posix_timers_cache` variable itself, and on an LTO
  build that name can be gone from `kallsyms`: the variable is
  `static __ro_after_init`, so the compiler may fold it into an anonymous
  `__timer_data.N` slot. `nm vmlinux | grep posix_timers_cache` then returns
  nothing while the primitive is perfectly intact. Do not read that as
  unportable — recover the address from `posixtimer_init`, its only writer:

  ```asm
  bl   __kmem_cache_create_args          ; size 0x180, align 0x40
  adrp x9, <page>
  str  x0, [x9, #<imm>]                  ; posix_timers_cache = cache
  ```

  the slot at `x9 + imm`. `derive_conf.py` does this automatically
  (`find_posix_timers_cache`) when the symbol is absent, and logs
  `[+] posix_timers_cache recovered from posixtimer_init cache-create store`.
  Measured on the OPPO A6 Pro 5G 6.18.21 build, where the slot is
  `__timer_data.2`.

### 2.2 The six symbols

Read these from `nm vmlinux` and re-check them by hand:

```
selinux_state   panic_on_warn   root_user
init_user_ns    init_ucounts    init_groups
```

`selinux_state` must be the **base of the struct**, so that the exploit's
`-7` store lands on the `enforcing` byte (BTF should put `enforcing` at bit 0).

Before you quote a "static read" of any of them, check the symbol is actually
in the file. A `vmlinux-to-elf` reconstruction's second `LOAD` (`.bss`) has
`FileSiz 0`, so every symbol above its start exists only in a booted kernel.
On `g1c369adfa332` that boundary is `0xffffffc00a21da00`: `panic_on_warn`,
`root_user`, `init_user_ns`, `init_ucounts` and `init_groups` read back
sensibly from the Image, while `selinux_state`, `posix_timers_cache` and
`task_struct_cachep` sit above it. Slicing `va - _text` past the end does not
raise — it returns section bytes, which look like data. Test with
`symbol - _text < len(Image)` (or `FileSiz` from `llvm-readelf -lW`) before
writing the claim; those contents come from the QEMU boot, not the file.

### 2.3 Sizes and offsets from BTF

BTF gives you the structure layouts; slabinfo confirms how the allocator rounds
them:

- `sizeof(k_itimer)` → `timer_alloc`; `offsetof(k_itimer, it)` →
  `timer_node_off`,
- `sizeof(struct cred)` → `cred_req` / `cred_size` (read it from the `mov w1,
  #…` at `cred_init`, not from BTF), its rounded slab object → `cred_alloc`,
  and the offsets of `uid`, `euid`, capabilities, `security`, `user`,
  `user_ns`, `ucounts`, `group_info`,
- `sizeof(struct task_struct)` and the offset of its `cred` field →
  `task_cred_off`.

The `cred.usage` field is 4 bytes on most 5.15/6.1 builds and 8 bytes on 6.6+,
but it is a **per-build** property, not a family rule: vivo's
`6.1.172-android14-11-maybe-dirty` (X Fold5) backported the 64-bit
`atomic_long_t usage` while keeping the 6.1 field set, so `uid` is at `0x8`
(not the usual `0x4`). Read `usage`/`uid` from BTF and let `cred_uid_off`
follow it; the whole fake credential shifts with that width, so **never copy
`fake_*` offsets between two layouts**.

The BTF size itself is only a hint for `cred_req`. On that same vivo image
the BTF `struct cred` record says `0xb0`, yet `cred_init` does `mov w1,
#0xb8` and the live `prepare_creds` allocation records
`bytes_req=0xb8, bytes_alloc=0xc0` (`cred_jar` slabinfo object 192). Deriving
`cred_req` from BTF gave `0xb0`, so the profile's cred scan matched nothing:
`target`, `ids`, `probe` and the base vote all passed and only `leak` failed
with `recs=0`. `scripts/derive_conf.py` now reads the `cred_init` immediate
and refuses to stay silent when it disagrees with BTF (it printed
`cred_init allocates 0xb8 but BTF says 0xb0` for this image), but confirm
with the `prepare_creds` trace (`bytes_req`) and `slabinfo` anyway, and use
BTF only for the member offsets.

### 2.4 `task_alloc_bytes`

Start with `sizeof(task_struct)` from BTF. A firmware parameter
`android_arch_task_struct_size` can add an extension, but only **if it is
set** — look in the vendor `dtb` / bootconfig of `vendor_boot.img` /
`dtbo.img`. Known settings range from none to 512, 784 and 1024 bytes. Store
the final value in `task_alloc_bytes`.

**Whether the hook exists is a config fact, not a version.** It compiles in
iff the embedded `IKCFG_ST` config has
`CONFIG_ARCH_WANTS_DYNAMIC_TASK_STRUCT=y` and
`CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y`; the cap is
`CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX` (512, 1024 or 1280 by build), not a
per-family constant. Across the 41 images extracted in the port tree the
symbol's presence matches those config keys in every case, and it appears on
`6.1.157`/`6.1.172` while being absent on `6.1.138`/`6.1.162` — so "6.6+"
is wrong in both directions. Confirm with `nm`, but decide with the config.

A payload with **no `vendor_boot` partition at all** cannot set it. The Redmi
13C / POCO C65 `gale` (`6.6.30-…-g6b55ce738535`, OS2.0.214.0.VGPEUXM) ships the
legacy pre-GKI layout (`boot`, `dtbo`, `md1img`, `preloader`, no
`vendor_boot`) and its vmlinux has no `task_struct_vendor_size_setup`, so
`task_alloc_bytes` is the BTF `0x12c0`. A supplied `boot.img` with no
`vendor_boot` beside it is *not* the same evidence — the vendor partitions
merely are not in hand, and the kernel may well carry the hook (the
`g1c369adfa332` 6.1.172 build does, with cap 1024). Do not read a missing
`vendor_boot` as the silent-zero trap, and do not read it as proof the
parameter is unset: the trap is a kernel that *has* the hook with an unread
parameter. Check the config for the hook, then say plainly whether the value
is known or unknown.

Which value to record depends on what `scan_task_allocs()` will compare against
on the platform the conf is for. The scan matches the conf value, the conf
value `+ 0x310`, and blazer's padded `0x1640`, so both conventions work; what
must not happen is a *third* value with no arithmetic behind it. That is
exactly the failure mode that made the first 2026-11-16 lynx device runs die
at `cred leak failed` with `task_recs=0`: the conf carried `0x12c0` and the
scan had no `+ 0x310` arm yet.

In practice the tree follows the nearest conf in the family:

- the 6.12 Pixels write `sizeof(task_struct) + extension` (`0x1750` for the
  784-byte extension; other builds carry 512 bytes → `0x1640`, 1024 →
  `0x1840`, or none → `0x1440`),
- the 6.1 Pixels keep the factory `sizeof(task_struct)` (`0x12c0`) and let
  the scan's `+ 0x310` arm cover the phone's `android_arch_task_struct_size=784`.
  A bare QEMU boot sets no such parameter and matches `0x12c0` directly.

### 2.5 `selinux_blob_off` — the one that is not a lookup

This is the offset of the SELinux security blob inside the combined LSM cred
blob. It is assigned at boot in **LSM registration order** (the runtime
`CONFIG_LSM=` order), with each contributor aligned to 8 bytes:

```
for each LSM in registration order:
    offset = ALIGN(total, 8)
    total += that LSM's cred blob size
```

Landlock is the usual surprise: on some 6.12 builds it registers an 8-byte cred
blob and on 6.18 an 11-byte one (rounded to 16), pushing SELinux to `0x8` or
`0x10`. Deriving this from the `CONFIG_LSM` string alone gets the wrong answer —
that string lists every LSM the kernel *supports*, including ones whose
`CONFIG_SECURITY_<X>` is off and which therefore appear nowhere in
`__start_lsm_info`. Reconstruct the order from the kernel's LSM info section,
and cross-check against the Image's embedded config (`IKCFG_ST`): a
`# CONFIG_SECURITY_LANDLOCK is not set` means landlock's blob does not exist
even though `landlock` is the first name in `CONFIG_LSM`. Getting this wrong
corrupts the child process's SELinux SID.

### 2.6 Family shortcuts

These are starting points, not substitutes for the checks above. Always confirm
against BTF and disassembly.

| Family | Text base | Timer allocation | `timer_alloc` | `timer_node_off` | `cred` | `task_cred_off` | `selinux_blob_off` |
|---|---|---|---|---|---|---|---|
| 5.15 | `0xffffffc008000000` | `do_timer_create` → `kmem_cache_alloc` | `0x108` | `0x78` | `0xb0` (4B usage) | `0x798` | `0x0` |
| 6.1 | `0xffffffc008000000` | `do_timer_create` → `kmem_cache_alloc` | `0x108` | `0x78` | `0xb0` (4B usage) | `0x838` | `0x0` |
| 6.6 | `0xffffffc080000000` | `do_timer_create` → `kmem_cache_alloc` | `0x108` | `0x78` | `0xb8` (8B usage) | `0x820` | `0x0` |
| 6.12 | `0xffffffc080000000` | `alloc_posix_timer` → `kmem_cache_alloc_noprof` | `0x100` | `0x78` | `0xb8` (8B usage) | `0x900` | `0x0` or `0x8` (landlock) |
| 6.18 | `0xffffffc080000000` | `alloc_posix_timer` → `kmem_cache_alloc_noprof` | `0x180` | `0xe0` | `0xb8` (8B usage) | `0x908` | `0x10` |

Family-invariant defaults: `slab_order = 1` at 4K, `fake_cred_off = 0x18`,
`alloc_req_off = 0x10` (`0x18` on 6.18, which adds a `name` field),
`selinux_sid_kernel = 1`, full capabilities `0x1ffffffffff`. A 16K build keeps
the family values but overrides `page_size`, `page_shift`, `slab_order = 0` and
`slab_size = 16384`.

On 6.12+ the allocation can live in `alloc_posix_timer()` **or** in
`do_timer_create()`, depending on the build. Find the actual call; the function
name in this table is only a hint.

Log the address plus a disassembly snippet, the 6/6 symbols and the LSM order.
The helper scripts (`derive.py`, `sitecheck.py`, `blobsim2.py`, `evidence.py`)
regenerate those tables straight from `vmlinux` + BTF.

### 2.7 `scripts/derive_conf.py` — the mechanical part

`scripts/derive_conf.py` automates steps 2.1–2.5 and refuses to write a profile
when a critical constant could not be established. It is a starting point for
a port, **not** a substitute for the gates: F1 (is the bug present) and F6–F16
still have to be run and logged.

```sh
vmlinux-to-elf Image vmlinux.elf
scripts/derive_conf.py \
  --vmlinux vmlinux.elf --image Image \
  --vendor-boot vendor_boot.img \
  --slab-order 1 \
  --device "OPPO Reno 16F" \
  --output conf/<banner>.conf
```

For Samsung, pass `--samsung` and the exact device identity.  The script emits
`release_prefix`, `samsung_mode`, the pinned manager package and
`defex_creds_hash`; it cross-checks the named `creds_fast_hash` symbol against
the direct pid-indexed table in `get_task_creds` and refuses a mismatch:

```sh
scripts/derive_conf.py \
  --image Image --vendor-boot vendor_boot.img.lz4 \
  --samsung --device "Galaxy S24 FE" --device-model SM-S721B \
  --android-release 17 --slab-order 1
```

`--image` accepts a raw Image, gzip/LZ4 kernel, or Android `boot.img`;
`--boot-img` is an explicit alternative.  `--vmlinux` may be omitted and is
reconstructed with `vmlinux-to-elf` in `--workdir`.  Compressed
`vendor_boot.img.lz4` is unpacked before looking for
`android_arch_task_struct_size`; an unreadable supplied vendor image is an
error, never a silent zero extension.

Older Samsung kernels without BTF can still be investigated with
`--inspect-samsung`.  It prints the banner, page size, allocation sites,
kallsyms and DEFEX address, then reports that full conf derivation needs the
legacy layout checked by hand.  It does not write a profile.

What it derives, and from where:

| Value | Source |
|---|---|
| `release` / Samsung `release_prefix` | the full `Linux version` banner inside the Image; Samsung uses the full banner as a boundary-checked prefix |
| `defex_creds_hash` | kallsyms `creds_fast_hash`, cross-checked against the `adrp` + `add` + `pid << 3` lookup in `get_task_creds` |
| `page_size`, `page_shift`, `linear_min`/`linear_max` | `file Image`; the direct-map window is `0xffff...` on 16K/64K and `0xffffff...` on 4K |
| `ksu_kmi` | inferred from the banner (`-android16-` + `6.12`) |
| `timer_site` | the `bl kmem_cache_alloc[_noprof]` in `alloc_posix_timer`/`do_timer_create` whose `x0` was built from `posix_timers_cache`, skipping the alloc-tag twin |
| `copy_process_low21` | the same, for `task_struct_cachep` in `dup_task_struct`/`copy_process` |
| `timer_alloc`, `timer_node_off`, all `cred_*`, `task_cred_off`, `alloc_req_off` | BTF (`k_itimer`, `cred`, `task_struct`, `trace_event_raw_kmem_cache_alloc`) |
| `selinux_blob_off` | replaying `lsm_set_blob_size` over `__start_lsm_info`..`__end_lsm_info`, using only LSMs the registry actually contains |
| `task_alloc_bytes` | BTF `sizeof(task_struct)` + `android_arch_task_struct_size` from `vendor_boot.img` (not rounded — the exploit's scanner matches the exact request) |
| `pcp_free` | `1` on 5.10/5.15/6.1; let the QEMU run decide on 6.6+ |

Things it deliberately does **not** guess:

- **`slab_order`/`slab_size`.** SLUB derives the order from the device's
  possible-CPU count, so it is a hardware fact. The script emits a placeholder
  (0 on 16K+, else 1) and warns; pass `--slab-order` once `/proc/slabinfo`
  answers. Pixel 11 on 4K is order 0, not the family default 1.
- **`task_alloc_bytes`** is not rounded to 64: the scanner compares against the
  literal `bytes_req`, so the vendor extension has to be added unrounded
  (`0x1440 + 0x310 = 0x1750`).
- **F1.** Whether the Image still calls `posix_cpu_timers_exit()` before
  `exit_itimers()` decides if the port exists at all.
- **Samsung identity and DEFEX.** The script does not shorten the banner or
  guess `creds_hash + 0x40000`; it uses the recovered table address and fails
  if the symbol and disassembly disagree.  Pass `--device-model` when sibling
  models share a banner so the app cannot select the wrong profile.
- **The device run.** Everything up to F6 is static.

If a symbol, a call site or a BTF struct is missing, the script exits non-zero
without writing the file. That is the correct outcome: a profile with
`timer_site = 0x0` is not a draft, it is a memory-corruption bug waiting for a
user (the loader rejects it, but only after the app has shipped it).

---

## Step 3 — Write the profile

Copy the closest existing `conf/*.conf`, rename it to the exact banner, and
change what differs. The format is HOCON (`key = value`, `#` or `//` comments).
The loader **pre-fills defaults** for the 6.6/6.12 layout, so a profile only
needs to state what is different — an omitted key is not a draft, it inherits
the default.

A profile must set, at minimum:

- **identity:** `release` (exact banner; a `-4k` suffix is ignored) or
  `release_prefix` (prefix match at `-` boundaries), `ksu_kmi`, and
  `page_size` / `page_shift` for non-4K builds,
- **slab:** `slab_order`, `slab_size`, `linear_min`, `linear_max`,
- **sites:** `timer_site`, `timer_alloc`, `copy_process_low21`,
- **credentials and task:** `cred_req` / `cred_alloc` / `cred_size`,
  `cred_uid_off`, `cred_euid_off`, `cred_cap_off`, `cred_security_off`,
  `task_cred_off`, `task_alloc_bytes`,
- **symbols:** the six from §2.2,
- **SELinux:** `selinux_blob_off`, `selinux_sid_kernel`.

Set the conditional keys when they differ from the defaults: `pcp_free = 1`
(5.15/6.1 free the slab through the PCP lists), `timer_node_off` on 6.18, and
so on. Leave `fake_cred_off` at `0x18` unless you re-derived it — it follows
from the erase geometry, not from the cred layout.

Keep the derivation notes as comments at the top of the file: hashes, call
sites, BTF sizes, LSM order. That is what makes a profile reviewable.

Start the file with a `# Device: ...` line naming the models the profile
covers. The app's profile picker reads it as the profile's label, so a profile
without one shows up as its bare file name. A long model list may wrap onto
the following comment line; keep it ending in `,` or `/` on the wrapped line
and stop at the next field (`# Kernel: ...`). Put `# TimerUAF kernel profile:
<device>` first only for profiles that predate that convention — it is the
fallback label.

### Static invariants

`--selfcheck` asserts things like:

- `slab_size == page_size << slab_order`,
- both 21-bit call-site values agree with the static forms,
- `cred_uid_off` matches the `usage` width (4 or 8), `fake_cred_off == 0x18`,
- `cred_req < cred_alloc`, and the fake credential fits in the slab,
- `alloc_req_off` is `0x10` or `0x18` (6.18's `name` field),
- `linear_min < linear_max` bounds the **direct map**; the kernel image is
  mapped above it, so selfcheck requires `timer_site >= linear_max`. At run
  time the voted base must land inside that window and is mapped back to the
  image with the KASLR slide.

---

## Step 4 — Validate before touching a kernel

Run these on the host or with a manually built binary — they never access the
kernel:

```sh
timer --conf conf/<release>.conf target
timer --conf conf/<release>.conf selfcheck
```

`target` must print the expected `kernel=`, `profile=` and `timer_site=`.
`selfcheck` exits non-zero on any invariant failure. Then:

- hand a **deliberately wrong banner** to the binary and confirm it is refused
  before any kernel access,
- run `validate_conf.py` (in the port tree): it re-derives every constant from
  the factory `vmlinux` + BTF and diffs the result against your profile.

Gate F6 is: 0 validator errors, 0 selfcheck failures, correct `target` output,
wrong banner refused.

The app-side profile rules (release matching, the dirty identity gate, the
pinned-profile mismatch report and the `# Device:` label reader) have their
own off-device test, which also re-validates every shipped profile against the
loader's required fields. The same script compiles `RunDiagnostics` and
`LogBundle` against Android stubs and checks the failure thresholds that arm
the log-bundle prompt, the scrubber, and what actually lands in the zip:

```sh
tools/selftest/run.sh
```

The app always starts the binary as `timer --conf <profile> --protocol 3`
(`--samsung` too for Samsung profiles). The binary refuses to run without a
profile and prints `OLD_APP_DETECTED` / `TIMER_PROTOCOL=3` if an older app
starts it. A rebuilt binary must keep those literal string markers, or the app
will not select it at all.

---

## Step 5 — Prove it in QEMU

Boot the **unmodified factory Image** at the same page size. The harness is
`work/qemu/` in the separate, gitignored port tree (`timerroot-port/`):
`initramfs/`, `mkinitramfs.sh`, `mass.py`, `runhigh` and `logs/`. `runhigh`
raises the file-descriptor limit and then drops to **uid 2000** before
launching the exploit. That is not cosmetic: in a root-run QEMU the child is
already uid 0, so F11 passes without the exploit having worked. It also has to
`chmod -R a+rwX /sys/kernel/tracing` in `init` (or set the tracefs mounts up
as uid 2000), because the exploit writes tracefs control files and a plain
initramfs leaves them root-only. Confirm the drop from the transcript line
`runhigh: uid=2000 euid=2000 gid=2000`; a `uid=0` there means the helper is an
old build that only raised the fd limit.

**F11 evidence older than the uid-2000 rule is void.** The rule was recorded
in `AGENTS.md` on 2026-11-22, and the harness gained the privilege drop on
2026-11-21 23:37 (`runhigh.c` mtime; the file is in the gitignored port tree,
so the date comes from the filesystem, not from git). Any F11 transcript
before that is a **root** run: the child starts at uid 0, so `resuid=0/0/0`
and `ROOT_SHELL_OK` prove nothing — the exploit may never have fired. Treat
such a profile as "F7–F10 done, F11 never run" and re-run it. Do not cite a
pre-rule pass as a regression control either: a pre-rule pass that a current
run fails is expected and says nothing about the profile or the binary.

**Ship the committed binary, every build.** `mkinitramfs.sh` installs
`p7a/timer_p7a` as `initramfs/timer` by name and prints its sha256, so a
hand-copied experiment left in `initramfs/` can never silently become the
thing every gate is measured against. The current canonical blob is
`cdd1e51e46582173fbaf09dff26602310e0da978ff13cd7aa7e8571918798da6` (the
pre-fix blob, which every sweep before 28 Nov 2026 used, is `b05a46ff…`); a
transcript recorded before the initramfs gained that hash may have run a
different `timer`. `TIMER_BIN=<path>` overrides it for a deliberate
instrumented build — the hash still prints, so such a transcript cannot be
mistaken for the shipped binary. Keep `INIT_OVERRIDE` for a probe `init`.

**Keep one F11 transcript per passing profile** in
`work/qemu/logs/<release>.f11-pass.log`. `mass.py` writes the passing
transcript as `f11-pass` alongside the failing `f11-1`/`f11-2` attempts
(a retry pass also keeps its `f11-0` miss), so the uid-2000 line, the
`pcp reclaim go` line and `resuid=0/0/2000` are all recoverable for the exact
binary that produced them. Earlier harness revisions saved only failures,
which is why some older cells cite a JSON summary no one can re-audit;
re-running such a profile is the only fix.

When the profile's slab geometry should be proven rather than pinned, boot
once **without** `slub_min_order` and read the `posix_timers_cache` line from
`/proc/slabinfo`: if `pagesperslab` still gives the profile's order, the
geometry is the kernel's own choice and not a harness hint. The same boot
can omit `android_arch_task_struct_size` to confirm the profile's
`task_alloc_bytes` needs no vendor extension.

Boot parameters are derived, not guessed:

- pass `android_arch_task_struct_size=<value>` if the firmware sets it,
- pin `slub_min_order=<slab_order>` so SLUB picks the phone's geometry instead
  of choosing from the VM's CPU count,
- leave `--mem` at the harness default. Raising it is not a fix for a 16K
  page-size profile, and it can break one: a 16K profile whose slab is order 0
  (`slab_size = 0x4000`) relies on real memory pressure to push the freed page
  out of the buddy allocator before the spray catches it. At 6144 MB every
  plant logged `free_seen=0 burst hit=0` for all six attempts, while at the
  default 3072 MB `tegu` 16K and `p11` 16K pass on the first attempt in
  20-35 s. Only `blazer` 16K stays tight at 3072 and needs a retry.
- when a 16K run does log `invoked oom-killer` (blazer 16K does, at ~73 s in
  `alloc_skb_with_frags` ← `unix_stream_sendmsg`), treat the OOM as a
  **symptom, not the cause**. The guest only exhausts memory because every
  plant missed and retried six times; the miss comes from a bad `[ids]` line
  (see the `FAIL(ids=… uninit=…)` row in `SKILL.md`), which leaves a garbage
  `page_free` id and makes `scan_reclaim` blind. Fix the `ids` reading —
  re-run with a longer settle before `ids` — rather than giving the guest
  more memory, which suppresses the reclaim the exploit needs.
- raise the socket buffer sysctls in the initramfs (`wmem_max` / `rmem_max`
  around 1 MB) **if the spray starves**. The shipped `base/init` does *not*
  set them, and every 5.10/5.15/6.1/6.6/6.12/6.18 profile that has a
  `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y` kernel passes F7–F11 without them: the
  phase-2 burst now waits for `mm_page_free` before spending its send budget,
  so the default 212 992-byte queues are enough. Only add the sysctls when a
  transcript shows `send ok` collapsing early with `err` climbing into the
  millions, i.e. the pre-fix starvation signature.

The conf's `slab_order` / `slab_size` are a **hint**, not a fixed truth: SLUB
derives the real order from the phone's possible-CPU count, which can differ
from the QEMU boot. The binary reads `/proc/slabinfo` first when it can — the
`pagesperslab` column of `posix_timers_cache` gives the order directly — and
logs either `slab geometry confirmed by slabinfo` or `slab geometry mismatch …
using slabinfo geometry`. Record the `[base] … order=… size=…` line as a
finding. Do not assume slabinfo is world-readable: the inspected kernels create
it `0400`, and Android commonly changes it to `0440 root:log`. Shell access then
also requires supplementary gid `log` and an SELinux label/rule that permits
`shell` to read `proc_slabinfo`; see
[the factory-image audit](slabinfo-access-audit.md). If any link is missing,
record `slabinfo unreadable` and the geometry derived from timer addresses.

**In the QEMU harness, make slabinfo readable to uid 2000.** The factory
kernel creates `/proc/slabinfo` `0400` (and field Android usually relabels it
`0440 root:log`, which the shell can read). A plain initramfs leaves it
`0400`, so a uid-2000 run cannot open it — and a `pcp_free = 1` profile reads
the `posix_timers_cache` object count as its authoritative free signal. The
burst then guesses instead of waiting, `hit=1` fires against the wrong
lifetime, and the plant misses while every line still looks plausible.
`base/init` does `$BB chmod 0444 /proc/slabinfo` right before it dumps the
three `slabinfo` lines; keep that line, and check the transcript's
`=== slabinfo ===` block appears before `=== RUN` (it is the same state the
phone's shell user sees). This is a harness reproduction of a field fact, not
a privilege bypass — nothing is derived from it.

Do not trust the page-event vote by itself. It only sees slabs created inside
its capture window, so a warm cache (a second run in the same boot) allocates
almost nothing and the vote collapses to the wrong order — `count=31 order=0`
on a device whose real geometry is order 1 with 31 objects. That halves
`slab_size`, which puts the fake cred in the other half of the block and makes
the spray cover only the half without the stale node: root fails while every
"hit" and "reaped" line still looks successful. Calibration now drains the
free objects slabinfo reports before measuring, and a plant whose victim
offset is not a multiple of `timer_alloc` is rejected and retried.

A matching `uname -r` does **not** mean the profile's text layout matches.
Vendor builds on one GKI tag use different defconfigs, so the
`do_timer_create` `kmem_cache_alloc` return address moves while the release
string stays identical — the 6.6.118 family already has `0x195d48`,
`0x195d50`, `0x195d94` and `0x1a4dfc`. The scan filters on
`timer_site & 0x1fffff`, which the 2 MB-aligned KASLR slide does not change,
so a wrong site is not a KASLR accident and must not be "fixed" by relaxing
the filter: the same captured address is the slide anchor
(`site0 - timer_site`), and a profile whose site is off writes the endgame to
the wrong kernel address. Instead, calibration now distinguishes the three
ways the scan can come up empty:

- `the trace holds no kmem_cache_alloc record for pid …` — the event is not
  recording. `enable_events()` used to write the `rss_stat` trigger and ignore
  the result; a rejected write left the page events on, so `ids` passed and
  only the timer scan starved. It now reads every event back and retries
  through `events/kmem/<event>/enable`, naming any event that stays off.
- `… none with bytes_req == bytes_alloc == …` — the object size is different;
  re-derive `timer_alloc`.
- `no call_site has low21 …` plus `observed call_site=… low21=… count=…` — the
  text layout is different. Take the observed `low21`, match it against the
  known builds for that family, and port that boot.img; do not reuse the
  sibling's `timer_site`.

The same applies to the CPU: every capture reads one CPU's `trace_pipe_raw`,
so the allocating process must be pinned to it. `sched_setaffinity()` to
`CPU_TRIG` can be denied by the vendor cpuset for the shell domain; the binary
then traces an allowed CPU and logs `[!] cannot pin to cpu …` instead of
reading a buffer the allocations never touched (which looks exactly like a bad
profile).

Run the gates in order and keep the log:

| Gate | Command | What you want to see |
|---|---|---|
| F7 | `timer target` | correct `kernel=`, `pagesize=`, `profile=` and `timer_site=`, exit 0. Do not gate on `target=lynx`: the binary prints that constant for every profile, so it proves nothing about which Image booted |
| F8 | `timer ids` | trace event ids, no `dmesg` noise; safe to repeat |
| F9 | `timer probe` | page-base votes agree, no `victim index missing`; safe to repeat |
| F10 | `timer leak` | credential leak on 8/10 or better |
| F11 | `timer` / `timer shell` | `child report uid=0 euid=2000`, `setuid(0)=0`, `resuid=0/0/2000`, `ROOT_SHELL_OK` — a shell-uid run keeps the saved uid at 2000, and the plant only writes `uid`, so `euid` is still 2000 when the child wakes |
| F14 | `mass.py` | profiles with a workspace factory Image pass F7–F11; per-profile results and the two provenance/environment exceptions in `logs/mass-*.json` / `PORT_LOG.md` |

Only F11 arms the spray. Reaping the zombie alone does not prove the payload
was written: if the slab free lands after the phase-1 burst, the page can be
recycled after the stale `rb_erase` has already passed. The plant therefore
reads the child's real uid from `/proc/<pid>/status` and retries the whole
plant with a fresh pool up to six times; `plant n left child uid=…; retrying`
is a normal recoverable miss. A lost race here is a harness artefact, not a
profile fault: retry once and record both attempts. A 16K build needs its own
QEMU pass.

**Do not retry over a bad `[ids]` line.** If F8 reports an event id outside
1..1024 — most often `page_free=1701669690` — the discover loop cannot have
produced it: it stores `u32(...) & 0xffff` and skips anything above 1024, so a
value with its high 16 bits set is uninitialised memory, historically
`pairs[np].free_type` for a pfn that got an alloc record but no free record
inside the capture window. `scan_reclaim()` then watches an event that never
fires, so every plant misses for a reason that has nothing to do with the
profile. Current builds zero `free_type` at pair creation, which makes such a
pfn ineligible instead of selecting it; on those, seeing the value means the
capture window is still too short. Stop, re-run the whole profile with a longer
settle before `ids`, and record the miss; retrying F11 or adding guest memory
only buries it.

**A swapped id pair is the same failure wearing valid ids.** On a busy vendor
device the two ids can come out the other way round — a field log from a
6.18.21 `tornado` kernel printed `[ids] page_alloc=318 page_free=320` while the
kernel's own `events/kmem/mm_page_alloc/id` reads `320` and
`events/kmem/mm_page_free/id` reads `318`. Nothing is out of range, so the
`FAIL(ids=…)` check above cannot see it, but calibration's burst only
allocates: `vote_base()` matches no `mm_page_alloc` records and the run dies at
`best=0 count=0` with `site` nonzero and slabinfo confirming the geometry —
the two facts that rule out a wrong `timer_site`. The old discovery took the
id pair from the single pfn with the most records; one pfn that direct reclaim
frees in the faulting task's context (free), then hands to the next fault
(alloc), then we free at `munmap` (free) outvoted a thousand ordinary pairs.
Discovery now votes by agreeing pfns and trusts `events/kmem/<event>/id` when
it can be read (it is created `0440 root:root`, so usually it cannot), logging
`[!] page event ids: capture voted … tracefs says …` on a disagreement. Do not
re-run or re-derive the profile for a swapped pair; the fix is in the binary.

**`hit=1` proves the reclaim, never the write.** `scan_reclaim()` sets the hit
when *any* spray thread's `page_alloc` took the victim pfn after a `page_free`.
The payload write additionally needs the exit path to run `rb_erase` on the
armed node after that recycle. A transcript can therefore show
`free_seen=1 burst hit=1`, `reaping`, a clean `write mode=zero` and
`EXIT status=0` while the target word never changes — do not read `hit=1`,
`permissive done` or `EXIT status=0` as proof of the primitive. For the
zero-write the proof is `resuid=0/0/2000`; for `permissive` it is the
discriminating readback (`sysctl_perf_event_paranoid` `2` → `0`), because
selinuxfs is not mounted in the stock initramfs and `getenforce` proves
nothing. `timer fake` is no better as a fallback: on a config-blocked kernel
it also ends with the child still at uid 2000 (`mode=fake`,
`resuid=2000/2000/2000`), so the miss is general, not zero-write-specific.

If a `pcp_free = 1` transcript has no `pcp reclaim go (slab N -> M, Xms)`
line, do not trust the result at all: the slabinfo gate did not run, the
burst spent its budget blind, and `hit=1` means something other than what
you think. Check the initramfs hash and the conf's `pcp_free` before reading
anything else in that log.

Some Samsung kernels call the phone's Knox hypervisor and will not boot in QEMU.
For those, boot a **throwaway patched copy** (a "shim") that neutralises those
calls — but never derive a single constant from the shim.

The shim is a ladder, not a fixed patch set; apply only the steps a build
actually needs and re-boot after each:

1. `_uh_call`: `hvc #0`/`smc #0` → `mov x0,xzr` — every hypervisor call
   reports success instead of trapping.
2. `__create_pgd_mapping`: both `blr x8` → `bl early_pgtable_alloc` — the RKP
   read-only page-table allocator is a hypervisor function pointer.
3. `start_kernel`: the `mov w8,#1` that stores `kdp_enable` → `#0` — takes the
   stock `get_cred()`/`copy_creds()` path instead of `prepare_ro_creds()`.
4. `defex_load_rules`: skip `do_load_rules` — the signed rules file cannot
   validate without the hypervisor, and failing it panics.
5. **KDP vfsmount fills — 6.1 Snapdragon only.** Those builds keep a separate
   hypervisor-owned vfsmount at `struct mount + 0x160` whose fields are written
   by `_uh_call` ids `0x8300_0211` (owner back-pointer at `+0x40`), `0213`
   (`mnt_root`@0, `mnt_sb`@8), `0215` (`mnt_flags`@0x10) and `0220`
   (`mnt_userns`@0x18). With the calls turned into no-ops the object stays
   zeroed, so `vfs_create_mount`'s first `mnt_sb` load faults and `mntget`/
   `mntput` follow the null back-pointer. Replace each thin helper's
   `bl _uh_call` with the equivalent store; the helper prologues already leave
   the values in `x2`/`x3`/`x4`, so one or two words per helper suffice. The
   Exynos 6.1 and every 6.6/6.12 build have no split object and need no
   level 5.

Patch sites are re-derived per Image from the reconstructed ELF's symbols and
disassembly, never hardcoded, and a mismatch against the expected original word
is a hard abort. Some builds need only a subset — the Exynos 6.1 Images boot
with level 4 alone, the Exynos 6.12 Images with level 3, and the S26
Snapdragon builds with 1+3+4 — so try the full set once, then drop levels
greedily while the kernel still reaches userspace.

---

## Step 6 — Prove it on the device

The runtime contract matters as much as the constants:

- Run from **`adb shell`** only, as `shell` (uid 2000, `u:r:shell:s0`) — never
  `su`, never a terminal app. The exploit needs `/sys/kernel/tracing`.
- Let the phone settle **2–3 minutes** after boot before the first run.
- `dmesg -C` before every run and pull `/data/local/tmp/timer_last.log` after
  any panic.
- **One variable per run**, and reboot between attempts. A failed plant parks a
  process holding a fake credential page; killing it can panic the kernel.

Build and stage the binary:

```sh
aarch64-linux-gnu-gcc -static -O2 -pthread p7a/timer_p7a.c -o timer
adb push timer /data/local/tmp/timer
adb shell chmod 755 /data/local/tmp/timer
```

That is a host smoke build; for the byte-identical CI asset use the NDK
command in `AGENTS.md`. The app accepts only binaries carrying
`TIMER_PROTOCOL=3` (`TIMER_SAMSUNG=1` for Samsung-capable builds) and always
passes `--conf <profile> --protocol 3`. The shell service can keep an older
binary across an APK update, so the beta channel force-refreshes the rolling
asset — if a fix appears not to take effect, compare the staged binary's hash
with the built one before touching the profile. Stable builds also keep the
ten newest distinct replaced binaries in `/data/local/tmp/timer-backups`;
**Settings -> Binary backups -> Restore** switches back to one without a PC,
and a restore saves the current binary first. The app also writes a shell-uid
device spec to `/data/local/tmp/timer-debug.log` before each run; **Settings ->
Export logs** packs it with `timer_last.log` and the rest into one zip for a
GitHub issue.

Then, on the device:

1. re-run `leak` and verify (F10/F11), then `timer shell` for a root shell.
   From `adb shell` the verify child reports `resuid=0/0/2000`; the `shell`
   mode is the real root shell;
2. `timer permissive` → `getenforce` reports `Permissive` (F12);
3. `timer fake` → uid 0 worker, KernelSU loaded, `su -c id` shows
   `u:r:ksu:s0` (F13);
4. cold boot, settle, then repeat the full chain. The full F15 bar is 10/10
   cold boots and a success rate measured over **200 runs**;
5. change the device's table entry from `verified in QEMU` / `untested` to
   `tested` once the full chain has run on hardware (F16). A single successful
   run, such as a KernelSU manager screenshot showing `Working`, is enough for
   `tested` when the reliability numbers are not available; record in
   `PORT_LOG.md` which evidence was captured and which F12/F15 checks are
   still missing.

Report the measured rate when you have it, not the hoped-for one.

---

## Samsung kernels, in brief

Samsung profiles live in `conf/samsung/` and need a few extra fields:

- `release_prefix` must be the **full banner** — sibling builds share the
  numeric release but differ in the firmware suffix and every address;
- `defex_creds_hash` (from kallsyms) lets the chain clear Samsung's per-pid
  credential table;
- `samsung_package` pins the manager to the `samsung-v*` KernelSU build.

Generate these with `derive_conf.py --samsung`; use `--device-model` and
`--android-release` for models whose numeric banner is shared.  The script
recovers `creds_fast_hash` from kallsyms and verifies it against
`get_task_creds`.  For BTF-less legacy Images, `--inspect-samsung` reports the
same DEFEX/site/symbol evidence without writing an unsafe partial profile.

The endgame is a five-plant chain (DEFEX hash → fake cred → SELinux state →
uid/euid repair → init-domain switch). Misses are expected and must be
recoverable. Some Samsung Images boot in QEMU unmodified; those that do not
use the throwaway shim described in Step 5.

---

## Rules you must not break

1. **Never run a non-matching banner.** The conf gate is a safety net, not a
   formality.
2. **Never kill a parked process.** Reboot instead.
3. **Never derive constants from the running device or a QEMU shim** — factory
   `boot.img` only.
4. **Never mix fake-cred offsets between 4-byte and 8-byte `usage` families.**
5. **Never arm the victim timer in a probe.**
6. **Never edit a constant without a source comment** saying where it came
   from.
7. **QEMU before hardware. Always.** 16K gets its own pass.
8. **One gate per commit**, and log every gate.
9. **Do not break** `target=lynx` or the `argv[0] == ""` re-exec branch.
10. **Report the measured rate**, not the hoped-for one.
11. **Never qualify F11 from a root QEMU run** — drop to uid 2000 first; a
    child that starts as root proves nothing.
12. **Never trust a stale binary** — check `TIMER_PROTOCOL=3` and the built
    asset's hash before blaming a profile for a missing fix, and use
    **Binary backups** to return to the last binary that worked.
13. **Never widen the `timer_site` match to make a device calibrate.** The
    captured address is the slide anchor; a profile whose site is off writes
    the endgame to the wrong kernel address. Port the image instead.
14. **Keep the diagnostic wording, or update the classifier with it.** The app
    reads a failed run by matching literal `logf()` strings from the table in
    [SKILL.md §11](../SKILL.md#11-diagnostics); renaming a line there turns the
    diagnosis of that failure into `unknown_failure`, and the run no longer
    arms the log-bundle prompt on its own. A port that adds a new failure mode
    adds a signature too, with the certainty the table implies: a wrong
    constant is `DETERMINISTIC`, a failed write `STRONG`, a lost race `RACY`.
15. **Use `--force` to see a run past the profile gates, never to make one
    pass.** With it on, a release or page-size mismatch, a Samsung profile's
    missing `defex_creds_hash` or wrong manager are logged as `[force] ...` and
    the run continues. What it cannot skip, because those profiles describe no
    coherent plant at all: a missing required field, a `slab_size` that is not
    `page_size << slab_order`, a non-power-of-two size, and a `timer_site`
    inconsistent with itself. A forced run that then fails on
    `no call_site has low21` is the normal outcome — the offsets belong to
    another kernel, `base calibration failed` follows, and the log names which
    gates were skipped. Enable it in Settings under Kernel profile; the run is
    classified as `profile_forced`, so a forced test never masquerades as a
    genuine mismatch.
16. **Never `logf()` a value that identifies the person holding the phone.** A
    failed run ends up in the log bundle — `timer.log`, `timer_last.log`,
    `timer-shell.log`, the device probe, `soft_restart.log`, `ksu_enforce.log`,
    the auto-root history and `logcat`, zipped and attached by the user to a
    **public** GitHub issue. Addresses, uids, errnos, slab geometry, `call_site`
    values and the probe's own `getprop`/`uname` dump are exactly what a report
    is for and are fine. A serial, an IMEI/MEID, a MAC, `androidboot.serialno=`,
    a path under `/data/data`, or anything a user typed is not:
    `RunDiagnostics.Scrubber` catches the shapes it recognises, which is a
    backstop, and the fix is to not print the value in the first place.

If something goes wrong, [SKILL.md §11](../SKILL.md#11-diagnostics) maps the
log lines (`victim not captured`, `bad base`, `fake cred spills`, …) to their
causes. `base calibration failed` in particular is no longer opaque: the lines
immediately above it say whether the trace event was off, the object size was
different, or the profile's call site belongs to another image.

---

## Definition of done

- [ ] F1–F16 logged in `PORT_LOG.md` (F12+ may be pending with a device plan).
- [ ] Profile in `conf/`; validator 0 errors; `--selfcheck` 0 failures; wrong
      banner refused; `tools/selftest/run.sh` passes (it re-validates every
      shipped profile and checks the app's selection rules).
- [ ] QEMU F7–F11 green against the factory Image, for each page size that
      exists, run as uid 2000 with `resuid=0/0/2000` + `ROOT_SHELL_OK`.
- [ ] Binary carries `TIMER_PROTOCOL=3` and is started with `--conf … --protocol 3`.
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
- [Building](building.md#adding-a-kernel-profile) — how the profile is bundled
  into the app.
- [Supported devices](supported-devices.md) — what `verified in QEMU` and
  `tested` mean for users.
