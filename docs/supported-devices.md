# Supported devices

The exploit is tied to a **kernel build**, not to a device name. One binary
serves every profile here; the app selects the `conf/*.conf` that matches the
running kernel release and userspace page size, and refuses to run when nothing
matches. Detailed profile-matching rules are in
[Installation](installation.md#exploit-binary-and-profiles).

Status legend:

| Status | Meaning |
|---|---|
| **tested** | Run on physical hardware. |
| **verified in QEMU** | The shipped aarch64 binary ran against that factory kernel in `qemu-system-aarch64`, through `target`, `ids`, `probe`, `leak` and `verify` (F7-F11). The kernel is real; userspace, SELinux policy and KernelSU are not, so this does not replace a hardware run. |
| **unsupported by configuration** | The profile is complete and passes F1–F10 (including the QEMU `target`/`ids`/`probe`/`leak` gates), but the factory kernel's embedded config lacks `CONFIG_POSIX_CPU_TIMERS_TASK_WORK`. Without it the fired timer is expired inline in tick/IRQ context, so the exit path never dequeues the stale node and F11 cannot land a write. No conf change fixes it. These profiles live in `conf/cve-2026-98260/unsupported/`, are not packaged into the APK, and are skipped by a `mass.py` sweep. |
| **untested** | Profile exists but has not been run, or not even booted in QEMU (see the per-family notes). |


To identify your device:

```bash
adb shell getprop ro.product.device
adb shell getprop ro.build.fingerprint
adb shell uname -r
adb shell getconf PAGESIZE
```

## Google

### Pixel 8 Pro (`husky`) — 6.1.176 Android 17 beta `DP21.261120.006` (4K and 16K)

Beta build `DP21.261120.006` (factory zip `husky_beta-dp21.261120.006-factory-0ac4da69.zip`,
Android 17 / daifuku). Kernel
`6.1.176-android14-11-g8bc4db3e2da0-ab16799669`, shipped as both a 4K `boot.img`
and a 16K `kernel_16k`.

Profiles:

- 4K pages: `conf/cve-2026-98260/6.1.176-android14-11-g8bc4db3e2da0-ab16799669.conf`
- 16K pages: `conf/cve-2026-98260/6.1.176-android14-11-g8bc4db3e2da0-ab16799669-16k.conf`

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| Pixel 8 Pro | `husky` | `DP21.261120.006` | beta | verified in QEMU |

`verified in QEMU` means both page sizes were booted against the factory
`Image` and passed F7-F11 as uid 2000. Hardware (F12-F16) is pending.

### Pixel 6a through Pixel 10a — 6.1.172 (4K and 16K, December 2026)

Build `CP4A.261205.008.B2` (security patch 2026-12-05). One identical 4K
kernel binary (Image sha256 `3e6c9d95468aa60f…`) ships on fourteen of the
fifteen 6.1 GKI devices in the December release; `stallion` carries a
separate `.B4` build with its own profiles (below the table). Every device's
`Image` was downloaded from the factory zip and compared byte for byte.

Profiles:

- 4K pages: `conf/cve-2026-98260/6.1.172-android14-11-g685790ab5382-ab16614533.conf`
- 16K pages: `conf/cve-2026-98260/6.1.172-android14-11-g685790ab5382-ab16614533-16k.conf`

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| **Pixel 6a** | `bluejay` | `CP4A.261205.008.B2` | 2026-12-05 | **tested** (hardware 2026-12-04) |
| Pixel 7 | `panther` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 7 Pro | `cheetah` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 7a | `lynx` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 8 | `shiba` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 8 Pro | `husky` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 8a | `akita` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 9 | `tokay` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 9 Pro | `caiman` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 9 Pro XL | `komodo` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 9a | `tegu` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 9 Pro Fold | `comet` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel Fold | `felix` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel Tablet | `tangorpro` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |

`verified in QEMU` above means both page sizes were booted and the F7-F11
gates run against the factory `Image`. The Pixel 6a (`bluejay`) row is a
hardware run of the shared 6.1.172 build on 2026-12-04; the other thirteen
devices still carry the QEMU result. The hardware rows in the 6.1.162
section refer to the October build, whose kernel is a different port.

**Pixel 10a (`stallion`) is a separate kernel** — build
`CP4A.261205.008.B4` ships `6.1.172-android14-11-g7275f8d02a81-ab16585500`,
not the shared build:

- 4K pages: `conf/cve-2026-98260/6.1.172-android14-11-g7275f8d02a81-ab16585500.conf`
- 16K pages: `conf/cve-2026-98260/6.1.172-android14-11-g7275f8d02a81-ab16585500-16k.conf`

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| Pixel 10a | `stallion` | `CP4A.261205.008.B4` | 2026-12-05 | verified in QEMU |

The November 6.1.172 section that follows covers the previous monthly; a
device still on `CP4A.261105.040.A1` needs those profiles instead.

### Pixel 6a through Pixel 10a — 6.1.172 (4K and 16K, November 2026)

Build `CP4A.261105.040.A1` (security patch 2026-11-05). One identical kernel
binary (Image sha256 `5c1b01c87980ea45…`) ships on every 6.1 GKI device in
the November release — 15 devices, verified byte-identical against the
factory images.

Profiles:

- 4K pages: `conf/cve-2026-98260/6.1.172-android14-11-g8d0115b07367-ab16385437.conf`
- 16K pages: `conf/cve-2026-98260/6.1.172-android14-11-g8d0115b07367-ab16385437-16k.conf`

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| **Pixel 6a** | `bluejay` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 7 | `panther` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 7 Pro | `cheetah` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| **Pixel 7a** | `lynx` | `CP4A.261105.040.A1` | 2026-11-05 | **tested** (hardware 2026-11-16) |
| Pixel 8 | `shiba` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 8 Pro | `husky` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 8a | `akita` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 9 | `tokay` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 9 Pro | `caiman` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 9 Pro XL | `komodo` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| **Pixel 9a** | `tegu` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 9 Pro Fold | `comet` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel Fold | `felix` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel Tablet | `tangorpro` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 10a | `stallion` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |

`verified in QEMU` above means the shared kernel Image was booted and the
F7-F11 gates run against it (both page sizes, one run each — the kernel is
the same binary on all fifteen devices). The Pixel 7a row is a hardware
run of this exact build (2026-11-16): shell and KSU plant both succeed; the
device firmware adds `android_arch_task_struct_size=784` on the cmdline, so
the exploit's task-alloc scan must accept the +0x310 size the firmware asks
for (see `PORT_LOG.md`, 6.1.172 F4 / device gate). The `tested` rows below
were the October build, whose kernel (6.1.162) is a different port.

The Pixel 6 and 6 Pro received no November build; their December listing
(`CP3A.261005.002.A2`) ships the same October kernel, so the
`CP3A.261005.002.A1` profile in the 6.1.162 section still matches them.

### Pixel 6 through Pixel 10a — 6.1.162 (4K and 16K)

Profiles:

- 4K pages: `conf/cve-2026-98260/6.1.162-android14-11-g9dd05ae3a1de-ab16261587.conf`
- 16K pages: `conf/cve-2026-98260/6.1.162-android14-11-g9dd05ae3a1de-ab16261587-16k.conf`

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| Pixel 6 | `oriole` | `CP3A.261005.002.A1` | 2026-10-05 | verified in QEMU |
| Pixel 6 Pro | `raven` | `CP3A.261005.002.A1` | 2026-10-05 | verified in QEMU |
| **Pixel 6a** | `bluejay` | `CP3A.261005.002.A1` | 2026-10-05 | **tested, flinky** |
| Pixel 7 | `panther` | `CP3A.261005.002.A1` | 2026-10-05 | verified in QEMU |
| Pixel 7 Pro | `cheetah` | `CP3A.261005.002.A1` | 2026-10-05 | verified in QEMU |
| **Pixel 7a** | `lynx` | `CP3A.261005.002.A1` | 2026-10-05 | **tested** |
| Pixel Fold | `felix` | `CP3A.261005.002.A1` | 2026-10-05 | verified in QEMU |
| Pixel Tablet | `tangorpro` | `CP3A.261005.002.A1` | 2026-10-05 | verified in QEMU |
| Pixel 8 | `shiba` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |
| Pixel 8 Pro | `husky` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |
| Pixel 8a | `akita` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |
| Pixel 9 | `tokay` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |
| Pixel 9 Pro | `caiman` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |
| Pixel 9 Pro XL | `komodo` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |
| Pixel 9 Pro Fold | `comet` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |
| **Pixel 9a** | `tegu` | `CP3A.261005.005` | 2026-10-05 | **tested** |
| **Pixel 10a** | `stallion` | `CP3A.261005.005` | 2026-10-05 | **tested** (hardware 2026-11-28) |

### Pixel 10 series — 6.6.127 (4K)

Profile: `conf/cve-2026-98260/6.6.127-android15-8-g91d825611104-ab16252310-4k.conf`

Build `CP3A.261005.005` (security patch 2026-10-05).

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| Pixel 10 | `frankel` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |
| **Pixel 10 Pro** | `blazer` | `CP3A.261005.005` | 2026-10-05 | **tested, flinky** |
| Pixel 10 Pro XL | `mustang` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |
| Pixel 10 Pro Fold | `rango` | `CP3A.261005.005` | 2026-10-05 | verified in QEMU |

### Pixel 10 Series — 6.12.81 (4K and 16K, December 2026)

Build `CP4A.261205.008.B3` (security patch 2026-12-05). The December release
rebuilds the 6.12.81 kernel that every device in the series runs:
`6.12.81-android16-6-ge0dafbce8d5c-ab16588451`. All four factory `Image`s are
byte-identical (sha256 `5c77a4689aabaf62…`), and so are the three `kernel_16k`
payloads (`2f91ae28b4c35d52…`).

Profiles:

- 4K pages: `conf/cve-2026-98260/6.12.81-android16-6-ge0dafbce8d5c-ab16588451-4k.conf`
- 16K pages: `conf/cve-2026-98260/6.12.81-android16-6-ge0dafbce8d5c-ab16588451-16k.conf`

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| Pixel 10 | `frankel` | `CP4A.261205.008.B3` | 2026-12-05 | verified in QEMU |
| **Pixel 10 Pro** | `blazer` | `CP4A.261205.008.B3` | 2026-12-05 | **tested** (hardware 2026-12-04) |
| Pixel 10 Pro XL | `mustang` | `CP4A.261205.008.B3` | 2026-12-05 | verified in QEMU |
| Pixel 10 Pro Fold | `rango` | `CP4A.261205.008.B3` | 2026-12-05 | verified in QEMU |

`rango` is the only device of the four whose factory zip ships no
`kernel_16k`, so the 16K profile covers `frankel`/`blazer`/`mustang`. The
November profiles (`…-g4a1a020d156e-ab16388316`) stay for devices still on
`CP4A.261105.040.A1`. The Pixel 10 Pro (`blazer`) row is a hardware run of
the 4K profile on 2026-12-04; `frankel`, `mustang` and `rango` still carry the
QEMU result. F12/F13 were not exercised by that run.

### Pixel 10 Series — 6.12.81 (4K and 16K, November 2026)

Build `CP4A.261105.040.A1` (November 2026 security update). The Pixel 10 Pro
(`blazer`) moved to a 6.12 kernel with this release, off the 6.6.127 one in
the section above.

Profiles:

- 4K pages: `conf/cve-2026-98260/6.12.81-android16-6-g4a1a020d156e-ab16388316-4k.conf`
- 16K pages: `conf/cve-2026-98260/6.12.81-android16-6-g4a1a020d156e-ab16388316-16k.conf`

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| Pixel 10 | `frankel` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| **Pixel 10 Pro** | `blazer` | `CP4A.261105.040.A1` | 2026-11-05 | **tested** |
| Pixel 10 Pro XL | `mustang` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |
| Pixel 10 Pro Fold | `rango` | `CP4A.261105.040.A1` | 2026-11-05 | verified in QEMU |

`mustang` and `rango` share one signed build with the `blazer` profile
(`board=rango|deepspace|frankel|blazer|mustang`). The November factory
images were fetched and their boot kernels compared: both the `mustang` and
the `rango` kernel are byte-identical to the `blazer` one (Image sha256
`e0c7240d40436d94…`), so the QEMU-verified `blazer` profile covers them.

### Pixel 11 series — 6.12.81 (4K and 16K, December 2026)

Build `CP4A.261205.008.B2` (security patch 2026-12-05). The series runs
`6.12.81-android16-6-gda51e9e59a3c-ab16583845`; both the `boot.img` 4K kernel
and the standalone `kernel_16k` are byte-identical across
`cubs`/`grizzly`/`kodiak`/`yogi` (4K Image sha256 `5233770fb27c5096…`).

Profiles:

- 4K pages: `conf/cve-2026-98260/6.12.81-android16-6-gda51e9e59a3c-ab16583845-4k.conf`
- 16K pages: `conf/cve-2026-98260/6.12.81-android16-6-gda51e9e59a3c-ab16583845-16k.conf`

The 16K payload's release string drops the `-4k` suffix, so the two profiles
differ in `release` as well as `page_size`.

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| Pixel 11 | `cubs` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 11 Pro | `grizzly` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 11 Pro XL | `kodiak` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |
| Pixel 11 Pro Fold | `yogi` | `CP4A.261205.008.B2` | 2026-12-05 | verified in QEMU |

`verified in QEMU` here means F7-F11 passed against both factory payloads
(4K and 16K); F12/F13 still need a device. The 4K profile declares the
order-1 slab geometry (as the November profile does) because no hardware
reading exists for this build yet; the exploit detects the real order at
runtime and logs a mismatch, so it cannot hard-fail. This build has not been
flashed.

### Pixel 11 series — 6.12.81 (4K and 16K, November 2026)

Build `CP4A.261105.040.D1` (security patch 2026-11-05). The November update
moves the series to `6.12.81-android16-6-gf5369e7496cb-ab16467452`; both the
`boot.img` 4K kernel and the standalone `kernel_16k` are byte-identical across
`cubs`/`grizzly`/`kodiak`/`yogi`.

Profiles:

- 4K pages: `conf/cve-2026-98260/6.12.81-android16-6-gf5369e7496cb-ab16467452-4k.conf`
- 16K pages: `conf/cve-2026-98260/6.12.81-android16-6-gf5369e7496cb-ab16467452-16k.conf`

The 16K payload's release string drops the `-4k` suffix, so the two profiles
differ in `release` as well as `page_size`.

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| Pixel 11 | `cubs` | `CP4A.261105.040.D1` | 2026-11-05 | verified in QEMU |
| Pixel 11 Pro | `grizzly` | `CP4A.261105.040.D1` | 2026-11-05 | verified in QEMU |
| Pixel 11 Pro XL | `kodiak` | `CP4A.261105.040.D1` | 2026-11-05 | verified in QEMU |
| Pixel 11 Pro Fold | `yogi` | `CP4A.261105.040.D1` | 2026-11-05 | verified in QEMU |

`verified in QEMU` here means F7-F11 passed against both factory payloads
(4K and 16K); F12/F13 still need a device.

### Pixel 11 series — 6.12.69 (4K, October 2026)

Profile: `conf/cve-2026-98260/6.12.69-android16-6-g70777328ed0e-ab16108597-4k.conf`

Build `CD1A.261005.003` (security patch 2026-10-05). A device updated to the
November build no longer matches this profile.

| Device | Codename | Factory build | Security patch | Status |
|---|---|---|---|---|
| Pixel 11 | `cubs` | `CD1A.261005.003` | 2026-10-05 | verified in QEMU |
| Pixel 11 Pro | `grizzly` | `CD1A.261005.003` | 2026-10-05 | verified in QEMU |
| Pixel 11 Pro XL | `kodiak` | `CD1A.261005.003` | 2026-10-05 | verified in QEMU |
| Pixel 11 Pro Fold | `yogi` | `CD1A.261005.003` | 2026-10-05 | verified in QEMU |

## Samsung

Samsung devices use **Samsung mode** and the profiles in `conf/cve-2026-98260/samsung/`. It is
selected automatically on a Samsung device, or manually under
**Settings -> Device mode**. See [Samsung mode](installation.md#samsung-mode).

Samsung profiles are per **SKU**, not per marketing name: `conf/cve-2026-98260/samsung/samsung-a376b-6.1.162.conf` is the Galaxy A37 sold in Europe, `samsung-a376u-6.1.162.conf` the US T-Mobile one. Two CSCs of the same model ship different `Image` payloads (they differ in the `ab<model>` banner and in ~900 `.text` regions), so there is one conf per firmware and no sharing.

### Galaxy S series and legacy builds

| Device | Model | Factory build | Android build ID | Security patch | Profile | Status |
|---|---|---|---|---|---|---|
| Galaxy S24 / S26 Ultra | SM-S921N / SM-S948U | — | — | — | `conf/cve-2026-98260/samsung/samsung-s26u-6.1.162.conf` | untested |
| Galaxy S24 FE | SM-S721B (Exynos 2400e) | `S721BXXUFEZJ6` (EUX) | — | 2026-10 | `conf/cve-2026-98260/samsung/samsung-s24fe-6.1.162.conf` | verified in QEMU |
| Galaxy A15 5G (legacy) | SM-A1560 (`a15xzh`) | `A1560ZHSAEZG1` | `BP4A.251205.006` | 2026-07-05 | `conf/cve-2026-98260/unsupported/samsung-a15xzh-5.15.189.conf` | unsupported by configuration |
| Galaxy S23 | SM-S911B | `S911BXXUAGZIF` (EUX) | — | 2026-10-05 | `conf/cve-2026-98260/unsupported/samsung-s23-5.15.197.conf` | unsupported by configuration |
| Galaxy S23 FE | SM-S711B (Exynos 2200) | `S711BXXSJGZI6` (EUX) | — | 2026-10-05 | `conf/cve-2026-98260/unsupported/samsung-s23fe-5.10.240.conf` | unsupported by configuration |
| Galaxy S26 FE | SM-S741B | `S741BXXS3AZK1` (EUX) | — | 2026-11-05 | `conf/cve-2026-98260/samsung/samsung-s26fe-6.6.127.conf` | verified in QEMU |
| Galaxy S25 Edge | SM-S937B | `S937BXXUBDZJB` (EUX) | — | 2026-10-05 | `conf/cve-2026-98260/samsung/samsung-s25edge-6.6.127.conf` | verified in QEMU |

### Galaxy A series — 65 SKUs across five kernels

Every profile below was derived from the factory `boot.img` fetched from Samsung FUS for that exact CSC, then booted in QEMU through its own throwaway shim (none of these Images boots unmodified). Each row passed F7–F11 **and** the Samsung endgame (`--samsung fake`: `DEFEX creds_hash[N] cleared` followed by `child report uid=0 euid=0`), so `defex_creds_hash` is verified and not merely derived. The security-patch column is read from the boot header's `os_patch_level`; `—` means the header carries none, not that the build is unpatched.

### Galaxy A37 and A55 — 6.1.162 (Android 17)

| Device | Model | CSC | Factory build | Security patch | Profile | Status |
|---|---|---|---|---|---|---|
| Galaxy A37 | SM-A3760 | TGY | `A3760ZHS7BZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a3760-6.1.162.conf` | verified in QEMU |
| Galaxy A37 | SM-A376B | EUX | `A376BXXS7BZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a376b-6.1.162.conf` | verified in QEMU |
| Galaxy A37 | SM-A376E | INS | `A376EXXS7BZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a376e-6.1.162.conf` | verified in QEMU |
| Galaxy A37 | SM-A376N | KOO | `A376NKSS4BZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a376n-6.1.162.conf` | verified in QEMU |
| Galaxy A37 | SM-A376U | TMB | `A376USQS7BZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a376u-6.1.162.conf` | verified in QEMU |
| Galaxy A37 | SM-A376W | XAC | `A376WVLS7BZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a376w-6.1.162.conf` | verified in QEMU |
| Galaxy A55 | SM-A5560 | TGY | `A5560ZHSJEZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a5560-6.1.162.conf` | verified in QEMU |
| Galaxy A55 | SM-A556B | EUX | `A556BXXSJEZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a556b-6.1.162.conf` | verified in QEMU |
| Galaxy A55 | SM-A556E | INS | `A556EXXSJEZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a556e-6.1.162.conf` | verified in QEMU |
| Galaxy A55 | SM-A556S | SKC | `A556SKSSCEZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a556s-6.1.162.conf` | verified in QEMU |

### Galaxy A27 and A36 — 6.6.118 (Android 17)

| Device | Model | CSC | Factory build | Security patch | Profile | Status |
|---|---|---|---|---|---|---|
| Galaxy A27 | SM-A2760 | TGY | `A2760ZHS4BZK4` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a2760-6.6.118.conf` | verified in QEMU |
| Galaxy A27 | SM-A276B | EUX | `A276BXXS4BZK4` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a276b-6.6.118.conf` | verified in QEMU |
| Galaxy A27 | SM-A276U | CCT | `A276USQS4BZK5` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a276u-6.6.118.conf` | verified in QEMU |
| Galaxy A36 | SM-A3660 | TGY | `A3660ZHSBDZK4` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a3660-6.6.118.conf` | verified in QEMU |
| Galaxy A36 | SM-A366B | EUX | `A366BXXSDDZK4` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a366b-6.6.118.conf` | verified in QEMU |
| Galaxy A36 | SM-A366E | INS | `A366EXXSDDZK5` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a366e-6.6.118.conf` | verified in QEMU |
| Galaxy A36 | SM-A366N | KOO | `A366NKSSADZK3` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a366n-6.6.118.conf` | verified in QEMU |
| Galaxy A36 | SM-A366U | TMB | `A366USQSBDZK4` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a366u-6.6.118.conf` | verified in QEMU |
| Galaxy A36 | SM-A366W | XAC | `A366WVLSBDZK4` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a366w-6.6.118.conf` | verified in QEMU |

### Galaxy A25, A26, A34 and A56 — 6.6.127 (Android 17)

| Device | Model | CSC | Factory build | Security patch | Profile | Status |
|---|---|---|---|---|---|---|
| Galaxy A25 | SM-A2560 | TGY | `A2560ZHUDFZJ8` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a2560-6.6.127.conf` | verified in QEMU |
| Galaxy A25 | SM-A256B | EUX | `A256BXXUEFZJ8` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a256b-6.6.127.conf` | verified in QEMU |
| Galaxy A25 | SM-A256E | INS | `A256EXXUEFZJ8` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a256e-6.6.127.conf` | verified in QEMU |
| Galaxy A25 | SM-A256N | KOO | `A256NKSSBFZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a256n-6.6.127.conf` | verified in QEMU |
| Galaxy A25 | SM-A256U | CCT | `A256USQUEFZJ8` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a256u-6.6.127.conf` | verified in QEMU |
| Galaxy A26 | SM-A266M | ZTO | `A266MUBUCDZJ5` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a266m-6.6.127.conf` | verified in QEMU |
| Galaxy A34 | SM-A3460 | TGY | `A3460ZHSGGZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a3460-6.6.127.conf` | verified in QEMU |
| Galaxy A34 | SM-A346B | EUX | `A346BXXSIGZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a346b-6.6.127.conf` | verified in QEMU |
| Galaxy A34 | SM-A346E | INS | `A346EXXSHGZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a346e-6.6.127.conf` | verified in QEMU |
| Galaxy A34 | SM-A346M | ZTO | `A346MUBUHGZJ8` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a346m-6.6.127.conf` | verified in QEMU |
| Galaxy A34 | SM-A346N | KOO | `A346NKSSGGZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a346n-6.6.127.conf` | verified in QEMU |
| Galaxy A56 | SM-A5660 | TGY | `A5660ZHSFDZK1` | — | `conf/cve-2026-98260/samsung/samsung-a5660-6.6.127.conf` | verified in QEMU |
| Galaxy A56 | SM-A566B | EUX | `A566BXXSFDZK1` | — | `conf/cve-2026-98260/samsung/samsung-a566b-6.6.127.conf` | verified in QEMU |
| Galaxy A56 | SM-A566E | INS | `A566EXXSFDZK2` | — | `conf/cve-2026-98260/samsung/samsung-a566e-6.6.127.conf` | verified in QEMU |
| Galaxy A56 | SM-A566S | SKC | `A566SKSSBDZK1` | — | `conf/cve-2026-98260/samsung/samsung-a566s-6.6.127.conf` | verified in QEMU |
| Galaxy A56 | SM-A566W | XAC | `A566WVLSCDZK1` | — | `conf/cve-2026-98260/samsung/samsung-a566w-6.6.127.conf` | verified in QEMU |

### Galaxy A07, A15, A16, A17, A24 and A57 — 6.12.69 (Android 17)

| Device | Model | CSC | Factory build | Security patch | Profile | Status |
|---|---|---|---|---|---|---|
| Galaxy A07 | SM-A075F | XSG | `A075FXXS7DZK3` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a075f-6.12.69.conf` | verified in QEMU |
| Galaxy A07 | SM-A075M | ZTO | `A075MUBU7DZJ5` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a075m-6.12.69.conf` | verified in QEMU |
| Galaxy A07 | SM-A077F | XSG | `A077FXXS2BZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a077f-6.12.69.conf` | verified in QEMU |
| Galaxy A15 | SM-A155F | EUX | `A155FXXUCFZJ4` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a155f-6.12.69.conf` | verified in QEMU |
| Galaxy A15 | SM-A155M | ZTO | `A155MUBUCFZJ4` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a155m-6.12.69.conf` | verified in QEMU |
| Galaxy A15 | SM-A155N | KOO | `A155NKSSCEZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a155n-6.12.69.conf` | verified in QEMU |
| Galaxy A16 | SM-A165F | EUX | `A165FXXUBEZJ7` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a165f-6.12.69.conf` | verified in QEMU |
| Galaxy A16 | SM-A165M | ZTO | `A165MUBUBEZJ7` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a165m-6.12.69.conf` | verified in QEMU |
| Galaxy A16 | SM-A165N | KOO | `A165NKSS9EZK1` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a165n-6.12.69.conf` | verified in QEMU |
| Galaxy A17 | SM-A175F | EUX | `A175FXXU7DZJ3` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a175f-6.12.69.conf` | verified in QEMU |
| Galaxy A17 | SM-A175N | KOO | `A175NKSS8DZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a175n-6.12.69.conf` | verified in QEMU |
| Galaxy A24 | SM-A245N | KOO | `A245NKSSBGZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a245n-6.12.69.conf` | verified in QEMU |
| Galaxy A57 | SM-A5760 | TGY | `A5760ZHS7BZK1` | — | `conf/cve-2026-98260/samsung/samsung-a5760-6.12.69.conf` | verified in QEMU |
| Galaxy A57 | SM-A576B | EUX | `A576BXXS7BZK1` | — | `conf/cve-2026-98260/samsung/samsung-a576b-6.12.69.conf` | verified in QEMU |
| Galaxy A57 | SM-A576S | SKC | `A576SKSS4BZK1` | — | `conf/cve-2026-98260/samsung/samsung-a576s-6.12.69.conf` | verified in QEMU |
| Galaxy A57 | SM-A576U | TMB | `A576USQS5BZK1` | — | `conf/cve-2026-98260/samsung/samsung-a576u-6.12.69.conf` | verified in QEMU |
| Galaxy A57 | SM-A576W | XAC | `A576WVLS7BZK1` | — | `conf/cve-2026-98260/samsung/samsung-a576w-6.12.69.conf` | verified in QEMU |

### Galaxy A06, A07 and A15 — 6.18.21 (Android 17)

| Device | Model | CSC | Factory build | Security patch | Profile | Status |
|---|---|---|---|---|---|---|
| Galaxy A06 | SM-A066B | XME | `A066BXXU8DZJ7` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a066b-6.18.21.conf` | verified in QEMU |
| Galaxy A06 | SM-A066E | XSG | `A066EXXU8DZJ7` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a066e-6.18.21.conf` | verified in QEMU |
| Galaxy A06 | SM-A066M | ZTO | `A066MUBU9DZJ7` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a066m-6.18.21.conf` | verified in QEMU |
| Galaxy A07 | SM-A076B | XME | `A076BXXS6CZK4` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a076b-6.18.21.conf` | verified in QEMU |
| Galaxy A07 | SM-A076E | XSG | `A076EXXU5CZJ5` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a076e-6.18.21.conf` | verified in QEMU |
| Galaxy A07 | SM-A076M | ZTO | `A076MXXU5CZJ5` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a076m-6.18.21.conf` | verified in QEMU |
| Galaxy A15 | SM-A1560 | TGY | `A1560ZHUAFZJC` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a1560-6.18.21.conf` | verified in QEMU |
| Galaxy A15 | SM-A156B | EUX | `A156BXXUBFZJC` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a156b-6.18.21.conf` | verified in QEMU |
| Galaxy A15 | SM-A156E | INS | `A156EDXUAFZJC` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a156e-6.18.21.conf` | verified in QEMU |
| Galaxy A15 | SM-A156L | LUC | `A156LKSSBEZK2` | 2026-11 | `conf/cve-2026-98260/samsung/samsung-a156l-6.18.21.conf` | verified in QEMU |
| Galaxy A15 | SM-A156M | ZTO | `A156MUBUAFZJC` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a156m-6.18.21.conf` | verified in QEMU |
| Galaxy A15 | SM-A156U | TMB | `A156USQUDFZJD` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a156u-6.18.21.conf` | verified in QEMU |
| Galaxy A15 | SM-A156W | XAC | `A156WVLUCFZJD` | 2026-10 | `conf/cve-2026-98260/samsung/samsung-a156w-6.18.21.conf` | verified in QEMU |

The 6.1.162 Exynos builds (S24, S24+, S24 FE and the reference S26 Ultra)
report the same `uname -r`, `6.1.162-android14-11`, with no model suffix, so
the release string alone cannot pick between their profiles. A Samsung conf
that sets `device_model` (and `android_release`) is selected only when
`ro.product.model` matches — the S24 FE profile pins those two fields — while
unpinned confs (like `samsung-s26u`) keep working as the release-only fallback
for the older single-profile Samsung builds.

The same collision shapes the A-series. The A37 and A55 6.1.162 builds also
report a bare `6.1.162-android14-11`, so their ten profiles share a
`release_prefix` and `device_model` is the only discriminator; the 6.6.118 A27
and A36 builds likewise share one prefix per family pair. Where the suffix
*is* present it carries the model (`abogkiA066BXXU8DZJ7-4k`), which is why
every A-series `release_prefix` is pinned to the whole banner.

## Xiaomi and Redmi

### Redmi Note 15 Pro series — 6.1.138 (4K)

| Device | Codename | Factory build | Android build ID | Security patch | Profile | Status |
|---|---|---|---|---|---|---|
| Redmi Note 15 Pro+ 5G | `flourite` | `OS3.0.318.0.WPRCNXM` | — | — | `conf/cve-2026-98260/6.1.138-android14-11-g0c3d559bcd85-ab14529422.conf` | verified in QEMU |
| Redmi Note 15 Pro 5G | `lapis` | `OS3.0.309.0.WPPCNXM` | — | — | `conf/cve-2026-98260/6.1.138-android14-11-g51f8c580613d-ab13911623.conf` | verified in QEMU |

### Xiaomi 15, Redmi Note 15 and Redmi Note 17 — 6.6.118 (4K)

| Device | Codename | Factory build | Android build ID | Security patch | Profile | Status |
|---|---|---|---|---|---|---|
| Xiaomi 15 | `dada` | `OS3.0.307.0.WOCCNXM` | — | — | `conf/cve-2026-98260/6.6.118-android15-8-gc44b714366cc-abogki519650608-4k.conf` | verified in QEMU |
| Xiaomi 15 | `dada` | `OS4.0.0.11.XOCMIXM` (global, Android 17) | `CP2A.260605.016` | 2026-09-01 | `conf/cve-2026-98260/6.6.118-android15-8-g0908354dac1b-ab16143355-4k.conf` | verified in QEMU |
| Xiaomi 15T Pro | `klimt` | `OS4.0.2.0.XOSMIXM` (global, Android 17) | — | — | `conf/cve-2026-98260/6.6.118-android15-8-g0908354dac1b-ab16143355-4k.conf` | shared OS4 profile; boots without the vendor task extension (`0x12c0`), which the runtime scan accepts |
| Redmi Turbo 4 Pro / POCO F7 | `onyx` | `OS4.0.4.0.XOLCNXM` | — | — | `conf/cve-2026-98260/6.6.118-android15-8-g0908354dac1b-ab16143355-4k.conf` | verified in QEMU |
| Redmi Note 15 5G | `kunzite` | `OS3.0.304.0.WPQCNXM` | — | — | `conf/cve-2026-98260/6.6.118-android15-8-ge56cf6b09cca-ab15511674-4k.conf` | verified in QEMU |
| Redmi Turbo 4 Pro / POCO F7 | `onyx` | `OS3.0.303.0.WOLMIXM` | — | — | `conf/cve-2026-98260/6.6.118-android15-8-ge56cf6b09cca-ab15511674-4k.conf` | verified in QEMU |
| Redmi Turbo 4 Pro / POCO F7 | `onyx` | `OS3.0.304.0.WOLMIXM` | `BP2A.250605.031.A3` | 2026-10-01 | `conf/cve-2026-98260/6.6.118-android15-8-ge56cf6b09cca-ab15511674-4k.conf` | verified in QEMU |
| Redmi Note 17 5G | `mist` | `OS3.0.311.0.WPUCNXM` | — | — | `conf/cve-2026-98260/6.6.118-android15-8-g666ad52b8230-ab15657065-4k.conf` | verified in QEMU |
| Redmi Note 17 Pro 5G | `iolite` | `OS3.0.314.0.WDQCNXM` | — | — | `conf/cve-2026-98260/6.6.118-android15-8-gb9cc6ec16bc8-abogki536571621-4k.conf` | verified in QEMU |

### Redmi Note 15 and Note 17 — standalone payloads

These models do not ship the shared payloads above, so each has its own
profile.

| Device | Codename | Factory build | Android build ID | Security patch | Kernel | Profile | Status |
|---|---|---|---|---|---|---|---|
| Redmi Note 15 4G | `spinel` | `OS3.0.303.0.WPGMIXM` | — | — | `6.12.69` | `conf/cve-2026-98260/6.12.69-android16-6-g014ca48a80ee-ab15889839-4k.conf` | verified in QEMU |
| Redmi Note 15 Pro 4G | `charoite` | `OS3.0.304.0.WPFMIXM` | — | — | `6.12.30` | `conf/cve-2026-98260/6.12.30-android16-5-g6e872b4863d6-ab13847919-4k.conf` | verified in QEMU |
| Redmi Note 17 4G | `zephyr` | `OS3.0.311.0.WBUMIXM` | — | — | `5.15.194` | `conf/cve-2026-98260/unsupported/5.15.194-android13-8-00015-gf5526d1116e5-ab15004895.conf` | unsupported by configuration |
| Redmi Note 17 Pro Max 5G | `brussels` | `OS3.0.311.0.WDRMIXM` | — | — | `6.12.69` | `conf/cve-2026-98260/6.12.69-android16-6-g586bfab1b9c5-abogki537510563-4k.conf` | verified in QEMU |

### Redmi Note 13, Redmi K70/K80/K100, Xiaomi 14/14T/15T/17T — Nov 2026 batch

Each row is one factory kernel; the profile serves every device whose
decompressed `Image` is byte-identical, so one conf can cover several models.
Full F1–F11 evidence is in [`PORT_LOG.md`](../PORT_LOG.md).

| Device | Codename | Factory build | Kernel | Profile | Status |
|---|---|---|---|---|---|
| Redmi K100 Pro / POCO F9 Pro | `athens` | `OS4.0.6.0.XPICNXM` | `6.12.69` | `conf/cve-2026-98260/6.12.69-android16-6-g0a1dc0413ec7-ab16271006-4k.conf` | verified in QEMU |
| Redmi K100 Pro Max / POCO F9 Ultra | `songyuan` | `OS4.0.8.0.XGNCNXM` | `6.12.69` | same as above | verified in QEMU |
| Xiaomi 17T Pro | `warhol` | `OS4.0.5.0.XPSCNXM` | `6.12.69` | same as above | verified in QEMU |
| Xiaomi 15 Pro | `haotian` | `OS4.0.4.0.XOBCNXM` | `6.6.118` | `conf/cve-2026-98260/6.6.118-android15-8-gf72a02f47f4b-abogki551678766-4k.conf` | verified in QEMU |
| Redmi K80 Pro | `miro` | `OS4.0.3.0.XOMCNXM` | `6.6.118` | same as above | verified in QEMU |
| Xiaomi 15 Ultra | `xuanyuan` | `OS4.0.4.0.XOACNXM` | `6.6.118` | same as above | verified in QEMU |
| Xiaomi 15T Pro | `klimt` | `OS3.0.342.0.XOSEUXM` | `6.6.118` | `conf/cve-2026-98260/6.6.118-android15-8-g30c6145e49e0-ab15416827-4k.conf` | verified in QEMU |
| Xiaomi 17T / Redmi Turbo 5 | `chagall` / `klee` | `OS4.0.5.0.XPTCNXM` / `OS4.0.5.0.XPJCNXM` | `6.6.118` | `conf/cve-2026-98260/6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k.conf` (shared with OnePlus 13) | verified in QEMU |
| Xiaomi 14 Ultra | `aurora` | `OS3.0.308.0.WNACNXM` | `6.1.157` | `conf/cve-2026-98260/6.1.157-android14-11-g2b8d37d00a12-mi.conf` | verified in QEMU |
| Redmi K80 / POCO F7 Pro | `zorn` | `OS4.0.3.0.XOKCNXM` | `6.1.157` | `conf/cve-2026-98260/6.1.157-android14-11-g2de7246565ac-mi.conf` | verified in QEMU |
| MIX Fold 4 | `goku` | `OS3.0.310.0.WNVCNXM` | `6.1.157` | `conf/cve-2026-98260/6.1.157-android14-11-g5655d633b31a-mi.conf` | verified in QEMU |
| Redmi K70E / POCO X6 Pro | `duchamp` | `OS3.0.305.0.WNLCNXM` | `6.1.138` | `conf/cve-2026-98260/6.1.138-android14-11-g6ab8c9a86a33-ab14396278.conf` | verified in QEMU |
| Xiaomi 14T Pro / Redmi K70 Ultra | `rothko` | `OS3.0.308.0.WNNCNXM` | `6.1.138` | same as above | verified in QEMU |
| Xiaomi 14T | `degas` | `OS3.0.304.0.WNERUXM` | `6.1.138` | `conf/cve-2026-98260/6.1.138-android14-11-g44bda9e8f6e9-ab13792638.conf` | verified in QEMU |
| Redmi K70 / POCO F6 Pro | `vermeer` | `OS3.0.308.0.WNKCNXM` | `5.15.194` | `conf/cve-2026-98260/unsupported/5.15.194-android13-8-00019-gf4321180a397-ab15212794.conf` | unsupported by configuration |
| Redmi Note 13 Pro+ 5G | `zircon` | `OS3.0.305.0.WNOCNXM` | `5.15.194` | `conf/cve-2026-98260/unsupported/5.15.194-android13-8-00038-g853eb7b6b965-ab15936612.conf` | unsupported by configuration |
| Redmi Note 13 Pro 5G / POCO X6 5G | `garnet` | `OS3.0.306.0.WNRCNXM` | `5.10.236` | `conf/cve-2026-98260/unsupported/5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284.conf` | unsupported by configuration |

The three Xiaomi 5.x kernels in this table — plus `zephyr` (Redmi Note 17 4G,
`5.15.194`) in the standalone-payload table above — have
`CONFIG_POSIX_TIMERS=y` but no `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` in the
config embedded in their factory `Image`; the status legend above explains
the consequence. The four are the whole 5.10/5.15 group: every 6.x kernel in
this batch has the option `=y` and is supported.

### Xiaomi 17 series — 6.12.69 (4K)

| Device | Codename | Factory build | Android build ID | Security patch | Kernel build | Status |
|---|---|---|---|---|---|---|
| Xiaomi 17 Pro Max | `popsicle` | `OS4.0.5.0.XPBCN` | — | — | `...-abogki558343811` | verified in QEMU |
| Xiaomi 17 | `pudding` | `OS4.0.5.0.XPCCNXM` | — | — | `...-abogki561813157` | verified in QEMU |
| Xiaomi 17 Pro | `pandora` | `OS4.0.5.0.XBLCNXM` | — | — | `...-abogki561813157` | verified in QEMU |
| Xiaomi 17 Ultra | `nezha` | `OS4.0.5.0.XPACNXM` | — | — | `...-abogki561813157` | verified in QEMU |
| Xiaomi 17 Max | `byron` | `OS4.0.3.0.XAFCNXM` | — | — | `...-abogki561813157` | verified in QEMU |

Profiles:

- `conf/cve-2026-98260/6.12.69-android16-6-g43b5ab7e247d-abogki558343811-4k.conf`
- `conf/cve-2026-98260/6.12.69-android16-6-g43b5ab7e247d-abogki561813157-4k.conf`

### Xiaomi 18 series and Pad 9 Pro Max — 6.18.21 (4K)

| Device | Codename | Factory build | Android build ID | Security patch | Profile | Status |
|---|---|---|---|---|---|---|
| Xiaomi 18 Pro | `hongkong` | `OS4.0.29.0.XFRCN` | — | — | `conf/cve-2026-98260/6.18.21-android17-5-g284297031c53-abogki555938958-4k.conf` | verified in QEMU |
| Xiaomi 18 Pro Max | `madrid` | `OS4.0.27.0.XEOCN` | — | — | same as above | verified in QEMU |
| Xiaomi 18 Fold | `lhasa` | `OS4.0.26.0.XPNCNXM` | — | — | `conf/cve-2026-98260/6.18.21-android17-5-g805aa6adea19-abogki565292102-4k.conf` | verified in QEMU |
| Xiaomi Pad 9 Pro Max | `yingtian` | `OS4.0.16.0.XBMCNXM` | — | — | same as above | verified in QEMU |

## OPPO

### OnePlus 13 — 6.6.118 (4K)

Full port from the factory `boot.img` (there is a factory image for this one in
the port workspace, unlike the imported profiles below).

| Device | Model | Factory build | Android build ID | Security patch | Kernel | Profile | Status |
|---|---|---|---|---|---|---|---|
| OnePlus 13 | CPH2653 | `17.0.0.102(EX01)` | — | — | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` | `conf/cve-2026-98260/6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k.conf` | **tested** (hardware 2026-11-27) |

### Find X8 and Find X9 — December 2026 factory-image batch

`boot`/`init_boot`/`vendor_boot`/`dtbo` were pulled from each device's own
update server; every profile below is derived from that factory `boot.img`
with `scripts/derive_conf.py`. Eleven OPPO images carry four distinct kernels
(the Find X9 line is one payload). Each distinct kernel was booted from its
factory `Image` in QEMU and the shipped binary ran F7-F11 as uid 2000.

| Device | Model | Vendor build | Kernel | Profile | Status |
|---|---|---|---|---|---|
| OPPO Find X8 | CPH2651 | `CPH2651_11.C.15_2150_202608062332` | `6.6.118-android15-8-gebdfad32d749-ab15099304-4k` | `conf/cve-2026-98260/6.6.118-android15-8-gebdfad32d749-ab15099304-4k.conf` | verified in QEMU |
| OPPO Find X8 Pro | CPH2659 | `CPH2659_11.F.20_2200_202611091332` | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` | `conf/cve-2026-98260/6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k.conf` | verified in QEMU |
| OPPO Find X8 (CN) | PKB110 | `PKB110_11.F.41_2410_202611091934` | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` | `conf/cve-2026-98260/6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k.conf` | verified in QEMU |
| OPPO Find X8 Pro (CN) | PKC110 | `PKC110_11.F.20_2200_202611091907` | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` | `conf/cve-2026-98260/6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k.conf` | verified in QEMU |
| OPPO Find X8s (CN) | PKT110 | — | `6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k` | `conf/cve-2026-98260/6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k.conf` | verified in QEMU (re-derived from the byte-identical PKJ110 Image) |
| OPPO Find X8 Ultra (CN) | PKJ110 | `PKJ110_11.F.27_2270_202610072350` | `6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k` | `conf/cve-2026-98260/6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k.conf` | verified in QEMU |
| OPPO Find X9 | CPH2797 | `CPH2797_11.C.40_1400_202611051702` | `6.12.69-android16-6-g5fd39602326e-ab16372235-4k` | `conf/cve-2026-98260/6.12.69-android16-6-g5fd39602326e-ab16372235-4k.conf` | verified in QEMU |
| OPPO Find X9 Pro | CPH2791 | `CPH2791_11.C.67_1670_202610290439` | `6.12.69-android16-6-g5fd39602326e-ab16372235-4k` | `conf/cve-2026-98260/6.12.69-android16-6-g5fd39602326e-ab16372235-4k.conf` | verified in QEMU |
| OPPO Find X9 (CN) | PLG110 | `PLG110_11.C.67_1670_202610290441` | `6.12.69-android16-6-g5fd39602326e-ab16372235-4k` | `conf/cve-2026-98260/6.12.69-android16-6-g5fd39602326e-ab16372235-4k.conf` | verified in QEMU |
| OPPO Find X9 Pro (CN) | PLJ110 | `PLJ110_11.C.63_1630_202611040042` | `6.12.69-android16-6-g5fd39602326e-ab16372235-4k` | `conf/cve-2026-98260/6.12.69-android16-6-g5fd39602326e-ab16372235-4k.conf` | verified in QEMU |
| OPPO Find X9 Ultra | CPH2841 | `CPH2841_11.C.12_1120_202611051008` | `6.12.69-android16-6-g5fd39602326e-ab16372235-4k` | `conf/cve-2026-98260/6.12.69-android16-6-g5fd39602326e-ab16372235-4k.conf` | verified in QEMU |
| OPPO Find X9s | CPH2671 | `CPH2671_11.C.93_1930_202609102128` | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` | `conf/cve-2026-98260/6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k.conf` | verified in QEMU |

### Imported OPPO vendor profiles

No factory image for these in the port workspace, so they could not be booted
in QEMU; see the notes.

| Device | Model | Android build ID | Security patch | Kernel | Profile | Status |
|---|---|---|---|---|---|---|
| OPPO Pad mini | OPD2515 | — | — | `6.12.58-android16-6-g7704a1ae279b-ab15213644-4k` | `conf/cve-2026-98260/6.12.58-android16-6-g7704a1ae279b-ab15213644-4k.conf` | untested |
| OPPO Pad mini | OPD2515 | — | — | `6.12.69-android16-6-g242e1a07f878-ab15865446-4k` | `conf/cve-2026-98260/6.12.69-android16-6-g242e1a07f878-ab15865446-4k.conf` | untested |

## vivo

### X200 series, iQOO 13 and X Fold5 — December 2026

Seven full packages from `sysupgrade.vivo.com.cn`; the X200 family shares one
kernel, and X Fold5 is the only 6.1 build here. Its release carries
`-maybe-dirty`, so that profile lives under `conf/cve-2026-98260/dirty/` with an identity pin.
All four distinct kernels were booted from their factory `Image` in QEMU and
ran F7-F11 as uid 2000.

| Device | Model | Vendor build | Kernel | Profile | Status |
|---|---|---|---|---|---|
| vivo X200 | PD2415 | `16.1.13.1.W10.V000L1` | `6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k` | `conf/cve-2026-98260/6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k.conf` | verified in QEMU |
| vivo X200 Pro | PD2405 | `16.1.25.1.W10.V000L1` | `6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k` | `conf/cve-2026-98260/6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k.conf` | verified in QEMU |
| vivo X200 Pro mini | PD2419 | `16.1.13.1.W10.V000L1` | `6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k` | `conf/cve-2026-98260/6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k.conf` | verified in QEMU |
| vivo X200s | PD2458 | `16.1.13.1.W10.V000L1` | `6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k` | `conf/cve-2026-98260/6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k.conf` | verified in QEMU |
| vivo X200 Ultra | PD2454 | `16.1.20.8.W10.V000L1` | `6.6.127-android15-8-g468e81627094-abogki530796776-4k` | `conf/cve-2026-98260/6.6.127-android15-8-g468e81627094-abogki530796776-4k.conf` | verified in QEMU |
| iQOO 13 | PD2408 | `16.1.19.14.W10.V000L1` | `6.6.127-android15-8-g24b70dd1cb81-abogki543627741-4k` | `conf/cve-2026-98260/6.6.127-android15-8-g24b70dd1cb81-abogki543627741-4k.conf` | verified in QEMU |
| vivo X Fold5 | PD2436 | `17.2.13.20.W10.V000L1` | `6.1.172-android14-11-maybe-dirty` | `conf/cve-2026-98260/dirty/6.1.172-android14-11-maybe-dirty.conf` | verified in QEMU |

## Honor

### MagicPad 4 — MagicOS 11.0.0.105 (C431), 6.12.58 (4K)

The global and the China SKU of the same tablet are on different kernel
branches; only the global build is ported. Its base, cust and preload packages
are three separate zips on the anonymous Honor CDN, so the profile records the
base package's build string.

| Device | Model | Factory build | Security patch | Kernel | Profile | Status |
|---|---|---|---|---|---|---|
| HONOR MagicPad 4 | YLE-W09 (EEA) | `11.0.0.105(C431E10R103P1H2)` | `2026-09-01` | `6.12.58-android16-6-g09eda8c8505a-ab15950084-4k` | `conf/cve-2026-98260/6.12.58-android16-6-g09eda8c8505a-ab15950084-4k.conf` | verified in QEMU |

The China SKU (`YLE-W00`, `11.0.0.125(C00E2R104P1)`) is a sibling reference
only: same board (`YLE`), same `task_struct`/`cred`/`k_itimer` geometry, but a
different kernel (`6.12.81-android16-6-g890797cbdad4-abogki586174351-4k`) with
its own banner and addresses, so it needs its own derivation before it can
ship.

## realme

| Device | Model | Factory build | Android build ID | Security patch | Kernel | Profile | Status |
|---|---|---|---|---|---|---|---|
| realme (CN) | RMX6699 | 16.0.0.263 | `AP3A.240617.008` | — | `6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k` | `conf/cve-2026-98260/6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k.conf` | untested |

## Meizu

These devices use `conf/cve-2026-98260/dirty/*.conf` because their release string is not
unique to one vendor build. The app also matches `device_model`,
`android_release` and `sdk_int` before using the profile.

| Device | Model | Android | Android build ID | Security patch | Kernel | Profile | Status |
|---|---|---|---|---|---|---|---|
| Meizu 21 Pro | MEIZU 21 Pro | 16 (SDK 36) | `BQ2A.251016.001-BP2A.250605.031.A3` | — | `6.1.25-android14-11-maybe-dirty` | `conf/cve-2026-98260/dirty/6.1.25-android14-11-maybe-dirty.conf` | untested |
| Meizu 22 | MEIZU 22 | 16 (SDK 36) | `BQ2A.251016.001-BP2A.250605.031.A3` | — | `6.6.66-android15-8-maybe-dirty-4k` | `conf/cve-2026-98260/dirty/6.6.66-android15-8-maybe-dirty-4k.conf` | untested |

Both run Flyme 12.6.0.0A.

## Detailed notes

### Build ID and security patch columns

The `Android build ID` column is `ro.build.id` and the `Security patch`
column is `ro.build.version.security_patch`. A `—` cell means the vendor does
not publish the value for that build; read the real value on a device with
`adb shell getprop`. Sources per vendor:

- **Google** — the factory build already is the `ro.build.id` (fetched from
  the [factory images](https://developers.google.com/android/images) page),
  and the patch date follows the AOSP build-ID date convention
  (`CP3A.261005.005` -> 2026-10-05), cross-checked against the
  [codenames, tags and build numbers](https://source.android.com/docs/setup/about/build-numbers)
  page.
- **Samsung** — patch dates come from the SamMobile firmware pages and
  [doc.samsungmobile.com](https://doc.samsungmobile.com) for each PDA string.
  Samsung publishes no `ro.build.id` outside the device; the A15 5G value
  comes from the `ro.build.fingerprint` captured in
  [PORT_LOG.md](../PORT_LOG.md).
- **Xiaomi, Redmi and OPPO** — HyperOS and ColorOS publish neither the
  `ro.build.id` nor a per-build patch date in a fetchable source, so both
  columns are `—`.
- **realme and Meizu** — the build IDs come from the `ro.build.fingerprint`
  lines recorded in the matching `conf/*.conf` headers (`AP3A.240617.008`
  for realme; Meizu concatenates its Flyme base ID with the AOSP ID, giving
  `BQ2A.251016.001-BP2A.250605.031.A3`). Neither vendor publishes the patch
  date for these builds separately, so those cells are `—`.

### Verification levels and known gaps

- **tested** means a cold boot, a settled device and the full chain ran on
  hardware. The Pixel 7a (`CP3A.261005.002.A1`), the Pixel 9a
  (`CP3A.261005.005`), the Pixel 10a (`CP3A.261005.005`), the Pixel 6a
  (`CP4A.261205.008.B2`), the Pixel 10 Pro (`CP4A.261205.008.B3`) and the
  OnePlus 13 (`17.0.0.102(EX01)`) meet that bar.
- **verified in QEMU** means F7-F11 passed against the unmodified factory
  kernel (or a throwaway vendor-hook-patched `Image` where the factory kernel
  calls Knox/RKP, noted under Samsung). F12 (`permissive`) and F13 (`fake`)
  cannot run there because the initramfs has no SELinux policy and no KernelSU.
  A QEMU pass is not a hardware substitute.
- **untested** rows fall into two groups: profiles whose factory artifacts are
  in the workspace but that have no hardware run, and imported profiles with no
  factory artifact in the workspace (most of the OPPO, realme and Meizu rows),
  which could not even join the QEMU mass run.
- If your device is in a table but its status is untested, check the `kernel=`
  line first (the app runs `timer --conf ... target` and logs it) and compare
  it with the conf you intend to use. Do not run the exploit on a kernel that
  does not match. A device with no matching conf is refused instead of falling
  back to another profile.

### Google Pixel

- The 6.1.162 rows all ship the same GKI kernel payload. The 4K `boot.img`
  kernel is byte-identical (16,637,222 bytes) across all 17 devices, so this is
  the same binary, not merely the same version string.
- Devices whose factory image also ships a `kernel_16k` (Pixel 8, 8 Pro, 8a, 9,
  9 Pro, 9 Pro XL, 9a and 10a) can boot the 16K-page build of that same kernel.
  Those images are byte-identical too and share the 4K kernel's release string,
  so they have a separate profile selected by `sysconf(_SC_PAGESIZE)`. The
  Pixel 9a 16K image was verified end-to-end in QEMU as well.
- The Pixel 10a (`stallion`) was run on hardware with the 6.1.162 profile
  on 2026-11-28: KernelSU Manager reported `Working [Jailbreak mode]`,
  `Version: 32680-5 (Custom)`, `LKM` on build `CP3A.261005.005` with the
  matching `6.1.162-android14-11-g9dd05ae3a1de-ab16261587` banner. The
  manager showed SELinux `Enforcing` at the time of the screenshot, so this
  run is evidence for the root chain and KSU load, not for F12
  (`permissive`). The November 6.1.172 row above remains QEMU-only.
- The Pixel 10 series (6.6.127) ships one byte-identical kernel payload
  (36,866,560 bytes, SHA-256
  `0226c3be4224b02884d4f9b332aee58ec06c65b2263265e80f2498332ef15c06`), so one
  profile covers all four devices. That 6.6.127 profile itself has not been
  flashed on physical Pixel 10 hardware; the December hardware run in this
  section is the 6.12.81 build.
- The Pixel 10 Pro `CP4A.261105.040.A1` (November 2026) image is the first
  6.12.81 build in the tree and the first Pixel 10-series build on a 6.12
  kernel. It carries **two** kernels: the 4K `boot.img` and a standalone
  `kernel_16k`. Unlike the 6.1.162 Pixel pair, the 16K payload's release string
  drops the `-4k` suffix, so the two profiles differ in their `release` keys as
  well as in `page_size`. Both pass F7–F11 in QEMU against the unmodified
  factory image.
- The Pixel 10 Pro XL (`mustang`) shares the November build with `blazer`
  (`android-info.txt` accepts `board=rango|deepspace|frankel|blazer|mustang`).
  The **December** factory images for all four devices were fetched and their
  kernels compared: `frankel`, `mustang` and `rango` are byte-identical to
  `blazer` (Image sha256 `5c77a4689aabaf62…`), so the December profile covers
  the series with that check done. The November build has not had it.
- The Pixel 11 series carries one byte-identical payload per page size on all
  four devices. October (6.12.69) covers only the 4K kernel (SHA-256
  `4417511834260f72c1b6a5bb9b9f809dfb6734b20fd7e8aa156c3c1f91f0f97b`).
  November (6.12.81) ships both a 4K `boot.img` kernel and a standalone
  `kernel_16k`; the 4K Image is
  `1b9514dd3e43a4a2d86f07787dc6334cea41d3918467316a62ab5e3596f4e4c3` and the
  16K Image is
  `5687a0ba8af2b632a97f315d113a8cd62f2674567d2f5c8b07d0337f03cca1a5`, each
  identical across the four factory images. The December build
  (`5233770fb27c5096…` / `684062cfe6b2c999…`) is likewise identical across the
  four, for both page sizes. The 16K banner drops `-4k`, so page size selects
  between the two profiles. `task_alloc_bytes` is `0x1750` on every 6.12.81
  one (`sizeof(task_struct) 0x1440` + the 784-byte vendor extension), and the
  6.1.172 profiles keep the factory `sizeof(task_struct) 0x12c0` because the
  task scanner accepts the `+ 0x310` the firmware adds.
- December 2026 is the first Pixel monthly recorded here where the 6.1 family
  splits: the Pixel 10a (`stallion`, build `.B4`) ships
  `6.1.172-android14-11-g7275f8d02a81-ab16585500` instead of the shared
  `…-g685790ab5382-ab16614533`. Both the 6.1.162 and the November 6.1.172
  releases used one binary for the whole family; December gives `stallion` its
  own build, so it has its own 4K and 16K profiles. The two payloads have the
  same layout (only four kallsyms variables differ), but the banner does not
  match, so the app picks the right one from `uname -r`.
- The December builds were run on hardware on 2026-12-04. The Pixel 6a
  (`bluejay`) ran `CP4A.261205.008.B2` with
  `6.1.172-android14-11-g685790ab5382-ab16614533`; the Pixel 10 Pro (`blazer`)
  ran `CP4A.261205.008.B3` with
  `6.12.81-android16-6-ge0dafbce8d5c-ab16588451-4k`. KernelSU-Next
  `v3.4.2 (33355-S)` reported `Working` with `Tracepoint` hooks on both,
  Android 17 and the 2026-12-05 security patch. Both screenshots show SELinux
  `Enforcing`, so they are evidence for the root chain and KernelSU late-load,
  not for F12 (`permissive`), and neither captured a `su -c id` transcript or
  measured the 10/10 cold-boot / 200-run reliability bar. The Pixel 6a is a
  4K device; the `-4k` suffix on the Pixel 10 Pro banner fixes that run to the
  4K profile as well.

### Samsung

- Samsung mode uses `conf/cve-2026-98260/samsung/*.conf`, the unified `fake` chain
  (`--samsung`), DEFEX `creds_fast_hash` clearing, a worker in `u:r:init:s0`,
  and a KernelSU `ksud` downloaded for that exact build, bind-mounted over
  `/system/bin/logcat` for KDP safety. The manager it pairs with is the one
  picked under **Settings -> KernelSU manager** (KernelSU v3.2.5 or
  diabl0w/KernelSU `samsung-v2.2`); the app refuses a manager from the other
  family instead of late-loading a module it cannot read.
- The S24 / S26 Ultra row is **untested** on purpose. Its constants were ported
  from the SamTimer reference 6.1.162 build, whose factory `boot.img` is not in
  the port workspace. Its generic `release_prefix = "6.1.162-android14-11"`
  also prefix-matches a different 6.1.162 image, so the QEMU harness booted a
  lookalike and failed base calibration. The row stays untested until the
  S24/S26 Ultra factory image is fetched and the constants re-derived.
- The A15 5G (`a15xzh`) is the first 5.15 Samsung profile: 4-byte `cred.usage`,
  `timer_alloc 0x108`, `task_alloc_bytes 0x1200`, `pcp_free = 1` and
  `ksu_kmi = "android13-5.15"`. Its factory kernel calls the Knox hypervisor,
  so the QEMU run used a throwaway patched `Image`; the constants still come
  from the unmodified factory artifacts. F7-F11 and the `--samsung fake` write
  chain were verified; F12/F13 need a device.
- The S23 profile pins the full `5.15.197-android13-8-34343818-abS911BXXUAGZIF`
  banner. The S23+ and S23 Ultra share the `34343818` build number but ship
  different `ab` strings and text layouts, so they are refused until each gets
  its own profile. Its QEMU run also used a throwaway patched `Image` because
  of Knox.
- The S23 FE (`s23fe`) is the first 5.10 and first Exynos profile: 5.10 has no
  `cred.ucounts`, so `cred_ucounts_off` is pinned onto the groups slot (`0x90`)
  and `init_ucounts` points at `ucounts_hashtable` (written, never
  dereferenced). `timer_alloc 0x108`, `task_alloc_bytes 0x1280`,
  `pcp_free = 1`, `ksu_kmi = "android12-5.10"`. Its factory kernel calls the
  Exynos secure monitor over `hvc`, so the QEMU run used a throwaway patched
  `Image`; the constants still come from the unmodified factory artifacts.
  F7-F11 and the `--samsung fake` write chain were verified, including the
  `unshare`/mount path; F12/F13 need a device.
- The S26 FE profile pins `6.6.127-android15-8-abogkiS741BXXS3AZK1-4k`. The
  S25 Edge profile (`p87b1ce1`) is the first S25-series one; the S25 family
  shares its kernel build, but the other S25 images embed a different firmware
  string and are refused rather than run against this profile. Both were
  verified in QEMU, including the DEFEX write chain; F12/F13 still need a
  device. The S25 Edge QEMU boot used the five-word vendor-hook shim described
  in its port section.

### Xiaomi and Redmi

- The 6.1.138 pair (`flourite`, `lapis`) share the 6.1 `__pi_` VA layout
  (`0xffffffc008...`) and the 4-byte `cred.usage`, but they are **different
  kernel payloads** with different `do_timer_create` call sites, so each has
  its own profile. Both set `pcp_free = 1`: 6.1 frees the order-1 slab through
  the PCP lists, so reclaim is also gated on `/proc/slabinfo`, the same gate
  used by the 6.1.162 Pixel profile.
- The 6.6.118 group has only two distinct text layouts: `dada` and `iolite`
  share a `do_timer_create` return at `0xffffffc080195d94`; `kunzite` and
  `mist` share `...d48`. `task_alloc_bytes` stays `0x12c0` for all four,
  because their `vendor_boot`/`dtb`/`dtbo` images carry no
  `android_arch_task_struct_size=` parameter.
- `onyx` (Redmi Turbo 4 Pro / POCO F7) needs no profile of its own: its
  builds are byte-identical to existing payloads. `OS3.0.303.0.WOLMIXM` and
  `OS3.0.304.0.WOLMIXM` both match `kunzite`
  (Image SHA-256 `81181e83…9db1126c`) and, like it, carry no vendor task-size
  parameter, so `task_alloc_bytes` is `0x12c0` — the two OS3 images are
  byte-identical to each other as well, and their `boot.img`s differ only in
  the AVB signature. `OS4.0.4.0.XOLCNXM` matches the `dada` OS4 build
  (`1073400e…c127195b`) and sets `android_arch_task_struct_size=512`, so
  `task_alloc_bytes` is `0x14c0`. All payloads were checked at the `Image`
  byte level, not just by `uname -r`; the shared confs select on release
  alone, so any build loads without a device-pinned profile.
- The reference port
  [`quyicheng03-boop/CVE-2026-98260-dada-android`](https://github.com/quyicheng03-boop/CVE-2026-98260-dada-android)
  is titled "dada" but was built for
  `6.6.118-...-gb9cc6ec16bc8-abogki536571621`, which is this repository's
  **iolite**. The kernel payload hashes match; the name in that project is a
  misnomer.
- The four standalone-payload Redmi Note 15/17 models do not ship the shared
  payloads above. `spinel` and `brussels` share a kernel version but not a
  payload, so they have separate profiles. `charoite` is 6.12.30 and has no
  landlock cred blob (`selinux_blob_off = 0`). The three 6.12 kernels carry
  `android_arch_task_struct_size=512`, giving `task_alloc_bytes = 0x1440 +
  0x200 = 0x1640`. `zephyr` is a 5.15 profile like the November-2026
  `vermeer`/`zircon`, all three sharing the 5.15 data block: 4-byte
  `cred.usage`, `timer_alloc 0x108`, no vendor-size extension so
  `task_alloc_bytes` stays `0x1200`, and `pcp_free = 1`.
- The Xiaomi 17 series is split by payload: `popsicle` has its own profile,
  while `pudding`, `pandora`, `nezha` and `byron` share a byte-identical
  `...-abogki561813157` payload (SHA-256
  `ed9e27aa606772d058684e023fcb2d3dca876505be90227cc8ca5e5d5b95622b`) and the
  upstream profile imported from `rikumi/TimerRoot`.
- The 6.18.21 profiles are the only ones with the 6.18 object layout:
  `sizeof(struct k_itimer)` grew to `0x180`, `cpu_timer` moved to `+0xe0`, and
  `timer_node_off` is `0xe0`. `task_alloc_bytes` is `0x1280 + 0x400 = 0x1680`,
  and `selinux_blob_off` is `0x10` because landlock contributes an 11-byte cred
  blob ahead of SELinux in the runtime `CONFIG_LSM` order. `hongkong`/`madrid`
  and `lhasa`/`yingtian` each share a byte-identical payload (SHA-256
  `0a3cf0d220490927ce1ee9db380adfdd20930fc0e602b97dd652d610bbe9d3fe` and
  `cde87cd70206f21db4359aa1148f5f68e693ffefb11108dffde99c07c8c5ad88`
  respectively).

### OPPO, vivo, realme, Honor and Meizu

- The OnePlus 13 (`CPH2653`, reported by the device as `OP5D55L1`, OxygenOS/
  ColorOS `17.0.0.102 (EX01)`) is a **full port** from its factory
  `boot.img`/`vendor_boot.img`: `timer_site 0xffffffc080195d48`,
  `copy_process_low21 0xab93c`, `task_alloc_bytes 0x12c0` (the image sets no
  `android_arch_task_struct_size=`), `selinux_blob_off 0x0`. It passes
  `validate_conf.py` with 0 errors, all of F7-F11 in QEMU as uid 2000, and
  F7-F11/F15 on the device itself: the shipped binary matched profile
  `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` at 4096-byte pages and
  completed the plant on the first attempt
  (`pair pfn` agreed, `slab_own=31`), reaching `uid=0 euid=0` and
  `setuid(0)=0` -> `resuid=0/0/0`. F12/F13 (permissive, KernelSU) were not
  exercised by that run.
- The December 2026 Find X8/X9 and vivo batch (tables above) comes from full
  factory OTAs fetched from each vendor's update server. Eighteen images carry
  eight distinct kernels (four OPPO, four vivo); the Find X9 line is one
  payload across five models and the X200 family one payload across four. Only
  the Find X9 line sets `android_arch_task_struct_size=512`, so its
  `task_alloc_bytes` is `0x1440 + 0x200 = 0x1640`; the X8 family and the vivo
  images set none (`0x12c0`), except X Fold5 (`0x1500`). All eighteen have
  `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`, 4K pages and a usable BTF, so none
  belong in `conf/cve-2026-98260/unsupported/`. Every distinct kernel was booted from its
  factory `Image` in QEMU; the shipped binary passed F7-F11 as uid 2000 and
  `selfcheck` on all seven new profiles.
- The OPPO/vivo batch also exposed a BTF trap: the vivo X Fold5 `Image` ships
  a `struct cred` BTF record of `0xb0`, but `cred_init` passes `0xb8` to
  `kmem_cache_create` and the live `prepare_creds` trace allocates
  `bytes_req=0xb8 bytes_alloc=0xc0` (`cred_jar` slabinfo object 192). Trusting
  BTF made the cred scan miss every allocation (F10 silently leaked nothing).
  When deriving `cred_req`, cross-check the `mov w1, #…` at `cred_init`
  against BTF; the trace is the final word.
- The Honor MagicPad 4 (`YLE-W09`, EEA `C431`) is the first Honor port. Its
  build string decomposes into three separate CDN packages, and only the base
  zip carries a kernel:
  `11.0.0.105(C431E10R103P1H2)` = base `YLE-LGRP12-OVS 11.0.0.105`
  (`v927915`), cust `YLE-W09-CUST 11.0.0.10(C431)` (`v914260`), preload
  `YLE-W09-PRELOAD 11.0.0.1(C431R103)` (`v914261`). The kernel member in
  `boot.img` is **uncompressed** (header v4), so the raw `Image` and `.BTF` come
  straight out with no LZ4/vmlinux round-trip. `posixtimer_init` passes
  `0x100`/flags `0x2100` to `__kmem_cache_create_args` (`timer_alloc 0x100`),
  `copy_process_low21 0x1d7440`, `task_alloc_bytes 0x1440 + 0x200 = 0x1640`,
  `selinux_blob_off 0x8`. It passes `selfcheck` with 0 failures and F7-F11 in
  QEMU as uid 2000. The China `YLE-W00` sibling is on 6.12.81 with a different
  banner and addresses and is not ported.
- The two Pad mini profiles and the realme profile are imported vendor
  profiles from `rikumi/TimerRoot`. No factory image for them is in the port
  workspace, so F7-F11 could not be run: they pass the parser, release/page-size
  matching and the F6 `selfcheck` invariants, but they have no QEMU evidence.
  One was derived from a device dump (`boot_a` from the running realme RMX6699),
  so there is no factory image to boot even in principle. The Find X8s (PKT110)
  profile was re-derived from the fetched PKJ110 Image (byte-identical kernel);
  its imported `selinux_blob_off = 0x8` became `0x0`.
- The Meizu profiles live under `conf/cve-2026-98260/dirty/` because
  `...-maybe-dirty` is not unique to one vendor build. They also match
  `device_model` (`MEIZU 21 Pro` / `MEIZU 22`), `android_release` (`16`) and
  `sdk_int` (`36`). Their factory artifacts are not in the workspace either,
  so their symbols could not be cross-checked against a vmlinux; F6 passes but
  F2/F3 remain unverified. vivo X Fold5 joins them (release
  `6.1.172-android14-11-maybe-dirty`) but *is* factory-derived, and its 6.1
  backport keeps the 64-bit `cred.usage` (`uid` at `0x8`) with
  `sizeof(cred)=0xb8`. Its identity pin is `V2436A` (the model code vivo's
  updater accepts for PD2436) with `android_release = 17` / `sdk_int = 37`;
  the model value has not been confirmed against a live `ro.product.model`.

### Profile matching rules

- `release` must equal `uname -r`; a trailing `-4k` is optional on both sides.
- `release_prefix` is matched at `-` boundaries. It is what the Samsung
  profiles use, because the firmware appends its own build suffix after every
  OTA. A profile sets one or the other, never both.
- `page_size`, when set, must equal `sysconf(_SC_PAGESIZE)`. A profile that
  omits it is a 4K profile: the loader defaults it to 4096 and then compares it
  unconditionally, so omitting it is not a wildcard. This is how the 4K and 16K
  builds of 6.1.162 are told apart.
- `conf/cve-2026-98260/dirty/` profiles additionally check `device_model`, `android_release`
  and, when present, `sdk_int`, and they fail closed: a dirty conf without the
  required pins never matches.
- `conf/cve-2026-98260/samsung/` profiles are only scanned in Samsung mode; the generic scan
  never sees them, and never sees a conf in the top level that declares
  `samsung_mode`. Within `conf/cve-2026-98260/samsung/`, a profile whose `device_model`
  names this device beats an unpinned one, which stays as the fallback for
  builds that predate per-model profiles.
- In generic mode the top level is scanned before `conf/cve-2026-98260/dirty/`, so a generic
  profile wins over a dirty one that also matches.
- A profile must never be selected by device name alone; the kernel build is
  the identity.

#### Choosing a profile by hand

The rules above decide automatically, and they fail closed. When a kernel
cannot be identified that way — a vendor build tagged `-maybe-dirty`, or the
several Exynos models that all report `6.1.162-android14-11` — pick the
profile in the app under **Settings -> Kernel profile -> Choose profile**. The
list is split into **Dirty kernels**, **Samsung** and **Normal** (stock GKI
plus imported confs), shows every published profile with its device label,
release banner, page size and identity pin, and marks the one automatic
selection would use (computed by the same routine a run uses, so the two cannot
disagree).

A pinned profile overrides everything: the `device_model` / `android_release` /
`sdk_int` check, the Samsung mode toggle, and the release/page-size gate. The
profile's own `samsung_mode` decides the endgame — a Samsung conf runs the
DEFEX/KDP chain even with Samsung mode off, and a generic conf runs the plain
chain even with it on. Every difference is written to the debug log as an
`[override]` line instead of blocking the pin, so a wrong pick fails in the
binary with the reason recorded rather than in the app with a dialog. The
binary still enforces what it enforces itself: a profile whose release or page
size cannot load is refused by `load_conf()`, and the log line says so before
the attempt. **Automatic** clears the pin.

**Import profile** adds one `.conf` from storage for a kernel the APK does not
ship yet, so a new build can be tried without rebuilding the app. The text is
validated against the fields `load_conf()` refuses to run without, plus the
`conf_defaults()` fallbacks, and it must name a `release` or `release_prefix`:
the binary would accept a profile that matches every kernel, the app will not
stage one. An imported profile is kept in app-private, device-protected
storage and pushed to `timer-conf-pushed/` on the shell service, which is
outside the directory an install republishes, so it survives an app update. It
is re-staged on every bind and at auto-root boot, and it is never selected
automatically — it is only used once pinned.

### Adding support

Adding a kernel means adding one `conf/*.conf`; the exploit source does not
change. The profile must be derived from the exact factory
`boot.img`/`vendor_boot.img` (kallsyms + BTF), for the procedure and
[PORT_LOG.md](../PORT_LOG.md) for the evidence format. Do not add a row here as
`tested` until the full chain has run on hardware (F15/F16), and say in the
row or notes whether the 10/10 cold-boot and 200-run reliability bar was met.
A kernel without `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` is not a working
profile: it belongs in `conf/cve-2026-98260/unsupported/` (see `README.md` there) and is left
out of the app.
