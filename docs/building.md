# Building

Chillet's Laboratory has two build products: the Android app (`ChilletsLab.apk`) and the
native exploit (`timer`). The app is a normal Gradle project; the exploit is
built with the NDK. For installing the finished artifacts see
[Installation](installation.md).

## Requirements

- **JDK 17.** AGP 8.7.3 cannot run on newer JDKs (the `JdkImageTransform` jlink
  step fails on JDK 21+), so the CI pins 17.
- **Android SDK platform 36** and **build-tools 36.0.0**. `compileSdk` and
  `targetSdk` are 36; AGP 8.7's default build-tools 35 cannot compile against
  platform 36.
- **Gradle 9.6**. The wrapper is gitignored, so install
  Gradle. 9.6 is recommended.
- **NDK 29.0.14206865** (or another recent NDK) with the
  `aarch64-linux-android21` clang, for the exploit only.
- **PowerShell 7+** for the Gradle-free `scripts/build.ps1` path.
- **Shizuku-API checkout** for the Gradle-free path.

## Build the exploit binary

The binary is one program with several endgames. A profile's `exploit` key
selects which one runs, so a build compiles every endgame's sources and links
them behind `p7a/dispatch.c`:

```bash
NDK=/opt/android-sdk/ndk/29.0.14206865 scripts/build-timer.sh -o timer
```

`--without-dirtywrap` builds the timer endgame alone (what a source tree
without `p7a/dirtywrap/` gets). Extra clang flags are passed straight through.
The script compiles the timer source with `-Dmain=timer_main`, the DirtyWrap
sources with `-Dmain=exp_dw_main`, and links `p7a/dispatch.c` as the only
`main`, so an unchanged exploit stays byte-for-byte the code it was.

`p7a/dirtywrap/` ships prebuilt blobs (`dfroot-*.ko`, `splicehelper`, the netd
payload) and builds `bootstrap` from source; nothing else needs the NDK.

The release workflow sanity-checks the result before shipping it:

```bash
file timer
strings timer | grep -c 'target=lynx'                        # must be >= 1
strings timer | grep -c 'TIMER_EXPLOITS=cve-2026-98260,cve-2026-145930'
strings timer | grep -c 'TIMER_PROTOCOL=3'                   # the app's gate
stat -c %s timer                                             # > 100000 bytes
```

Then place it at `app/src/main/assets/timer` (the workflow copies it there) or
install it on a device yourself.

### Reproduce the released binary byte for byte

The release asset is reproducible from the repo root only. The compiler records
both the working directory and the source path as typed, so a build from
anywhere else yields a different binary even with identical flags:

```bash
cd /path/to/chillets-laboratory          # the source path must be relative, as in CI
NDK=/opt/android-sdk/ndk/29.0.14206865
NDK=$NDK scripts/build-timer.sh -o timer \
  -fdebug-compilation-dir=/home/runner/work/chillets-laboratory/chillets-laboratory \
  -fdebug-prefix-map=$NDK=/usr/local/lib/android/sdk/ndk/29.0.14206865
sha256sum timer
```

`-fdebug-compilation-dir` sets `DW_AT_comp_dir` and `-fdebug-prefix-map` rewrites
the toolchain paths recorded in `.comment`; neither can rewrite `DW_AT_name`.
Check any build with `readelf --debug-dump=info timer | grep -m1 DW_AT_name`
(it must say `p7a/timer_p7a.c`) and `readelf -p .comment` (clang and LLD 21.0.0
from NDK 29.0.14206865). A source tree that differs at all, including a
one-line fix, obviously produces a different hash — that is the point of
recording the hash next to every transcript. The binary's hash covers the
DirtyWrap endgame too, so a change under `p7a/dirtywrap/` changes it even when
the timer source did not.

### Install at runtime

At runtime the app can also fetch the latest release asset with **Settings ->
Exploit -> Download exploit**. That does not require a local build of the
binary; it still needs a matching profile in `conf/cve-2026-98260/<exploit>/`.

## Build the app with Gradle

```bash
gradle assembleDebug
```

or, for a release APK:

```bash
gradle assembleRelease
```

Notes:

- The root `conf/` tree is copied into the build as `assets/conf/**` by the
  `syncConfAssets` task, which is wired to `preBuild` and every
  `merge*Assets` task. The APK therefore always carries the profiles from the
  repository root; nothing needs to be copied by hand. Any
  `conf/<exploit>/unsupported/` is excluded: those profiles are blocked by
  the factory kernel config, so shipping them would only let a user pick one
  and watch it fail at F11.
- `applicationId` is `com.kpgc.timerroot`, `minSdk` 30, `targetSdk` 36 and
  `compileSdk` 36. The version lives in `app/build.gradle`.
- Shizuku's API and provider come from Maven
  (`dev.rikka.shizuku:api:13.1.5`,
  `dev.rikka.shizuku:provider:13.1.5`). No Shizuku-API checkout is needed.
- A Gradle release build is unsigned. Sign it with `apksigner`; see below.

## Sign a Gradle build

The release workflow signs `app/build/outputs/apk/release/*-unsigned.apk`:

```bash
BT="$ANDROID_SDK_ROOT/build-tools/36.0.0"
"$BT/zipalign" -f -p 4 unsigned.apk aligned.apk
"$BT/apksigner" sign --ks release.jks --ks-pass "pass:$KS_PASS" \
  --key-pass "pass:$KEY_PASS" --ks-key-alias "$ALIAS" \
  --out ChilletsLab.apk aligned.apk
"$BT/apksigner" verify --print-certs ChilletsLab.apk
```

Android refuses to update an install signed with a different key. Use the same
key as the installed app, or uninstall it first.

## Gradle-free build

For a build with only the Android SDK, `javac`, `d8`, `aapt2` and
`apksigner` (Windows/PowerShell):

```powershell
git clone https://github.com/RikkaApps/Shizuku-API
scripts/build.ps1 -Sdk "C:\Users\<you>\AppData\Local\Android\Sdk" -ShizukuApi ..\Shizuku-API
```

The script:

- compiles Shizuku's API, shared and provider sources, plus the app sources,
  against `android.jar` with `javac`;
- generates AIDL bindings and dexes everything with `d8` (`--min-api 30`);
- packages resources, the manifest, the prebuilt `assets/timer` and
  `conf/**` as `assets/conf/**` with `aapt2`;
- zipaligns and signs with a generated debug keystore.

Parameters: `-Sdk`, `-ShizukuApi`, `-Out`, `-VersionCode` (default 41) and
`-VersionName` (default `0.41`). Output is `build/ChilletsLab.apk`.


## CI release workflow

`.github/workflows/release-timer.yml` runs on `main` pushes that touch the
exploit source, `conf/**`, app sources/resources/AIDL/manifest, Gradle files or
the workflow itself, and on manual dispatch. It:

1. sets up JDK 17, Gradle 9.6 and the SDK packages (`platforms;android-36`,
   `build-tools;36.0.0`, NDK 29.0.14206865);
2. builds the static arm64 exploit and copies it to
   `app/src/main/assets/timer`;
3. builds the release APK with Gradle;
4. zipaligns and signs it with the repository secrets when
   `KEYSTORE_BASE64` is set, otherwise with a throwaway key;
5. uploads `timer`, `timer_p7a`, `timer_p7a.c` and `ChilletsLab.apk` to the
   fixed release tag `bingchiling`.

The tag is fixed so the app's download URL never changes; only the assets are
replaced. The app fetches
`https://github.com/MVN123123123123123/chillets-laboratory/releases/download/bingchiling/timer`.
Stable builds compare that asset's hash with the installed binary and show a
Home reminder when they differ. `.github/workflows/beta-timer.yml` patches
`BinaryUpdateChecker.BINARY_UPDATE_CHECK` to false, since the beta channel
already force-refreshes its own asset.

The `ksud-*` and `kernelsu-*.ko` assets are not built here: see
[Samsung KernelSU pair](#samsung-kernelsu-pair), which runs on a workstation
because the symbol audit needs the factory Images. They live on their own
release tag, `ksu`, not on the app's: 276 files would bury the four assets
this page is for, and the pair does not depend on the app channel (it is
compiled from the kernel banner and the manager certificate), so `bingchiling`
and `beta` read the same manifest. The `ksu` release is created with
`--latest=false` and marked as a prerelease, so a phone's update check keeps
resolving to the app.

## Adding a kernel profile

Add one `conf/cve-2026-98260/<release>.conf` (or
`conf/cve-2026-98260/samsung/*.conf`, or `conf/cve-2026-98260/dirty/*.conf`)
and rebuild the app; the asset sync picks it up automatically. No Java or C
change is needed. The profile must be derived from the exact factory
`boot.img`/`vendor_boot.img`.

The directory names the exploit: `conf/cve-2026-98260/` holds the POSIX CPU
timer profiles, `conf/cve-2026-145930/` the DirtyWrap ones. One merged binary
runs whichever exploit a conf names, and the app groups the picker by CVE.

A profile whose kernel lacks `CONFIG_POSIX_CPU_TIMERS_TASK_WORK` does not go
here: put it in `conf/cve-2026-98260/unsupported/`, which is excluded from the
APK and from a default `mass.py` sweep. See that directory's `README.md`.

## Samsung KernelSU pair

Samsung mode needs a `ksud` and a kernel module built for the phone's exact
banner, so a Samsung profile is not usable until its pair is published.
`scripts/ksu_build.py` builds both manager families from the profile's
`release_prefix` and `ksu_kmi`:

```bash
scripts/ksu_build.py --list                      # targets and their KMI
scripts/ksu_build.py --release <banner>          # one device, both managers
scripts/ksu_build.py --all --publish             # every auditable target
scripts/ksu_build.py --publish --manifest-only   # only kernelsu.json changed
```

A build runs here rather than in CI: the symbol audit compares every undefined
module symbol against the factory kernel's kallsyms, and those Images live in
the gitignored `timerroot-port/`. `--publish` uploads the artifacts and then
the `kernelsu.json` manifest that names them, so a phone never reads a manifest
whose files are still missing. `--manifest-only` replaces just the manifest,
for a change to its metadata (a manager's `versionName`, a label) that leaves
the artifacts' bytes alone. The requirements are listed under "KernelSU pair
per build" in [Porting a kernel](porting.md#kernelsu-pair-per-build).

Everything goes to the `ksu` release tag, which `--publish` creates as a
prerelease on first use. It is deliberately not the app release: the app pages
stay at four assets, and the pair is compiled from the kernel banner and the
manager certificate, so stable and beta read the same manifest.

For a readable walkthrough of the whole process see
[Porting a kernel](porting.md). Use [SKILL.md](../SKILL.md) for the F1-F16
procedure (scripts, disassembly patterns, cross-checks and diagnostics) and
record the evidence in [PORT_LOG.md](../PORT_LOG.md).

Before shipping a profile, run its parser and invariants:

```bash
timer --conf conf/cve-2026-98260/<release>.conf target
timer --conf conf/cve-2026-98260/<release>.conf selfcheck
```

`selfcheck` exits non-zero on any invariant failure and never touches the
kernel. A wrong banner must be refused, not fall through to another profile.

## Verification

For the exploit path, F7-F11 (`target`, `ids`, `probe`, `leak`, verify) run in
`qemu-system-aarch64` against the factory kernel; F12/F13 (SELinux and
KernelSU) and F15/F16 (hardware, app) need a device. The harness and the
per-profile gate record are in [PORT_LOG.md](../PORT_LOG.md).
