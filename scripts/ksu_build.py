#!/usr/bin/env python3
"""Build the Samsung KernelSU late-load pair for every supported build.

The exploit's Samsung chain needs two files for one phone build:

  * `kernelsu-<slug>-<manager>.ko` - the kernel module, built for the target's
    exact `vermagic`;
  * `ksud-<slug>-<manager>` - the userspace binary of the same KernelSU
    family, with that module embedded as `<kmi>_kernelsu.ko` because
    `ksud late-load` loads what it carries.

Both files are manager-specific: the module only accepts the manager whose APK
signing certificate it was built against (`EXPECTED_SIZE`/`EXPECTED_HASH` in
`kernel/manager/apk_sign.c`).  Two families are published:

  * `upstream`  - KernelSU v3.2.5 plus the Root My Galaxy Samsung patch
    (KDP/RKP/DEFEX and no live text patching);
  * `samsung`   - diabl0w/KernelSU at tag `samsung-v2.2`.

Nothing is shipped in the APK.  The files are release assets that the app
downloads for exactly one device after the user picks the manager target.
They live on their own `ksu` release tag, not on the app's release: 276 files
would bury the four assets a user opens that page for, and the pair is
compiled from the kernel banner and the manager certificate, so it does not
depend on the app channel.  See "KernelSU pair per build" in
`docs/porting.md`.

Inputs come from the workspace itself:

  * `conf/cve-2026-98260/samsung/*.conf` - the factory banner, the KMI
    and the model;
  * `timerroot-port/samsung/<device>/Image` - the factory kernel used for the
    symbol audit.  It is gitignored and 175 GB, so it only exists on a
    workstation; a banner whose Image is missing is skipped unless
    `--include-unauditable` asks for it.

Builds run here, not in CI, because only this machine has the Images to audit
against.  `--publish` uploads the manifest last, after every file it names, so
a phone never reads a manifest whose artifacts are still missing.

  ./scripts/ksu_build.py --list
  ./scripts/ksu_build.py --all
  ./scripts/ksu_build.py --release 6.6.127-android15-8-abA566EXXSFDZK2-4k
  ./scripts/ksu_build.py --all --publish
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONF_DIR = ROOT / 'conf' / 'cve-2026-98260' / 'samsung'
PORT_DIR = ROOT / 'timerroot-port' / 'samsung'
PATCH_DIR = ROOT / 'scripts' / 'patches'
PATCH_FILE = PATCH_DIR / 'KernelSU-v3.2.5-samsung-kdp-rkp-defex.patch'
PATCH_6_18 = PATCH_DIR / 'KernelSU-v3.2.5-android17-6.18.patch'

# The DDK image per KMI.  6.18 only exists from 20261202; the others still
# match the reference builds on 20260313.
DDK_IMAGE = 'ghcr.io/ylarod/ddk-min:{kmi}-{date}'
DDK_DATES = {
    'android17-6.18': '20261202',
    'android16-6.12': '20260313',
    'android15-6.6': '20260313',
    'android14-6.1': '20260313',
}

# Rust/C toolchain for ksud.  KernelSU's own CI builds the Android target with
# API 26, so nothing newer is assumed.
ANDROID_API = 26
ANDROID_TARGET = 'aarch64-linux-android'
HOST_NDK = '/opt/android-sdk/ndk/29.0.14206865'


@dataclass(frozen=True)
class Manager:
    """One KernelSU family: the source, its version and its manager APK key."""

    id: str
    label: str
    repo: str
    ref: str
    commit: str
    version_code: int
    # What the manager APK reports as versionName.  The app compares it to
    # the installed package, so it has to be the real string: upstream's
    # tag is "v3.2.5" and its gradle versionName is the same.
    version_name: str
    uapi: int
    expected_size: str
    expected_hash: str
    package: str = 'me.weishu.kernelsu'
    # True when any versionName starting with version_name is the family
    # (diabl0w tags every release samsung-vX.Y); false for an exact build.
    version_prefix: bool = False
    # Source patches, applied in order.  Upstream needs the Root My Galaxy
    # Samsung patch plus a 6.18 guard; the diabl0w tag already is the fork.
    # Each patch must be kernel-version guarded when it is not universal.
    patches: tuple[Path, ...] = ()
    # Extra kernel config on top of CONFIG_KSU=m.  Upstream gets the Samsung
    # compatibility switches from the patch.
    kernel_config: tuple[str, ...] = ()


MANAGERS: dict[str, Manager] = {
    'upstream': Manager(
        id='upstream',
        label='KernelSU v3.2.5 (Root My Galaxy Samsung patch)',
        repo='https://github.com/tiann/KernelSU',
        ref='v3.2.5',
        commit='b0bc817b4e966aa6aa830834eaf6ef765d821d40',
        version_code=32525,
        version_name='v3.2.5',
        uapi=2,
        expected_size='0x033b',
        expected_hash='c371061b19d8c7d7d6133c6a9bafe198fa944e50c1b31c9d8daa8d7f1fc2d2d6',
        patches=(PATCH_FILE, PATCH_6_18),
        kernel_config=(
            'CONFIG_KSU_SAMSUNG_KDP=y',
            'CONFIG_KSU_SAMSUNG_RKP=y',
            'CONFIG_KSU_SAMSUNG_DEFEX=y',
            'CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT=y',
        ),
    ),
    'samsung': Manager(
        id='samsung',
        label='diabl0w/KernelSU samsung-v2.2',
        repo='https://github.com/diabl0w/KernelSU',
        ref='samsung-v2.2',
        commit='b38f4096f33632ad5871dc3fff0ec426e23c9358',
        version_code=32687,
        # The published versionName is the family prefix, not the exact tag:
        # the app accepts `startsWith` and `KsuTargets.agrees()` compares this
        # string with its compiled-in constant, so it has to be the same
        # `samsung-v` there.  `ref`/`label` still name the exact build.
        version_name='samsung-v',
        version_prefix=True,
        uapi=5,
        expected_size='0x30c',
        expected_hash='14296df529682e1ada0a4a37f2cab5751f0951706051435394d597168f45dd8b',
    ),
}


def run(cmd, **kwargs):
    """Run a command, echoing it, and return the completed process."""
    display = cmd if isinstance(cmd, str) else ' '.join(map(str, cmd))
    print('+ ' + display, flush=True)
    return subprocess.run(cmd, **kwargs)


def read_conf(path: Path) -> dict[str, str]:
    """The conf's key/value pairs, comments dropped, quotes removed."""
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.split('#', 1)[0].strip()
        if '=' not in line:
            continue
        key, value = (part.strip() for part in line.split('=', 1))
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        out[key] = value
    return out


def banner_of(metadata: dict) -> str | None:
    """The exact `uname -r` string from the factory banner, or None."""
    match = re.match(r'Linux version (\S+)', metadata.get('banner', ''))
    return match.group(1) if match else None


def ddk_date_for(kmi: str, override: str | None = None) -> str:
    """The DDK tag date a KMI is built from."""
    if override:
        return override
    if kmi not in DDK_DATES:
        raise SystemExit(f'no DDK date for {kmi}; pass --ddk-date')
    return DDK_DATES[kmi]


def docker_image(kmi: str, date: str) -> str:
    return DDK_IMAGE.format(kmi=kmi, date=date)


@dataclass
class Target:
    """One supported build: a conf, its factory Image and its KMI."""

    conf: Path
    release: str
    kmi: str
    models: list[str] = field(default_factory=list)
    image: Path | None = None
    metadata: dict = field(default_factory=dict)

    @property
    def slug(self) -> str:
        """A filename-safe id that keeps the model and build readable."""
        models = '-'.join(sorted(self.models)) if self.models else 'unknown'
        short = re.sub(r'-android\d+-', '-', self.release)
        return re.sub(r'[^A-Za-z0-9._-]+', '-', f'{models}-{short}')

    def as_dict(self) -> dict:
        return {
            'release': self.release,
            'kmi': self.kmi,
            'models': sorted(self.models),
            'slug': self.slug,
        }


def collect_targets(include_unauditable: bool = False) -> list[Target]:
    """Every conf/cve-2026-98260/samsung profile with its factory Image.

    Profiles sharing one banner share one module: the KernelSU module depends
    on the kernel, not the model, so they collapse into one target.  A profile
    whose factory Image was never fetched cannot be audited and is skipped
    unless `include_unauditable` says otherwise.

    Returns the targets sorted by banner, so the output order is stable.
    """
    by_release: dict[str, dict] = {}
    for conf in sorted(CONF_DIR.glob('*.conf')):
        fields = read_conf(conf)
        release = fields.get('release_prefix') or fields.get('release')
        kmi = fields.get('ksu_kmi')
        if not release or not kmi:
            print(f'[!] {conf.name}: no release_prefix/ksu_kmi, skipped',
                  file=sys.stderr)
            continue
        entry = by_release.setdefault(release, {
            'kmi': kmi, 'models': [], 'conf': conf,
        })
        model = fields.get('device_model')
        if model:
            entry['models'].append(model)

    by_banner: dict[str, tuple[Path, dict]] = {}
    if PORT_DIR.is_dir():
        for device in sorted(PORT_DIR.iterdir()):
            if not device.is_dir():
                continue
            meta_path = device / 'metadata.json'
            image = device / 'Image'
            if not meta_path.is_file() or not image.is_file():
                continue
            try:
                metadata = json.loads(meta_path.read_text())
            except (OSError, json.JSONDecodeError) as exc:
                print(f'[!] {meta_path}: {exc}', file=sys.stderr)
                continue
            banner = banner_of(metadata)
            if banner:
                by_banner.setdefault(banner, (image, metadata))

    targets: list[Target] = []
    missing: list[str] = []
    for release, entry in sorted(by_release.items()):
        image, metadata = by_banner.get(release, (None, None))
        if image is None:
            missing.append(release)
        if image is None and not include_unauditable:
            continue
        # A conf without `device_model` still has a name: the model the
        # factory boot.img was filed under, so the artifact is not "unknown".
        model = (metadata or {}).get('model')
        models = entry['models'] or ([model] if model else [])
        targets.append(Target(entry['conf'], release, entry['kmi'],
                              models, image, metadata or {}))
    if missing and not include_unauditable:
        print(f'[i] {len(missing)} banner(s) have no factory Image and are not '
              f'built: {", ".join(missing[:6])}'
              f'{" ..." if len(missing) > 6 else ""}')
    return targets


def git(source: Path, *args: str, **kwargs):
    """git in a checkout this user may not own.

    The build directory sits under the workspace, whose files can be owned by
    another uid (a container wrote them), and git then refuses to work at all.
    `safe.directory=*` is scoped to these calls, not the user's global config.
    """
    return run(['git', '-c', 'safe.directory=*', '-C', str(source), *args],
               **kwargs)


def fmt_count(source: Path) -> int:
    """Commits in the manager checkout; KernelSU reports 30000 + this."""
    out = subprocess.run(
        ['git', '-c', 'safe.directory=*', '-C', str(source),
         'rev-list', '--count', 'HEAD'],
        capture_output=True, text=True, check=True).stdout
    return int(out.strip())


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_source(manager: Manager, work: Path) -> Path:
    """A checkout of the pinned manager source with its patches applied.

    The marker beside the checkout records the commit and the hash of every
    patch, so a half-patched or half-stale tree is rebuilt instead of silently
    reused.
    """
    source = work / manager.id
    marker = work / f'{manager.id}.state'
    patch_shas = [sha256(p) if p.is_file() else 'missing'
                  for p in manager.patches]
    want = ' '.join([manager.commit, *patch_shas]) + '\n'
    if source.is_dir() and marker.is_file() and marker.read_text() == want:
        if (source / 'kernel' / 'Kbuild').is_file():
            return source
    if source.exists():
        shutil.rmtree(source)
    # A local mirror keeps repeat runs cheap while still producing a real git
    # history: both build.rs and kernel/Kbuild read commit count and tag from
    # it, and that is what makes ksud report a real version instead of 0.0.0.
    run(['git', '-c', 'safe.directory=*', 'clone', '--quiet',
         manager.repo, str(source)], check=True)
    git(source, 'fetch', '--quiet', '--tags', 'origin', check=True)
    git(source, 'checkout', '--quiet', manager.commit, check=True)
    head = subprocess.run(
        ['git', '-c', 'safe.directory=*', '-C', str(source),
         'rev-parse', 'HEAD'],
        capture_output=True, text=True, check=True).stdout.strip()
    if head != manager.commit:
        raise SystemExit(f'{manager.id}: expected {manager.commit}, got {head}')
    for patch in manager.patches:
        if not patch.is_file():
            raise SystemExit(f'{manager.id}: missing patch {patch}')
        git(source, 'apply', str(patch), check=True)
    marker.write_text(want)
    return source


def module_build_script(target: Target, manager: Manager, count: int) -> str:
    """The in-container build, as a shell script.

    A module build first runs the kernel's prepare step, which regenerates
    `include/generated/utsrelease.h` from the DDK's own source version
    (6.1.166-dirty, or 6.6.127-4k-g<hash>-dirty).  The target needs its exact
    factory banner instead, and the DDK tree has no config that produces it.

    Writing both generated files and touching them into the future makes them
    newer than everything prepare compares against, so the header the module
    embeds is the one written here.  The kernel release is never taken from
    the source Makefile: that would also change the tree prepare builds from.

    `KSU_GIT_VERSION` is passed explicitly: the container sees a checkout it
    does not own, so its own git probe would fall back to a hardcoded version.
    """
    config = ' '.join(('CONFIG_KSU=m',) + manager.kernel_config)
    return f'''
set -eu
KDIR="${{KDIR:?}}"
REL="{target.release}"
KSU_VERSION={count}

printf '#define UTS_RELEASE "%s"\\n' "$REL" > "$KDIR/include/generated/utsrelease.h"
printf '%s\\n' "$REL" > "$KDIR/include/config/kernel.release"
touch -d "2031-01-01" "$KDIR/include/generated/utsrelease.h" \\
    "$KDIR/include/config/kernel.release"

export KDIR
make -C ksu/kernel clean >/dev/null 2>&1 || true
make -C ksu/kernel -j"$(nproc)" CC=clang \\
    KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION="$KSU_VERSION" {config}
modinfo ksu/kernel/kernelsu.ko | grep -E '^vermagic:'
modinfo ksu/kernel/kernelsu.ko | grep -q "vermagic: *$REL "
llvm-strip -d ksu/kernel/kernelsu.ko
llvm-objcopy --remove-section .BTF ksu/kernel/kernelsu.ko
readelf -SW ksu/kernel/kernelsu.ko | grep -q '__versions'
cp ksu/kernel/kernelsu.ko /workspace/out/kernelsu.ko
'''


def build_module(target: Target, manager: Manager, source: Path, out_dir: Path,
                 ddk_date: str, force: bool) -> tuple[Path, bool]:
    """Build, strip and audit one module; returns (path, audited)."""
    dest = out_dir / f'kernelsu-{target.slug}-{manager.id}.ko'
    if dest.is_file() and not force:
        return dest, target.image is not None
    work = Path(tempfile.mkdtemp(prefix=f'ksu-{manager.id}-'))
    try:
        shutil.copytree(source, work / 'ksu',
                        ignore=shutil.ignore_patterns('.git'))
        (work / 'out').mkdir()
        image = docker_image(target.kmi, ddk_date)
        script = module_build_script(target, manager, fmt_count(source))
        result = run([
            'docker', 'run', '--rm', '--network', 'none',
            '-v', f'{work}:/workspace', '-w', '/workspace',
            image, 'bash', '-lc', script,
        ], capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(
                f'{target.release} ({manager.id}): module build failed\n'
                f'{result.stdout[-4000:]}\n{result.stderr[-4000:]}')
        module = work / 'out' / 'kernelsu.ko'
        if not module.is_file():
            raise RuntimeError(f'{target.release} ({manager.id}): no module')

        audited = False
        if target.image is not None:
            # Audit before publishing: the loader resolves every undefined
            # symbol through kallsyms, so a symbol the target kernel does not
            # carry would only fail on the phone.
            audit_module(module, target)
            audited = True
        else:
            print(f'[!] {target.release}: no factory Image, module is '
                  f'published unaudited', file=sys.stderr)
        shutil.copy2(module, dest)
        return dest, audited
    finally:
        shutil.rmtree(work, ignore_errors=True)


def vmlinux_for(target: Target, cache_dir: Path) -> Path:
    """The target's kallsyms ELF, reconstructed once and cached."""
    slug = hashlib.sha256(target.release.encode()).hexdigest()[:16]
    out = cache_dir / f'{slug}.elf'
    if out.is_file():
        return out
    cache_dir.mkdir(parents=True, exist_ok=True)
    run(['vmlinux-to-elf', str(target.image), str(out)],
        check=True, stdout=subprocess.DEVNULL)
    return out


def nm_names(path: Path, undefined_only: bool = False) -> set[str]:
    """Symbol names from `nm`, either every name or only the undefined ones."""
    cmd = ['nm', '-u', str(path)] if undefined_only else ['nm', str(path)]
    out = subprocess.run(cmd, capture_output=True, text=True,
                         check=True).stdout
    names = set()
    for line in out.splitlines():
        fields = line.split()
        if undefined_only:
            # "                 U abort_creds"
            if len(fields) == 2 and fields[0] == 'U':
                names.add(fields[1])
        elif len(fields) == 3:
            # "ffffffc080123456 T symbol" (vmlinux-to-elf ELF)
            names.add(fields[2])
        elif len(fields) == 2 and fields[0] in ('U', 'w', 'v'):
            names.add(fields[1])
    return names


def audit_module(module: Path, target: Target, cache_dir: Path | None = None) -> None:
    """Fail when an undefined symbol is absent from the target kernel.

    ksud resolves every undefined module symbol by name from /proc/kallsyms at
    load time, so a build is only publishable when the target kernel really
    carries each one.
    """
    cache_dir = cache_dir or Path(tempfile.gettempdir()) / 'ksu-vmlinux'
    elf = vmlinux_for(target, cache_dir)
    have = nm_names(elf)
    undefined = nm_names(module, undefined_only=True)
    missing = sorted(name for name in undefined if name not in have)
    if missing:
        raise RuntimeError(
            f'{target.release}: {len(missing)} undefined symbol(s) are not in '
            f'the target kernel: {", ".join(missing[:12])}')
    print(f'[+] {target.release}: symbol audit clean ({len(undefined)} imports)')


def ndk_toolchain(ndk: Path) -> tuple[Path, Path]:
    toolchain = ndk / 'toolchains' / 'llvm' / 'prebuilt' / 'linux-x86_64'
    clang = toolchain / 'bin' / f'aarch64-linux-android{ANDROID_API}-clang'
    if not clang.is_file():
        raise SystemExit(f'no {clang}; pass --ndk')
    return toolchain, clang


def ksud_name(target: Target, manager: Manager) -> str:
    """The ksud file name for one target and manager."""
    return f'ksud-{target.slug}-{manager.id}'


def reusable_ksud(cached: dict | None, target: Target, manager: Manager,
                  module_sha: str, out_dir: Path) -> dict | None:
    """The cached ksud entry when it is still this exact pair.

    The file name is part of the check, not just the module hash: renaming a
    target (an `unknown` slug fixed to a model name) must not keep the old
    binary, or the manifest would pair a new module with a stale ksud.
    """
    if not cached:
        return None
    if cached.get('file') != ksud_name(target, manager):
        return None
    if cached.get('moduleSha256') != module_sha:
        return None
    return cached if (out_dir / cached['file']).is_file() else None


def build_ksud(source: Path, module: Path, manager: Manager, target: Target,
               out_dir: Path, ndk: Path, cache: Path, force: bool) -> Path:
    """Build a ksud that embeds this exact module.

    `ksud late-load` loads `<kmi>_kernelsu.ko` from its own embedded assets, so
    the binary and the module always ship together.
    """
    dest = out_dir / ksud_name(target, manager)
    if dest.is_file() and not force:
        return dest
    toolchain, clang = ndk_toolchain(ndk)
    env = os.environ.copy()
    utriple = ANDROID_TARGET.replace('-', '_')
    env.update({
        f'CC_{utriple}': str(clang),
        f'CXX_{utriple}': str(clang) + '++',
        f'AR_{utriple}': str(toolchain / 'bin' / 'llvm-ar'),
        f'CARGO_TARGET_{utriple.upper()}_LINKER': str(clang),
        f'BINDGEN_EXTRA_CLANG_ARGS_{utriple}':
            f'--sysroot={toolchain / "sysroot"} '
            f'-I{toolchain / "sysroot" / "usr" / "include" / ANDROID_TARGET}',
        'CARGO_TARGET_DIR': str(cache / f'ksud-target-{manager.id}'),
        # ksud's build.rs runs `git rev-list --count HEAD` to get its version.
        # The checkout can be owned by another uid (a container wrote it), and
        # git then refuses with "dubious ownership" and the binary reports
        # 0.0.0.  This is inherited by every git call cargo makes, and scoped
        # to this build.
        'GIT_CONFIG_COUNT': '1',
        'GIT_CONFIG_KEY_0': 'safe.directory',
        'GIT_CONFIG_VALUE_0': '*',
    })
    asset_dir = source / 'userspace' / 'ksud' / 'bin' / 'aarch64'
    asset_dir.mkdir(parents=True, exist_ok=True)
    embedded = asset_dir / f'{target.kmi}_kernelsu.ko'
    shutil.copy2(module, embedded)
    try:
        # Touching build.rs is what makes cargo re-run it: it reads the git
        # version without declaring `rerun-if-env-changed`, so a cached build
        # would silently keep a stale (or 0.0.0) version in the binary.
        os.utime(source / 'userspace' / 'ksud' / 'build.rs')
        run(['cargo', 'build', '--release', '--target', ANDROID_TARGET,
             '--manifest-path', str(source / 'userspace' / 'ksud' / 'Cargo.toml')],
            check=True, env=env)
        built = (cache / f'ksud-target-{manager.id}' / ANDROID_TARGET
                 / 'release' / 'ksud')
        if not built.is_file():
            raise RuntimeError(f'{target.slug}: no ksud binary')
        shutil.copy2(built, dest)
        dest.chmod(0o755)
        return dest
    finally:
        embedded.unlink(missing_ok=True)


def manifest_manager(manager: Manager) -> dict:
    """What the app needs to recognise and validate this manager target."""
    return {
        'id': manager.id,
        'label': manager.label,
        'repo': manager.repo,
        'ref': manager.ref,
        'commit': manager.commit,
        'versionCode': manager.version_code,
        'versionName': manager.version_name,
        'versionNamePrefix': manager.version_prefix,
        'uapi': manager.uapi,
        'managerPackage': manager.package,
        'expectedManagerSize': manager.expected_size,
        'expectedManagerHash': manager.expected_hash,
    }


def artifact(path: Path) -> dict:
    return {'file': path.name, 'size': path.stat().st_size,
            'sha256': sha256(path)}


def previous_manifest(path: Path) -> dict:
    """A schema 2 manifest already in the output directory, or an empty dict.

    Anything else - a schema 1 file from an older build layout, which names a
    local Image path - is ignored rather than merged: the entries in it are not
    what the app reads any more.
    """
    try:
        manifest = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return manifest if manifest.get('schema') == 2 else {}


def previous_artifacts(manifest: dict) -> dict[tuple[str, str, str], dict]:
    """(release, manager, kind) -> recorded artifact, from a schema 2 file."""
    out = {}
    for entry in manifest.get('targets', []):
        for manager_id, pair in entry.get('artifacts', {}).items():
            for kind in ('module', 'ksud'):
                if isinstance(pair.get(kind), dict):
                    out[(entry.get('release'), manager_id, kind)] = pair[kind]
    return out


def merge_manifest(previous: dict, built: dict) -> list:
    """Every target, including ones a previous run published.

    A per-device build only has one target in memory, so keeping the earlier
    entries is what lets a release be published device by device without
    dropping the phones that were built before it.

    Entries built here win over the old file, and a target keeps the manager
    variants it was built with: publishing `--manager upstream` for a banner
    must not delete the module and ksud its `samsung` variant already has.
    """
    by_release: dict[str, dict] = {}
    for entry in previous.get('targets', []):
        release = entry.get('release')
        if release:
            by_release[release] = {**entry, 'artifacts': dict(
                entry.get('artifacts', {}))}
    for release, entry in built.items():
        old = by_release.get(release, {}).get('artifacts', {})
        merged = {**old, **entry.get('artifacts', {})}
        by_release[release] = {**entry, 'artifacts': merged}
    return [by_release[key] for key in sorted(by_release)]


def published_names(targets: list) -> set[str]:
    """Every artifact file name a manifest references."""
    names = set()
    for entry in targets:
        for pair in entry.get('artifacts', {}).values():
            for kind in ('module', 'ksud'):
                name = (pair.get(kind) or {}).get('file')
                if name:
                    names.add(name)
    return names


def release_assets(tag: str) -> set[str]:
    """The asset names already on a release, or an empty set."""
    result = subprocess.run(
        ['gh', 'release', 'view', tag, '--json', 'assets',
         '--jq', '.assets[].name'],
        capture_output=True, text=True)
    if result.returncode != 0:
        return set()
    return {line for line in result.stdout.splitlines() if line}


def publish(out_dir: Path, manifest_path: Path, tag: str,
            prune: bool, manifest_only: bool = False) -> int:
    """Uploads the manifest and every local artifact it references.

    The manifest goes up last: a phone that reads a new manifest must be able
    to download every file it names, and a half-uploaded release would instead
    hand out 404 URLs.

    Files the manifest names but that are not here are fine when the release
    already has them - that is the normal case when one device is rebuilt and
    published on its own.

    `manifest_only` skips the uploads and only replaces the manifest: the
    artifacts are already on the release and their bytes did not change, so a
    metadata edit (a manager versionName, a label) does not need a 700 MB
    re-upload.  Every name still has to be on the release.
    """
    manifest = json.loads(manifest_path.read_text())
    targets = manifest.get('targets', [])
    if not targets:
        print('[!] nothing to publish: the manifest has no targets',
              file=sys.stderr)
        return 1
    ensure_release(tag)
    names = published_names(targets)
    have = release_assets(tag)
    if manifest_only:
        missing = sorted(names - have)
        if missing:
            print(f'[!] the release does not have every file the manifest '
                  f'names: {", ".join(missing[:6])}', file=sys.stderr)
            return 1
        run(['gh', 'release', 'upload', tag, str(manifest_path), '--clobber'],
            check=True)
        print(f'[+] replaced the manifest for {len(targets)} target(s) on {tag}'
              f' (no artifact changed)')
        return 0
    local = [out_dir / name for name in sorted(names) if (out_dir / name).is_file()]
    missing = sorted(name for name in names
                     if not (out_dir / name).is_file() and name not in have)
    if missing:
        print(f'[!] the manifest names files that are neither here nor on '
              f'{tag}: {", ".join(missing[:6])}', file=sys.stderr)
        return 1
    if not local:
        print('[!] nothing to upload: every artifact is already published',
              file=sys.stderr)
        return 0

    if prune:
        stale = sorted(name for name in have
                       if (name.startswith('ksud-')
                           or (name.startswith('kernelsu-')
                               and name.endswith('.ko')))
                       and name not in names)
        for name in stale:
            print(f'[-] {name}')
            run(['gh', 'release', 'delete-asset', tag, name, '--yes'],
                check=True, stdout=subprocess.DEVNULL)
        if stale:
            print(f'[-] removed {len(stale)} stale asset(s)')

    # Chunked so a list longer than the runner's argv limit cannot fail: a
    # full release is 69 targets x 2 managers x 2 files plus the manifest.
    for start in range(0, len(local), 50):
        chunk = local[start:start + 50]
        print(f'[>] uploading {len(chunk)} file(s)')
        run(['gh', 'release', 'upload', tag, *map(str, chunk), '--clobber'],
            check=True)
    run(['gh', 'release', 'upload', tag, str(manifest_path), '--clobber'],
        check=True)
    print(f'[+] published {len(local)} file(s) and the manifest for '
          f'{len(targets)} target(s) to {tag}')
    return 0


def ensure_release(tag: str) -> None:
    """Creates the release tag when it does not exist yet.

    The pair lives on its own `ksu` tag so the app's release page keeps its
    handful of assets. That release carries only a manifest and the artifacts
    `scripts/ksu_build.py` uploads, so it is created empty and is not the
    "latest" release: a phone's update check must keep resolving to the app.
    """
    result = subprocess.run(['gh', 'release', 'view', tag],
                            capture_output=True, text=True)
    if result.returncode == 0:
        return
    print(f'[+] creating the {tag} release for the KernelSU artifacts')
    run(['gh', 'release', 'create', tag,
         '--title', 'KernelSU pairs',
         '--notes', 'Per-build KernelSU `ksud` and module pairs, one per '
                    'supported Samsung kernel banner and manager family. '
                    'The app downloads them; `kernelsu.json` in this release '
                    'is the manifest it reads.',
         '--latest=false', '--prerelease'], check=True)


def unaudited(built: dict) -> list[str]:
    """Releases in this run whose module was never checked against the phone."""
    return sorted(release for release, entry in built.items()
                  if not entry.get('audited'))


def fetch_manifest(tag: str, dest: Path) -> dict:
    """The manifest already published to `tag`, or an empty dict.

    A release is filled device by device, often from different runs, so the
    published file - not the local one - is the baseline a new build merges
    into.  Missing tag or missing asset are both "nothing published yet".
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    result = run(['gh', 'release', 'download', tag, '--pattern', 'kernelsu.json',
                  '--dir', str(dest.parent), '--clobber'],
                 check=False, stdout=subprocess.DEVNULL,
                 stderr=subprocess.DEVNULL)
    if result.returncode != 0 or not dest.is_file():
        return {}
    try:
        return json.loads(dest.read_text())
    except json.JSONDecodeError:
        return {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--list', action='store_true',
                        help='print the builds this would produce and exit')
    parser.add_argument('--all', action='store_true',
                        help='build every target, including banners with no'
                             ' factory Image (same as --include-unauditable)')
    parser.add_argument('--release', action='append', default=[],
                        metavar='BANNER',
                        help='build only this exact release (repeatable)')
    parser.add_argument('--manager', action='append', default=[],
                        choices=sorted(MANAGERS),
                        help='only this KernelSU family (repeatable)')
    parser.add_argument('--jobs', type=int, default=1,
                        help='parallel module builds (each uses all CPUs)')
    parser.add_argument('--out', default=str(ROOT / 'build' / 'ksu'),
                        help='output directory for the artifacts')
    parser.add_argument('--work', default=str(ROOT / 'build' / 'ksu-work'),
                        help='KernelSU checkouts, cargo target and vmlinux cache')
    parser.add_argument('--ndk', default=os.environ.get('ANDROID_NDK_HOME',
                                                        HOST_NDK))
    parser.add_argument('--ddk-date', default=None,
                        help='override the DDK image date tag for every KMI')
    parser.add_argument('--force', action='store_true',
                        help='rebuild artifacts that already exist')
    parser.add_argument('--include-unauditable', action='store_true',
                        help='build banners with no factory Image (no audit)')
    parser.add_argument('--publish', action='store_true',
                        help='upload the manifest and its artifacts to '
                             '--tag after a clean build')
    parser.add_argument('--tag', default='ksu',
                        help='release tag to publish to (default: the shared '
                             '`ksu` tag, not the app release)')
    parser.add_argument('--prune', action='store_true',
                        help='delete published ksud/module assets the manifest '
                             'no longer names')
    parser.add_argument('--manifest-only', action='store_true',
                        help='with --publish: replace only kernelsu.json (the '
                             'artifacts on the release already match)')
    args = parser.parse_args()

    managers = [MANAGERS[m] for m in (args.manager or MANAGERS)]
    targets = collect_targets(args.include_unauditable or args.all)
    if args.release:
        wanted = set(args.release)
        known = {t.release for t in targets}
        unknown = wanted - known
        if unknown:
            print(f'not a supported release: {", ".join(sorted(unknown))}',
                  file=sys.stderr)
            return 2
        targets = [t for t in targets if t.release in wanted]
    if not targets:
        print('no buildable targets: every conf needs a factory Image under '
              f'{PORT_DIR}/<device>/Image, or pass --include-unauditable',
              file=sys.stderr)
        return 1

    if args.list:
        for target in targets:
            models = ','.join(sorted(target.models))
            print(f'{target.release}  {target.kmi}  {models}')
        print(f'\n{len(targets)} target(s) over '
              f'{len({t.kmi for t in targets})} KMI(s) x '
              f'{len(managers)} manager(s)')
        return 0

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / 'kernelsu.json'
    if args.manifest_only:
        # Nothing is built: the artifacts on the release are the same bytes,
        # only the manifest's metadata (a manager's versionName, a label) is
        # stale.  The target list comes from the local manifest, which a
        # previous run wrote, and only the manager entries are refreshed.
        if not args.publish:
            print('--manifest-only needs --publish', file=sys.stderr)
            return 2
        manifest = previous_manifest(manifest_path)
        if not manifest.get('targets'):
            print(f'no schema 2 manifest in {manifest_path}', file=sys.stderr)
            return 1
        # The manager list keeps families this run did not refresh, so
        # `--manager upstream --manifest-only` cannot drop the `samsung`
        # entry a previous run published.
        merged = {entry['id']: entry
                  for entry in manifest.get('managers', [])
                  if entry.get('id')}
        for manager in managers:
            merged[manager.id] = manifest_manager(manager)
        manifest = {
            'schema': 2,
            'managers': [merged[key] for key in sorted(merged)],
            'targets': manifest['targets'],
        }
        manifest_path.write_text(json.dumps(manifest, indent=2,
                                            sort_keys=True) + '\n')
        return publish(out_dir, manifest_path, args.tag, args.prune,
                       manifest_only=True)
    previous = previous_manifest(manifest_path)
    cached = previous_artifacts(previous)
    if args.publish:
        # The release is the real baseline: another machine may have published
        # targets this output directory never built.
        released = fetch_manifest(args.tag, out_dir / 'published')
        if released:
            previous = {
                'schema': 2,
                'targets': merge_manifest(
                    {'targets': previous.get('targets', [])},
                    {entry['release']: entry
                     for entry in released.get('targets', [])
                     if entry.get('release')}),
            }
            print(f'[i] merged {len(released.get("targets", []))} published '
                  f'target(s) from {args.tag}')

    failures: list[tuple[str, str]] = []
    built: dict[tuple[str, str], dict] = {}

    sources: dict[str, Path] = {}
    for manager in managers:
        try:
            sources[manager.id] = ensure_source(manager, work)
        except Exception as exc:  # noqa: BLE001
            failures.append((f'{manager.id} checkout', str(exc)))

    def one(target: Target, manager: Manager) -> tuple[Target, Manager, Path, bool]:
        print(f'\n=== {target.release} ({target.kmi}) / {manager.id} ===')
        module, audited = build_module(
            target, manager, sources[manager.id], out_dir,
            ddk_date_for(target.kmi, args.ddk_date), args.force)
        return target, manager, module, audited

    records: list[tuple[Target, Manager, Path, bool]] = []
    if args.jobs > 1:
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            futures = {}
            for target in targets:
                for manager in managers:
                    if manager.id in sources:
                        futures[pool.submit(one, target, manager)] = (target, manager)
            for future in concurrent.futures.as_completed(futures):
                target, manager = futures[future]
                try:
                    records.append(future.result())
                except Exception as exc:  # noqa: BLE001
                    failures.append((f'{target.release}/{manager.id}',
                                     str(exc)))
    else:
        for target in targets:
            for manager in managers:
                if manager.id not in sources:
                    continue
                try:
                    records.append(one(target, manager))
                except Exception as exc:  # noqa: BLE001
                    failures.append((f'{target.release}/{manager.id}',
                                     str(exc)))

    # ksud embeds one module, so it is rebuilt per target and manager.  The
    # module's hash is the cache key: a rebuilt module always rebuilds its
    # binary, and an unchanged pair is reused unless --force says otherwise.
    for target, manager, module, audited in sorted(
            records, key=lambda r: (r[0].release, r[1].id)):
        pair = built.setdefault(target.release, {
            **target.as_dict(), 'audited': audited, 'artifacts': {},
        })
        module_info = artifact(module)
        pair['artifacts'][manager.id] = {'module': module_info}
        want = cached.get((target.release, manager.id, 'ksud'))
        # The cached entry is reused only when it is still this exact pair;
        # see reusable_ksud for why the file name is part of that check.
        reuse = (None if args.force
                 else reusable_ksud(want, target, manager,
                                    module_info['sha256'], out_dir))
        if not reuse:
            print(f'\n=== ksud {target.slug} / {manager.id} ===')
            try:
                ksud = build_ksud(sources[manager.id], module, manager, target,
                                  out_dir, Path(args.ndk), work, args.force)
            except Exception as exc:  # noqa: BLE001
                failures.append((f'ksud {target.release}/{manager.id}',
                                 str(exc)))
                continue
            ksud_info = {**artifact(ksud), 'moduleSha256': module_info['sha256']}
        else:
            ksud_info = dict(want)
        pair['artifacts'][manager.id]['ksud'] = {
            k: ksud_info[k]
            for k in ('file', 'size', 'sha256', 'moduleSha256')}

    manifest = {
        'schema': 2,
        'managers': [manifest_manager(m) for m in managers],
        'targets': merge_manifest(previous, built),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True)
                             + '\n')
    print(f'\n[+] {len(built)} target(s) built, {len(manifest["targets"])} '
          f'published in {manifest_path}')
    if not built:
        failures.append(('build', 'no module was produced'))

    if failures:
        print('\n[!] failures:', file=sys.stderr)
        for name, reason in failures:
            print(f'  {name}: {reason.splitlines()[0]}', file=sys.stderr)
        return 1
    if args.publish:
        # A module that was never audited against the phone's own kallsyms can
        # fail to load in the only place it matters.  Publishing is the point
        # where a user's phone starts downloading it, so an unaudited build
        # stays local: rebuild it with its factory Image in timerroot-port/.
        unaudited_releases = unaudited(built)
        if unaudited_releases:
            print('refusing to publish unaudited targets (no factory Image '
                  f'under {PORT_DIR}):', file=sys.stderr)
            for release in unaudited_releases:
                print(f'  {release}', file=sys.stderr)
            return 1
        return publish(out_dir, manifest_path, args.tag, args.prune)
    return 0


if __name__ == '__main__':
    sys.exit(main())
