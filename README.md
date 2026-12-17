# Chillet's Laboratory
**Samsung exploit is experimental, expect it to be ass.**

A lab for testing CVE exploit temp roots on Android, not just the current UAF
exploit. Ehh, more like a one-person lab, but don't mind that. It started as a fork of TimerRoot, the one-tap app for
CVE-2026-98260, and keeps that exploit while it grows into a place for
other temp-root and KernelSU late-load research.

The name comes from Chillet, my favourite Pal in Palworld and the cursed April fool's ver. of it. Nothing deeper
than that, trust me brada

**Definitely for Research use only** Use it only on hardware you own or are explicitly
allowed to modify :)



**recommends using [Shizuku Next](https://github.com/rushiranpise/Shizuku-Next) for Auto root operation.**



![Chillet's Laboratory status screen](docs/images/status.png)

## Overview

Chillet's Laboratory wraps a conf-driven kernel exploit in an ordinary Android app. The
exploit is in `p7a/timer_p7a.c`; every kernel-specific constant lives in a
HOCON profile under `conf/`, selected at runtime from `uname -r` and the
userspace page size. The rest of the repository is the app shell around it:
UI, state detection, Shizuku plumbing and boot automation.

What it does:

- runs the exploit as the shell user through Shizuku(Shizuku-next for some additional features if you want to), then keeps a `uid=0`
  shell open;
- late-loads KernelSU, KernelSU-Next, SukiSU Ultra or ReSukiSU (now BakaSU), ending in
  `SELinux: Permissive` and `su` in `u:r:ksu:s0`;
- supports Samsung devices with a separate DEFEX/KDP chain pinned to the
  diabl0w/KernelSU Samsung build;
- can re-run the whole chain automatically on every real boot through a localhost ADB channel;
- shows an optional boot status screen over the lock screen;
- checks GitHub for newer builds without installing anything by itself.

The exploit is tied to a kernel build, not a device name: a matching profile
must exist for the running kernel, and the app refuses to fall back to another
one. The fixed target name (lynx) originated from the old build specifically ported for the pixel 7a, before moving on to other device, hence why it's not used to detect a matching profile now, only added in for the fun of the game :)

## Documentation

| Guide | Contents |
|---|---|
| [Installation and usage](docs/installation.md) | Prerequisites, Shizuku setup, installing the exploit, first root, every screen and action, auto-root, Samsung mode, safety and troubleshooting |
| [Building](docs/building.md) | JDK/SDK/NDK requirements, Gradle and Gradle-free builds, signing, CI release workflow, adding profiles |
| [Porting a kernel](docs/porting.md) | Simplified, human-readable guide to deriving a new kernel profile: the six steps, the numbers you need, validation, QEMU and device gates |
| [Slabinfo access audit](docs/slabinfo-access-audit.md) | Per-image evidence for shell UID/groups, Android DAC changes, kernel creation mode and SELinux policy; inconclusive image sets are identified |
| [Supported devices](docs/supported-devices.md) | Manufacturer tables with build numbers, status legend and detailed per-family notes |
| [Auto-root research](docs/auto-root.md) | Design, Shizuku/ADB field notes, boot implementation and verified logs |
| [Contributions and credits](docs/contributions.md) | Every upstream project and per-device port this work took ideas from |
| [Port log](PORT_LOG.md) | Per-gate F1-F16 evidence for every bundled profile |

Start with [Installation](docs/installation.md). It contains the 2-3 minute
post-boot wait, the requirement, the matching-profile rule and the
one-shot-per-boot limits that matter before the first run.

## Safety

Do not kill a parked process, reboot to clear the root shell and KernelSU, and
remember that SELinux stays permissive until the next reboot (not soft-restart!!!). The full list is
in [Installation -> Safety](docs/installation.md#safety).

## License

MIT for the app code in this repository. The exploit binary and the Shizuku API
keep their own licenses; see [LICENSE](LICENSE) and
[Contributions](docs/contributions.md#license-notes).
