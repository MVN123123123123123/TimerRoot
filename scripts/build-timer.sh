#!/usr/bin/env bash
# Build the exploit binary: the timer endgame (CVE-2026-98260) and, when its
# sources are present, the DirtyWrap endgame (CVE-2026-145930) in one static
# aarch64 binary.
#
#   scripts/build-timer.sh [--without-dirtywrap] [-o OUT] [extra clang flags]
#
# Flags match the release workflow exactly (-O2, function/data sections,
# --gc-sections, -g, -static, -pthread).  Any extra flags (for example the
# -fdebug-compilation-dir / -fdebug-prefix-map pair the CI passes) are applied
# to every compile, so the DWARF paths stay consistent.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NDK="${NDK:-${ANDROID_NDK_HOME:-/opt/android-sdk/ndk/29.0.14206865}}"
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang"
OUT="$ROOT/timer"
WITH_DW=1
EXTRA=""

while [ $# -gt 0 ]; do
    case "$1" in
        --without-dirtywrap) WITH_DW=0; shift ;;
        -o) OUT="$2"; shift 2 ;;
        -*) EXTRA="$EXTRA $1"; shift ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

case "$OUT" in
    /*) ;;
    *) OUT="$PWD/$OUT" ;;
esac

[ -x "$CC" ] || { echo "error: no clang at $CC (set NDK)" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

# The timer endgame. Renamed at compile time so dispatch.c owns main().
CFLAGS="-O2 -ffunction-sections -fdata-sections -g"
LDFLAGS="-O2 -static -pthread -Wl,--gc-sections"

# No ksud is embedded: the app stages the matching one itself, and the chain
# copies it from /data/local/tmp/w/ksud when it starts.
DW="$ROOT/p7a/dirtywrap"; SRC="$ROOT/p7a/dirtywrap/src"
if [ "$WITH_DW" = 1 ] && [ -d "$ROOT/p7a/dirtywrap/src" ]; then
    mkdir -p blobs ko
    cp "$DW"/blobs/netd_shell_payload_v2.bin blobs/netd_payload.bin
    cp "$DW"/blobs/splicehelper splicehelper
    cp "$DW"/blobs/dfroot-*.ko ko/
    # bootstrap is its own static binary (embedded with .incbin, then written
    # out at run time), not linked into this one.
    "$CC" -O2 -static -fno-stack-protector -fomit-frame-pointer \
        -Wl,-z,max-page-size=16384 $EXTRA -o blobs/bootstrap "$SRC/bootstrap.c"
    cp "$SRC"/*.c "$SRC"/*.S "$SRC"/*.inc .
    cp "$ROOT"/p7a/exploits.h .
    DW_SRCS="exp_dw.c elf_parser.c dw_netd_root_full.c dw_entry.c"
    DEFINE="-DTIMER_WITH_DIRTYWRAP"
else
    if [ "$WITH_DW" = 1 ]; then
        echo "note: p7a/dirtywrap/src is absent; building the timer endgame" \
             "only" >&2
    else
        echo "note: --without-dirtywrap; building the timer endgame only" >&2
    fi
    DW_SRCS=""
    DEFINE=""
fi

# DirtyWrap objects keep the upstream flags: no stack protector, no frame
# pointer, and a 16 KiB max page size for the .incbin'd blobs.
if [ -n "$DW_SRCS" ]; then
    "$CC" -O2 -fno-stack-protector -fomit-frame-pointer -I. $EXTRA \
        -Dmain=exp_dw_main -c exp_dw.c -o exp_dw.o
    "$CC" -O2 -fno-stack-protector -fomit-frame-pointer -I. $EXTRA \
        -c elf_parser.c -o elf_parser.o
    "$CC" $EXTRA -c libcxx.S -o libcxx.o
    "$CC" -O2 -fno-stack-protector -fomit-frame-pointer -I. $EXTRA \
        -c dw_netd_root_full.c -o dw_netd_root.o
    "$CC" -O2 -fno-stack-protector -fomit-frame-pointer -I. $EXTRA \
        $DEFINE -c dw_entry.c -o dw_entry.o
    DW_OBJS="dw_netd_root.o dw_entry.o exp_dw.o elf_parser.o libcxx.o"
else
    DW_OBJS=""
fi

# The timer objects are compiled from the repo root with relative source
# paths, so DW_AT_name stays the "p7a/timer_p7a.c" the CI asset records.
(
    cd "$ROOT"
    "$CC" $CFLAGS $EXTRA $DEFINE -Dmain=timer_main \
        -c p7a/timer_p7a.c -o "$WORK/timer.o"
    "$CC" $CFLAGS $EXTRA $DEFINE -Ip7a \
        -c p7a/dispatch.c -o "$WORK/dispatch.o"
)

"$CC" $LDFLAGS $DEFINE -Wl,-z,max-page-size=16384 \
    -o "$OUT" "$WORK/timer.o" "$WORK/dispatch.o" $DW_OBJS

echo "built: $OUT"
ls -l "$OUT"
strings "$OUT" | grep -E '^TIMER_EXPLOITS=|^TIMER_PROTOCOL=|^target=lynx$' | sort -u
