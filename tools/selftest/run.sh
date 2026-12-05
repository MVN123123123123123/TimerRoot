#!/bin/sh
# Compiles app/src/main/java/com/kpgc/timerroot/ProfileRules.java with the host
# javac and exercises it against the real conf/ corpus. ProfileRules is the
# selection logic that does not touch Android, so this catches the rules that
# used to live only inside UserService (release matching, the dirty identity
# gate, the pinned-profile mode check and the "# Device:" label reader).
#
# Usage: tools/selftest/run.sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
out=${TMPDIR:-/tmp}/timerroot-selftest
rm -rf "$out"
mkdir -p "$out"

javac -Xlint:all -d "$out" \
    "$root/app/src/main/java/com/kpgc/timerroot/ProfileRules.java" \
    "$root/tools/selftest/src/com/kpgc/timerroot/ProfileRulesTest.java"

java -cp "$out" com.kpgc.timerroot.ProfileRulesTest "$root/conf"
