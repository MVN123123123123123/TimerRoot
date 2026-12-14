#!/bin/sh
# Compiles app/src/main/java/com/kpgc/timerroot/ProfileRules.java with the host
# javac and exercises it against the real conf/ corpus. ProfileRules is the
# selection logic that does not touch Android, so this catches the rules that
# used to live only inside UserService (release matching, the dirty identity
# gate, the pinned-profile mode check and the "# Device:" label reader).
#
# It also compiles the app's own RunDiagnostics.java and LogBundle.java against
# the Android stubs in tools/selftest/stubs and drives them: the failure
# thresholds that decide when the log-bundle prompt appears, the scrubber, and
# what actually lands in the zip. Those two files are Android-only at their
# edges, which is why the stubs exist rather than a copy of the logic here.
#
# Usage: tools/selftest/run.sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
out=${TMPDIR:-/tmp}/timerroot-selftest
scratch=${TMPDIR:-/tmp}/timerroot-selftest-bundles
rm -rf "$out" "$scratch"
mkdir -p "$out"

javac -Xlint:all -d "$out" \
    "$root/app/src/main/java/com/kpgc/timerroot/ProfileRules.java" \
    "$root/tools/selftest/src/com/kpgc/timerroot/ProfileRulesTest.java"

java -cp "$out" com.kpgc.timerroot.ProfileRulesTest "$root/conf"

# RunDiagnostics and LogBundle pull in the FailureClassifier and the log paths
# the service publishes, plus a handful of Android types. The stubs stand in
# for those; the files under test are the app's own, unmodified.
javac -Xlint:all -d "$out" \
    "$root"/tools/selftest/stubs/android/content/*.java \
    "$root"/tools/selftest/stubs/android/content/pm/*.java \
    "$root"/tools/selftest/stubs/android/content/res/*.java \
    "$root"/tools/selftest/stubs/android/net/*.java \
    "$root"/tools/selftest/stubs/android/os/*.java \
    "$root"/tools/selftest/stubs/android/provider/*.java \
    "$root"/tools/selftest/stubs/android/system/*.java \
    "$root"/tools/selftest/stubs/com/kpgc/timerroot/*.java \
    "$root/app/src/main/java/com/kpgc/timerroot/FailureClassifier.java" \
    "$root/app/src/main/java/com/kpgc/timerroot/RunDiagnostics.java" \
    "$root/app/src/main/java/com/kpgc/timerroot/LogBundle.java" \
    "$root/tools/selftest/src/com/kpgc/timerroot/DiagnosticsTest.java"

java -cp "$out" com.kpgc.timerroot.DiagnosticsTest "$scratch"
