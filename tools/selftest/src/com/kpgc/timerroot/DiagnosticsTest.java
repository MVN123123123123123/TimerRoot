package com.kpgc.timerroot;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Off-device checks for {@link RunDiagnostics} and {@link LogBundle}.
 *
 * Both files are Android-only at their edges - preferences, MediaStore,
 * logcat - so the selftest compiles the app's own copies against the stubs in
 * tools/selftest/stubs and drives them here. What is under test is the part
 * that has no phone in it and no other test: when the prompt arms, what a
 * forced run counts as, and what actually lands in the zip.
 *
 * Run through tools/selftest/run.sh.
 */
public final class DiagnosticsTest {

    private static int checks;
    private static int failures;

    public static void main(String[] args) throws Exception {
        File work = new File(args.length > 0 ? args[0] : "bundle-selftest");
        clean(work);
        work.mkdirs();

        thresholds();
        oncePerVersion();
        forcedRuns();
        abortReasons();
        scrubbing();

        File zipDir = new File(work, "with-service");
        zipDir.mkdirs();
        fullBundle(zipDir);
        File bareDir = new File(work, "no-service");
        bareDir.mkdirs();
        bundleWithoutService(bareDir);
        bundleNames();

        clean(work);
        if (failures > 0) {
            System.out.println(failures + " failure(s)");
            System.exit(1);
        }
        System.out.println(checks + " diagnostics checks passed");
    }

    // ------------------------------------------------------------ thresholds

    /**
     * The prompt's two triggers, and what must not trip them.
     *
     * The racy case is the one that matters: a single lost race is what the
     * exploit's own loop exists for, so six of them stay silent and the
     * seventh arms. A structural gate arms on the first run.
     */
    private static void thresholds() {
        Context c = new Context();
        RunDiagnostics.offer(c, "root shell ready uid=0", true, "shell", "x.conf", "abc");
        check("a win leaves no failed count", RunDiagnostics.failedRuns(c), 0);
        check("a win leaves no prompt", RunDiagnostics.pendingPrompt(c), null);
        check("a win leaves no last-run line", RunDiagnostics.lastRun(c), "");

        String racy = "plant attempt 2/6\nno zombie; holding child";
        for (int i = 1; i <= RunDiagnostics.FAILED_RUN_PROMPT_AFTER; i++) {
            FailureClassifier.Verdict v =
                    RunDiagnostics.offer(c, racy, false, "shell", "x.conf", "abc");
            check("single racy failure " + i + " is not real", v.real, false);
            check("racy failure " + i + " counts", RunDiagnostics.failedRuns(c), i);
            check("racy failure " + i + " stays quiet", RunDiagnostics.pendingPrompt(c), null);
        }
        RunDiagnostics.offer(c, racy, false, "shell", "x.conf", "abc");
        String armed = RunDiagnostics.pendingPrompt(c);
        check("one past the limit arms the prompt", armed != null, true);
        check("the reason gives the count",
                armed != null && armed.contains("7 runs in a row"), true);
        RunDiagnostics.markPromptShown(c);
        check("showing it clears it", RunDiagnostics.pendingPrompt(c), null);

        Context d = new Context();
        String structural = "timer planted\nconf release mismatch: 6.1.1 vs 6.1.162\n";
        FailureClassifier.Verdict v =
                RunDiagnostics.offer(d, structural, false, "shell", "y.conf", "def");
        check("a structural gate is real", v.real, true);
        check("it is named", v.primary, "conf_release_mismatch");
        String reason = RunDiagnostics.pendingPrompt(d);
        check("a structural gate arms at once", reason != null, true);
        check("the reason names the gate",
                reason != null && reason.contains("conf_release_mismatch"), true);
        check("the reason names the profile",
                reason != null && reason.contains("y.conf"), true);

        RunDiagnostics.offer(d, "root shell ready", true, "shell", "y.conf", "def");
        check("a win clears an armed prompt", RunDiagnostics.pendingPrompt(d), null);
        RunDiagnostics.offer(d, racy, false, "shell", "y.conf", "def");
        check("the count restarts after a win", RunDiagnostics.failedRuns(d), 1);
    }

    /**
     * The prompt is once per app version. A phone that will never work must be
     * told once and then left alone, and a new build is a new question because
     * the fix may be in it.
     */
    private static void oncePerVersion() {
        Context c = new Context();
        String structural = "conf release mismatch: 6.1.1 vs 6.1.162\n";
        RunDiagnostics.offer(c, structural, false, "shell", "v.conf", "");
        check("a new install arms the prompt", RunDiagnostics.pendingPrompt(c) != null, true);
        RunDiagnostics.markPromptShown(c);
        RunDiagnostics.offer(c, structural, false, "shell", "v.conf", "");
        check("the same version does not arm it again",
                RunDiagnostics.pendingPrompt(c), null);
        // The failure is still counted even when nothing is offered.
        check("the failure still counts", RunDiagnostics.failedRuns(c), 2);
    }

    /**
     * A run under --force skips the profile gates on purpose. The mismatch it
     * reports is the result the user asked for, so it must not count, or an
     * unported kernel would nag for a bundle on every experiment.
     */
    private static void forcedRuns() {
        Context c = new Context();
        String forced = "[force] release mismatch, running anyway\n"
                + "[force] page size mismatch, running anyway\n"
                + "no call_site has page offset\nbase calibration failed\n";
        FailureClassifier.Verdict v =
                RunDiagnostics.offer(c, forced, false, "shell", "w.conf", "");
        check("a forced run is classified", v.primary, "profile_forced");
        check("a forced run is not counted", RunDiagnostics.failedRuns(c), 0);
        check("a forced run arms nothing", RunDiagnostics.pendingPrompt(c), null);
        for (int i = 0; i < 10; i++) {
            RunDiagnostics.offer(c, forced, false, "shell", "w.conf", "");
        }
        check("ten forced runs still do not count", RunDiagnostics.failedRuns(c), 0);
        check("ten forced runs still arm nothing", RunDiagnostics.pendingPrompt(c), null);
    }

    /**
     * The line quoted when a detached stage exited before parking. The
     * process liveness decides that it aborted; this only picks the reason, so
     * a refused profile is reported with its own gate line instead of a bare
     * "exited".
     */
    private static void abortReasons() {
        String refused = "=== start pid=19964 argc=6 argv0=\"/data/local/tmp/timer\""
                + " argv1=\"--conf\" ===\n"
                + "[-] conf release mismatch: conf=6.12.81-android16-6"
                + " running=6.1.172-android14-11\n";
        check("an abort quotes the refusal",
                FailureClassifier.abortReason(refused),
                "[-] conf release mismatch: conf=6.12.81-android16-6"
                        + " running=6.1.172-android14-11");
        String lastOnly = "=== start pid=1 argc=6 argv0=\"x\" ===\n"
                + "[-] base calibration failed\n[!] giving up\n";
        check("the last refusal wins over an older one",
                FailureClassifier.abortReason(lastOnly), "[-] base calibration failed");
        check("a log with no refusal falls back to the last line",
                FailureClassifier.abortReason("=== start pid=1 ===\n"
                        + "[!] something stopped us\n"), "[!] something stopped us");
        check("no log has no reason", FailureClassifier.abortReason(null), null);
    }

    /** The scrubber is what stands between a boot serial and a public issue. */
    private static void scrubbing() {
        String raw = "serial=ABC123 androidboot.serialno=XYZ\n"
                + "imei: 123456789012345 mac aa:bb:cc:dd:ee:ff\n"
                + "mail bob@example.com num 123456789012345\n"
                + "call_site 0xffff8000102abc00 uid=2000 errno=13";
        String clean = RunDiagnostics.Scrubber.scrub(raw);
        check("serial= is redacted", clean.contains("serial=<redacted>"), true);
        check("androidboot.serialno= is redacted",
                clean.contains("androidboot.serialno=<redacted>"), true);
        check("an IMEI value is redacted", clean.contains("imei=<redacted>"), true);
        check("a MAC is redacted", clean.contains("<mac>"), true);
        check("an email is redacted", clean.contains("<email>"), true);
        check("a bare 15-digit number is redacted", clean.contains("num <15d>"), true);
        check("a call_site is kept", clean.contains("0xffff8000102abc00"), true);
        check("a uid is kept", clean.contains("uid=2000"), true);
        check("an errno is kept", clean.contains("errno=13"), true);
    }

    // --------------------------------------------------------------- bundles

    /** Every file is present, the big one is bounded, and both ends survive. */
    private static void fullBundle(File dir) throws Exception {
        Context c = new Context();
        c.setFilesDir(dir);

        Map<String, String> files = new LinkedHashMap<>();
        files.put(UserService.LOG, "[+] plant attempt 1/6\nserial=ABC123\nroot shell ready\n");
        files.put(UserService.SHELL_LOG, "child report uid=0 euid=2000\n");
        files.put(DeviceProbe.LAST_LOG, "call_site 0xffff8000102abc00\n");
        files.put(DeviceProbe.DEBUG_LOG,
                "mac aa:bb:cc:dd:ee:ff\nandroidboot.serialno=XYZ\n");
        files.put(UserService.SOFT_RESTART_LOG, "soft reboot requested\n");
        files.put(UserService.KSU_ENFORCE_LOG, "attempt=1 enforce=Enforcing\n");
        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < 60_000; i++) {
            huge.append("filler line ").append(i).append('\n');
        }
        files.put(UserService.LOG, files.get(UserService.LOG) + huge);

        IUserService service = new IUserService() {
            @Override
            public String readLogFile(String path) {
                return files.get(path);
            }

            @Override
            public String binaryInfo() {
                return "{\"present\":true,\"sha256\":\"deadbeef\"}";
            }
        };

        RunDiagnostics.offer(c, "conf release mismatch", false, "shell", "z.conf", "deadbeef");
        LogBundle.Saved saved = LogBundle.build(c, service, "12:00:00  Chillet's Laboratory ready\n");
        check("the bundle reports its size", saved.bytes > 1000, true);
        check("the bundle falls back without MediaStore", saved.publicLocation(), false);
        check("the fallback names a real file", saved.file != null && saved.file.isFile(), true);
        check("the bundle name is a bare file name", saved.name.contains("/"), false);

        Map<String, String> got = unzip(new File(dir, saved.name));
        check("README.txt is in it", got.containsKey("README.txt"), true);
        check("manifest.txt is in it", got.containsKey("manifest.txt"), true);
        check("timer.log is in it", got.containsKey("logs/timer.log"), true);
        check("timer-shell.log is in it", got.containsKey("logs/timer-shell.log"), true);
        check("timer_last.log is in it", got.containsKey("logs/timer_last.log"), true);
        check("timer-debug.log is in it", got.containsKey("logs/timer-debug.log"), true);
        check("soft_restart.log is in it", got.containsKey("logs/soft_restart.log"), true);
        check("ksu_enforce.log is in it", got.containsKey("logs/ksu_enforce.log"), true);
        check("auto_root.log is in it", got.containsKey("logs/auto_root.log"), true);
        check("the session log is in it", got.containsKey("logs/session.log"), true);
        check("logcat is in it", got.containsKey("logs/logcat.txt"), true);
        check("there are no duplicate entry names", got.size(), 11);

        check("the timer.log serial is scrubbed",
                got.get("logs/timer.log").contains("serial=<redacted>"), true);
        check("the probe's boot serial is scrubbed",
                got.get("logs/timer-debug.log").contains("androidboot.serialno=<redacted>"),
                true);
        check("the probe's MAC is scrubbed",
                got.get("logs/timer-debug.log").contains("<mac>"), true);
        check("the call_site survives",
                got.get("logs/timer_last.log").contains("0xffff8000102abc00"), true);
        check("the uid survives",
                got.get("logs/timer-shell.log").contains("euid=2000"), true);

        String big = got.get("logs/timer.log");
        check("the big log is bounded",
                big.length() < RunDiagnostics.MAX_TEXT_CHARS + 400, true);
        check("the big log keeps its head",
                big.startsWith("[+] plant attempt 1/6"), true);
        check("the big log counts what it cut", big.contains("characters omitted"), true);

        String manifest = got.get("manifest.txt");
        check("the manifest names the app version", manifest.contains("app=0.51"), true);
        check("the manifest names the kernel", manifest.contains("kernel=6.1.162"), true);
        check("the manifest names the last failure",
                manifest.contains("last_run="), true);
        check("the manifest names the binary", manifest.contains("sha256"), true);
        check("the README points at the tracker",
                got.get("README.txt").contains("issues/new"), true);
    }

    /** The provider's name rule: only a flat .zip name inside the directory. */
    private static void bundleNames() {
        check("the written name is accepted",
                LogBundle.validBundleName("timerroot-logs-20261209-101500.zip"), true);
        check("a subdirectory is refused",
                LogBundle.validBundleName("../databases/app.db.zip"), false);
        check("a backslash path is refused",
                LogBundle.validBundleName("..\\shared_prefs\\x.zip"), false);
        check("a parent reference is refused", LogBundle.validBundleName(".."), false);
        check("a bare dot is refused", LogBundle.validBundleName("."), false);
        check("an empty name is refused", LogBundle.validBundleName(""), false);
        check("a null name is refused", LogBundle.validBundleName(null), false);
        check("a non-zip file is refused",
                LogBundle.validBundleName("app.db"), false);
        check("a nested zip name is refused",
                LogBundle.validBundleName("a/b.zip"), false);
    }

    /** Without Shizuku the bundle still exists, and says what is missing. */
    private static void bundleWithoutService(File dir) throws Exception {
        Context c = new Context();
        c.setFilesDir(dir);
        LogBundle.Saved saved = LogBundle.build(c, null, "");
        Map<String, String> got = unzip(new File(dir, saved.name));
        check("a bundle without Shizuku still has its README",
                got.containsKey("README.txt"), true);
        check("a missing service log says why",
                got.get("logs/timer.log").contains("Shizuku is not connected"), true);
        check("a missing service is named in the manifest",
                got.get("manifest.txt").contains("Shizuku not connected"), true);
    }

    // ------------------------------------------------------------- utilities

    private static Map<String, String> unzip(File file) throws Exception {
        Map<String, String> out = new LinkedHashMap<>();
        try (ZipInputStream zip = new ZipInputStream(new FileInputStream(file))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = zip.read(buf)) > 0) {
                    bytes.write(buf, 0, n);
                }
                out.put(entry.getName(), bytes.toString("UTF-8"));
            }
        }
        return out;
    }

    private static void clean(File dir) {
        File[] children = dir.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            if (child.isDirectory()) {
                clean(child);
            }
            //noinspection ResultOfMethodCallIgnored
            child.delete();
        }
        //noinspection ResultOfMethodCallIgnored
        dir.delete();
    }

    private static void check(String what, Object got, Object want) {
        checks++;
        boolean ok = want == null ? got == null : want.equals(got);
        if (!ok) {
            failures++;
            System.out.println("FAIL " + what + ": got " + got + ", want " + want);
        }
    }
}
