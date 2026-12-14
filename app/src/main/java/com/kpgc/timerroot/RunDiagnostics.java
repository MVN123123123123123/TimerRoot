package com.kpgc.timerroot;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Classifies each exploit run and decides when the app should ask the user for
 * a log bundle.
 *
 * Nothing here touches the network. A run's text never leaves the phone by
 * itself: when something looks genuinely broken the app offers to write the
 * logs into a zip the user attaches to a GitHub issue themselves. A broken
 * boot therefore never depends on an upload succeeding, and nothing is sent
 * that the user has not looked at.
 *
 * Two things arm the prompt. Either is enough:
 *
 *  - a run the classifier calls {@code real}, meaning one run is already proof
 *    (a structural gate, a cascade, or all plant attempts lost), or
 *  - more than {@link #FAILED_RUN_PROMPT_AFTER} failures with no successful run
 *    in between, which is a device that keeps losing for a reason the single
 *    run cannot name.
 *
 * It is armed once per app version, so a phone that is simply unsupported is
 * asked once and then left alone; the export stays reachable from Settings.
 */
final class RunDiagnostics {

    private static final String PREFS = "diagnostics";
    /** Failures since the last successful run. Reset by a win. */
    private static final String KEY_FAILED_RUNS = "failed_runs";
    /** One-line description of the last failure, for the bundle manifest. */
    private static final String KEY_LAST_RUN = "last_run";
    /** Reason string of an armed prompt, or absent when nothing is pending. */
    private static final String KEY_PROMPT = "prompt_reason";
    /** The app version the prompt was last shown on. */
    private static final String KEY_PROMPT_VERSION = "prompt_version";

    /**
     * Failures in a row that arm the prompt on their own: seven. One lost race
     * is bad luck the exploit retries, and a handful of them is a slow device;
     * a phone that has failed this many times without ever reaching uid 0 has
     * something wrong that a single run does not name.
     */
    static final int FAILED_RUN_PROMPT_AFTER = 6;

    /**
     * Characters kept from one file in the bundle, and the most the service
     * will hand back over the binder.
     *
     * The binder carries a string as UTF-16 inside a 1 MB transaction, so this
     * is about 240 KB on the wire - a quarter of the limit, which leaves room
     * for the parcel header and for a reply that arrives alongside other
     * traffic. Nothing this app writes normally reaches it: the exploit's own
     * output is bounded to 20,000 chars by UserService and the probe to 256 KiB
     * on disk, which is the one file that can hit the cap, and it is the reason
     * both ends are kept.
     */
    static final int MAX_TEXT_CHARS = 120_000;

    private RunDiagnostics() {
    }

    /**
     * Device-protected on purpose: the boot path classifies a failure before
     * the first unlock, and a credential-encrypted preferences file is not
     * readable there. A 3 a.m. failure has to count, or the phone that never
     * boots right never asks for help.
     */
    static SharedPreferences prefs(Context context) {
        return context.createDeviceProtectedStorageContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /**
     * Classifies one completed run and records it. Cheap and synchronous; it
     * never throws, because bookkeeping must not break a run's result handling.
     *
     * @param ok   whether the caller's own success test passed. Never inferred
     *             from the text: a winning run's log contains every racy line
     *             of the attempts that lost before it.
     * @param mode one of shell/fake/permissive/target/selfcheck/probe.
     * @param conf the kernel profile the run used, or "" if none was chosen.
     * @param binarySha sha256 of the exploit binary that was installed, or ""
     *             when it could not be read. Passed in because the app process
     *             cannot read /data/local/tmp/timer; only the user service can.
     */
    static FailureClassifier.Verdict offer(Context context, String output,
                                           boolean ok, String mode, String conf,
                                           String binarySha) {
        FailureClassifier.Verdict v = FailureClassifier.classify(output, ok);
        try {
            record(context, v, mode, conf, binarySha);
        } catch (Throwable ignored) {
        }
        return v;
    }

    /**
     * A run under `--force` is a test the user asked for: the profile gates are
     * skipped on purpose, so the mismatch it reports is the expected outcome,
     * not a fault of the device. It stays out of both the counter and the
     * prompt, or every forced experiment on an unported kernel would nag for a
     * bundle the user is about to attach themselves.
     */
    private static final String FORCED_SIGNATURE = "profile_forced";

    private static void record(Context context, FailureClassifier.Verdict v,
                               String mode, String conf, String binarySha) {
        SharedPreferences prefs = prefs(context);
        if (v.ok) {
            /*
             * A win makes every earlier failure stale: the profile, the binary
             * or the race now works on this device, so a count carried past it
             * would describe a situation that no longer exists.
             */
            if (prefs.getInt(KEY_FAILED_RUNS, 0) != 0) {
                prefs.edit().remove(KEY_FAILED_RUNS).apply();
            }
            prefs.edit()
                    .remove(KEY_LAST_RUN)
                    .remove(KEY_PROMPT)
                    .apply();
            return;
        }
        if (FORCED_SIGNATURE.equals(v.primary)) {
            return;
        }
        int failed = prefs.getInt(KEY_FAILED_RUNS, 0) + 1;
        prefs.edit()
                .putInt(KEY_FAILED_RUNS, failed)
                .putString(KEY_LAST_RUN, summary(v, mode, conf, binarySha))
                .apply();

        if (!v.real && failed <= FAILED_RUN_PROMPT_AFTER) {
            return;
        }
        arm(context, prefs, v, conf, failed);
    }

    /**
     * One prompt per app version. A device that fails every boot should be
     * asked once, not on every launch; a new build is a new question, because
     * the fix may be in it.
     */
    private static void arm(Context context, SharedPreferences prefs,
                            FailureClassifier.Verdict v, String conf, int failed) {
        String version = appVersion(context);
        /*
         * An unreadable versionName must not silence the prompt for good: ""
         * compares equal to the absent key, which would make this look like it
         * had already been shown on this build.
         */
        if (!version.isEmpty()
                && version.equals(prefs.getString(KEY_PROMPT_VERSION, ""))) {
            return;
        }
        String reason;
        if (v.real) {
            reason = "run failed at " + v.primary + " (" + v.certaintyName() + ")"
                    + (conf == null || conf.isEmpty() ? "" : " with " + conf);
        } else {
            reason = failed + " runs in a row failed without reaching root;"
                    + " last was " + v.primary + " (" + v.certaintyName() + ")";
        }
        prefs.edit().putString(KEY_PROMPT, reason).apply();
    }

    /** The reason an export should be offered, or null when none is pending. */
    static String pendingPrompt(Context context) {
        return prefs(context).getString(KEY_PROMPT, null);
    }

    /**
     * Marks the pending prompt as shown for this app version. Called when the
     * dialog is actually put on screen, not when the bundle is built: a user
     * who dismisses the dialog still made the choice.
     */
    static void markPromptShown(Context context) {
        SharedPreferences prefs = prefs(context);
        prefs.edit()
                .remove(KEY_PROMPT)
                .putString(KEY_PROMPT_VERSION, appVersion(context))
                .apply();
    }

    static int failedRuns(Context context) {
        return prefs(context).getInt(KEY_FAILED_RUNS, 0);
    }

    /** One line describing the last failure, or "" when the last run was clean. */
    static String lastRun(Context context) {
        return prefs(context).getString(KEY_LAST_RUN, "");
    }

    /** versionName, or "" when the package cannot be read. Used to scope prompts. */
    static String appVersion(Context context) {
        try {
            String v = context.getPackageManager()
                    .getPackageInfo(context.getPackageName(), 0).versionName;
            return v == null ? "" : v;
        } catch (Throwable t) {
            return "";
        }
    }

    static String release() {
        try {
            return android.system.Os.uname().release;
        } catch (Throwable t) {
            return "";
        }
    }

    static long pageSize() {
        try {
            return android.system.Os.sysconf(android.system.OsConstants._SC_PAGESIZE);
        } catch (Throwable t) {
            return 0;
        }
    }

    /** The run as one line for the manifest and the prompt: what, where, on what. */
    private static String summary(FailureClassifier.Verdict v, String mode,
                                  String conf, String binarySha) {
        StringBuilder sb = new StringBuilder();
        sb.append(v.ok ? "ok" : v.primary);
        sb.append(' ').append(v.certaintyName());
        sb.append(" mode=").append(mode == null || mode.isEmpty() ? "unknown" : mode);
        if (conf != null && !conf.isEmpty()) {
            sb.append(" conf=").append(conf);
        }
        if (binarySha != null && !binarySha.isEmpty()) {
            sb.append(" binary=").append(binarySha, 0, Math.min(12, binarySha.length()));
        }
        sb.append(" attempts=").append(v.attempts);
        sb.append(" release=").append(release());
        return sb.toString();
    }

    /**
     * Bounds a text to {@code max} characters, keeping both ends.
     *
     * A log's head carries the device and the resolved profile and its tail
     * carries the failure, so cutting one end throws away half the diagnosis.
     * The omitted middle is counted rather than silent, so a reader can tell a
     * short file from a truncated one.
     */
    static String boundText(String text, int max) {
        if (text == null) {
            return "";
        }
        if (text.length() <= max) {
            return text;
        }
        int head = max * 2 / 5;
        int tailAt = text.length() - (max - head);
        int headEnd = text.lastIndexOf('\n', head);
        if (headEnd <= 0) {
            headEnd = head;
        }
        int tailStart = text.indexOf('\n', tailAt);
        if (tailStart < 0) {
            tailStart = tailAt;
        }
        return text.substring(0, headEnd)
                + "\n... " + (tailStart - headEnd) + " characters omitted ...\n"
                + text.substring(tailStart + 1);
    }

    /**
     * Strips anything that could identify the person holding the phone.
     *
     * The bundle is written for a public GitHub issue, which makes this more
     * than belt and braces: the exploit's own lines are addresses, uids and
     * errnos and are exactly what a report is for, but a device probe can echo
     * a boot serial and a shell error can carry a MAC or an address. This is a
     * backstop, not a licence - the first fix is to not print the value.
     */
    static final class Scrubber {
        private Scrubber() {
        }

        static String scrub(String text) {
            if (text == null) {
                return "";
            }
            /*
             * Labelled rules run before the bare-digit ones. Both redact, but
             * "imei=<redacted>" says which field it was while a generic <15d>
             * only says a number was there, and the bare-digit rule would win
             * by stripping the label's own value first if it came earlier.
             */
            return text
                    .replaceAll("(?i)\\b(serial|imei|meid|android_id|androidid)"
                            + "\\s*[=:,]\\s*[\\\"']?[A-Za-z0-9_-]+", "$1=<redacted>")
                    .replaceAll("(?i)androidboot\\.(serialno|serial)=[A-Za-z0-9_]+",
                            "androidboot.$1=<redacted>")
                    .replaceAll("(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}", "<mac>")
                    .replaceAll("[\\w.+-]+@[\\w-]+\\.[\\w.]+", "<email>")
                    .replaceAll("\\b\\d{15}\\b", "<15d>");
        }
    }
}
