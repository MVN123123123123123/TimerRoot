package com.kpgc.timerroot;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Turns one exploit run's console text into a machine-readable failure
 * signature.
 *
 * The exploit already separates two very different kinds of bad outcome, and
 * they are told apart by wording, not by exit code:
 *
 *  - a structural gate, which is a property of the device or the profile.
 *    Wrong timer_site, a conf whose release does not match uname -r, a slab
 *    whose object size is not a multiple of timer_alloc, a kmem event the
 *    kernel will not enable. These cannot be bad luck: the same run on the
 *    same build fails the same way every time, and a fix means new constants.
 *
 *  - a race, which the exploit itself calls retryable. The free landed after
 *    the burst, the fake cred spilled the slab, the trigger exec'd before the
 *    killer saw it. The exploit already retries these, and a single one says
 *    nothing about the build.
 *
 * This class only decides what a single run proved. What the app does with
 * that is {@link RunDiagnostics}: a run it calls real arms the prompt that
 * offers the user a log bundle, and so does a device that keeps failing
 * without ever being called real.
 */
final class FailureClassifier {

    /** Race noise. One occurrence is not evidence of anything. */
    static final int RACY = 0;
    /** A write or an endgame that failed; needs a second look before believing it. */
    static final int STRONG = 1;
    /** A structural mismatch. Fails identically on the next run, so one is enough. */
    static final int DETERMINISTIC = 2;

    private static final int MAX_SIGS = 6;
    /**
     * The exploit's plant loop bound in p7a/timer_p7a.c ("for a < 6"). Losing
     * every one of them is the retry budget exhausted, which is evidence,
     * unlike a single lost race. Keep in step with the C loop.
     */
    private static final int FULL_PLANT_ATTEMPTS = 6;
    /**
     * How many "[force] ..." gate lines a forced run keeps as its detail. The
     * binary emits at most one per gate it skipped and there are only a few,
     * so this is a guard against a corrupted log, not a real limit.
     */
    private static final int FORCE_LINES = 6;

    static final class Verdict {
        /** The run reached its goal. No failure signatures at all. */
        final boolean ok;
        /** The signature a human should read first, or "ok". */
        final String primary;
        /** Certainty of {@link #primary}, 0..2. */
        final int certainty;
        /** True when this single run is already proof, not a suspicion. */
        final boolean real;
        /** Highest plant attempt number the log mentions, 0 when none ran. */
        final int attempts;
        /** One line explaining the verdict, for the log and the manifest. */
        final String why;

        Verdict(boolean ok, String primary, int certainty, boolean real,
                int attempts, String why) {
            this.ok = ok;
            this.primary = primary;
            this.certainty = certainty;
            this.real = real;
            this.attempts = attempts;
            this.why = why;
        }

        String certaintyName() {
            switch (certainty) {
                case DETERMINISTIC:
                    return "structural";
                case STRONG:
                    return "strong";
                default:
                    return "racy";
            }
        }
    }

    private static final class Sig {
        final String id;
        final int certainty;
        /** Any one of these is enough. */
        final String[] needles;
        /** When set, must also be present: narrows a needle that is too common. */
        final String require;

        Sig(String id, int certainty, String require, String... needles) {
            this.id = id;
            this.certainty = certainty;
            this.require = require;
            this.needles = needles;
        }
    }

    /*
     * Table order is priority, so the structural gates come before the races
     * they tend to hide behind: a wrong profile usually also exhausts the
     * plant, and the profile is the thing worth reading.
     *
     * Every needle is a literal from p7a/timer_p7a.c or UserService.java. A
     * port that renames a line must update it here too, or the signature
     * silently drops to "unknown".
     */
    private static final Sig[] SIGS = {
            // ---- structural: the profile or the kernel's feature set is wrong.
            new Sig("conf_unreadable", DETERMINISTIC, null,
                    "cannot open conf:"),
            new Sig("conf_missing_fields", DETERMINISTIC, null,
                    "conf missing required fields"),
            new Sig("conf_release_mismatch", DETERMINISTIC, null,
                    "conf release mismatch", "conf release prefix mismatch"),
            new Sig("conf_page_mismatch", DETERMINISTIC, null,
                    "conf page size mismatch"),
            new Sig("conf_bad_slab", DETERMINISTIC, null,
                    "conf page/slab size is not a power of two"),
            new Sig("conf_samsung_invalid", DETERMINISTIC, null,
                    "samsung profile missing defex_creds_hash",
                    "samsung profile targets",
                    "--samsung requires a samsung_mode=1 profile"),
            new Sig("profile_selfcheck_failed", DETERMINISTIC, null,
                    "[selfcheck] FAIL "),
            new Sig("cpu_pin_denied", DETERMINISTIC, null,
                    "cannot pin to cpu"),
            new Sig("trace_event_disabled", DETERMINISTIC, "kmem:",
                    "is not enabled ("),
            new Sig("no_kmem_records", DETERMINISTIC, null,
                    "holds no kmem_cache_alloc record"),
            new Sig("timer_alloc_wrong", DETERMINISTIC, null,
                    "none with bytes_req"),
            new Sig("timer_site_wrong", DETERMINISTIC, null,
                    "no call_site has page offset",
                    /* the page offset occurred, but two sites tie: the profile
                     * itself is ambiguous on this image */
                    "distinct call_sites with no clear majority",
                    /* pre-6.18 binaries matched the 21-bit tail */
                    "no call_site has low21",
                    "text layout differs from the profile"),
            new Sig("slab_geometry_wrong", DETERMINISTIC, null,
                    "is not a multiple of timer_alloc"),
            new Sig("binary_old", DETERMINISTIC, null,
                    "does not understand --conf",
                    "BREAKING CHANGE: Chillet's Laboratory app is too old"),
            new Sig("binary_rejected", DETERMINISTIC, null,
                    "installed exploit rejected for this kernel",
                    "timer is not installed"),
            new Sig("no_profile_matched", DETERMINISTIC, null,
                    "kernel conf matched uname -r = "),
            new Sig("profile_override_dropped", STRONG, null,
                    "profile override ", "ignored: "),

            // ---- strong: one write or stage failed. Believe it once a second
            //      boot or a second device says the same thing.
            /*
             * Only the failure forms: the exploit also prints "[+] stage <what>
             * target=..." on every successful write, so a needle of "] stage "
             * would mark a healthy run as a failed write. Both failure lines
             * start with "[-] stage " and are the only two that matter.
             */
            new Sig("stage_write_failed", STRONG, null,
                    "[-] stage "),
            new Sig("selinux_write_failed", STRONG, null,
                    "selinux write failed"),
            new Sig("kaslr_missing", STRONG, null,
                    "no KASLR slide"),
            new Sig("child_task_missing", STRONG, null,
                    "child task not leaked"),
            new Sig("spray_pool_empty", STRONG, null,
                    "no spray sockets"),
            new Sig("base_calibration_failed", STRONG, null,
                    "base calibration failed"),
            new Sig("cred_leak_failed", STRONG, null,
                    "cred leak failed"),
            new Sig("page_events_missing", STRONG, null,
                    "page event ids not found"),
            /*
             * run_plant() returns with no log line of its own when the scan
             * simply found too few records, and the outer loop retries. That is
             * race noise, and the signature lives with the other racy ones
             * below. When the scan explains itself instead, the records it saw
             * were the wrong size or at the wrong call_site, which no retry
             * fixes - covered by timer_alloc_wrong and timer_site_wrong above.
             */
            new Sig("buffer_size_denied", STRONG, null,
                    "buffer_size_kb write failed"),
            new Sig("cred_write_lost", STRONG, null,
                    "cred writes did not land",
                    "child did not reach euid 0"),
            new Sig("setuid_failed", STRONG, null,
                    "not euid 0; not running a shell"),
            /*
             * A child that dies inside the credential endgame leaves no
             * report and exits with status 0 (a silent vendor-guard kill,
             * not a signal). The `require` keeps a healthy run, which does
             * print `child exit status=0` after the report, out of this.
             */
            new Sig("child_died_in_endgame", STRONG, "child exit status=0",
                    "child report missing",
                    "child died before it could report"),
            new Sig("shell_exec_failed", STRONG, null,
                    "shell exec failed errno="),
            new Sig("samsung_domain_failed", STRONG, null,
                    "init-domain switch failed",
                    "[samsung] bind mount failed",
                    "[samsung] unshare failed"),
            new Sig("ksu_not_loaded", STRONG, null,
                    "KernelSU did not load",
                    "KernelSU failed"),
            new Sig("shizuku_unavailable", STRONG, null,
                    "Shizuku did not start",
                    "could not bind the Shizuku user service",
                    "Shizuku permission is not granted"),

            // ---- racy: the exploit itself retries these.
            new Sig("plant_exhausted", RACY, null,
                    "no successful plant", "no euid plant"),
            new Sig("plant_no_zombie", RACY, null,
                    "no zombie; holding child"),
            new Sig("plant_exec_succeeded", RACY, null,
                    "exec succeeded (status="),
            new Sig("plant_reap_odd", RACY, null,
                    "reap status not SIGKILL"),
            new Sig("plant_burst_missed", RACY, null,
                    "burst missed; holding zombie"),
            new Sig("plant_scan_missed", RACY, null,
                    "victim not captured", "victim index missing"),
            new Sig("fake_cred_spill", RACY, null,
                    "fake cred spills"),
            new Sig("plant_uid_not_zero", RACY, null,
                    "left child uid=", "left child euid="),
            new Sig("plant_io_failed", RACY, null,
                    "pipe failed", "fork failed", "ack failed",
                    "exec tid not received", "timer go failed",
                    "trigger never ready"),
    };

    private FailureClassifier() {
    }

    /**
     * @param text the run's console text
     * @param ok   whether the caller's own success test passed. It is passed
     *             in rather than inferred from the text: a successful run's
     *             log still contains every racy line of the attempts that lost
     *             before the winning one, so scanning for a success marker
     *             cannot tell a win from a near-miss.
     */
    static Verdict classify(String text, boolean ok) {
        String body = text == null ? "" : text;
        int attempts = attempts(body);

        if (ok) {
            return new Verdict(true, "ok", RACY, false, attempts,
                    "run reached its goal");
        }

        /*
         * Under --force the binary prefixes every gate it deliberately skipped
         * with "[force] ". Those lines contain the plain refusal wording too,
         * so without this the tested run would be reported as a hard profile
         * mismatch - a real failure the operator already knows about. A forced
         * run is a test, so it gets its own signature and the skipped gates are
         * kept as the detail.
         *
         * real = true because the gate that was skipped is itself the fact:
         * the profile did not match, by definition, or nothing would have been
         * skipped. That is enough to offer the bundle on its own - the user who
         * forced a profile is the one who wants the result in an issue.
         */
        List<String> forced = forceLines(body);
        if (!forced.isEmpty()) {
            StringBuilder why = new StringBuilder();
            for (String line : forced) {
                if (why.length() > 0) {
                    why.append('\n');
                }
                why.append(line);
            }
            return new Verdict(false, "profile_forced", DETERMINISTIC, true,
                    attempts, why.toString());
        }

        List<String> matched = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        Set<String> promoted = new LinkedHashSet<>();
        /* null until a signature matches, so the first match always wins. */
        String primary = null;
        int certainty = RACY;
        for (Sig sig : SIGS) {
            if (!hits(body, sig)) {
                continue;
            }
            if (!seen.add(sig.id)) {
                continue;
            }
            matched.add(sig.id);
            /*
             * Table order is priority within a certainty band, so the first
             * racy match must win over later racy ones: a run that exhausted
             * its plants should read "plant_exhausted", not the last race
             * symptom that happened to be listed after it. A strictly stronger
             * signature still replaces the placeholder or a weaker primary.
             */
            if (primary == null || certainty < sig.certainty) {
                certainty = sig.certainty;
                primary = sig.id;
            }
        }
        /*
         * Six exhausted attempts is the whole retry budget, not one unlucky
         * race: the exploit's own loop treats a lost race as worth another
         * try, so losing all six says the free is landing nowhere. Promote it
         * out of the racy bucket, and record the promotion so the cascade
         * count below treats it as strong rather than racy.
         */
        if (matched.contains("plant_exhausted") && attempts >= FULL_PLANT_ATTEMPTS) {
            if (certainty < STRONG) {
                certainty = STRONG;
                primary = "plant_exhausted";
            }
            promoted.add("plant_exhausted");
        }
        if (matched.size() > MAX_SIGS) {
            matched = new ArrayList<>(matched.subList(0, MAX_SIGS));
        }

        /*
         * What a single run can prove. A structural gate is proof on its own;
         * a cascade (two or more distinct non-racy signatures in one run) is
         * too, because nothing lucky produces both. Anything else waits for
         * a second boot to see it again before the prompt is offered.
         */
        int strongSigs = 0;
        for (String id : matched) {
            int c = certaintyOf(id);
            if (c >= STRONG || promoted.contains(id)) {
                strongSigs++;
            }
        }
        boolean real;
        String why;
        if (matched.isEmpty()) {
            real = false;
            why = "no known signature; run ended without root and without a "
                    + "recognised line";
        } else if (certainty == DETERMINISTIC) {
            real = true;
            why = "structural gate " + primary + "; fails identically on the next run";
        } else if (strongSigs >= 2) {
            real = true;
            why = strongSigs + " independent failures in one run (cascade)";
        } else if (promoted.contains("plant_exhausted")) {
            /*
             * Losing every attempt the exploit is willing to make is not one
             * unlucky race: the loop retries precisely because a lost race is
             * worth another try, so exhausting it says the free is landing
             * nowhere. That is a report on its own.
             */
            real = true;
            why = "all " + attempts + " plant attempts lost; the free is not"
                    + " landing";
        } else {
            real = false;
            why = "single " + primary + " after " + attempts
                    + " plant attempt(s); not proof of anything on its own";
        }
        /* The placeholder only survives a run that matched nothing at all. */
        if (primary == null) {
            primary = "unknown_failure";
        }
        return new Verdict(false, primary, certainty, real, attempts, why);
    }

    /**
     * The line that explains why a detached stage exited before it parked,
     * or null when the log has nothing to quote.
     *
     * The exploit's `fake` stage parks on every path that reaches the plant,
     * so the supervisors learn about an early exit from the process being
     * gone, not from a specific wording. This only picks the reason out of
     * the short log the aborted process left: the last refusal line if there
     * is one, otherwise the last line that is not the startup banner.
     */
    static String abortReason(String text) {
        String refusal = null;
        String last = null;
        if (text == null) {
            return null;
        }
        for (String line : text.split("\n")) {
            String t = line.trim();
            if (t.isEmpty()) {
                continue;
            }
            if (t.startsWith("[-] ")) {
                refusal = t;
            }
            if (!t.startsWith("=== start") && !t.startsWith("[+] ")) {
                last = t;
            }
        }
        return refusal != null ? refusal : last;
    }

    private static int certaintyOf(String id) {
        for (Sig sig : SIGS) {
            if (sig.id.equals(id)) {
                return sig.certainty;
            }
        }
        return RACY;
    }

    private static boolean hits(String body, Sig sig) {
        if (sig.require != null && !body.contains(sig.require)) {
            return false;
        }
        for (String needle : sig.needles) {
            if (body.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The highest plant attempt number the text mentions. The exploit prints
     * "plant attempt 4/6" per try and tags every plant line "plant3"; the
     * tag is zero-based, so a tag of 5 means the sixth attempt.
     */
    static int attempts(String text) {
        int best = 0;
        int i = 0;
        String key = "plant attempt ";
        while ((i = text.indexOf(key, i)) >= 0) {
            int j = i + key.length();
            int v = 0;
            int n = 0;
            while (j < text.length() && Character.isDigit(text.charAt(j)) && n < 3) {
                v = v * 10 + (text.charAt(j) - '0');
                j++;
                n++;
            }
            if (n > 0 && v > best) {
                best = v;
            }
            i = j;
        }
        int k = 0;
        while ((k = text.indexOf("] plant", k)) >= 0) {
            int j = k + 7;
            int v = 0;
            int n = 0;
            while (j < text.length() && Character.isDigit(text.charAt(j)) && n < 2) {
                v = v * 10 + (text.charAt(j) - '0');
                j++;
                n++;
            }
            if (n > 0 && v + 1 > best) {
                best = v + 1;
            }
            k = j;
        }
        return best;
    }

    /**
     * The "[force] ..." lines from a run, or an empty list when the run was not
     * forced. Bounded so a corrupted log cannot inflate the verdict: the binary
     * emits one line per skipped gate and there are only a handful.
     */
    private static List<String> forceLines(String body) {
        List<String> out = new ArrayList<>();
        for (String line : body.split("\n")) {
            String t = line.trim();
            if (!t.startsWith("[force] ")) {
                continue;
            }
            if (out.size() >= FORCE_LINES) {
                break;
            }
            out.add(t);
        }
        return out;
    }
}
