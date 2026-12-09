package com.kpgc.timerroot;

import java.util.ArrayList;
import java.util.Arrays;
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
 * This class only decides what a single run proved. Cross-device
 * corroboration (which is what promotes a STRONG signature to a real one)
 * happens where the whole population is visible, in tools/telemetry/collect.py.
 * Keeping that split means the thresholds can move without shipping a new APK.
 */
final class FailureClassifier {

    /** Race noise. One occurrence is not evidence of anything. */
    static final int RACY = 0;
    /** A write or an endgame that failed; needs a second look before believing it. */
    static final int STRONG = 1;
    /** A structural mismatch. Fails identically on the next run, so one is enough. */
    static final int DETERMINISTIC = 2;

    private static final int MAX_SIGS = 6;
    private static final int TAIL_LINES = 12;
    private static final int TAIL_CHARS = 1200;
    /**
     * The whole run text a report may carry, matching UserService.MAX_OUTPUT,
     * which is where the text is already truncated. The tail above is the
     * readable digest; this is the raw evidence, and it is what a port that
     * dies somewhere the signature table does not name actually needs. Keep in
     * step with MAX_OUTPUT: a larger number here would be a cap that can never
     * be reached.
     */
    static final int MAX_FULL_CHARS = 20000;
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
        /** Matched signature ids, highest certainty first. */
        final List<String> sigs;
        /** The signature a human should read first, or "ok". */
        final String primary;
        /** Certainty of {@link #primary}, 0..2. */
        final int certainty;
        /** True when this single run is already proof, not a suspicion. */
        final boolean real;
        /** Highest plant attempt number the log mentions, 0 when none ran. */
        final int attempts;
        /** One line explaining the verdict, for the queue and the collector. */
        final String why;
        /** The diagnostic lines worth keeping, addresses intact. */
        final String tail;
        /**
         * The run's console text, bounded by {@link #MAX_FULL_CHARS}, or "" on
         * a clean run. {@link #tail} is the digest a human reads first; this is
         * the evidence behind it, and it is what lets a new signature be
         * written from a report instead of from a reproduction.
         */
        final String full;

        Verdict(boolean ok, List<String> sigs, String primary, int certainty,
                boolean real, int attempts, String why, String tail, String full) {
            this.ok = ok;
            this.sigs = sigs;
            this.primary = primary;
            this.certainty = certainty;
            this.real = real;
            this.attempts = attempts;
            this.why = why;
            this.tail = tail;
            this.full = full;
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
                    "no call_site has low21",
                    "text layout differs from the profile"),
            new Sig("slab_geometry_wrong", DETERMINISTIC, null,
                    "is not a multiple of timer_alloc"),
            new Sig("binary_old", DETERMINISTIC, null,
                    "does not understand --conf",
                    "BREAKING CHANGE: TimerRoot app is too old"),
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
                    "setuid(0) failed; not running a shell"),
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
                    "no successful plant"),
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
                    "left child uid="),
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
            return new Verdict(true, new ArrayList<String>(), "ok", RACY, false,
                    attempts, "run reached its goal", tail(body, null), "");
        }

        /*
         * Under --force the binary prefixes every gate it deliberately skipped
         * with "[force] ". Those lines contain the plain refusal wording too,
         * so without this the tested run would be reported as a hard profile
         * mismatch - a real failure the operator already knows about, and one
         * the population would promote. A forced run is a test, so it gets its
         * own signature and the skipped gates are kept as the detail.
         *
         * real = true because the gate that was skipped is itself the fact
         * being reported: the profile did not match, by definition, or nothing
         * would have been skipped. The downstream question is not this device's
         * anyway - one report is enough for it to be worth comparing against
         * other devices on the same profile.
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
            return new Verdict(false,
                    new ArrayList<String>(Arrays.asList("profile_forced")),
                    "profile_forced", DETERMINISTIC, true, attempts,
                    "profile gates skipped by force mode", why.toString(),
                    full(body));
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
         * the collector to see it again on another boot or another device.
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
                    + " plant attempt(s); needs a second boot to confirm";
        }
        /* The placeholder only survives a run that matched nothing at all. */
        if (primary == null) {
            primary = "unknown_failure";
        }
        return new Verdict(false, matched, primary, certainty, real, attempts,
                why, tail(body, matched), full(body));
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
     * The run text as evidence, bounded to {@link #MAX_FULL_CHARS}.
     *
     * When it has to cut, it keeps both ends: the banner at the top carries the
     * device, kernel and resolved profile, and the failure is at the bottom, so
     * keeping only the tail would throw away the half that says which machine
     * the failure belongs to. The omitted middle is counted, not silent, so a
     * reader can tell a short run from a truncated one.
     */
    private static String full(String body) {
        String text = body == null ? "" : body;
        if (text.length() <= MAX_FULL_CHARS) {
            return text;
        }
        int head = MAX_FULL_CHARS * 2 / 5;
        int tailAt = text.length() - (MAX_FULL_CHARS - head);
        // End both halves on a line boundary so no line arrives half-written.
        int headEnd = text.lastIndexOf('\n', head);
        if (headEnd <= 0) {
            headEnd = head;
        }
        int tailStart = text.indexOf('\n', tailAt);
        if (tailStart < 0) {
            tailStart = tailAt;
        }
        String omitted = "\n... " + (tailStart - headEnd) + " characters omitted"
                + " ...\n";
        return text.substring(0, headEnd) + omitted + text.substring(tailStart + 1);
    }

    /**
     * The "[force] ..." lines from a run, or an empty list when the run was not
     * forced. Bounded like the tail so a forced run cannot inflate a report:
     * the binary emits one line per skipped gate and there are only a handful.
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

    /**
     * The lines worth keeping: everything carrying a matched signature, then
     * the closing lines. Addresses stay in, because a slide or a call_site is
     * the whole diagnosis; nothing identity-bearing is in this text.
     */
    private static String tail(String body, List<String> sigs) {
        String[] lines = body.split("\n");
        LinkedHashSet<String> pick = new LinkedHashSet<>();
        if (sigs != null) {
            for (String line : lines) {
                String t = line.trim();
                if (t.isEmpty()) {
                    continue;
                }
                for (String id : sigs) {
                    Sig sig = null;
                    for (Sig s : SIGS) {
                        if (s.id.equals(id)) {
                            sig = s;
                            break;
                        }
                    }
                    if (sig != null && hits(t, sig)) {
                        pick.add(t);
                        break;
                    }
                }
            }
        }
        int from = Math.max(0, lines.length - TAIL_LINES);
        for (int i = from; i < lines.length; i++) {
            String t = lines[i].trim();
            if (!t.isEmpty()) {
                pick.add(t);
            }
        }
        StringBuilder sb = new StringBuilder();
        for (String line : pick) {
            if (sb.length() + line.length() + 1 > TAIL_CHARS) {
                break;
            }
            sb.append(line).append('\n');
        }
        if (sb.length() > TAIL_CHARS) {
            return sb.substring(sb.length() - TAIL_CHARS);
        }
        return sb.toString().trim();
    }
}
