package com.kpgc.timerroot;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The parts of kernel-profile selection that are pure decisions over text:
 * how a conf line is parsed, how a release string is matched, how a "# Device"
 * label is read and whether a pinned profile is allowed under a given mode.
 *
 * They live here, free of Android types, so they can be exercised directly by
 * tools/selftest/run.sh against the real conf corpus instead of only on a
 * device. UserService owns the environment questions (uname -r, page size,
 * Build.MODEL) and calls into this class for the rules.
 */
final class ProfileRules {

    private ProfileRules() {
    }

    /** True when the value is null or empty after trimming. */
    static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    /**
     * A kernel release may or may not carry the "-4k" userspace suffix, so
     * "6.1.172-android14-11-4k" and "6.1.172-android14-11" are the same
     * release. Everything else must match exactly.
     */
    static boolean releaseMatches(String configured, String running) {
        if (isBlank(configured) || isBlank(running)) {
            return false;
        }
        if (configured.equals(running)) {
            return true;
        }
        return strip4k(configured).equals(strip4k(running));
    }

    private static String strip4k(String release) {
        return release.endsWith("-4k")
                ? release.substring(0, release.length() - 3) : release;
    }

    /**
     * Prefix match used by Samsung profiles. The next character must be a '-'
     * boundary (or the end), so "6.1.162-android14" cannot match
     * "6.1.162-android140". Mirrors release_prefix_matches() in the C side.
     */
    static boolean releasePrefixMatches(String prefix, String running) {
        if (isBlank(prefix) || isBlank(running)) {
            return false;
        }
        if (!running.startsWith(prefix)) {
            return false;
        }
        return running.length() == prefix.length()
                || running.charAt(prefix.length()) == '-';
    }

    /**
     * The identity gate for dirty confs. {@code device_model} and
     * {@code android_release} are required; {@code sdk_int} is compared when
     * present. A conf that omits a required field is rejected rather than
     * trusted, so an incomplete profile can never be selected.
     */
    static boolean identityMatches(Map<String, String> fields, String model,
                                   String androidRelease, int sdkInt) {
        String wantModel = fields.get("device_model");
        String wantRelease = fields.get("android_release");
        String wantSdk = fields.get("sdk_int");
        if (isBlank(wantModel) || isBlank(wantRelease)) {
            return false;
        }
        if (!wantModel.equals(model)) {
            return false;
        }
        if (!wantRelease.equals(androidRelease)) {
            return false;
        }
        return isBlank(wantSdk) || wantSdk.equals(String.valueOf(sdkInt));
    }

    /**
     * Minimal conf reader: {@code key = value} lines with {@code #} and
     * {@code //} comments stripped and surrounding quotes removed.
     */
    static Map<String, String> readFields(File f) {
        Map<String, String> out = new HashMap<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                new FileInputStream(f)))) {
            String line;
            while ((line = r.readLine()) != null) {
                putField(out, line);
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    /** The same parser over text the app holds in memory. */
    static Map<String, String> fieldsFromText(String text) {
        Map<String, String> out = new HashMap<>();
        if (text == null) {
            return out;
        }
        for (String line : text.split("\n", -1)) {
            putField(out, line);
        }
        return out;
    }

    private static void putField(Map<String, String> out, String line) {
        int hash = line.indexOf('#');
        if (hash >= 0) {
            line = line.substring(0, hash);
        }
        int dsl = line.indexOf("//");
        if (dsl >= 0) {
            line = line.substring(0, dsl);
        }
        int eq = line.indexOf('=');
        if (eq < 0) {
            return;
        }
        String key = line.substring(0, eq).trim();
        String val = line.substring(eq + 1).trim();
        if (val.length() >= 2 && val.startsWith("\"") && val.endsWith("\"")) {
            val = val.substring(1, val.length() - 1);
        }
        if (!key.isEmpty() && !val.isEmpty()) {
            out.put(key, val);
        }
    }

    /**
     * The defaults conf_defaults() in p7a/timer_p7a.c installs before a conf
     * is read. They are the 6.6/6.12 cred layout, so a profile only has to
     * restate the offsets that differ — which is why the 6.12.58 OPPO Pad
     * mini profile leaves the fake-cred offsets out and still runs.
     */
    private static Map<String, String> withDefaults() {
        Map<String, String> d = new HashMap<>();
        d.put("page_size", "4096");
        d.put("page_shift", "12");
        d.put("slab_order", "1");
        d.put("slab_size", "8192");
        d.put("linear_min", "0xffffff0000000000");
        d.put("linear_max", "0xffffffc000000000");
        d.put("cred_security_off", "0x80");
        d.put("cred_user_off", "0x88");
        d.put("cred_userns_off", "0x90");
        d.put("cred_ucounts_off", "0x98");
        d.put("cred_group_off", "0xa0");
        d.put("cred_euid_off", "0x18");
        d.put("cred_cap_off", "0x30");
        d.put("cred_cap_count", "5");
        d.put("fake_cred_off", "0x18");
        d.put("timer_alloc", "0x108");
        d.put("timer_node_off", "0x78");
        d.put("alloc_req_off", "0x10");
        d.put("task_alloc_bytes", "0x12c0");
        d.put("fullcap", "0x1ffffffffff");
        d.put("selinux_blob_off", "0x0");
        d.put("selinux_sid_kernel", "1");
        d.put("samsung_package", "me.weishu.kernelsu");
        return d;
    }

    /** The fields load_conf() refuses to run without, under their conf keys. */
    private static final String[] REQUIRED = {
            "timer_site",
            "selinux_state",
            "task_cred_off",
            "copy_process_low21",
            "task_alloc_bytes",
            "ksu_kmi",
            "release",
            "cred_req",
            "cred_alloc",
            "root_user",
            "init_user_ns",
            "init_ucounts",
            "init_groups",
            "cred_security_off",
            "cred_user_off",
            "cred_userns_off",
            "cred_ucounts_off",
            "cred_group_off",
            "fake_cred_off",
            "cred_cap_off",
    };

    /**
     * The CVE of the POSIX-timer exploit, whose confs the REQUIRED list
     * describes. A profile for another exploit is validated against its own
     * keys, because it shares none of the timer geometry.
     */
    static final String EXPLOIT_TIMER = "cve-2026-98260";

    /** The CVE of the kTLS page-cache write (DirtyWrap). */
    static final String EXPLOIT_DIRTYWRAP = "cve-2026-145930";

    /**
     * Validates a profile the app is about to push, mirroring the checks the
     * binary performs at load time: conf_defaults(), then the conf, then the
     * "must be non-zero" list. Returns a human-readable problem, or null when
     * the profile would load.
     *
     * This runs before the file is staged, so a truncated paste or a conf for
     * the wrong kernel family is rejected with a message instead of failing
     * under a parked exploit.
     *
     * A conf names the CVE it exploits; anything other than the timer exploit
     * is validated against that exploit's own required keys, so a DirtyWrap
     * profile is not asked for timer_site and a timer profile is not asked for
     * a tls module.
     */
    static String validate(Map<String, String> fields) {
        String exploit = fields.get("exploit");
        if (!isBlank(exploit) && !EXPLOIT_TIMER.equals(exploit)) {
            return validateForExploit(exploit, fields);
        }
        Map<String, String> f = withDefaults();
        f.putAll(fields);
        if (isBlank(fields.get("release")) && isBlank(fields.get("release_prefix"))) {
            return "no release or release_prefix";
        }
        f.put("release", isBlank(fields.get("release"))
                ? fields.get("release_prefix") : fields.get("release"));
        for (String key : REQUIRED) {
            if (isBlank(f.get(key))) {
                return "missing " + key;
            }
            if (!isNonZero(f.get(key))) {
                return key + " must not be zero";
            }
        }
        if (!isPositive(f.get("cred_cap_count"))) {
            return "cred_cap_count must be greater than zero";
        }
        long pageSize = parse(f.get("page_size"));
        long slab = parse(f.get("slab_size"));
        if (pageSize <= 0 || (pageSize & (pageSize - 1)) != 0) {
            return "page_size is not a power of two";
        }
        if (slab <= 0 || (slab & (slab - 1)) != 0) {
            return "slab_size is not a power of two";
        }
        if (isSamsungProfile(f)) {
            if (isBlank(f.get("defex_creds_hash")) || !isNonZero(f.get("defex_creds_hash"))) {
                return "samsung profile without defex_creds_hash";
            }
            String pkg = f.get("samsung_package");
            if (!"me.weishu.kernelsu".equals(pkg)) {
                return "samsung profile targets " + (pkg == null ? "no manager" : pkg)
                        + "; Samsung mode requires me.weishu.kernelsu";
            }
        }
        return null;
    }

    /**
     * The DirtyWrap keys a profile must carry. DirtyWrap takes no per-build
     * addresses - the target ELF entry offset is parsed at runtime and the
     * write is a page-cache write - so a profile only has to name the exploit,
     * the kernel it belongs to and the tls module that kernel accepts.
     */
    private static final String[] DIRTYWRAP_REQUIRED = {
            "exploit",
            "release",
            "ksu_kmi",
            "tls_module",
            "tls_vermagic",
    };

    /** Validates a non-timer profile against its own exploit's key list. */
    private static String validateForExploit(String exploit, Map<String, String> fields) {
        if (EXPLOIT_DIRTYWRAP.equals(exploit)) {
            for (String key : DIRTYWRAP_REQUIRED) {
                if (isBlank(fields.get(key))) {
                    return "missing " + key;
                }
            }
            if (!fields.get("tls_vermagic").startsWith(fields.get("release"))) {
                return "tls_vermagic does not match the profile release";
            }
            long pageSize = parse(fields.get("page_size"));
            if (pageSize <= 0 || (pageSize & (pageSize - 1)) != 0) {
                return "page_size is not a power of two";
            }
            return null;
        }
        return "unknown exploit " + exploit;
    }

    /**
     * True for a value that is not zero, under the same rules the C side
     * uses: string fields are non-empty text, numbers are parsed with base
     * autodetection and compared to zero.
     */
    private static boolean isNonZero(String value) {
        if (isBlank(value)) {
            return false;
        }
        String v = value.trim();
        if (v.startsWith("0x") || v.startsWith("0X")
                || Character.isDigit(v.charAt(0)) || v.charAt(0) == '-') {
            return parse(v) != 0;
        }
        return true;
    }

    /** Decodes a conf number the way strtoull(val, NULL, 0) does. */
    private static long parse(String value) {
        if (value == null) {
            return -1;
        }
        String v = value.trim();
        try {
            if (v.startsWith("0x") || v.startsWith("0X")) {
                return Long.parseUnsignedLong(v.substring(2), 16);
            }
            if (v.startsWith("0") && v.length() > 1) {
                return Long.parseUnsignedLong(v.substring(1), 8);
            }
            return Long.parseUnsignedLong(v);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static boolean isPositive(String value) {
        return parse(value) > 0;
    }

    /** True for a conf that declares itself a Samsung profile. */
    static boolean isSamsungProfile(Map<String, String> fields) {
        return "1".equals(fields.get("samsung_mode"));
    }

    /**
     * True when this conf accepts the running kernel: the release (exact, with
     * an optional "-4k") or release_prefix must match, and the page size must
     * agree.
     *
     * A conf that omits page_size is 4096, because that is what
     * conf_defaults() installs and load_conf() then compares against
     * sysconf(_SC_PAGESIZE) unconditionally. Treating a missing value as
     * "any page size" would let the app select a profile on a 16K device that
     * the binary then refuses.
     */
    static boolean matchesKernel(Map<String, String> fields, String release,
                                 long pageSize) {
        if (!releaseMatches(fields.get("release"), release)
                && !releasePrefixMatches(fields.get("release_prefix"), release)) {
            return false;
        }
        String wantPage = fields.get("page_size");
        if (isBlank(wantPage)) {
            return pageSize == 4096;
        }
        long want;
        try {
            want = Long.decode(wantPage.trim());
        } catch (Throwable t) {
            return false;
        }
        return want == pageSize;
    }

    /** This conf does not match the running kernel; automatic skips it. */
    static final int RANK_NONE = -1;
    /** This conf matches but loses to one in a preferred directory. */
    static final int RANK_FALLBACK = 1;
    /** This conf matches and its directory is the preferred one. */
    static final int RANK_EXACT = 0;

    /**
     * How strongly one conf claims the running kernel, mirroring
     * UserService.findAutomatic() rule for rule so the picker's "automatic"
     * marker is the same decision the run makes. Lower rank wins; equally
     * ranked confs are broken by file name.
     *
     * The directory is the first discriminator, exactly as the scan is
     * ordered: in Samsung mode only samsung/ is scanned, and in generic mode
     * the top level is scanned before dirty/, so a generic profile wins over a
     * dirty one that also matches.
     *
     * Within samsung/, an identity-pinned profile beats an unpinned one:
     * several 6.1.162 Exynos models share a release prefix and are told apart
     * only by {@code device_model}, so the unpinned profiles are the fallback
     * for builds that predate per-model ones.
     *
     * A dirty profile always needs its identity pin, and identityMatches()
     * fails closed, so an unpinned or mismatched one never matches. A
     * top-level generic profile is not gated on identity at all, which is why
     * a vendor build that reports a shared release uses dirty/ instead.
     *
     * An imported ("pushed") profile is never chosen on its own, since it
     * exists precisely for a kernel nothing matches.
     */
    static int matchRank(Map<String, String> fields, String kind, String release,
                         long pageSize, boolean samsungMode, String model,
                         String androidRelease, int sdkInt) {
        if ("pushed".equals(kind)) {
            return RANK_NONE;
        }
        if (isSamsungProfile(fields) != samsungMode) {
            return RANK_NONE;
        }
        if (!matchesKernel(fields, release, pageSize)) {
            return RANK_NONE;
        }
        if ("samsung".equals(kind)) {
            if (isBlank(fields.get("device_model"))) {
                return RANK_FALLBACK;
            }
            return identityMatches(fields, model, androidRelease, sdkInt)
                    ? RANK_EXACT : RANK_NONE;
        }
        if ("dirty".equals(kind)) {
            return identityMatches(fields, model, androidRelease, sdkInt)
                    ? RANK_FALLBACK : RANK_NONE;
        }
        return RANK_EXACT;
    }

    /**
     * Why a user-pinned conf cannot be used at all, or null when it can.
     *
     * A pin overrides the mode and every device check, so the only thing that
     * stops it is the conf not existing. Everything else is reported by
     * {@link #pinnedMismatches} and logged by the service; the binary still
     * enforces whatever it cannot work around itself.
     */
    static String pinnedProblem(boolean confExists) {
        return confExists
                ? null : "profile not found (was it removed by an update?)";
    }

    /**
     * The ways a pinned conf differs from the configured mode and the device.
     *
     * Nothing here refuses the pin: the user picked it deliberately, so the
     * service writes these notes to the log and uses the profile anyway. A
     * release or page-size difference will still be refused by load_conf(),
     * and a mode difference changes which endgame the binary is handed.
     */
    static List<String> pinnedMismatches(Map<String, String> fields,
                                         boolean samsung, String release,
                                         long pageSize, String model,
                                         String androidRelease, int sdkInt) {
        List<String> out = new ArrayList<>();
        boolean confSamsung = isSamsungProfile(fields);
        if (confSamsung != samsung) {
            out.add(confSamsung
                    ? "Samsung profile while Samsung mode is off"
                    : "generic profile while Samsung mode is on");
        }
        if (!matchesKernel(fields, release, pageSize)) {
            out.add("profile does not match this kernel (uname -r = " + release
                    + ", page size = " + pageSize + ")");
        }
        String confModel = fields.get("device_model");
        if (!isBlank(confModel)
                && !identityMatches(fields, model, androidRelease, sdkInt)) {
            out.add("device identity differs (conf=" + confModel + "/"
                    + fields.get("android_release") + ", device=" + model + "/"
                    + androidRelease + ")");
        }
        return out;
    }

    /** True for a header field line such as "Kernel: ..." or "AP    : ...". */
    static boolean isHeaderField(String body) {
        int space = body.indexOf(' ');
        int colon = body.indexOf(':');
        return colon > 0 && colon <= 12 && (space < 0 || space > colon);
    }

    /**
     * The human-readable name of a profile, read from its own header comment.
     *
     * Every generated profile starts with "# Device: ...", which is the most
     * specific line and therefore wins outright; a long device list wraps
     * onto the next comment line and is folded in while the text still ends
     * with "/" or ",". Hand-written profiles may instead start with
     * "# TimerUAF kernel profile: <device>", kept as a fallback because one of
     * them puts a parenthetical note there ("(HOCON; JSON remains valid)")
     * that names no device. A conf with neither falls back to its file name so
     * the picker still lists something usable.
     */
    static String label(File conf) {
        String profileLine = null;
        StringBuilder device = null;
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                new FileInputStream(conf)))) {
            String line;
            while ((line = r.readLine()) != null) {
                String t = line.trim();
                if (!t.startsWith("#")) {
                    if (!t.isEmpty()) {
                        break;
                    }
                    continue;
                }
                String body = t.substring(1).trim();
                if (body.regionMatches(true, 0, "Device:", 0, 7)) {
                    device = new StringBuilder(body.substring(7).trim());
                    continue;
                }
                if (device != null) {
                    String sofar = device.toString();
                    boolean listOpen = sofar.endsWith("/") || sofar.endsWith(",");
                    if (body.isEmpty() || !listOpen || isHeaderField(body)) {
                        break;
                    }
                    device.append(' ').append(body);
                    continue;
                }
                if (profileLine == null
                        && body.regionMatches(true, 0, "TimerUAF kernel profile", 0, 23)) {
                    String candidate = body.substring(23).trim();
                    if (candidate.startsWith(":")) {
                        candidate = candidate.substring(1).trim();
                        if (!candidate.isEmpty()) {
                            profileLine = candidate;
                        }
                    }
                }
            }
            if (device != null && device.length() > 0) {
                return device.toString();
            }
        } catch (Throwable ignored) {
        }
        return profileLine != null ? profileLine : conf.getName();
    }
}
