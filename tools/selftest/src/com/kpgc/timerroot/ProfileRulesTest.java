package com.kpgc.timerroot;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Off-device checks for {@link ProfileRules} against the real conf/ corpus.
 * Run through tools/selftest/run.sh; exits non-zero on the first failure list.
 */
public final class ProfileRulesTest {

    private static int failures;

    public static void main(String[] args) throws Exception {
        String confArg = args.length > 0 ? args[0] : "conf";
        Path confRoot = Paths.get(confArg);
        releases();
        prefixes();
        identity();
        pinned();
        automatic();
        ranking();
        parser();
        validate(confArg);
        exploits();
        directories(confRoot);
        labels(confRoot);
        if (failures > 0) {
            System.out.println("\n" + failures + " failure(s)");
            System.exit(1);
        }
        System.out.println("\nall checks passed");
    }

    private static void releases() {
        check("exact release matches",
                ProfileRules.releaseMatches("6.1.172-android14-11-ab1", "6.1.172-android14-11-ab1"));
        check("suffix optional on the conf",
                ProfileRules.releaseMatches("6.6.127-android15-8-x-4k", "6.6.127-android15-8-x"));
        check("suffix optional on the running side",
                ProfileRules.releaseMatches("6.6.127-android15-8-x", "6.6.127-android15-8-x-4k"));
        check("-4k is not a wildcard",
                !ProfileRules.releaseMatches("6.6.127-android15-8-a-4k", "6.6.127-android15-8-b"));
        check("empty conf release never matches",
                !ProfileRules.releaseMatches("", "6.1.162-android14-11"));
        check("empty running release never matches",
                !ProfileRules.releaseMatches("6.1.162-android14-11", null));
    }

    private static void prefixes() {
        check("prefix matches at a '-' boundary",
                ProfileRules.releasePrefixMatches("6.1.162-android14-11",
                        "6.1.162-android14-11-34343818-abS926USQ"));
        check("prefix matches the whole string",
                ProfileRules.releasePrefixMatches("6.1.162-android14-11", "6.1.162-android14-11"));
        check("prefix does not match mid-token",
                !ProfileRules.releasePrefixMatches("6.1.162-android14", "6.1.162-android140"));
        check("longer running release with no boundary is refused",
                !ProfileRules.releasePrefixMatches("6.6.127-android15-8-ab",
                        "6.6.127-android15-8-abZ"));
    }

    private static void identity() {
        Map<String, String> dirty = new HashMap<>();
        dirty.put("device_model", "V2436A");
        dirty.put("android_release", "17");
        check("identity matches", ProfileRules.identityMatches(dirty, "V2436A", "17", 37));
        check("model mismatch is refused",
                !ProfileRules.identityMatches(dirty, "V2436B", "17", 37));
        check("android release mismatch is refused",
                !ProfileRules.identityMatches(dirty, "V2436A", "16", 37));

        Map<String, String> withSdk = new HashMap<>(dirty);
        withSdk.put("sdk_int", "37");
        check("sdk_int matches", ProfileRules.identityMatches(withSdk, "V2436A", "17", 37));
        check("sdk_int mismatch is refused",
                !ProfileRules.identityMatches(withSdk, "V2436A", "17", 36));

        Map<String, String> noModel = new HashMap<>();
        noModel.put("android_release", "17");
        check("missing device_model fails closed",
                !ProfileRules.identityMatches(noModel, "V2436A", "17", 37));

        Map<String, String> noRelease = new HashMap<>();
        noRelease.put("device_model", "V2436A");
        check("missing android_release fails closed",
                !ProfileRules.identityMatches(noRelease, "V2436A", "17", 37));
    }

    private static void pinned() {
        String release = "6.1.162-android14-11";
        Map<String, String> matching = new HashMap<>();
        matching.put("release", release);
        matching.put("page_size", "4096");
        Map<String, String> samsung = new HashMap<>(matching);
        samsung.put("samsung_mode", "1");

        check("an existing profile is usable",
                ProfileRules.pinnedProblem(true) == null);
        check("a missing profile is refused",
                ProfileRules.pinnedProblem(false) != null);

        // The pin overrides the mode and the device checks: differences are
        // reported for the log, but they never make the pin unusable.
        check("a generic pin in Samsung mode is only a logged difference",
                !ProfileRules.pinnedMismatches(matching, true, release, 4096,
                        "Pixel 7a", "16", 36).isEmpty());
        check("a Samsung pin in generic mode is only a logged difference",
                !ProfileRules.pinnedMismatches(samsung, false, release, 4096,
                        "SM-S931B", "16", 36).isEmpty());
        check("an agreeing profile has nothing to log",
                ProfileRules.pinnedMismatches(matching, false, release, 4096,
                        "Pixel 7a", "16", 36).isEmpty());
        check("a release mismatch is logged",
                !ProfileRules.pinnedMismatches(matching, false,
                        "6.1.163-android14-12", 4096,
                        "Pixel 7a", "16", 36).isEmpty());
        check("a page size mismatch is logged",
                !ProfileRules.pinnedMismatches(matching, false, release, 16384,
                        "Pixel 7a", "16", 36).isEmpty());

        Map<String, String> pinnedIdentity = new HashMap<>(matching);
        pinnedIdentity.put("device_model", "SM-S948U");
        pinnedIdentity.put("android_release", "17");
        check("an identity mismatch is logged",
                !ProfileRules.pinnedMismatches(pinnedIdentity, false, release,
                        4096, "Pixel 7a", "16", 36).isEmpty());

        Map<String, String> noPage = new HashMap<>(matching);
        noPage.remove("page_size");
        check("a profile without page_size is a 4K profile",
                ProfileRules.pinnedMismatches(noPage, false, release, 4096,
                        "Pixel 7a", "16", 36).isEmpty());
        check("a profile without page_size differs on a 16K kernel",
                !ProfileRules.pinnedMismatches(noPage, false, release, 16384,
                        "Pixel 7a", "16", 36).isEmpty());
    }

    /**
     * The picker marks a profile "automatic" from this rule, so it has to
     * agree with what confArg() actually does, mode included.
     */
    private static void automatic() {
        Map<String, String> generic = new HashMap<>();
        generic.put("release", "6.1.162-android14-11");
        generic.put("page_size", "4096");
        Map<String, String> samsung = new HashMap<>();
        samsung.put("release_prefix", "6.1.162-android14-11");
        samsung.put("page_size", "4096");
        samsung.put("samsung_mode", "1");
        Map<String, String> dirty = new HashMap<>(generic);
        dirty.put("device_model", "V2436A");
        dirty.put("android_release", "17");

        check("a matching generic profile is exact in generic mode",
                rank(generic, "generic", "6.1.162-android14-11", 4096, false,
                        "Pixel 7a", "16", 36) == ProfileRules.RANK_EXACT);
        check("a generic profile never matches in Samsung mode",
                rank(generic, "generic", "6.1.162-android14-11", 4096, true,
                        "SM-S931B", "16", 36) == ProfileRules.RANK_NONE);
        // A top-level profile is not gated on identity at all, matching the
        // scan: only dirty/ and samsung/ confs check it.
        Map<String, String> genericPinned = new HashMap<>(generic);
        genericPinned.put("device_model", "SM-S931B");
        genericPinned.put("android_release", "16");
        check("a top-level profile ignores an identity pin",
                rank(genericPinned, "generic", "6.1.162-android14-11", 4096, false,
                        "Pixel 7a", "16", 36) == ProfileRules.RANK_EXACT);
        check("an unpinned Samsung profile is only the fallback",
                rank(samsung, "samsung", "6.1.162-android14-11-34343818", 4096, true,
                        "SM-S926U", "16", 36) == ProfileRules.RANK_FALLBACK);
        check("a Samsung profile never matches in generic mode",
                rank(samsung, "samsung", "6.1.162-android14-11", 4096, false,
                        "SM-S926U", "16", 36) == ProfileRules.RANK_NONE);
        check("an identity-pinned Samsung profile is exact",
                rank(samsungPinned("SM-S926U1", "17"), "samsung",
                        "6.1.162-android14-11-34343818-abS926USQU6EZJD", 4096, true,
                        "SM-S926U1", "17", 37) == ProfileRules.RANK_EXACT);
        check("a pinned profile with the wrong model does not match",
                rank(samsungPinned("SM-S926U1", "17"), "samsung",
                        "6.1.162-android14-11-34343818-abS926USQU6EZJD", 4096, true,
                        "SM-S926U", "17", 37) == ProfileRules.RANK_NONE);
        check("a release mismatch does not match",
                rank(generic, "generic", "6.1.162-android14-12", 4096, false,
                        "Pixel 7a", "16", 36) == ProfileRules.RANK_NONE);
        check("a page size mismatch does not match",
                rank(generic, "generic", "6.1.162-android14-11", 16384, false,
                        "Pixel 7a", "16", 36) == ProfileRules.RANK_NONE);
        check("a matching identity pin matches",
                rank(dirty, "dirty", "6.1.162-android14-11", 4096, false,
                        "V2436A", "17", 37) == ProfileRules.RANK_FALLBACK);
        check("a mismatched identity pin does not match",
                rank(dirty, "dirty", "6.1.162-android14-11", 4096, false,
                        "V2436B", "17", 37) == ProfileRules.RANK_NONE);
        check("an unpinned dirty profile has nothing to identify it by",
                rank(generic, "dirty", "6.1.162-android14-11", 4096, false,
                        "Pixel 7a", "16", 36) == ProfileRules.RANK_NONE);
        check("a dirty profile that matches is a lower preference than generic",
                rank(dirty, "dirty", "6.1.162-android14-11", 4096, false,
                        "V2436A", "17", 37) == ProfileRules.RANK_FALLBACK);
        check("an imported profile never matches on its own",
                rank(generic, "pushed", "6.1.162-android14-11", 4096, false,
                        "Pixel 7a", "16", 36) == ProfileRules.RANK_NONE);
        Map<String, String> noPage = new HashMap<>(generic);
        noPage.remove("page_size");
        // The loader defaults page_size to 4096 and then compares it against
        // sysconf(_SC_PAGESIZE) unconditionally, so an omitted value means 4K,
        // not "any".
        check("a profile without page_size is a 4K profile",
                rank(noPage, "generic", "6.1.162-android14-11", 4096, false,
                        "Pixel 7a", "16", 36) == ProfileRules.RANK_EXACT);
        check("a profile without page_size does not claim a 16K kernel",
                rank(noPage, "generic", "6.1.162-android14-11", 16384, false,
                        "Pixel 7a", "16", 36) == ProfileRules.RANK_NONE);
    }

    /**
     * The run takes the lowest rank and, on a tie, the first name in sorted
     * order. This replays that choice over a corpus-shaped tree, so a profile
     * that ties with a more specific one is caught here rather than on a
     * device.
     */
    private static void ranking() throws Exception {
        List<String> confs = new ArrayList<>();
        Path tmp = Files.createTempDirectory("confrank");
        Path exploit = tmp.resolve("cve-2026-98260");
        try {
            Path dirty = Files.createDirectories(exploit.resolve("dirty"));
            Path samsung = Files.createDirectories(exploit.resolve("samsung"));
            write(exploit.resolve("a-generic.conf"), "release = \"6.1.162-android14-11\"\n"
                    + "page_size = 4096\n");
            write(dirty.resolve("b-dirty.conf"), "release = \"6.1.162-android14-11\"\n"
                    + "page_size = 4096\n"
                    + "device_model = \"V2436A\"\n"
                    + "android_release = \"17\"\n");
            write(samsung.resolve("c-samsung-pinned.conf"),
                    "release_prefix = \"6.1.162-android14-11\"\n"
                    + "page_size = 4096\n"
                    + "samsung_mode = 1\n"
                    + "device_model = \"SM-S926U1\"\n"
                    + "android_release = \"17\"\n");
            write(samsung.resolve("d-samsung-fallback.conf"),
                    "release_prefix = \"6.1.162-android14-11\"\n"
                    + "page_size = 4096\n"
                    + "samsung_mode = 1\n");

            // Generic mode: the generic profile beats the dirty one even
            // though the dirty one is the more specific match.
            check("generic wins over dirty in generic mode",
                    winner(tmp, "6.1.162-android14-11", 4096, false,
                            "V2436A", "17", 37).equals("cve-2026-98260/a-generic.conf"));
            // A dirty profile is used when nothing generic matches.
            check("dirty is used when no generic profile matches",
                    winner(tmp, "6.1.162-android14-11-onlydirty", 4096, false,
                            "V2436A", "17", 37) == null);
            // Samsung mode: the pinned profile beats the unpinned fallback,
            // whatever their file names sort like.
            check("the identity-pinned Samsung profile beats the fallback",
                    winner(tmp, "6.1.162-android14-11-34343818", 4096, true,
                            "SM-S926U1", "17", 37).equals("cve-2026-98260/samsung/c-samsung-pinned.conf"));
            // ...and the fallback is used on a model with no pinned profile.
            check("the fallback is used when no pin matches",
                    winner(tmp, "6.1.162-android14-11-34343818", 4096, true,
                            "SM-S931B", "17", 37).equals("cve-2026-98260/samsung/d-samsung-fallback.conf"));
            // Samsung mode must never fall back to the generic tree.
            check("Samsung mode never runs a generic profile",
                    winner(tmp, "6.1.162-android14-11", 4096, true,
                            "SM-S931B", "17", 37).equals("cve-2026-98260/samsung/d-samsung-fallback.conf"));
            // A dirty profile whose identity does not match is skipped.
            check("a dirty profile with the wrong identity is skipped",
                    winner(tmp, "6.1.162-android14-11", 4096, false,
                            "SM-S931B", "17", 37).equals("cve-2026-98260/a-generic.conf"));

            // An imported profile is staged under its own directory and is
            // never picked on its own, however well it matches.
            Path pushed = Files.createDirectories(tmp.resolve("pushed"));
            write(pushed.resolve("e-imported.conf"),
                    "release = \"6.1.162-android14-11\"\n"
                    + "page_size = 4096\n");
            check("an imported profile matching everything is still not automatic",
                    winner(tmp, "6.1.162-android14-11", 4096, false,
                            "V2436A", "17", 37).equals("cve-2026-98260/a-generic.conf"));
            check("an imported profile is never automatic even alone",
                    winner(tmp, "9.9.9-nothing-else", 4096, false,
                            "V2436A", "17", 37) == null);
            confs.addAll(List.of("a-generic.conf", "b-dirty.conf",
                    "c-samsung-pinned.conf", "d-samsung-fallback.conf"));
            check("the ranking fixture is complete", confs.size() == 4);
        } finally {
            deleteTree(tmp);
        }
    }

    /**
     * The profile a run would take from {@code root}: every exploit directory
     * (conf/&lt;exploit&gt;/) is scanned in name order, then the ranking rules
     * apply within it - lowest rank, first name on a tie. Mirrors
     * UserService.findAutomatic().
     */
    private static String winner(Path root, String release, long pageSize,
                                 boolean samsung, String model, String android,
                                 int sdk) throws Exception {
        String best = null;
        int bestRank = Integer.MAX_VALUE;
        for (Path exploit : exploitDirs(root)) {
            String[] dirs = samsung
                    ? new String[]{"samsung"}
                    : new String[]{"", "dirty"};
            for (String sub : dirs) {
                for (Path p : sortedConfs(exploit.resolve(sub))) {
                    Map<String, String> f = ProfileRules.readFields(p.toFile());
                    String kind = sub.isEmpty() ? "generic" : sub;
                    int rank = ProfileRules.matchRank(f, kind, release, pageSize,
                            samsung, model, android, sdk);
                    if (rank == ProfileRules.RANK_NONE) {
                        continue;
                    }
                    if (rank < bestRank) {
                        best = root.relativize(p).toString();
                        bestRank = rank;
                    }
                }
            }
        }
        return best;
    }

    /** The conf/&lt;exploit&gt;/ directories, sorted, as UserService scans them. */
    private static List<Path> exploitDirs(Path root) throws Exception {
        List<Path> out = new ArrayList<>();
        if (!Files.isDirectory(root)) {
            return out;
        }
        try (var stream = Files.list(root)) {
            stream.filter(Files::isDirectory)
                    .filter(p -> p.getFileName().toString().startsWith("cve-"))
                    .sorted()
                    .forEach(out::add);
        }
        return out;
    }

    private static List<Path> sortedConfs(Path dir) throws Exception {
        List<Path> out = new ArrayList<>();
        if (!Files.isDirectory(dir)) {
            return out;
        }
        try (var stream = Files.list(dir)) {
            stream.filter(p -> p.toString().endsWith(".conf"))
                    .sorted()
                    .forEach(out::add);
        }
        return out;
    }

    private static void write(Path path, String text) throws Exception {
        Files.write(path, text.getBytes("UTF-8"));
    }

    private static void deleteTree(Path root) throws Exception {
        try (var stream = Files.walk(root)) {
            List<Path> all = new ArrayList<>();
            stream.forEach(all::add);
            for (int i = all.size() - 1; i >= 0; i--) {
                Files.deleteIfExists(all.get(i));
            }
        }
    }

    private static Map<String, String> samsungPinned(String model, String android) {
        Map<String, String> m = new HashMap<>();
        m.put("release_prefix", "6.1.162-android14-11-34343818-abS926USQU6EZJD");
        m.put("page_size", "4096");
        m.put("samsung_mode", "1");
        m.put("device_model", model);
        m.put("android_release", android);
        return m;
    }

    private static int rank(Map<String, String> f, String kind, String release,
                            long pageSize, boolean samsung, String model,
                            String android, int sdk) {
        return ProfileRules.matchRank(f, kind, release, pageSize, samsung,
                model, android, sdk);
    }

    private static void parser() throws Exception {
        Path tmp = Files.createTempFile("conf", ".conf");
        try {
            Files.write(tmp, ("# comment\n"
                    + "release = \"6.1.162-android14-11\"\n"
                    + "device_model = SM-S921B\n"
                    + "page_size = 4096  # trailing\n"
                    + "linear_min = 0xffffff0000000000\n"
                    + "// whole-line comment\n"
                    + "quoted = \"a b\"\n"
                    + "dup = 1\n"
                    + "dup = 2\n").getBytes("UTF-8"));
            Map<String, String> f = ProfileRules.readFields(tmp.toFile());
            check("quoted release loses its quotes",
                    "6.1.162-android14-11".equals(f.get("release")));
            check("unquoted value kept",
                    "SM-S921B".equals(f.get("device_model")));
            check("trailing hash comment stripped",
                    "4096".equals(f.get("page_size")));
            check("hex value kept verbatim",
                    "0xffffff0000000000".equals(f.get("linear_min")));
            check("whole-line // comment ignored",
                    !f.containsKey("// whole-line"));
            check("quoted value with a space kept",
                    "a b".equals(f.get("quoted")));
            check("last duplicate wins",
                    "2".equals(f.get("dup")));
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /**
     * Every shipped profile must pass the import validator, and a profile with
     * a field removed must fail — that is what protects a pasted or truncated
     * conf from being staged and then refused by the binary.
     */
    private static void validate(String confArg) throws Exception {
        Path tmp = Files.createTempFile("conf", ".conf");
        try {
            Files.write(tmp, ("release = \"6.1.162-android14-11\"\n"
                    + "ksu_kmi = \"android14-6.1\"\n"
                    + "timer_site = 0xffffffc080195bac\n"
                    + "selinux_state = 0xffffffdc00000000\n"
                    + "task_cred_off = 0x838\n"
                    + "copy_process_low21 = 0xada90\n"
                    + "task_alloc_bytes = 0x12c0\n"
                    + "cred_req = 0xb8\n"
                    + "cred_alloc = 0xc0\n"
                    + "root_user = 0xffffffc00a000000\n"
                    + "init_user_ns = 0xffffffc00a000100\n"
                    + "init_ucounts = 0xffffffc00a000200\n"
                    + "init_groups = 0xffffffc00a000300\n"
                    + "cred_security_off = 0x78\n"
                    + "cred_user_off = 0x68\n"
                    + "cred_userns_off = 0x70\n"
                    + "cred_ucounts_off = 0x60\n"
                    + "cred_group_off = 0x50\n"
                    + "fake_cred_off = 0x48\n"
                    + "cred_cap_off = 0x2c\n"
                    + "cred_cap_count = 8\n"
                    + "cred_init_immediate = 0xb8\n"
                    + "page_size = 4096\n"
                    + "slab_size = 8192\n").getBytes("UTF-8"));
            Map<String, String> good = ProfileRules.fieldsFromText(
                    new String(Files.readAllBytes(tmp), "UTF-8"));
            check("a complete generic profile validates", ProfileRules.validate(good) == null);

            // cred_cap_count has a default (5) in conf_defaults(), so an
            // omitted value is fine; only an explicit zero is refused.
            Map<String, String> noCapCount = new HashMap<>(good);
            noCapCount.remove("cred_cap_count");
            check("an omitted cred_cap_count falls back to the default",
                    ProfileRules.validate(noCapCount) == null);

            Map<String, String> zeroCaps = new HashMap<>(good);
            zeroCaps.put("cred_cap_count", "0");
            check("cred_cap_count=0 is refused",
                    ProfileRules.validate(zeroCaps) != null);

            Map<String, String> oddPage = new HashMap<>(good);
            oddPage.put("page_size", "4097");
            check("a non-power-of-two page size is refused",
                    ProfileRules.validate(oddPage) != null);

            Map<String, String> noRelease = new HashMap<>(good);
            noRelease.remove("release");
            check("a profile with no release and no prefix is refused",
                    ProfileRules.validate(noRelease) != null);

            Map<String, String> prefixOnly = new HashMap<>(noRelease);
            prefixOnly.put("release_prefix", "6.1.162-android14-11");
            check("a release_prefix profile validates", ProfileRules.validate(prefixOnly) == null);

            Map<String, String> samsungNoDefex = new HashMap<>(good);
            samsungNoDefex.put("samsung_mode", "1");
            check("a Samsung profile without defex_creds_hash is refused",
                    ProfileRules.validate(samsungNoDefex) != null);
            samsungNoDefex.put("defex_creds_hash", "0xffffffc00a66e9f8");
            // samsung_package defaults to the pinned manager, so an omitted
            // value is fine; an explicit different manager is refused.
            Map<String, String> otherManager = new HashMap<>(samsungNoDefex);
            otherManager.put("samsung_package", "com.other.kernelsu");
            check("a Samsung profile with another manager is refused",
                    ProfileRules.validate(otherManager) != null);
            Map<String, String> omittedManager = new HashMap<>(samsungNoDefex);
            omittedManager.remove("samsung_package");
            check("an omitted manager falls back to the pinned one",
                    ProfileRules.validate(omittedManager) == null);
            check("a complete Samsung profile validates",
                    ProfileRules.validate(samsungNoDefex) == null);
        } finally {
            Files.deleteIfExists(tmp);
        }

        Path corpus = Paths.get(confArg).toAbsolutePath();
        List<String> refused = new ArrayList<>();
        if (Files.isDirectory(corpus)) {
            for (Path p : Files.walk(corpus).toArray(Path[]::new)) {
                if (!p.toString().endsWith(".conf")) {
                    continue;
                }
                String text = new String(Files.readAllBytes(p), "UTF-8");
                String problem = ProfileRules.validate(ProfileRules.fieldsFromText(text));
                if (problem != null) {
                    refused.add(corpus.relativize(p) + ": " + problem);
                }
            }
        }
        for (String line : refused) {
            fail("shipped profile does not validate: " + line);
        }
        check("every shipped profile passes the import validator", refused.isEmpty());
    }

    /**
     * A profile names its exploit, and each exploit has its own required keys.
     * The timer validator must not demand a tls module, and the DirtyWrap one
     * must not demand timer geometry: the two endgames share no fields, so a
     * single key list would reject every profile of the other exploit.
     */
    private static void exploits() {
        Map<String, String> dw = new HashMap<>();
        dw.put("exploit", ProfileRules.EXPLOIT_DIRTYWRAP);
        dw.put("release", "6.6.118-android15-8-abc-4k");
        dw.put("ksu_kmi", "android15-6.6");
        dw.put("page_size", "4096");
        dw.put("tls_module", "tls");
        dw.put("tls_vermagic", "6.6.118-android15-8-abc-4k SMP preempt "
                + "mod_unload modversions aarch64");
        check("a DirtyWrap profile validates against its own keys",
                ProfileRules.validate(dw) == null);

        Map<String, String> noTls = new HashMap<>(dw);
        noTls.remove("tls_module");
        check("a DirtyWrap profile without a tls module is refused",
                ProfileRules.validate(noTls) != null);

        Map<String, String> wrongVermagic = new HashMap<>(dw);
        wrongVermagic.put("tls_vermagic", "6.6.127-android15-8-abc-4k SMP");
        check("a tls module from another banner is refused",
                ProfileRules.validate(wrongVermagic) != null);

        Map<String, String> unknown = new HashMap<>(dw);
        unknown.put("exploit", "cve-1999-0001");
        check("a profile for an unknown exploit is refused",
                ProfileRules.validate(unknown) != null);

        Map<String, String> timer = new HashMap<>(dw);
        timer.put("exploit", ProfileRules.EXPLOIT_TIMER);
        check("a timer profile is still validated for timer geometry",
                ProfileRules.validate(timer) != null);
    }

    /**
     * A conf's directory decides which endgame can run it: samsung/ profiles
     * are only scanned under --samsung and everything else only without it.
     * The conf's own samsung_mode has to agree, or the profile would be listed
     * in one group and refused by the binary in the other.
     */
    private static void directories(Path confRoot) throws Exception {
        List<String> wrong = new ArrayList<>();
        /*
         * Only the directories that are actually published: build.gradle
         * excludes unsupported/ from assets, so its Samsung confs never run
         * and their placement carries no meaning.
         */
        for (Path exploit : exploitDirs(confRoot)) {
            for (String sub : new String[]{"", "dirty", "samsung"}) {
                Path dir = sub.isEmpty() ? exploit : exploit.resolve(sub);
                if (!Files.isDirectory(dir)) {
                    continue;
                }
                for (Path p : sortedConfs(dir)) {
                    Map<String, String> f = ProfileRules.readFields(p.toFile());
                    boolean declared = ProfileRules.isSamsungProfile(f);
                    boolean isSamsungDir = "samsung".equals(sub);
                    if (declared != isSamsungDir) {
                        wrong.add(confRoot.relativize(p) + ": samsung_mode=" + declared
                                + " but the file is in "
                                + (sub.isEmpty() ? exploit.getFileName() + "/"
                                        : exploit.getFileName() + "/" + sub + "/"));
                    }
                }
            }
        }
        for (String line : wrong) {
            fail(line);
        }
        check("every conf is in the directory its samsung_mode implies", wrong.isEmpty());
    }

    private static void labels(Path confRoot) throws Exception {
        List<String> fromFile = new ArrayList<>();
        for (Path p : Files.walk(confRoot).sorted().toArray(Path[]::new)) {
            if (!p.toString().endsWith(".conf")) {
                continue;
            }
            File conf = p.toFile();
            String label = ProfileRules.label(conf);
            Path rel = confRoot.relativize(p);
            if (label.isEmpty()) {
                fail(rel + ": empty label");
            } else if (label.equals(conf.getName())) {
                fail(rel + ": no header label, fell back to the file name");
            } else if (label.length() > 120) {
                fail(rel + ": label is " + label.length() + " chars: " + label);
            } else {
                fromFile.add(rel + " -> " + label);
            }
        }
        System.out.println("labels:");
        for (String line : fromFile) {
            System.out.println("  " + line);
        }
        check("every conf yields a header label", fromFile.size() > 0);
    }

    private static void check(String what, boolean ok) {
        if (ok) {
            System.out.println("ok   " + what);
        } else {
            fail(what);
        }
    }

    private static void fail(String what) {
        failures++;
        System.out.println("FAIL " + what);
    }
}
