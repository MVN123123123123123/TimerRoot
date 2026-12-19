package com.kpgc.timerroot;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * The KernelSU late-load pair published for each supported build.
 *
 * Nothing about the Samsung chain ships in the APK any more. A release carries
 * one `kernelsu.json` plus one `ksud-*` binary per build and manager family,
 * and the app downloads the pair for the exact kernel it runs on.
 *
 * Two manager families exist because a module only accepts the manager whose
 * signing certificate it was compiled against (`EXPECTED_SIZE`/`EXPECTED_HASH`
 * in `kernel/manager/apk_sign.c`), and both families share the package
 * `me.weishu.kernelsu`:
 *
 *   - {@link #UPSTREAM} reports `versionName` `v3.2.5`;
 *   - {@link #SAMSUNG} reports `samsung-v2.2` and any later samsung tag.
 *
 * The user picks one in the app; the choice is never inferred, because a wrong
 * pick late-loads a module the installed manager cannot read.
 */
final class KsuTargets {

    /**
     * Release download base for the KernelSU pairs.
     *
     * `scripts/ksu_build.py` publishes to its own `ksu` tag, not to the one
     * that carries the app: 276 pair files would bury the four assets a user
     * opens the release page for. The pair does not depend on the app channel
     * (it is compiled from the kernel banner and the manager certificate), so
     * the stable and beta APKs read the same manifest.
     */
    static final String BASE =
            "https://github.com/MVN123123123123123/chillets-laboratory"
                    + "/releases/download/ksu";
    static final String MANIFEST_URL = BASE + "/kernelsu.json";

    /** Largest accepted ksud: the built binary is about 5 MB. */
    static final long MAX_KSUD_BYTES = 16L * 1024 * 1024;

    /** One manager family the module can be compiled for. */
    static final class Manager {
        final String id;
        final String label;
        /** versionName the installed manager reports, or its prefix. */
        final String versionName;
        final boolean versionPrefix;
        final int versionCode;
        final int uapi;

        Manager(String id, String label, String versionName,
                boolean versionPrefix, int versionCode, int uapi) {
            this.id = id;
            this.label = label;
            this.versionName = versionName;
            this.versionPrefix = versionPrefix;
            this.versionCode = versionCode;
            this.uapi = uapi;
        }

        /** True when an installed manager's versionName belongs to this family. */
        boolean accepts(String installed) {
            if (installed == null) {
                return false;
            }
            return versionPrefix
                    ? installed.startsWith(versionName)
                    : installed.equals(versionName);
        }

        String describe() {
            return label + " (versionCode " + versionCode + ", UAPI " + uapi
                    + ")";
        }
    }

    static final Manager UPSTREAM = new Manager(
            "upstream",
            "KernelSU v3.2.5 (Root My Galaxy Samsung build)",
            "v3.2.5", false, 32525, 2);
    static final Manager SAMSUNG = new Manager(
            "samsung",
            "diabl0w/KernelSU samsung-v2.2",
            "samsung-v", true, 32687, 5);

    static final List<Manager> MANAGERS =
            Collections.unmodifiableList(java.util.Arrays.asList(UPSTREAM,
                    SAMSUNG));

    static Manager manager(String id) {
        for (Manager manager : MANAGERS) {
            if (manager.id.equals(id)) {
                return manager;
            }
        }
        return null;
    }

    /** One downloadable file: relative name, byte count and content hash. */
    static final class Artifact {
        final String file;
        final long size;
        final String sha256;

        Artifact(String file, long size, String sha256) {
            this.file = file;
            this.size = size;
            this.sha256 = sha256;
        }

        String url() {
            return BASE + "/" + file;
        }
    }

    /** One supported build: its banner, KMI and the artifact per manager. */
    static final class Target {
        final String release;
        final String kmi;
        final List<String> models;
        final java.util.Map<String, Artifact> artifacts;

        Target(String release, String kmi, List<String> models,
               java.util.Map<String, Artifact> artifacts) {
            this.release = release;
            this.kmi = kmi;
            this.models = Collections.unmodifiableList(models);
            this.artifacts = Collections.unmodifiableMap(artifacts);
        }

        Artifact artifact(String managerId) {
            return artifacts.get(managerId);
        }

        String label() {
            return models.isEmpty() ? release : join(models) + "  " + release;
        }

        private static String join(List<String> values) {
            StringBuilder sb = new StringBuilder();
            for (String value : values) {
                if (sb.length() > 0) {
                    sb.append('/');
                }
                sb.append(value);
            }
            return sb.toString();
        }
    }

    /** A parsed manifest: the published manager families and builds. */
    static final class Manifest {
        final List<Manager> managers;
        final List<Target> targets;

        Manifest(List<Manager> managers, List<Target> targets) {
            this.managers = Collections.unmodifiableList(managers);
            this.targets = Collections.unmodifiableList(targets);
        }

        /** True when the published family matches the app's compiled-in list. */
        boolean agrees(Manager wanted) {
            for (Manager published : managers) {
                if (!published.id.equals(wanted.id)) {
                    continue;
                }
                return published.versionName.equals(wanted.versionName)
                        && published.versionPrefix == wanted.versionPrefix
                        && published.versionCode == wanted.versionCode
                        && published.uapi == wanted.uapi;
            }
            return false;
        }
    }

    private KsuTargets() {
    }

    /**
     * The build this phone runs, or null when no target matches.
     *
     * `uname -r` carries the factory banner the module was built for, so an
     * exact match (with or without the `-4k` suffix) is what identifies the
     * pair. A prefix match is accepted as a fallback because a conf's
     * `release_prefix` can be shorter than the running release.
     */
    static Target select(Manifest manifest, String release) {
        if (release == null || release.trim().isEmpty()) {
            return null;
        }
        for (Target target : manifest.targets) {
            if (ProfileRules.releaseMatches(target.release, release)) {
                return target;
            }
        }
        for (Target target : manifest.targets) {
            if (ProfileRules.releasePrefixMatches(target.release, release)) {
                return target;
            }
        }
        return null;
    }

    /**
     * Parses one `kernelsu.json`.
     *
     * Only `schema` 2 is understood: the file names a manager list and, per
     * build, a ksud. Anything else is refused instead of guessed at, because a
     * wrong file gets late-loaded into the kernel.
     */
    static Manifest parse(String text) throws JSONException {
        JSONObject root = new JSONObject(text);
        if (root.optInt("schema", -1) != 2) {
            throw new JSONException("unsupported manifest schema "
                    + root.optInt("schema", -1));
        }

        List<Manager> managers = new ArrayList<>();
        JSONArray managerArray = root.optJSONArray("managers");
        if (managerArray == null) {
            throw new JSONException("manifest has no managers");
        }
        for (int i = 0; i < managerArray.length(); i++) {
            JSONObject entry = managerArray.getJSONObject(i);
            String id = entry.getString("id");
            Manager known = manager(id);
            String version = entry.has("versionName")
                    ? entry.getString("versionName")
                    : (known == null ? "" : known.versionName);
            boolean prefix = entry.optBoolean("versionNamePrefix",
                    known != null && known.versionPrefix);
            managers.add(new Manager(
                    id,
                    entry.optString("label", known == null ? id : known.label),
                    version, prefix,
                    entry.optInt("versionCode",
                            known == null ? 0 : known.versionCode),
                    entry.optInt("uapi", known == null ? 0 : known.uapi)));
        }

        List<Target> targets = new ArrayList<>();
        JSONArray targetArray = root.optJSONArray("targets");
        if (targetArray == null) {
            throw new JSONException("manifest has no targets");
        }
        for (int i = 0; i < targetArray.length(); i++) {
            JSONObject entry = targetArray.getJSONObject(i);
            String release = entry.getString("release");
            String kmi = entry.getString("kmi");
            List<String> models = new ArrayList<>();
            JSONArray modelArray = entry.optJSONArray("models");
            if (modelArray != null) {
                for (int m = 0; m < modelArray.length(); m++) {
                    String model = modelArray.optString(m, "");
                    if (!model.isEmpty()) {
                        models.add(model);
                    }
                }
            }
            Map<String, Artifact> artifacts = new HashMap<>();
            JSONObject pairs = entry.optJSONObject("artifacts");
            if (pairs != null) {
                for (Iterator<String> it = pairs.keys(); it.hasNext(); ) {
                    String managerId = it.next();
                    JSONObject pair = pairs.optJSONObject(managerId);
                    JSONObject ksud = pair == null ? null
                            : pair.optJSONObject("ksud");
                    if (ksud == null) {
                        continue;
                    }
                    String file = ksud.optString("file", "");
                    if (file.isEmpty() || file.contains("/")
                            || file.contains("..")) {
                        continue;
                    }
                    artifacts.put(managerId, new Artifact(
                            file, ksud.optLong("size", -1),
                            ksud.optString("sha256", "")));
                }
            }
            targets.add(new Target(release, kmi, models, artifacts));
        }
        return new Manifest(managers, targets);
    }
}
