package com.kpgc.timerroot;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The kernel profiles the shell user service has published, as reported by
 * {@link IUserService#listProfiles()}.
 *
 * The service is the only component that can read /data/local/tmp, so the
 * picker cannot look at the conf files itself: it renders exactly the set the
 * exploit is able to open. Each entry carries what the selection uses — the
 * release it matches, its page size, whether it is a Samsung or dirty profile
 * and the identity pins it declares — so the list can explain why a profile
 * is or is not the automatic choice for this device.
 */
final class KernelProfiles {

    /** One published conf file. */
    static final class Profile {
        /** Path relative to the conf directory, e.g. "dirty/x.conf". */
        final String name;
        /** "generic", "dirty" or "samsung". */
        final String kind;
        final String label;
        final String release;
        final String releasePrefix;
        final String pageSize;
        final String deviceModel;
        final String androidRelease;
        final String sdkInt;
        final String ksuKmi;
        /** True when the conf declares samsung_mode, wherever it lives. */
        final boolean samsung;
        /** True when the service would pick this profile on its own. */
        final boolean automatic;
        /**
         * True when this profile's release and page size accept the running
         * kernel. False means the binary would refuse it, so it can be listed
         * and pinned but will never run on this device.
         */
        final boolean matchesKernel;

        Profile(JSONObject o) {
            name = o.optString("name", "");
            kind = o.optString("kind", "generic");
            label = o.optString("label", name);
            release = o.optString("release", "");
            releasePrefix = o.optString("release_prefix", "");
            pageSize = o.optString("page_size", "");
            deviceModel = o.optString("device_model", "");
            androidRelease = o.optString("android_release", "");
            sdkInt = o.optString("sdk_int", "");
            ksuKmi = o.optString("ksu_kmi", "");
            samsung = o.optBoolean("samsung", false);
            automatic = o.optBoolean("automatic", false);
            matchesKernel = o.optBoolean("matches_kernel", true);
        }

        /** The release banner this profile accepts. */
        String banner() {
            if (!release.isEmpty()) {
                return release;
            }
            return releasePrefix.isEmpty() ? "?" : releasePrefix + "…";
        }

        /** The identity pin, or null when the profile declares none. */
        String identity() {
            if (deviceModel.isEmpty()) {
                return null;
            }
            StringBuilder sb = new StringBuilder(deviceModel);
            if (!androidRelease.isEmpty()) {
                sb.append(" / Android ").append(androidRelease);
            }
            if (!sdkInt.isEmpty()) {
                sb.append(" / SDK ").append(sdkInt);
            }
            return sb.toString();
        }

        /** Page size in KiB, or "?" when the conf does not set one. */
        String pages() {
            try {
                long bytes = Long.decode(pageSize);
                return (bytes / 1024) + "K";
            } catch (Throwable t) {
                return "?";
            }
        }
    }

    /** Everything {@link IUserService#listProfiles()} returned. */
    static final class Catalog {
        final String runningRelease;
        final long runningPageSize;
        final String deviceModel;
        final String androidRelease;
        final int sdkInt;
        final String override;
        final boolean samsungMode;
        final List<Profile> profiles;

        Catalog(JSONObject root) {
            runningRelease = root.optString("running_release", "?");
            runningPageSize = root.optLong("running_page_size", 0);
            deviceModel = root.optString("device_model", "?");
            androidRelease = root.optString("android_release", "?");
            sdkInt = root.optInt("sdk_int", 0);
            override = root.optString("override", "");
            samsungMode = root.optBoolean("samsung_mode", false);
            List<Profile> list = new ArrayList<>();
            JSONArray array = root.optJSONArray("profiles");
            if (array != null) {
                for (int i = 0; i < array.length(); i++) {
                    JSONObject o = array.optJSONObject(i);
                    if (o != null) {
                        list.add(new Profile(o));
                    }
                }
            }
            profiles = Collections.unmodifiableList(list);
        }

        /** The profile this device runs with now, or null when none matches. */
        Profile selected() {
            return find(override);
        }

        /** The profile the service picked on its own, or null. */
        Profile automatic() {
            for (Profile p : profiles) {
                if (p.automatic) {
                    return p;
                }
            }
            return null;
        }

        Profile find(String name) {
            if (name == null || name.isEmpty()) {
                return null;
            }
            for (Profile p : profiles) {
                if (p.name.equals(name)) {
                    return p;
                }
            }
            return null;
        }

        List<Profile> ofKind(String kind) {
            List<Profile> out = new ArrayList<>();
            for (Profile p : profiles) {
                if (p.kind.equals(kind)) {
                    out.add(p);
                }
            }
            return out;
        }

        /** A one-line description of the current selection. */
        String summary() {
            Profile pinned = selected();
            if (pinned != null) {
                /*
                 * A pin the service refuses (mode changed, kernel updated) is
                 * not what the run uses: it falls back to automatic. Say that
                 * rather than naming a profile that will not run.
                 */
                return pinned.matchesKernel && pinned.samsung == samsungMode
                        ? pinned.label
                        : pinned.label + " (ignored - automatic instead)";
            }
            Profile auto = automatic();
            if (auto != null) {
                return auto.label + " (auto)";
            }
            return "No profile matched this kernel";
        }
    }

    private KernelProfiles() {
    }

    /**
     * Parses the service's JSON. Returns null when the payload is not usable,
     * so the caller can say that the picker needs a bound service instead of
     * showing an empty list as if the device had no profiles.
     */
    static Catalog parse(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        try {
            JSONObject root = new JSONObject(raw);
            if (root.optJSONArray("profiles") == null) {
                return null;
            }
            return new Catalog(root);
        } catch (Throwable t) {
            return null;
        }
    }
}
