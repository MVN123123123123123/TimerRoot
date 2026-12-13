package com.kpgc.timerroot;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Stable-channel check for a newer exploit binary.
 *
 * This is deliberately independent of the beta refresh: beta builds download
 * the rolling {@code beta/timer} asset on every run and never use this class.
 * Stable builds only compare the installed binary's hash with the published
 * stable {@code timer} asset, then point the user at the normal Download
 * action. Nothing is installed from here, so a check cannot consume a backup
 * slot or replace a working binary by itself.
 */
final class BinaryUpdateChecker {

    /**
     * Stable-only switch. The source value is true; the beta workflow patches
     * this to false because that channel already refreshes its binary. This
     * mirrors the build-time patches for TIMER_URL and the APK update tag.
     */
    static final boolean BINARY_UPDATE_CHECK = true;

    /** /releases/latest resolves to the stable (non-prerelease) release. */
    private static final String API_LATEST =
            "https://api.github.com/repos/" + UpdateChecker.REPO + "/releases/latest";
    private static final String TIMER_ASSET = "timer";
    /** The exploit is about 1.5 MB today; refuse anything wildly larger. */
    private static final long MAX_TIMER_BYTES = 16L * 1024 * 1024;

    private static final String PREFS = "binary_updates";
    private static final String KEY_LAST_CHECK = "last_check";
    private static final String KEY_ASSET_STAMP = "asset_stamp";
    private static final String KEY_REMOTE_SHA = "remote_sha";
    private static final String KEY_REMOTE_BYTES = "remote_bytes";
    private static final String KEY_REMOTE_TIME = "remote_time";
    private static final String KEY_LAST_MESSAGE = "last_message";
    private static final String KEY_DISMISSED = "dismissed_sha";

    /** Do not hit the network more than once a day on automatic checks. */
    static final long AUTO_INTERVAL_MS = 24L * 60 * 60 * 1000;

    static final class Result {
        final String sha256;
        final long bytes;
        final String message;

        Result(String sha256, long bytes, String message) {
            this.sha256 = sha256;
            this.bytes = bytes;
            this.message = message;
        }
    }

    private BinaryUpdateChecker() {
    }

    static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static long lastCheck(Context context) {
        return prefs(context).getLong(KEY_LAST_CHECK, 0);
    }

    static boolean isCheckDue(Context context) {
        return System.currentTimeMillis() - lastCheck(context) >= AUTO_INTERVAL_MS;
    }

    static String cachedSha(Context context) {
        String sha = prefs(context).getString(KEY_REMOTE_SHA, null);
        return sha == null || sha.isEmpty() ? null : sha;
    }

    static long cachedBytes(Context context) {
        return prefs(context).getLong(KEY_REMOTE_BYTES, 0);
    }

    static long cachedTime(Context context) {
        return prefs(context).getLong(KEY_REMOTE_TIME, 0);
    }

    static String lastMessage(Context context) {
        return prefs(context).getString(KEY_LAST_MESSAGE, null);
    }

    static boolean isDismissed(Context context, String sha) {
        if (sha == null) {
            return false;
        }
        String dismissed = prefs(context).getString(KEY_DISMISSED, "");
        return sha.equalsIgnoreCase(dismissed);
    }

    static void dismiss(Context context, String sha) {
        prefs(context).edit().putString(KEY_DISMISSED, sha).apply();
    }

    /**
     * True when the cached stable asset differs from the installed binary.
     * Callers should only use this once the installed binary has been probed.
     */
    static boolean hasUpdate(Context context, String installedSha) {
        String remote = cachedSha(context);
        if (remote == null || isDismissed(context, remote)) {
            return false;
        }
        return installedSha == null || installedSha.isEmpty()
                || !remote.equalsIgnoreCase(installedSha);
    }

    static String shortSha(String sha) {
        if (sha == null || sha.isEmpty()) {
            return "unknown";
        }
        return sha.length() <= 12 ? sha : sha.substring(0, 12);
    }

    /**
     * Reads the stable release's {@code timer} asset and records its hash.
     * The asset itself is downloaded only when GitHub gives no digest and the
     * asset stamp has not been seen before. Blocking; call off the UI thread.
     */
    static Result check(Context context, String installedSha) {
        prefs(context).edit()
                .putLong(KEY_LAST_CHECK, System.currentTimeMillis()).apply();
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(API_LATEST).openConnection();
            connection.setConnectTimeout(15000);
            connection.setReadTimeout(20000);
            connection.setInstanceFollowRedirects(true);
            connection.setRequestProperty("User-Agent", "ChilletLab-BinaryUpdateChecker");
            connection.setRequestProperty("Accept", "application/vnd.github+json");

            int code = connection.getResponseCode();
            if (code == HttpURLConnection.HTTP_NOT_FOUND) {
                return result(context, null, 0, "no stable release published yet");
            }
            if (code != HttpURLConnection.HTTP_OK) {
                return result(context, null, 0, "GitHub returned HTTP " + code);
            }
            JSONObject release = new JSONObject(readText(connection.getInputStream(),
                    256 * 1024));

            JSONObject asset = null;
            JSONArray assets = release.optJSONArray("assets");
            if (assets != null) {
                for (int i = 0; i < assets.length(); i++) {
                    JSONObject candidate = assets.optJSONObject(i);
                    if (candidate != null
                            && TIMER_ASSET.equals(candidate.optString("name"))) {
                        asset = candidate;
                        break;
                    }
                }
            }
            if (asset == null) {
                return result(context, null, 0,
                        "the stable release has no " + TIMER_ASSET + " asset");
            }

            long size = asset.optLong("size", 0);
            if (size > MAX_TIMER_BYTES) {
                return result(context, null, 0,
                        "stable exploit asset is unexpectedly large");
            }
            String updated = asset.optString("updated_at", "");
            String stamp = updated + ":" + size;

            String sha = null;
            String digest = asset.optString("digest", "");
            if (digest.startsWith("sha256:")) {
                sha = digest.substring("sha256:".length()).toLowerCase(Locale.US);
            }

            SharedPreferences prefs = prefs(context);
            if (sha == null) {
                // No digest: only download when the asset changed since the
                // last check, and reuse the cached hash otherwise.
                if (!stamp.isEmpty()
                        && stamp.equals(prefs.getString(KEY_ASSET_STAMP, ""))) {
                    sha = prefs.getString(KEY_REMOTE_SHA, null);
                    if (size <= 0) {
                        size = prefs.getLong(KEY_REMOTE_BYTES, 0);
                    }
                }
                if (sha == null) {
                    String downloadUrl = asset.optString("browser_download_url", "");
                    if (downloadUrl.isEmpty()) {
                        return result(context, null, 0,
                                "stable exploit asset has no download URL");
                    }
                    File file = new File(context.getCacheDir(), "binary-check");
                    try {
                        TimerFetcher.Result got = TimerFetcher.download(downloadUrl, file);
                        sha = got.sha256;
                        size = got.bytes;
                    } finally {
                        //noinspection ResultOfMethodCallIgnored
                        file.delete();
                    }
                }
            }

            if (sha == null || sha.isEmpty()) {
                return result(context, null, 0,
                        "stable exploit asset hash could not be read");
            }

            long published = parseTime(updated);
            prefs.edit()
                    .putString(KEY_ASSET_STAMP, stamp)
                    .putString(KEY_REMOTE_SHA, sha)
                    .putLong(KEY_REMOTE_BYTES, size)
                    .putLong(KEY_REMOTE_TIME, published)
                    .apply();

            String message;
            if (installedSha == null || installedSha.isEmpty()) {
                message = "stable binary " + shortSha(sha) + " is available"
                        + " (installed binary not found)";
            } else if (sha.equalsIgnoreCase(installedSha)) {
                message = "binary up to date (" + shortSha(sha) + ")";
            } else {
                message = "binary update available (stable " + shortSha(sha)
                        + " vs installed " + shortSha(installedSha) + ")";
            }
            return result(context, sha, size, message);
        } catch (Throwable t) {
            return result(context, cachedSha(context), cachedBytes(context),
                    "binary check failed: " + t);
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static Result result(Context context, String sha, long bytes,
                                 String message) {
        prefs(context).edit().putString(KEY_LAST_MESSAGE, message).apply();
        return new Result(sha, bytes, message);
    }

    private static long parseTime(String iso) {
        if (iso == null || iso.isEmpty()) {
            return 0;
        }
        try {
            SimpleDateFormat format = new SimpleDateFormat(
                    "yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
            format.setTimeZone(TimeZone.getTimeZone("UTC"));
            return format.parse(iso).getTime();
        } catch (Throwable t) {
            return 0;
        }
    }

    private static String readText(InputStream in, int limit) throws IOException {
        try (InputStream source = in) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = source.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > limit) {
                    throw new IOException("response too large");
                }
            }
            return out.toString("UTF-8");
        }
    }
}
