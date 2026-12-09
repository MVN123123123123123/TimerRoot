package com.kpgc.timerroot;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Sends a classified failure to the telemetry Worker.
 *
 * Three gates decide whether a report costs a row, in this order:
 *
 *  1. The run must have failed in a way {@link FailureClassifier} recognises.
 *     A clean run is a single POST with no database write at all, and only
 *     once per app version.
 *  2. The exact fingerprint must not have been sent by this device before.
 *     A user who retries five times after a parked plant produces one row.
 *  3. The device must be under its own hourly and daily quota, so a loop
 *     around the reporting code cannot become the thing that exhausts the
 *     free plan.
 *
 * Everything except the drain runs on a caller-supplied executor thread; the
 * queue drain is deliberately single-flight because two uploads racing would
 * both miss the dedupe check and pay for it twice.
 */
final class FailureReporter {

    /**
     * Reporting endpoint, set at build time.
     *
     * Empty means "this build has no telemetry backend": nothing is queued,
     * the first-run notice is not shown, and the Settings switch reports the
     * service as not configured rather than pretending to be on. That is the
     * correct behaviour for a build made before the Worker is deployed, and it
     * is why the string is a constant rather than a runtime lookup.
     *
     * The release workflow rewrites this line, the same way it rewrites
     * TIMER_URL, with the deployed Worker's origin. No trailing slash.
     */
    static final String ENDPOINT = "";

    /** True when this build was made against a deployed Worker. */
    static boolean configured() {
        return !ENDPOINT.isEmpty();
    }

    /** One line in the first-run notice. Changing it changes the wording users see. */
    static final String NOTICE_TITLE = "Crash and failure reporting";

    private static final String PREFS = "telemetry";
    private static final String KEY_OPT_OUT = "opt_out";
    private static final String KEY_DEVICE = "device_id";
    private static final String KEY_NOTICE_SHOWN = "notice_shown";
    private static final String KEY_SENT = "sent_fingerprints";
    /** The app version KEY_SENT was collected under. See readSent(). */
    private static final String KEY_SENT_VERSION = "sent_version";
    private static final String KEY_SENT_OK = "sent_ok_version";
    private static final String KEY_QUEUE = "queue";
    private static final String KEY_DAY = "quota_day";
    private static final String KEY_DAY_COUNT = "quota_day_count";
    private static final String KEY_LAST_SEND = "last_send_ms";

    /** At most one upload per hour, so a misbehaving caller cannot spin. */
    private static final long MIN_SEND_INTERVAL_MS = 60L * 60 * 1000;
    /** Per UTC day, matching the server's own cap. */
    private static final int MAX_PER_DAY = 6;
    /** Distinct fingerprints remembered for dedupe before the oldest is dropped. */
    private static final int MAX_REMEMBERED = 64;
    /**
     * Separate racy misses of the same signature, on this device, that turn an
     * "unlucky run" into something worth sending. Must match the promotion
     * threshold in the Worker (decideReal: racy needs three devices) in spirit
     * - this is evidence a loop keeps losing, not one bad boot.
     */
    private static final int RACY_PROMOTION_COUNT = 3;
    /**
     * Queued reports held on device while offline.
     *
     * Each entry now carries the whole run text rather than a digest, so this
     * is a byte bound as much as a count: a report is roughly 21 KB, so six is
     * about 130 KB in one preferences file that is rewritten on every queue
     * change. Twelve was a quarter of a megabyte, which is too much to rewrite
     * each time a report is queued. Six is also what the server accepts per
     * day, so a phone offline overnight can still hand back a full day's
     * worth; past that the oldest goes, which is the right end to lose since
     * the newest describes the current build.
     */
    private static final int MAX_QUEUE = 6;
    private static final int MAX_DETAIL_CHARS = 1200;
    private static final int CONNECT_TIMEOUT_MS = 12000;
    private static final int READ_TIMEOUT_MS = 18000;
    /**
     * Hex characters in the per-install device id. The Worker accepts 16..64,
     * so this is a shape the server will always keep rather than replace with
     * "unidentified".
     */
    private static final int DEVICE_ID_CHARS = 32;

    private FailureReporter() {
    }

    static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /**
     * A random identifier made once per install, stored alongside the opt-out
     * flag. Deliberately not derived from ANDROID_ID, a serial or a build
     * fingerprint: the first-run notice promises that the device field is a
     * value this phone invented, and anything derived from a system id would
     * make that promise false even when hashed. Reinstalling the app gets a
     * new id, which is the intended lifetime.
     */
    static String deviceId(Context context) {
        SharedPreferences prefs = prefs(context);
        String existing = prefs.getString(KEY_DEVICE, "");
        if (existing != null && existing.length() == DEVICE_ID_CHARS) {
            return existing;
        }
        byte[] raw = new byte[DEVICE_ID_CHARS / 2];
        new java.security.SecureRandom().nextBytes(raw);
        StringBuilder sb = new StringBuilder(DEVICE_ID_CHARS);
        for (byte b : raw) {
            sb.append(String.format(Locale.US, "%02x", b));
        }
        String id = sb.toString();
        prefs.edit().putString(KEY_DEVICE, id).apply();
        return id;
    }

    /** Reporting is on by default, and only meaningful when configured. */
    static boolean isEnabled(Context context) {
        return configured() && !prefs(context).getBoolean(KEY_OPT_OUT, false);
    }

    static boolean noticeShown(Context context) {
        return prefs(context).getBoolean(KEY_NOTICE_SHOWN, false);
    }

    static void markNoticeShown(Context context) {
        prefs(context).edit().putBoolean(KEY_NOTICE_SHOWN, true).apply();
    }

    static void setEnabled(Context context, boolean enabled) {
        prefs(context).edit().putBoolean(KEY_OPT_OUT, !enabled).apply();
    }

    /**
     * Drops everything queued. Called when reporting is turned off, so a
     * queued report from before the switch cannot be sent afterwards - the
     * switch has to mean what it says even for work already in flight.
     */
    static void clearQueue(Context context) {
        prefs(context).edit().remove(KEY_QUEUE).apply();
    }

    /**
     * Classifies one completed run and, if it is worth a row, queues it.
     * Cheap and synchronous; the network part happens in {@link #drain}.
     *
     * @param ok   whether the caller's own success test passed. Never inferred
     *             from the text: a winning run's log contains every racy line
     *             of the attempts that lost before it.
     * @param mode one of shell/fake/permissive/target/selfcheck/probe.
     * @param conf the kernel profile the run used, or "" if none was chosen.
     */
    /**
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
            recordRun(context, v, mode, conf, binarySha);
        } catch (Throwable ignored) {
            // Bookkeeping must never break a run's result handling.
        }
        return v;
    }

    private static void recordRun(Context context, FailureClassifier.Verdict v,
                                  String mode, String conf, String binarySha) {
        SharedPreferences prefs = prefs(context);
        if (!isEnabled(context)) {
            return;
        }
        String version = appVersion(context);
        if (v.ok) {
            /*
             * A clean run is worth one row ever, and the server does not store
             * it: it only tells you the reporting path is alive. Send it once
             * per app version rather than on every success.
             */
            if (version.equals(prefs.getString(KEY_SENT_OK, ""))) {
                return;
            }
            enqueue(prefs, payload(context, v, mode, version, conf, binarySha));
            return;
        }
        /*
         * Only a run the classifier already calls real is queued from a
         * background path. A racy miss is kept on device and folded into the
         * next report from the same profile: see {@link #noteRacy}.
         */
        if (!v.real) {
            noteRacy(context, prefs, v, mode, conf, version, binarySha);
            return;
        }
        String fp = fingerprint(v, conf);
        if (alreadySent(prefs, fp, version)) {
            return;
        }
        enqueue(prefs, payload(context, v, mode, version, conf, binarySha));
    }

    /**
     * A single racy miss is not sent. But the exploit's own retry loop means a
     * real race problem produces many of them, so the count is kept and the
     * run that crosses the threshold is promoted to a report. That is the
     * "unlucky run" filter: three separate misses of the same signature on
     * one device cannot be bad luck.
     *
     * Keyed on the fingerprint, not the signature id: the same race on a
     * different kernel or profile is a different situation, and a count that
     * carried across a reboot into a new release would promote a report made
     * of two unrelated observations.
     */
    private static void noteRacy(Context context, SharedPreferences prefs,
                                 FailureClassifier.Verdict v, String mode,
                                 String conf, String version, String binarySha) {
        String fp = fingerprint(v, conf);
        String key = "racy_" + fp;
        int n = prefs.getInt(key, 0) + 1;
        prefs.edit().putInt(key, n).apply();
        if (n >= RACY_PROMOTION_COUNT) {
            // Removed rather than zeroed: one pref key per racy fingerprint
            // would otherwise sit in storage for the life of the install.
            prefs.edit().remove(key).apply();
            if (!alreadySent(prefs, fp, version)) {
                enqueue(prefs, payload(context, v, mode, version, conf, binarySha));
            }
        }
    }

    // ------------------------------------------------------------- queueing

    private static void enqueue(SharedPreferences prefs, JSONObject payload) {
        try {
            JSONArray queue = readQueue(prefs);
            if (queue.length() >= MAX_QUEUE) {
                // Drop the oldest: the newest report describes the current build.
                JSONArray trimmed = new JSONArray();
                for (int i = 1; i < queue.length(); i++) {
                    trimmed.put(queue.get(i));
                }
                queue = trimmed;
            }
            queue.put(payload);
            prefs.edit().putString(KEY_QUEUE, queue.toString()).apply();
        } catch (Throwable ignored) {
        }
    }

    private static JSONArray readQueue(SharedPreferences prefs) {
        try {
            return new JSONArray(prefs.getString(KEY_QUEUE, "[]"));
        } catch (Throwable t) {
            return new JSONArray();
        }
    }

    private static boolean alreadySent(SharedPreferences prefs, String fp,
                                       String version) {
        JSONArray sent = readSent(prefs, version);
        for (int i = 0; i < sent.length(); i++) {
            if (fp.equals(sent.optString(i))) {
                return true;
            }
        }
        return false;
    }

    /**
     * The remembered set is scoped to one app version. A failure that was fixed
     * and then regressed in a later build is a new bug, and the phone that
     * reported the original must be able to report the regression; a dedupe
     * list that outlived the version would silence exactly the device best
     * placed to notice it.
     *
     * The version is passed in rather than read from a pref, because the pref
     * still holds the previous run's value at this point in the call.
     */
    private static JSONArray readSent(SharedPreferences prefs, String version) {
        try {
            if (!version.equals(prefs.getString(KEY_SENT_VERSION, ""))) {
                return new JSONArray();
            }
            return new JSONArray(prefs.getString(KEY_SENT, "[]"));
        } catch (Throwable t) {
            return new JSONArray();
        }
    }

    private static void rememberSent(SharedPreferences prefs, String fp,
                                     String version) {
        JSONArray sent = readSent(prefs, version);
        JSONArray next = new JSONArray();
        // Newest last; keep the most recent MAX_REMEMBERED.
        for (int i = 0; i < sent.length(); i++) {
            String s = sent.optString(i);
            if (!fp.equals(s) && next.length() < MAX_REMEMBERED - 1) {
                next.put(s);
            }
        }
        next.put(fp);
        prefs.edit()
                .putString(KEY_SENT, next.toString())
                .putString(KEY_SENT_VERSION, version)
                .apply();
    }

    // ---------------------------------------------------------------- upload

    private static volatile boolean draining;

    /**
     * Uploads what is queued, off the caller's thread.
     *
     * Callable from onCreate or a Service callback without risking a
     * NetworkOnMainThreadException, and cheap: the gate checks happen inside
     * the worker, so a thousand calls cost a thousand short-lived threads at
     * worst, and the single-flight flag stops all but one of them doing work.
     */
    static void drain(Context context) {
        if (!isEnabled(context)) {
            return;
        }
        Context app = context.getApplicationContext();
        Thread thread = new Thread(() -> drainNow(app), "failure-report-upload");
        thread.setDaemon(true);
        thread.start();
    }

    private static void drainNow(Context context) {
        synchronized (FailureReporter.class) {
            if (draining) {
                return;
            }
            draining = true;
        }
        SharedPreferences prefs = prefs(context);
        try {
            if (!quotaAvailable(prefs) || tooSoon(prefs)) {
                return;
            }
            JSONArray queue = readQueue(prefs);
            if (queue.length() == 0) {
                return;
            }
            JSONArray remaining = new JSONArray();
            boolean changed = false;
            boolean cleanRun = false;
            boolean attempted = false;
            for (int i = 0; i < queue.length(); i++) {
                JSONObject payload = queue.optJSONObject(i);
                if (payload == null) {
                    changed = true;
                    continue;
                }
                attempted = true;
                int code = post(payload);
                if (code == HttpURLConnection.HTTP_OK) {
                    changed = true;
                    String fp = payload.optString("fingerprint");
                    /*
                     * Remembered under the version the payload was queued
                     * under, not the current one: a queue drained after an
                     * update must not record the old fingerprint as sent for
                     * the new build, or a regression in that build would be
                     * deduped away unread.
                     */
                    if (!fp.isEmpty()) {
                        rememberSent(prefs, fp, payload.optString("appVersion", ""));
                    }
                    if (payload.optBoolean("ok", false)) {
                        cleanRun = true;
                    }
                    countSend(prefs);
                    /*
                     * The per-hour gate only limits how often a pass starts,
                     * so a full queue would otherwise upload every entry in
                     * one burst. Stop once today's allowance is spent; the
                     * rest stays queued and goes out tomorrow.
                     */
                    if (!quotaAvailable(prefs)) {
                        for (int j = i + 1; j < queue.length(); j++) {
                            JSONObject rest = queue.optJSONObject(j);
                            if (rest != null) {
                                remaining.put(rest);
                            }
                        }
                        break;
                    }
                } else if (code == 429) {
                    /*
                     * The server's own cap refused it: the row was NOT written,
                     * so the report must not be marked sent or the failure
                     * would never be reported again. Keep it and stop the
                     * pass; a cap means nothing else will be accepted now.
                     */
                    remaining.put(payload);
                    for (int j = i + 1; j < queue.length(); j++) {
                        JSONObject rest = queue.optJSONObject(j);
                        if (rest != null) {
                            remaining.put(rest);
                        }
                    }
                    break;
                } else if (code == 400 || code == 413) {
                    /*
                     * The server will never accept this payload, so keeping it
                     * would block the queue forever. Drop it and move on.
                     */
                    changed = true;
                } else {
                    // Transient (offline, 5xx). Keep it and stop: no point
                    // hammering a Worker that is down, so the rest of the
                    // queue rides along untouched.
                    remaining.put(payload);
                    for (int j = i + 1; j < queue.length(); j++) {
                        JSONObject rest = queue.optJSONObject(j);
                        if (rest != null) {
                            remaining.put(rest);
                        }
                    }
                    break;
                }
            }
            if (changed) {
                prefs.edit().putString(KEY_QUEUE, remaining.toString()).apply();
            }
            /*
             * Stamp the attempt, not just the success. The hourly gate exists
             * to stop a phone that keeps opening the app from dialling a dead
             * Worker on every launch; if it only moved on HTTP 200, an
             * unreachable endpoint would be retried on every launch and the
             * gate would never engage.
             */
            if (attempted) {
                prefs.edit().putLong(KEY_LAST_SEND, System.currentTimeMillis()).apply();
            }
            if (cleanRun) {
                prefs.edit().putString(KEY_SENT_OK, appVersion(context)).apply();
            }
        } catch (Throwable ignored) {
        } finally {
            draining = false;
        }
    }

    private static boolean tooSoon(SharedPreferences prefs) {
        long last = prefs.getLong(KEY_LAST_SEND, 0);
        return System.currentTimeMillis() - last < MIN_SEND_INTERVAL_MS;
    }

    private static boolean quotaAvailable(SharedPreferences prefs) {
        int today = (int) (System.currentTimeMillis() / 86400000L);
        if (prefs.getInt(KEY_DAY, -1) != today) {
            prefs.edit().putInt(KEY_DAY, today).putInt(KEY_DAY_COUNT, 0).apply();
        }
        return prefs.getInt(KEY_DAY_COUNT, 0) < MAX_PER_DAY;
    }

    private static void countSend(SharedPreferences prefs) {
        int today = (int) (System.currentTimeMillis() / 86400000L);
        if (prefs.getInt(KEY_DAY, -1) != today) {
            prefs.edit().putInt(KEY_DAY, today).putInt(KEY_DAY_COUNT, 0).apply();
        }
        prefs.edit()
                .putInt(KEY_DAY_COUNT, prefs.getInt(KEY_DAY_COUNT, 0) + 1)
                .putLong(KEY_LAST_SEND, System.currentTimeMillis())
                .apply();
    }

    private static int post(JSONObject payload) {
        HttpURLConnection connection = null;
        try {
            byte[] body = payload.toString().getBytes(StandardCharsets.UTF_8);
            connection = (HttpURLConnection) new URL(ENDPOINT + "/v1/report").openConnection();
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
            connection.setReadTimeout(READ_TIMEOUT_MS);
            connection.setDoOutput(true);
            connection.setFixedLengthStreamingMode(body.length);
            connection.setRequestProperty("content-type", "application/json; charset=utf-8");
            connection.setRequestProperty("user-agent", "TimerRoot/" + payload.optString("appVersion"));
            try (OutputStream out = connection.getOutputStream()) {
                out.write(body);
            }
            int code = connection.getResponseCode();
            // Drain so the connection is reused rather than left half-read.
            try (InputStream in = code >= 400
                    ? connection.getErrorStream() : connection.getInputStream()) {
                if (in != null) {
                    byte[] buf = new byte[2048];
                    while (in.read(buf) > 0) {
                        // discard
                    }
                }
            }
            return code;
        } catch (Throwable t) {
            return -1;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    // --------------------------------------------------------------- payload

    /**
     * @param conf the kernel profile the run was started with, or "" when
     *             selection failed before one was chosen. This is the field
     *             that tells you which conf to fix.
     */
    private static JSONObject payload(Context context, FailureClassifier.Verdict v,
                                      String mode, String version, String conf,
                                      String binarySha) {
        try {
            JSONObject o = new JSONObject();
            o.put("ok", v.ok);
            o.put("fingerprint", fingerprint(v, conf));
            o.put("sig", v.primary);
            JSONArray sigs = new JSONArray();
            for (String s : v.sigs) {
                sigs.put(s);
            }
            o.put("sigs", sigs);
            o.put("certainty", v.certaintyName());
            o.put("mode", normaliseMode(mode));
            o.put("device", deviceId(context));
            o.put("release", release());
            o.put("pageSize", pageSize());
            o.put("profile", conf == null ? "" : conf);
            o.put("appVersion", version);
            o.put("binarySha", binarySha == null ? "" : binarySha);
            o.put("attempts", v.attempts);
            o.put("detail", Scrubber.scrub(v.tail, MAX_DETAIL_CHARS));
            /*
             * The whole run, not just the digest. Both go: detail is what the
             * aggregate and the views already read, full is the evidence a new
             * signature gets written from. A clean run carries neither - there
             * is nothing to debug in one. The cap is the classifier's own,
             * rather than a second copy of the number that could drift from it;
             * the scrubber still runs because it strips label patterns, and a
             * full run is the only text large enough to contain one.
             */
            o.put("full", v.ok ? "" : Scrubber.scrub(v.full,
                    FailureClassifier.MAX_FULL_CHARS));
            return o;
        } catch (Throwable t) {
            return new JSONObject();
        }
    }

    /**
     * The versionName this build was made with. Used as the lifetime of the
     * sent-fingerprint list, so a release that regresses a fixed failure is
     * reportable again, and to send the clean-run ping once per release.
     */
    private static String appVersion(Context context) {
        try {
            String v = context.getPackageManager()
                    .getPackageInfo(context.getPackageName(), 0).versionName;
            return v == null ? "" : v;
        } catch (Throwable t) {
            return "";
        }
    }

    private static String normaliseMode(String mode) {
        if (mode == null) {
            return "unknown";
        }
        switch (mode) {
            case "shell":
            case "fake":
            case "permissive":
            case "target":
            case "selfcheck":
            case "probe":
                return mode;
            default:
                return "unknown";
        }
    }

    private static long pageSize() {
        try {
            return android.system.Os.sysconf(android.system.OsConstants._SC_PAGESIZE);
        } catch (Throwable t) {
            return 0;
        }
    }

    private static String release() {
        try {
            return android.system.Os.uname().release;
        } catch (Throwable t) {
            return "";
        }
    }

    /**
     * A signature is the identity of the problem: the primary id, its
     * certainty, the kernel it happened on, and the profile that was used.
     *
     * The profile belongs in here because it is the thing you fix. Two devices
     * on the same kernel release running different profiles (an override, or a
     * hand-picked conf) are not the same outage, and folding them into one
     * fingerprint would hide which conf to correct. Deliberately excludes the
     * device and the timestamp, so every phone hitting the same broken profile
     * produces the same fingerprint - which is what lets one row describe the
     * whole outage.
     */
    static String fingerprint(FailureClassifier.Verdict v, String conf) {
        String basis = (v.ok ? "ok" : v.primary) + "|" + v.certaintyName() + "|"
                + release() + "|" + pageSize() + "|"
                + (conf == null ? "" : conf);
        return sha256(basis).substring(0, 32);
    }

    private static String sha256(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) {
                sb.append(String.format(Locale.US, "%02x", b));
            }
            return sb.toString();
        } catch (Throwable t) {
            return "00000000000000000000000000000000";
        }
    }

    /**
     * Strips anything that could identify a person or a device before the
     * text leaves. The exploit's own lines are addresses, uids and errnos, so
     * this is mostly belt and braces: it also removes a MAC, an IMEI-shaped
     * number and an email, in case a shell error ever carries one.
     *
     * The console text a full run carries is larger than the digest this used
     * to see, and a shell command's own echo is where an identity-bearing value
     * would appear, so the patterns are aimed at that shape too: anything that
     * looks like "serial=..." in any case, an IMEI/MEID where the label is
     * separated from the value by a quote or a comma, and a 32-hex android id.
     */
    static final class Scrubber {
        private Scrubber() {
        }

        static String scrub(String text, int max) {
            if (text == null) {
                return "";
            }
            /*
             * Labelled rules run before the bare-digit ones. Both redact, but
             * "imei=<redacted>" says which field it was while a generic <15d>
             * only says a number was there, and the bare-digit rule would win
             * by stripping the label's own value first if it came earlier.
             */
            String s = text
                    .replaceAll("(?i)\\b(serial|imei|meid|android_id|androidid)"
                            + "\\s*[=:,]\\s*[\\\"']?[A-Za-z0-9_-]+", "$1=<redacted>")
                    .replaceAll("(?i)androidboot\\.(serialno|serial)=[A-Za-z0-9_]+",
                            "androidboot.$1=<redacted>")
                    .replaceAll("(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}", "<mac>")
                    .replaceAll("[\\w.+-]+@[\\w-]+\\.[\\w.]+", "<email>")
                    .replaceAll("\\b\\d{15}\\b", "<15d>");
            if (s.length() > max) {
                s = s.substring(s.length() - max);
            }
            return s;
        }
    }
}
