package com.kpgc.timerroot;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Writes every log this app keeps into one zip for a GitHub issue.
 *
 * Reading is split by who is allowed to read what. The app process cannot open
 * anything under /data/local/tmp, and cannot see the shell user service's
 * files at all, so the run logs come back over the binder through
 * {@link IUserService#readLogFile}; the auto-root history and the UI session
 * log are ordinary app files and are read directly.
 *
 * Everything is scrubbed before it is written. The zip is meant to be attached
 * to a public issue, so this runs on every entry rather than trusting the
 * caller to have done it.
 */
final class LogBundle {

    /** Where a saved bundle ended up, so the caller can share or open it. */
    static final class Saved {
        /** The MediaStore row when the bundle went to Downloads, else null. */
        final Uri uri;
        /** The plain file when the bundle fell back to app storage, else null. */
        final File file;
        final String name;
        final long bytes;

        Saved(Uri uri, File file, String name, long bytes) {
            this.uri = uri;
            this.file = file;
            this.name = name;
            this.bytes = bytes;
        }

        /** True when the bundle is in Downloads and visible to other apps. */
        boolean publicLocation() {
            return uri != null;
        }
    }

    /**
     * Files the shell user service will hand back. A path has to be in this
     * list to be read, so the binder call cannot be turned into a general file
     * reader from the app side.
     */
    static final String[] SERVICE_LOGS = {
            UserService.LOG,
            UserService.SHELL_LOG,
            DeviceProbe.LAST_LOG,
            DeviceProbe.DEBUG_LOG,
            UserService.SOFT_RESTART_LOG,
            UserService.KSU_ENFORCE_LOG,
    };

    private LogBundle() {
    }

    /**
     * Builds the zip.
     *
     * @param service bound shell user service, or null when Shizuku is not
     *                connected. The bundle is still worth writing without it:
     *                the auto-root log and the session log hold the boot
     *                history and the UI's own view of the run.
     * @param session the Log tab's text for this session, or "".
     */
    static Saved build(Context context, IUserService service, String session)
            throws IOException {
        Map<String, String> entries = new LinkedHashMap<>();

        entries.put("README.txt", readme(context));
        entries.put("manifest.txt", manifest(context, service));

        for (String path : SERVICE_LOGS) {
            String text = readThroughService(service, path);
            entries.put("logs/" + nameOf(path), text == null
                    ? "(not readable: Shizuku is not connected)\n" : text);
        }

        entries.put("logs/auto_root.log", AutoRoot.readLog(context));
        entries.put("logs/session.log", session == null ? "" : session);
        entries.put("logs/logcat.txt", logcat());

        return write(context, entries);
    }

    private static String readThroughService(IUserService service, String path) {
        if (service == null) {
            return null;
        }
        try {
            String text = service.readLogFile(path);
            if (text == null) {
                return "(empty)\n";
            }
            if (text.isEmpty()) {
                return "(empty)\n";
            }
            return text;
        } catch (Throwable t) {
            return "(read failed: " + t + ")\n";
        }
    }

    /**
     * The app's own recent log lines. An app may read only its own process's
     * entries, which is exactly what this wants: a Java crash in the app or in
     * one of its services lands here and nowhere else.
     */
    private static String logcat() {
        Process p = null;
        try {
            p = new ProcessBuilder("/system/bin/logcat", "-d", "-t", "400")
                    .redirectErrorStream(true).start();
            StringBuilder sb = new StringBuilder();
            try (java.io.BufferedReader in = new java.io.BufferedReader(
                    new java.io.InputStreamReader(p.getInputStream(),
                            StandardCharsets.UTF_8))) {
                String line;
                while ((line = in.readLine()) != null) {
                    sb.append(line).append('\n');
                    if (sb.length() > 120_000) {
                        // Stop reading and kill it: an unread pipe fills, and
                        // the wait below would then block forever.
                        p.destroy();
                        break;
                    }
                }
            }
            p.waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
            return sb.toString();
        } catch (Throwable t) {
            return "(logcat unavailable: " + t + ")\n";
        } finally {
            if (p != null) {
                p.destroy();
            }
        }
    }

    private static String nameOf(String path) {
        int slash = path.lastIndexOf('/');
        return slash < 0 ? path : path.substring(slash + 1);
    }

    private static String readme(Context context) {
        return "Chillet's Laboratory log bundle\n"
                + "====================\n\n"
                + "This zip was written by Chillet's Laboratory " + versionName(context) + ".\n\n"
                + "How to use it\n"
                + "-------------\n"
                + "1. Open https://github.com/" + UpdateChecker.REPO + "/issues/new\n"
                + "2. Say which device and kernel you are on, and what you were\n"
                + "   doing when it went wrong (first run, auto-root on boot, a\n"
                + "   KernelSU load, ...).\n"
                + "3. Drag this zip into the issue body before posting.\n\n"
                + "What is inside\n"
                + "--------------\n"
                + "manifest.txt          build, kernel, page size, mode, profile\n"
                + "logs/timer.log        the exploit's own output\n"
                + "logs/timer_last.log   the last run, fsynced line by line\n"
                + "logs/timer-shell.log  the foreground shell stage\n"
                + "logs/timer-debug.log  the device probe taken before the run\n"
                + "logs/soft_restart.log restarts and their outcomes\n"
                + "logs/ksu_enforce.log  the SELinux state around a KernelSU load\n"
                + "logs/auto_root.log    the boot iterations across reboots\n"
                + "logs/session.log      what this app showed on its Log tab\n"
                + "logs/logcat.txt       recent app log lines\n\n"
                + "Serials, IMEIs, MAC addresses, email addresses and 15-digit\n"
                + "numbers are redacted on the way in. Read the files before you\n"
                + "post them anyway: they are your device's history.\n";
    }

    private static String manifest(Context context, IUserService service) {
        StringBuilder sb = new StringBuilder();
        sb.append("app=").append(versionName(context)).append('\n');
        sb.append("package=").append(context.getPackageName()).append('\n');
        sb.append("created=").append(new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ",
                Locale.US).format(new Date())).append('\n');
        sb.append("kernel=").append(RunDiagnostics.release()).append('\n');
        sb.append("page_size=").append(RunDiagnostics.pageSize()).append('\n');
        sb.append("android=").append(Build.VERSION.RELEASE)
                .append(" sdk=").append(Build.VERSION.SDK_INT).append('\n');
        sb.append("device=").append(Build.MANUFACTURER).append(' ')
                .append(Build.MODEL).append(" (").append(Build.DEVICE).append(")\n");
        sb.append("failed_runs_since_last_success=")
                .append(RunDiagnostics.failedRuns(context)).append('\n');
        String last = RunDiagnostics.lastRun(context);
        sb.append("last_run=").append(last.isEmpty() ? "-" : last).append('\n');
        sb.append("samsung_mode=").append(AutoRoot.isSamsungMode(context)).append('\n');
        String pin = AutoRoot.profileOverride(context);
        sb.append("profile_pin=").append(pin == null ? "automatic" : pin).append('\n');
        sb.append("binary=").append(binaryInfo(service)).append('\n');
        return sb.toString();
    }

    private static String binaryInfo(IUserService service) {
        if (service == null) {
            return "unknown (Shizuku not connected)";
        }
        try {
            return service.binaryInfo();
        } catch (Throwable t) {
            return "unknown (" + t + ")";
        }
    }

    private static String versionName(Context context) {
        String v = RunDiagnostics.appVersion(context);
        return v.isEmpty() ? "?" : v;
    }

    // ---------------------------------------------------------------- writing

    /**
     * Writes the entries as a zip.
     *
     * The public Downloads copy is the one the user attaches from Files, so it
     * is the primary target; when MediaStore refuses (a device with no
     * downloads provider, or a profile that has none) the file falls back to
     * the app's own storage, which no file manager shows on Android 11+, and
     * reaches another app only through {@link BundleProvider} and the Share
     * button.
     */
    private static Saved write(Context context, Map<String, String> entries)
            throws IOException {
        String name = "chillets-lab-logs-"
                + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date())
                + ".zip";

        ContentResolver resolver = context.getContentResolver();
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
        values.put(MediaStore.MediaColumns.MIME_TYPE, "application/zip");
        values.put(MediaStore.MediaColumns.RELATIVE_PATH,
                Environment.DIRECTORY_DOWNLOADS + "/ChilletLab");
        // Held pending until the last byte is written: another app scanning
        // Downloads must not find a zip that is still half an archive.
        values.put(MediaStore.MediaColumns.IS_PENDING, 1);

        Uri target = null;
        OutputStream out = null;
        try {
            target = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (target != null) {
                out = resolver.openOutputStream(target, "w");
            }
        } catch (Throwable t) {
            out = null;
        }
        if (out == null) {
            if (target != null) {
                try {
                    resolver.delete(target, null, null);
                } catch (Throwable ignored) {
                }
            }
            return writePrivate(context, entries, name);
        }
        try (ZipOutputStream zip = new ZipOutputStream(out)) {
            putEntries(zip, entries);
        } catch (IOException e) {
            // A half-written download would look like a valid bundle.
            try {
                resolver.delete(target, null, null);
            } catch (Throwable ignored) {
            }
            throw e;
        }
        ContentValues done = new ContentValues();
        done.put(MediaStore.MediaColumns.IS_PENDING, 0);
        try {
            resolver.update(target, done, null, null);
        } catch (Throwable t) {
            /*
             * A row still marked pending is invisible to every other app, so
             * the user has nothing to attach in Files. Drop it and write the
             * bundle where the app can at least hand it out itself.
             */
            try {
                resolver.delete(target, null, null);
            } catch (Throwable ignored) {
            }
            return writePrivate(context, entries, name);
        }
        long bytes = sizeOf(context, target);
        return new Saved(target, null, name, bytes);
    }

    /**
     * The fallback directory, and how a bundle name is validated there.
     *
     * This lives here rather than in {@link BundleProvider} so the rule is
     * compiled and checked by the off-device selftest: a provider is reachable
     * by anything it grants access to, and a name that escapes the directory
     * would turn the grant into a read of any file the app owns.
     */
    static File privateDir(Context context) {
        File dir = context.getExternalFilesDir(null);
        return dir != null ? dir : context.getFilesDir();
    }

    /** True when {@code name} is a plain {@code .zip} file name in that dir. */
    static boolean validBundleName(String name) {
        return name != null
                && !name.isEmpty()
                && name.endsWith(".zip")
                && !name.equals(".")
                && !name.equals("..")
                && name.indexOf('/') < 0
                && name.indexOf('\\') < 0;
    }

    private static Saved writePrivate(Context context, Map<String, String> entries,
                                      String name) throws IOException {
        File file = new File(privateDir(context), name);
        try (ZipOutputStream zip = new ZipOutputStream(
                new FileOutputStream(file))) {
            putEntries(zip, entries);
        }
        return new Saved(null, file, name, file.length());
    }

    private static void putEntries(ZipOutputStream zip, Map<String, String> entries)
            throws IOException {
        for (Map.Entry<String, String> e : entries.entrySet()) {
            String body = RunDiagnostics.boundText(
                    RunDiagnostics.Scrubber.scrub(e.getValue()),
                    RunDiagnostics.MAX_TEXT_CHARS);
            zip.putNextEntry(new ZipEntry(e.getKey()));
            zip.write(body.getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
    }

    private static long sizeOf(Context context, Uri uri) {
        try {
            try (android.content.res.AssetFileDescriptor fd =
                         context.getContentResolver().openAssetFileDescriptor(uri, "r")) {
                return fd == null ? 0 : fd.getLength();
            }
        } catch (Throwable t) {
            return 0;
        }
    }
}
