package com.kpgc.timerroot;

import android.content.Context;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Downloads and stages the KernelSU pair for the running build.
 *
 * The Samsung chain needs a `ksud` whose embedded module was compiled for this
 * phone's exact kernel banner and for the manager family the user picked. Both
 * are release assets (see {@link KsuTargets}); none of it ships in the APK, so
 * this class is the only place that fetches them.
 *
 * The manifest is cached, the ksud is validated against the manifest's size
 * and SHA-256 before it is handed to the shell service, and the staged copy is
 * compared with the same hash afterwards. A validation failure never leaves a
 * half-written binary where the exploit would exec it.
 */
final class KsuDownloader {

    private static final String TAG = "ChilletLab";
    private static final String MANIFEST_CACHE = "kernelsu.json";
    /** A ksud is about 5 MB; the manifest is a few KiB. */
    private static final long MAX_MANIFEST_BYTES = 1024 * 1024;

    private KsuDownloader() {
    }

    /** What a download or staging attempt did, in one user-facing sentence. */
    static final class Result {
        final boolean ok;
        final String message;

        Result(boolean ok, String message) {
            this.ok = ok;
            this.message = message;
        }
    }

    /** The running kernel release (`uname -r`), or null when unreadable. */
    static String kernelRelease() {
        try {
            return android.system.Os.uname().release;
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * The published manifest.
     *
     * A cached copy is used when the network is unavailable, and the result is
     * not cached in memory across attempts, so a failed download can be
     * retried without restarting the app.
     */
    static KsuTargets.Manifest manifest(Context context) throws Exception {
        File cache = new File(context.getFilesDir(), MANIFEST_CACHE);
        try {
            File tmp = new File(context.getCacheDir(), "kernelsu.json.part");
            long bytes = download(KsuTargets.MANIFEST_URL, tmp,
                    MAX_MANIFEST_BYTES);
            KsuTargets.Manifest manifest = KsuTargets.parse(
                    new String(readAll(tmp), "UTF-8"));
            copy(tmp, cache);
            Log.i(TAG, "kernelSU manifest: " + bytes + " bytes, "
                    + manifest.targets.size() + " targets");
            return manifest;
        } catch (Exception e) {
            if (cache.isFile()) {
                Log.w(TAG, "using the cached KernelSU manifest: " + e);
                return KsuTargets.parse(new String(readAll(cache), "UTF-8"));
            }
            throw e;
        }
    }

    /**
     * Downloads and stages the pair for this build and manager family.
     *
     * Refuses before touching the device when: the manager is not chosen, the
     * manifest does not publish that family, or the running kernel has no
     * target. A cached ksud with the manifest's hash is restaged without a
     * download, which is what makes a reboot cheap.
     */
    static Result install(Context context, IUserService service, String managerId)
            throws Exception {
        KsuTargets.Manager manager = KsuTargets.manager(managerId);
        if (manager == null) {
            return new Result(false, "no KernelSU manager target is selected");
        }
        if (service == null) {
            return new Result(false, "connect Shizuku first");
        }
        String release = kernelRelease();
        if (release == null) {
            return new Result(false, "cannot read the kernel release");
        }

        KsuTargets.Manifest manifest = manifest(context);
        if (!manifest.agrees(manager)) {
            return new Result(false, "the published KernelSU manifest does not"
                    + " match this app's " + manager.label + " target; update"
                    + " the app or the release");
        }
        KsuTargets.Target target = KsuTargets.select(manifest, release);
        if (target == null) {
            return new Result(false, "no KernelSU pair is published for this"
                    + " kernel (" + release + ")");
        }
        KsuTargets.Artifact artifact = target.artifact(manager.id);
        if (artifact == null) {
            return new Result(false, "this build has no " + manager.label
                    + " pair");
        }

        if (stagedSha(service).equals(artifact.sha256)) {
            String message = "KernelSU pair already staged for " + release
                    + " (" + manager.label + ")";
            Log.i(TAG, message);
            return new Result(true, message);
        }

        File file = new File(context.getCacheDir(), "ksud-download");
        try {
            long bytes = download(artifact.url(), file,
                    KsuTargets.MAX_KSUD_BYTES);
            if (artifact.size > 0 && bytes != artifact.size) {
                return new Result(false, "downloaded ksud is " + bytes
                        + " bytes, the manifest says " + artifact.size);
            }
            String sha = sha256(file);
            if (!artifact.sha256.equals(sha)) {
                return new Result(false, "downloaded ksud hash " + sha
                        + " does not match " + artifact.sha256);
            }
            String staged;
            try (ParcelFileDescriptor fd = ParcelFileDescriptor.open(file,
                    ParcelFileDescriptor.MODE_READ_ONLY)) {
                staged = service.stageKsud(fd);
            }
            if (staged == null || !staged.startsWith("ksud staged")) {
                return new Result(false, String.valueOf(staged));
            }
            if (!stagedSha(service).equals(artifact.sha256)) {
                return new Result(false, "the staged ksud does not match the"
                        + " manifest hash; download it again");
            }
            String message = "staged KernelSU " + manager.label + " for "
                    + release + " (" + bytes + " bytes, sha256 "
                    + sha.substring(0, 12) + ")";
            Log.i(TAG, message);
            return new Result(true, message);
        } finally {
            //noinspection ResultOfMethodCallIgnored
            file.delete();
        }
    }

    /** The staged ksud's sha256, or "" when nothing is staged. */
    static String stagedSha(IUserService service) {
        try {
            String info = service.ksudInfo();
            for (String line : String.valueOf(info).split("\n")) {
                if (line.startsWith("sha256=")) {
                    return line.substring("sha256=".length()).trim();
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    // ------------------------------------------------------------- download

    private static long download(String url, File dest, long maxBytes)
            throws IOException {
        HttpURLConnection connection = null;
        File tmp = new File(dest.getPath() + ".part");
        try {
            connection = (HttpURLConnection) new URL(url).openConnection();
            connection.setConnectTimeout(15000);
            connection.setReadTimeout(60000);
            connection.setInstanceFollowRedirects(true);
            connection.setRequestProperty("User-Agent", "ChilletLab");
            connection.setRequestProperty("Accept", "application/octet-stream");
            int code = connection.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                throw new IOException("HTTP " + code + " for " + url);
            }
            long declared = connection.getContentLengthLong();
            if (declared > maxBytes) {
                throw new IOException("file is too large: " + declared
                        + " bytes");
            }
            long total = 0;
            try (InputStream in = connection.getInputStream();
                 FileOutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    total += n;
                    if (total > maxBytes) {
                        throw new IOException("file is too large");
                    }
                    out.write(buf, 0, n);
                }
            }
            if (total == 0) {
                throw new IOException("download is empty");
            }
            if (dest.exists() && !dest.delete()) {
                throw new IOException("cannot replace " + dest);
            }
            if (!tmp.renameTo(dest)) {
                throw new IOException("cannot write " + dest);
            }
            return total;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
            if (tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }
    }

    private static byte[] readAll(File file) throws IOException {
        try (InputStream in = new java.io.FileInputStream(file)) {
            java.io.ByteArrayOutputStream out =
                    new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    private static void copy(File from, File to) throws IOException {
        File tmp = new File(to.getPath() + ".new");
        try (InputStream in = new java.io.FileInputStream(from);
             FileOutputStream out = new FileOutputStream(tmp)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
        }
        if (to.exists() && !to.delete()) {
            throw new IOException("cannot replace " + to);
        }
        if (!tmp.renameTo(to)) {
            throw new IOException("cannot write " + to);
        }
    }

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new java.io.FileInputStream(file)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                digest.update(buf, 0, n);
            }
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : digest.digest()) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }
}
