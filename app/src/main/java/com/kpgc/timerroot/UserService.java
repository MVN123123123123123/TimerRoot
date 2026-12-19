package com.kpgc.timerroot;

import android.os.Build;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.text.TextUtils;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Runs inside the process that Shizuku starts as the shell user (uid 2000,
 * u:r:shell:s0), which is what the exploit needs for tracefs.
 */
public class UserService extends IUserService.Stub {

    private static final String TAG = "ChilletLabService";

    private static final String BIN = "/data/local/tmp/timer";
    /** The exploit's own output; also read by LogBundle for the issue zip. */
    static final String LOG = "/data/local/tmp/timer.log";
    /**
     * Full stdout/stderr of the foreground `shell` stage. `openRoot()` only
     * returns the text, and the app keeps the last 400 chars of it in the
     * recorded result, so a failed plant used to leave nothing behind that
     * could be read at BFU (the app's own log needs the credential-encrypted
     * data). This file is world-readable and survives the run.
     */
    static final String SHELL_LOG = "/data/local/tmp/timer-shell.log";
    /**
     * Pid of the detached `timer fake` stage, written by the inner shell
     * right before it execs the binary. Kept outside the log so the app can
     * tell "still racing" from "refused the profile and exited": the stage
     * parks on every path that reaches the plant, so an exit is an abort.
     */
    private static final String STAGE_PID = "/data/local/tmp/timer-stage.pid";
    static final String SOFT_RESTART_LOG = "/data/local/tmp/soft_restart.log";
    /** Written by keepPermissive(); one of the files in the issue bundle. */
    static final String KSU_ENFORCE_LOG = "/data/local/tmp/ksu_enforce.log";
    private static final String CONF_DIR = "/data/local/tmp/timer-conf";
    /** Samsung-only profiles, selected when Samsung mode is enabled. */
    static final String SAMSUNG_CONF_SUBDIR = "samsung";
    /** Profiles for "dirty" kernel builds need an extra identity check. */
    private static final String DIRTY_CONF_SUBDIR = "dirty";
    /**
     * Profiles are grouped by the CVE they exploit: conf/&lt;exploit&gt;/...,
     * where the directory name is the CVE id. One merged binary carries several
     * exploits, so the directory - and the conf's own {@code exploit} key -
     * decide which endgame runs for a kernel.
     */
    private static final String CONF_EXPLOIT_PREFIX = "cve-";
    /**
     * Tie-break between exploits that both match a kernel, most preferred
     * first. The timer exploit comes first because it is the one with a proven
     * endgame on the most builds; DirtyWrap still wins for any kernel that has
     * no timer profile, and a pinned profile always wins over both.
     */
    private static final String[] EXPLOIT_PREFERENCE = {
            ProfileRules.EXPLOIT_TIMER, ProfileRules.EXPLOIT_DIRTYWRAP };
    /**
     * Profiles pushed by the app live here, next to the APK-published set.
     * install() wipes {@link #CONF_DIR} and republishes the assets, so this
     * directory must stay outside it to survive an app update; the app keeps
     * the authoritative copy in its own private storage and re-pushes on
     * demand, but nothing is lost if it does not.
     */
    static final String PUSHED_CONF_SUBDIR = "pushed";
    private static final String PUSHED_CONF_DIR = CONF_DIR + "-" + PUSHED_CONF_SUBDIR;

    static {
        /*
         * install() wipes CONF_DIR and its contents, so a pushed profile must
         * live outside that tree. The check is by path component, not prefix:
         * "timer-conf-pushed" is a sibling, and a name that merely started with
         * the same characters would still be a separate directory.
         */
        String base = new File(CONF_DIR).getPath() + "/";
        if (new File(PUSHED_CONF_DIR).getPath().startsWith(base)) {
            throw new IllegalStateException("pushed profiles must stay outside "
                    + CONF_DIR + ": " + PUSHED_CONF_DIR);
        }
    }
    /**
     * A profile is a few KiB of key/value text; the largest shipped one is
     * about 6 KiB. Anything larger is refused here and by {@link
     * ImportedProfile}, so a file accepted by the app is one this service will
     * stage rather than "import successfully" and then fail to push.
     */
    static final int MAX_CONF_BYTES = 16384;
    /**
     * Staged KernelSU late-load binary for the Samsung chain.
     *
     * It is a release asset built for this kernel and manager family, not an
     * APK asset: the module only accepts the manager whose signing certificate
     * it was compiled against, so each pair ships together. The app downloads
     * it after the user picks a manager target and hands it over through
     * {@link #stageKsud}.
     */
    private static final String WORK_DIR = "/data/local/tmp/w";
    private static final String KSUD = WORK_DIR + "/ksud";
    /** ksud path of the last stage, written by the stage script itself. */
    private static final String KSUD_PATH = "/data/local/tmp/ksud_path";
    private static final String SU_CMD = "/data/local/tmp/timer-root-cmd.sh";
    /**
     * Rolling store of previously installed binaries. Every replacement first
     * snapshots the copy being replaced, so a faulty update can be undone
     * without a PC. Byte-identical copies are never duplicated, and only the
     * newest {@link #MAX_BACKUPS} distinct binaries are kept.
     */
    private static final String BACKUP_DIR = "/data/local/tmp/timer-backups";
    private static final int MAX_BACKUPS = 10;
    private static final String BACKUP_PREFIX = "timer-";
    private static final String BACKUP_SUFFIX = ".bin";
    /** Literal the binary embeds in read-only data; also the recovered target. */
    private static final String TIMER_TARGET = "target=lynx";
    /** Literal the Samsung-capable binary embeds in read-only data. */
    private static final String SAMSUNG_MARKER = "TIMER_SAMSUNG=1";
    /**
     * Literal a binary that understands --force embeds in read-only data. A
     * binary without it would read the flag as an unknown mode, so the flag is
     * only passed after this scan succeeds.
     */
    private static final String FORCE_MARKER = "TIMER_FORCE=1";
    /**
     * App &lt;-&gt; timer interface version. Must match APP_PROTOCOL in
     * p7a/timer_p7a.c. The binary refuses to run when this is missing, which
     * is how an old APK that downloads the new timer finds out it has to
     * update.
     */
    private static final int APP_PROTOCOL = 3;
    private static final int MAX_OUTPUT = 20000;

    /** Set by the app through {@link #setSamsungMode(boolean)}. */
    private static volatile int samsungOverride = -1;
    /**
     * Profile pinned by the user in the app, as a path relative to
     * {@link #CONF_DIR} ("dirty/x.conf", "samsung/y.conf", "z.conf"), or null
     * for automatic selection. Passed over the binder because the shell user
     * service cannot read the app's preferences. A manual pick overrides the
     * mode and the device checks: the profile decides the endgame and any
     * mismatch is logged, not refused.
     */
    private static volatile String profileOverride;
    /**
     * The override note produced by the last successful selection, written
     * into the debug log by captureDebugLog() after it truncates the file.
     */
    private static volatile String pendingOverrideNote;

    private Process rootProcess;
    private BufferedWriter rootInput;
    /** The parked Samsung `fake` process; never destroyed after success. */
    private Process samsungProcess;
    private final BlockingQueue<String> rootLines = new LinkedBlockingQueue<>();
    /** Cached protocol probe result: -1 unknown, 0 legacy binary, 3 current. */
    private volatile int binaryProtocol = -1;
    /** Cached Samsung-marker probe result. */
    private volatile int binarySamsung = -1;
    /** Cached force-marker probe result: -1 unknown, 0 absent, 1 present. */
    private volatile int binaryForce = -1;
    /**
     * The CVEs the installed binary can run, read once from its
     * "TIMER_EXPLOITS=" literal. Null until probed.
     */
    private volatile String binaryExploits;
    /**
     * Set by the app through {@link #setForceProfile(boolean)}: pass --force
     * so a profile mismatch is logged instead of refused. Only reaches the
     * binary when it carries {@link #FORCE_MARKER}.
     */
    private volatile boolean forceProfile;
    /**
     * Set when a probe could not read /data/local/tmp/timer at all. Such a
     * probe says nothing about the binary, so the installer must keep it
     * rather than replace it with the bundled copy on a transient I/O error.
     */
    private volatile boolean binaryProbeError;

    public UserService() {
    }

    @Override
    public void destroy() {
        closeRootInternal();
        System.exit(0);
    }

    @Override
    public void exit() {
        destroy();
    }

    /**
     * Called by the app after the user service binds.  The service runs as
     * the shell user and cannot read the app's device-protected preferences,
     * so the effective mode has to be passed over the binder.
     */
    @Override
    public void setSamsungMode(boolean enabled) {
        samsungOverride = enabled ? 1 : 0;
        Log.i(TAG, "samsung mode=" + enabled);
    }

    /**
     * Asks a run to pass --force. The flag is only handed to a binary whose
     * marker scan found {@link #FORCE_MARKER}; an older binary would parse it
     * as a mode name and run a legacy plant, so this stays a request rather
     * than a promise.
     */
    @Override
    public void setForceProfile(boolean enabled) {
        forceProfile = enabled;
        Log.i(TAG, "force profile=" + enabled);
    }

    /**
     * The endgame the service will actually run, which is not always the mode
     * stored in the app: a pinned profile wins over it. A Samsung conf needs
     * {@code --samsung} whatever the toggle says, and a generic conf forbids
     * it, so the profile itself is the last word. A pin that names a missing
     * file does not change the mode; the run falls back to automatic.
     */
    private boolean samsungMode() {
        String pinned = profileOverride;
        if (!TextUtils.isEmpty(pinned)) {
            File conf = resolveProfile(pinned);
            if (conf.isFile()) {
                return ProfileRules.isSamsungProfile(readConfFields(conf));
            }
        }
        return configuredSamsungMode();
    }

    /** The mode the app sent, ignoring any pinned profile. */
    private boolean configuredSamsungMode() {
        if (samsungOverride >= 0) {
            return samsungOverride == 1;
        }
        // No app override yet (manual invocation / older caller): Samsung
        // hardware is the safe automatic choice.
        return "samsung".equalsIgnoreCase(Build.MANUFACTURER)
                || "samsung".equalsIgnoreCase(Build.BRAND);
    }

    /**
     * Records the profile the user picked in the app, or clears the pin when
     * {@code name} is null/empty. The name is a path relative to
     * {@link #CONF_DIR}; anything absolute or containing ".." is refused so a
     * stale or hostile caller cannot point the exploit at an arbitrary file.
     */
    @Override
    public void setProfileOverride(String name) {
        if (name == null || name.trim().isEmpty()) {
            profileOverride = null;
            Log.i(TAG, "profile override cleared");
            return;
        }
        String clean = name.trim();
        String problem = profileNameProblem(clean);
        if (problem != null) {
            Log.w(TAG, "refusing profile override " + clean + ": " + problem);
            return;
        }
        profileOverride = clean;
        Log.i(TAG, "profile override=" + clean);
    }

    /** Why {@code name} is not a usable conf path, or null when it is. */
    private static String profileNameProblem(String name) {
        if (name.startsWith("/") || name.indexOf('\0') >= 0) {
            return "absolute path";
        }
        if (name.contains("..")) {
            return "parent reference";
        }
        if (!name.endsWith(".conf")) {
            return "not a .conf file";
        }
        return null;
    }

    /**
     * Stages a profile supplied by the app: validates it exactly as the
     * binary would, then writes it into {@link #PUSHED_CONF_DIR} under
     * {@code name}. The file name is flattened to its last path component so
     * a caller cannot pick the subdirectory it lands in.
     */
    @Override
    public String pushProfile(String name, String text) {
        String rel = pushedProfileName(name);
        if (rel == null) {
            return "refused: not a usable profile name";
        }
        if (text == null || text.trim().isEmpty()) {
            return "refused: empty profile";
        }
        if (text.indexOf('\0') >= 0) {
            return "refused: profile contains a NUL byte";
        }
        /* Measured as bytes, which is what the app checks and what is written. */
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_CONF_BYTES) {
            return "refused: profile is larger than " + MAX_CONF_BYTES + " bytes";
        }
        String invalid = ProfileRules.validate(ProfileRules.fieldsFromText(text));
        if (invalid != null) {
            return "refused: " + invalid;
        }
        File dir = new File(PUSHED_CONF_DIR);
        if (!dir.isDirectory() && !dir.mkdirs()) {
            return "refused: cannot create " + PUSHED_CONF_DIR;
        }
        File dst = new File(dir, rel);
        File tmp = new File(dir, rel + ".new");
        try {
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(bytes);
            }
            Os.chmod(tmp.getAbsolutePath(), 0644);
            // Rename over the old copy: an exploit that is running may still
            // have the previous profile open.
            Os.rename(tmp.getAbsolutePath(), dst.getAbsolutePath());
        } catch (Throwable t) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            Log.w(TAG, "cannot stage profile " + rel + ": " + t);
            return "refused: cannot write the profile (" + t + ")";
        }
        Log.i(TAG, "staged profile " + dst);
        return pushedPrefix() + rel;
    }

    /** Removes a staged profile; a missing file is not an error. */
    @Override
    public String removeProfile(String name) {
        String rel = pushedProfileName(name);
        if (rel == null) {
            return "refused: not a usable profile name";
        }
        File file = new File(PUSHED_CONF_DIR, rel);
        //noinspection ResultOfMethodCallIgnored
        file.delete();
        Log.i(TAG, "removed staged profile " + file);
        return "removed " + pushedPrefix() + rel;
    }

    /**
     * The name a pushed profile is stored under: its last path component,
     * restricted to a plain file name. Keeping pushes in one flat directory
     * means a name can never escape it, so ".." is rejected rather than
     * resolved.
     */
    private static String pushedProfileName(String name) {
        if (name == null) {
            return null;
        }
        String clean = name.trim();
        int slash = clean.lastIndexOf('/');
        if (slash >= 0) {
            clean = clean.substring(slash + 1);
        }
        if (clean.isEmpty() || clean.startsWith(".") || clean.indexOf('\0') >= 0) {
            return null;
        }
        if (!clean.endsWith(".conf")) {
            return null;
        }
        for (int i = 0; i < clean.length(); i++) {
            char c = clean.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '.' || c == '-'
                    || c == '_' || c == '+')) {
                return null;
            }
        }
        return clean;
    }

    /** The conf-relative directory pushed profiles are reported under. */
    private static String pushedPrefix() {
        return PUSHED_CONF_SUBDIR + "/";
    }

    /**
     * Maps a conf-relative profile name to its file. "pushed/x.conf" is the
     * app's own import area; everything else is the APK-published tree. Any
     * other name is resolved inside {@link #CONF_DIR}, and
     * {@link #profileNameProblem} has already rejected ".." and absolute
     * paths before a pin is stored.
     */
    private static File resolveProfile(String name) {
        if (name.startsWith(pushedPrefix())) {
            return new File(PUSHED_CONF_DIR, name.substring(pushedPrefix().length()));
        }
        return new File(CONF_DIR, name);
    }

    /**
     * Publishes the APK's per-kernel confs, and installs the bundled
     * {@code assets/timer} only when nothing usable is installed yet.
     *
     * The bundled binary is a fallback, not an upgrade. "Download exploit"
     * fetches a newer build from the release channel, and that copy lives at
     * {@link #BIN} like the bundled one; an install triggered for another
     * reason (Install channel, the auto-root boot path) used to overwrite it
     * with whatever older build the APK shipped, silently downgrading the
     * user. The existing binary is therefore kept whenever it speaks this
     * app's protocol and (in Samsung mode) carries the Samsung endgame; only
     * a missing or incompatible binary is replaced. Use
     * {@link #installForce(String)} for the explicit "Prepare binary" path,
     * which is documented as installing the bundled copy.
     */
    @Override
    public String install(String apk) {
        return install(apk, false);
    }

    /** Installs the bundled {@code assets/timer} even when one is present. */
    @Override
    public String installForce(String apk) {
        return install(apk, true);
    }

    /**
     * True when {@link #BIN} should survive a non-forced install.
     *
     * A missing file is obviously replaced. Everything else depends on the
     * probe: a binary that speaks this protocol (and, in Samsung mode, has
     * the Samsung endgame) is kept even though the APK bundles another copy,
     * because the installed one may be the newer download. Only a binary that
     * was read and found incompatible is replaced. A probe that could not
     * read the file leaves the binary alone too - replacing it there would
     * downgrade a good binary over a transient error.
     */
    private boolean shouldKeepInstalledBinary() {
        if (!new File(BIN).isFile()) {
            return false;
        }
        boolean speaks = binarySpeaksProtocol();
        if (binaryProbeError) {
            Log.w(TAG, "cannot identify " + BIN + " - keeping it instead of"
                    + " overwriting it with the bundled copy");
            return true;
        }
        if (!speaks) {
            return false;
        }
        return !samsungMode() || binaryHasSamsungMarker();
    }

    private String install(String apk, boolean force) {
        try {
            int confCount;
            try (ZipFile zf = new ZipFile(apk)) {
                ZipEntry entry = zf.getEntry("assets/timer");
                if (entry == null) {
                    // Still publish the confs: the download path installs
                    // the binary separately through installFd().
                    confCount = extractConfs(zf);
                    return "assets/timer not found in " + apk
                            + " (installed " + confCount + " confs)";
                }
                /*
                 * A binary that is already installed may be the newer
                 * downloaded one, so keep it: replacing it with the bundled
                 * copy would move the user back to an older build. The
                 * protocol probe also rejects a stale pre-conf binary, which
                 * is exactly the case where the bundled copy must win.
                 *
                 * `force` (Prepare binary) is the only way to replace it, and
                 * it is a deliberate user action.
                 */
                if (!force && shouldKeepInstalledBinary()) {
                    // Refreshing the profiles is still useful: a new APK may
                    // carry profiles the installed binary never saw.
                    confCount = extractConfs(zf);
                    return "installed " + confCount + " confs"
                            + "; kept the installed timer ("
                            + new File(BIN).length() + " bytes) instead of"
                            + " the bundled copy (uid=" + Os.getuid() + ")";
                }
                String tmp = BIN + ".new";
                try (InputStream in = zf.getInputStream(entry);
                     FileOutputStream out = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                    }
                }
                // Keep the copy being replaced before it is gone. Install is
                // idempotent when the content is identical, so the snapshot
                // helper skips duplicates.
                snapshotCurrent("bundled install");
                // The old binary may still be mapped by a parked process; rename
                // over it instead of writing in place (ETXTBSY).
                Process move = Runtime.getRuntime().exec(new String[]{"/system/bin/sh",
                        "-c", "chmod 755 " + tmp + " && mv -f " + tmp + " " + BIN
                            + " && sync"});
                int rc = move.waitFor();
                if (rc != 0) {
                    return "install failed: mv rc=" + rc;
                }
                // A replaced binary must be re-identified before the next run.
                binaryProtocol = -1;
                binarySamsung = -1;
                binaryForce = -1;
                binaryExploits = null;
                binaryProbeError = false;

                // Per-kernel profiles. Wipe the directory first: a stale
                // flat conf would otherwise keep matching by release alone
                // and bypass the dirty/ identity checks.
                confCount = extractConfs(zf);
            }
            return "installed " + new File(BIN).length() + " bytes, " + confCount
                    + " confs (uid=" + Os.getuid() + ")";
        } catch (Throwable t) {
            return "install failed: " + t;
        }
    }

    /** Extracts APK assets/conf/**.conf into CONF_DIR. */
    private static int extractConfs(ZipFile zf) throws IOException {
        File confDir = new File(CONF_DIR);
        deleteRecursively(confDir);
        //noinspection ResultOfMethodCallIgnored
        confDir.mkdirs();

        int count = 0;
        java.util.Enumeration<? extends ZipEntry> entries = zf.entries();
        while (entries.hasMoreElements()) {
            ZipEntry e = entries.nextElement();
            if (e.isDirectory() || !e.getName().startsWith("assets/conf/")) {
                continue;
            }
            String name = e.getName().substring("assets/conf/".length());
            if (!name.endsWith(".conf") || name.contains("..")) {
                continue;
            }
            File dst = new File(confDir, name);
            File parent = dst.getParentFile();
            if (parent != null) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            try (InputStream in = zf.getInputStream(e);
                 FileOutputStream out = new FileOutputStream(dst)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }
            count++;
        }
        return count;
    }

    /**
     * Stages a ksud binary the app downloaded and validated.
     *
     * `/data/local/tmp/w/ksud` is both the bind-mount source the exploit
     * overlays on /system/bin/logcat and the binary late-load runs, so it has
     * to be executable and complete before the plant starts. The app owns the
     * download (its cache is private to its uid), so the bytes arrive over the
     * binder.
     *
     * The write goes through a `.new` file that is renamed into place: a
     * parked exploit may still be executing the old copy, and writing in place
     * would fail with ETXTBSY.
     */
    @Override
    public String stageKsud(android.os.ParcelFileDescriptor fd) {
        if (fd == null) {
            return "ksud stage failed: no data";
        }
        File dir = new File(WORK_DIR);
        if (!dir.isDirectory() && !dir.mkdirs()) {
            return "ksud stage failed: cannot create " + WORK_DIR;
        }
        File tmp = new File(KSUD + ".new");
        try {
            long total = 0;
            byte[] magic = new byte[4];
            int magicRead = 0;
            try (InputStream in = new android.os.ParcelFileDescriptor
                    .AutoCloseInputStream(fd);
                 FileOutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    if (magicRead < 4) {
                        int copy = Math.min(4 - magicRead, n);
                        System.arraycopy(buf, 0, magic, magicRead, copy);
                        magicRead += copy;
                    }
                    total += n;
                    if (total > KsuTargets.MAX_KSUD_BYTES) {
                        throw new IOException("ksud is too large");
                    }
                    out.write(buf, 0, n);
                }
            }
            if (total == 0) {
                throw new IOException("ksud is empty");
            }
            if (magicRead < 4 || magic[0] != 0x7f || magic[1] != 'E'
                    || magic[2] != 'L' || magic[3] != 'F') {
                throw new IOException("ksud is not an ELF binary");
            }
            Os.chmod(tmp.getAbsolutePath(), 0755);
            Os.rename(tmp.getAbsolutePath(), KSUD);
            Log.i(TAG, "staged ksud at " + KSUD + " (" + total + " bytes)");
            return "ksud staged " + total + " bytes, sha256 "
                    + sha256Hex(new File(KSUD)) + " (uid=" + Os.getuid() + ")";
        } catch (Throwable t) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            Log.w(TAG, "ksud staging failed: " + t);
            return "ksud stage failed: " + t;
        }
    }

    /** The staged ksud's identity, so the app can skip an unchanged download. */
    @Override
    public String ksudInfo() {
        File file = new File(KSUD);
        if (!file.isFile()) {
            return "present=false\n";
        }
        return "present=true\nbytes=" + file.length() + "\nsha256="
                + sha256Hex(file) + "\n";
    }

    /** True when the ksud copy is present; the app stages it again if not. */
    private boolean ensureSamsungKsud() {
        return new File(KSUD).isFile();
    }

    private static void deleteRecursively(File f) {
        File[] kids = f.listFiles();
        if (kids != null) {
            for (File k : kids) {
                deleteRecursively(k);
            }
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }

    /**
     * Installs a binary downloaded by the app. The fd stays readable even
     * though the app's cache directory is private to the untrusted_app uid.
     */
    @Override
    public String installFd(android.os.ParcelFileDescriptor fd) {
        if (fd == null) {
            return "install failed: no data";
        }
        String tmp = BIN + ".new";
        try {
            try (InputStream in = new android.os.ParcelFileDescriptor.AutoCloseInputStream(fd);
                 FileOutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }
            /*
             * A repeated download (or a beta refresh against an unchanged
             * asset) must not churn the backup list or replace a working
             * binary. Compare the bytes first and keep the installed copy.
             */
            String nextSha = sha256Hex(new File(tmp));
            String currentSha = sha256Hex(new File(BIN));
            if (nextSha != null && nextSha.equals(currentSha)) {
                //noinspection ResultOfMethodCallIgnored
                new File(tmp).delete();
                return "installed " + new File(BIN).length() + " bytes"
                        + " unchanged (sha256 " + nextSha + ", uid="
                        + android.system.Os.getuid() + ")";
            }
            snapshotCurrent("downloaded install");
            Process move = Runtime.getRuntime().exec(new String[]{"/system/bin/sh",
                    "-c", "chmod 755 " + tmp + " && mv -f " + tmp + " " + BIN
                            + " && sync"});
            int rc = move.waitFor();
            if (rc != 0) {
                return "install failed: mv rc=" + rc;
            }
            // A freshly installed binary must be re-probed before use.
            binaryProtocol = -1;
            binarySamsung = -1;
            binaryForce = -1;
            binaryExploits = null;
            binaryProbeError = false;
            return "installed " + new File(BIN).length() + " bytes (uid="
                    + android.system.Os.getuid() + ")";
        } catch (Throwable t) {
            return "install failed: " + t;
        }
    }

    /** Current binary identity, for the app's smart update checks. */
    @Override
    public String binaryInfo() {
        JSONObject root = new JSONObject();
        try {
            File bin = new File(BIN);
            root.put("present", bin.isFile());
            if (bin.isFile()) {
                root.put("bytes", bin.length());
                String sha = sha256Hex(bin);
                if (sha != null) {
                    root.put("sha256", sha);
                }
            }
            root.put("backups", backupFiles().length);
        } catch (Throwable t) {
            return "{\"error\":\"" + t + "\"}";
        }
        return root.toString();
    }

    /** Saved binaries, newest first, as JSON for the Settings list. */
    @Override
    public String listBackups() {
        JSONObject root = new JSONObject();
        try {
            File bin = new File(BIN);
            root.put("present", bin.isFile());
            if (bin.isFile()) {
                root.put("bytes", bin.length());
                String sha = sha256Hex(bin);
                if (sha != null) {
                    root.put("sha256", sha);
                }
            }
            JSONArray arr = new JSONArray();
            for (File f : backupFiles()) {
                JSONObject item = new JSONObject();
                String sha = backupSha(f);
                item.put("id", f.getName());
                item.put("time", backupTime(f));
                item.put("bytes", f.length());
                if (sha != null) {
                    item.put("sha256", sha);
                }
                arr.put(item);
            }
            root.put("backups", arr);
        } catch (Throwable t) {
            return "{\"error\":\"" + t + "\"}";
        }
        return root.toString();
    }

    /**
     * Installs one saved binary. The current copy is snapshotted first, so
     * restoring is itself reversible. A backup is only accepted when it
     * speaks this app's protocol and targets this exploit; in Samsung mode it
     * must also carry the Samsung endgame marker.
     */
    @Override
    public String restoreBackup(String id) {
        File backup = null;
        if (id != null) {
            for (File f : backupFiles()) {
                if (f.getName().equals(id)) {
                    backup = f;
                    break;
                }
            }
        }
        if (backup == null || !backup.isFile()) {
            return "restore failed: unknown backup";
        }
        if (!fileHasMarker(backup, "TIMER_PROTOCOL=" + APP_PROTOCOL)) {
            return "restore failed: backup does not speak protocol " + APP_PROTOCOL;
        }
        if (!fileHasMarker(backup, TIMER_TARGET)) {
            return "restore failed: backup does not target this exploit";
        }
        if (samsungMode() && !fileHasMarker(backup, SAMSUNG_MARKER)) {
            return "restore failed: backup has no Samsung support";
        }
        String tmp = BIN + ".new";
        try {
            try (InputStream in = new FileInputStream(backup);
                 FileOutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }
            snapshotCurrent("before restore");
            Process move = Runtime.getRuntime().exec(new String[]{"/system/bin/sh",
                    "-c", "chmod 755 " + tmp + " && mv -f " + tmp + " " + BIN
                            + " && sync"});
            int rc = move.waitFor();
            if (rc != 0) {
                return "restore failed: mv rc=" + rc;
            }
            binaryProtocol = -1;
            binarySamsung = -1;
            binaryForce = -1;
            binaryExploits = null;
            binaryProbeError = false;
            String sha = backupSha(backup);
            return "restored " + new File(BIN).length() + " bytes sha256 "
                    + sha + " from " + backup.getName()
                    + " (uid=" + Os.getuid() + ")";
        } catch (Throwable t) {
            //noinspection ResultOfMethodCallIgnored
            new File(tmp).delete();
            return "restore failed: " + t;
        }
    }

    /**
     * Copies {@link #BIN} into the rolling backup store. Skipped when the
     * exact binary is already saved, so repeated installs of one build cannot
     * push the other saved copies out of the ten slots.
     */
    private static void snapshotCurrent(String reason) {
        try {
            File bin = new File(BIN);
            if (!bin.isFile()) {
                return;
            }
            String sha = sha256Hex(bin);
            if (sha == null) {
                return;
            }
            for (File saved : backupFiles()) {
                if (sha.equals(backupSha(saved))) {
                    Log.i(TAG, "binary backup already holds sha256 " + sha
                            + " (" + reason + ")");
                    return;
                }
            }
            File dir = new File(BACKUP_DIR);
            if (!dir.isDirectory() && !dir.mkdirs()) {
                Log.w(TAG, "cannot create " + BACKUP_DIR);
                return;
            }
            long stamp = System.currentTimeMillis();
            File dest;
            do {
                String name = String.format(Locale.US, "%s%013d-%s%s",
                        BACKUP_PREFIX, stamp, sha, BACKUP_SUFFIX);
                dest = new File(dir, name);
                stamp++;
            } while (dest.exists());
            File tmp = new File(dest.getPath() + ".part");
            try (InputStream in = new FileInputStream(bin);
                 FileOutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            }
            Os.chmod(tmp.getAbsolutePath(), 0755);
            Os.rename(tmp.getAbsolutePath(), dest.getAbsolutePath());
            Log.i(TAG, "saved binary backup " + dest.getName() + " (" + reason + ")");
            pruneBackups();
        } catch (Throwable t) {
            Log.w(TAG, "binary backup failed: " + t);
        }
    }

    private static void pruneBackups() {
        File[] files = backupFiles();
        for (int i = MAX_BACKUPS; i < files.length; i++) {
            if (files[i].delete()) {
                Log.i(TAG, "removed old binary backup " + files[i].getName());
            }
        }
    }

    /** Saved binaries, newest first. */
    private static File[] backupFiles() {
        File dir = new File(BACKUP_DIR);
        File[] files = dir.listFiles((d, name) -> name.startsWith(BACKUP_PREFIX)
                && name.endsWith(BACKUP_SUFFIX));
        if (files == null || files.length == 0) {
            return new File[0];
        }
        ArrayList<File> out = new ArrayList<>();
        for (File f : files) {
            if (f.isFile() && backupSha(f) != null) {
                out.add(f);
            }
        }
        File[] sorted = out.toArray(new File[0]);
        Arrays.sort(sorted, (a, b) -> b.getName().compareTo(a.getName()));
        return sorted;
    }

    /** Full sha256 encoded in a backup name, or null for a foreign file. */
    private static String backupSha(File file) {
        String name = file.getName();
        if (!name.startsWith(BACKUP_PREFIX) || !name.endsWith(BACKUP_SUFFIX)) {
            return null;
        }
        String core = name.substring(BACKUP_PREFIX.length(),
                name.length() - BACKUP_SUFFIX.length());
        int dash = core.indexOf('-');
        if (dash <= 0 || core.length() - dash - 1 != 64) {
            return null;
        }
        String sha = core.substring(dash + 1).toLowerCase(Locale.US);
        for (int i = 0; i < sha.length(); i++) {
            char c = sha.charAt(i);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) {
                return null;
            }
        }
        return sha;
    }

    private static long backupTime(File file) {
        String name = file.getName();
        if (name.startsWith(BACKUP_PREFIX)) {
            String core = name.substring(BACKUP_PREFIX.length());
            int dash = core.indexOf('-');
            if (dash > 0) {
                try {
                    return Long.parseLong(core.substring(0, dash));
                } catch (NumberFormatException ignored) {
                }
            }
        }
        return file.lastModified();
    }

    /** Streams a file looking for a literal ASCII marker. */
    private static boolean fileHasMarker(File file, String marker) {
        byte[] want = marker.getBytes(StandardCharsets.US_ASCII);
        try (InputStream in = new FileInputStream(file)) {
            byte[] buf = new byte[1 << 16];
            int keep = Math.max(0, want.length - 1);
            int carry = 0;
            int n;
            while ((n = in.read(buf, carry, buf.length - carry)) > 0) {
                int len = carry + n;
                if (indexOf(buf, len, want) >= 0) {
                    return true;
                }
                carry = Math.min(keep, len);
                System.arraycopy(buf, len - carry, buf, 0, carry);
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static String sha256Hex(File file) {
        if (file == null || !file.isFile()) {
            return null;
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream in = new FileInputStream(file)) {
                byte[] buf = new byte[1 << 16];
                int n;
                while ((n = in.read(buf)) > 0) {
                    digest.update(buf, 0, n);
                }
            }
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest.digest()) {
                sb.append(String.format(Locale.US, "%02x", b & 0xff));
            }
            return sb.toString();
        } catch (Throwable t) {
            Log.w(TAG, "cannot hash " + file + ": " + t);
            return null;
        }
    }

    private static String kernelRelease() {
        try {
            return Os.uname().release;
        } catch (Throwable t) {
            return "unknown";
        }
    }

    /**
     * True when the installed timer speaks this app's protocol.
     *
     * The app and the binary are installed independently, so the reverse of
     * the old-app case is possible too: an updated APK can meet a timer that
     * is still the pre-conf binary (its /data/local/tmp/timer survives an app
     * update). That binary has no argument parser, so handing it
     * "--conf &lt;path&gt;" would be read as an unknown mode and run a legacy
     * plant with the wrong kernel constants.
     *
     * The check reads the file instead of running it: the conf-driven binary
     * embeds the literal marker "TIMER_PROTOCOL=&lt;n&gt;" in its read-only data,
     * so a byte scan is side-effect free. Refusing on a missing marker is the
     * safe direction: the user is told to reinstall.
     */
    private boolean binarySpeaksProtocol() {
        if (binaryProtocol >= 0) {
            return binaryProtocol == APP_PROTOCOL;
        }
        binaryProtocol = 0;
        binaryProbeError = false;
        byte[] want = ("TIMER_PROTOCOL=" + APP_PROTOCOL).getBytes(StandardCharsets.US_ASCII);
        try (InputStream in = new FileInputStream(BIN)) {
            byte[] buf = new byte[1 << 16];
            int keep = want.length - 1;
            int carry = 0;
            int n;
            while ((n = in.read(buf, carry, buf.length - carry)) > 0) {
                int len = carry + n;
                if (indexOf(buf, len, want) >= 0) {
                    binaryProtocol = APP_PROTOCOL;
                    break;
                }
                carry = Math.min(keep, len);
                System.arraycopy(buf, len - carry, buf, 0, carry);
            }
        } catch (Throwable t) {
            Log.w(TAG, "protocol probe failed: " + t);
            /*
             * Do not cache an unreadable file as "legacy binary": the next
             * caller must be able to retry instead of being told the timer is
             * too old for this app.
             */
            binaryProbeError = true;
            binaryProtocol = -1;
        }
        return binaryProtocol == APP_PROTOCOL;
    }

    /**
     * True when the installed timer carries the Samsung endgame.  A binary
     * without the marker predates the dual-mode build; handing it --samsung
     * would only make it run the generic profile, so refuse instead.
     */
    private boolean binaryHasSamsungMarker() {
        if (binarySamsung >= 0) {
            return binarySamsung == 1;
        }
        binarySamsung = 0;
        byte[] want = SAMSUNG_MARKER.getBytes(StandardCharsets.US_ASCII);
        try (InputStream in = new FileInputStream(BIN)) {
            byte[] buf = new byte[1 << 16];
            int keep = want.length - 1;
            int carry = 0;
            int n;
            while ((n = in.read(buf, carry, buf.length - carry)) > 0) {
                int len = carry + n;
                if (indexOf(buf, len, want) >= 0) {
                    binarySamsung = 1;
                    break;
                }
                carry = Math.min(keep, len);
                System.arraycopy(buf, len - carry, buf, 0, carry);
            }
        } catch (Throwable t) {
            Log.w(TAG, "Samsung marker probe failed: " + t);
        }
        return binarySamsung == 1;
    }

    /**
     * True when the installed timer understands --force. Same byte-scan as the
     * Samsung marker: no marker means the flag would be read as a mode name, so
     * it is left off and the run behaves exactly as before this setting existed.
     */
    private boolean binaryHasForceMarker() {
        if (binaryForce >= 0) {
            return binaryForce == 1;
        }
        binaryForce = 0;
        byte[] want = FORCE_MARKER.getBytes(StandardCharsets.US_ASCII);
        try (InputStream in = new FileInputStream(BIN)) {
            byte[] buf = new byte[1 << 16];
            int keep = want.length - 1;
            int carry = 0;
            int n;
            while ((n = in.read(buf, carry, buf.length - carry)) > 0) {
                int len = carry + n;
                if (indexOf(buf, len, want) >= 0) {
                    binaryForce = 1;
                    break;
                }
                carry = Math.min(keep, len);
                System.arraycopy(buf, len - carry, buf, 0, carry);
            }
        } catch (Throwable t) {
            Log.w(TAG, "force marker probe failed: " + t);
        }
        return binaryForce == 1;
    }

    /**
     * True when the installed binary carries the endgame for {@code exploit}
     * (a CVE id). Read from the "TIMER_EXPLOITS=cve-a,cve-b" literal the
     * binary embeds, so a timer-only build is never handed a DirtyWrap profile
     * that it would have to interpret with the timer loader.
     *
     * A binary without the marker predates the multi-exploit layout, so the
     * only endgame it can carry is the timer one. Treating that as the answer
     * instead of "nothing" keeps an already-installed protocol-3 timer working
     * with its own profiles, while still refusing it a DirtyWrap conf.
     */
    private boolean binaryHasExploit(String exploit) {
        if (TextUtils.isEmpty(exploit)) {
            /* A profile that names no exploit is a timer one by definition. */
            return true;
        }
        if (binaryExploits == null) {
            binaryExploits = readExploitList();
        }
        if (binaryExploits.isEmpty()) {
            return ProfileRules.EXPLOIT_TIMER.equals(exploit);
        }
        for (String s : binaryExploits.split(",")) {
            if (s.trim().equals(exploit)) {
                return true;
            }
        }
        return false;
    }

    /** The comma-separated exploit list an installed binary embeds. */
    private String readExploitList() {
        final String prefix = "TIMER_EXPLOITS=";
        byte[] want = prefix.getBytes(StandardCharsets.US_ASCII);
        StringBuilder found = new StringBuilder();
        try (InputStream in = new FileInputStream(BIN)) {
            byte[] buf = new byte[1 << 16];
            int keep = want.length - 1;
            int carry = 0;
            int n;
            while ((n = in.read(buf, carry, buf.length - carry)) > 0) {
                int len = carry + n;
                int at = indexOf(buf, len, want);
                if (at >= 0) {
                    int i = at + want.length;
                    while (i < len) {
                        char c = (char) (buf[i] & 0xff);
                        if (!(c == '-' || Character.isLetterOrDigit(c))) {
                            break;
                        }
                        found.append(c);
                        i++;
                    }
                    break;
                }
                carry = Math.min(keep, len);
                System.arraycopy(buf, len - carry, buf, 0, carry);
            }
        } catch (Throwable t) {
            Log.w(TAG, "exploit list probe failed: " + t);
        }
        return found.toString();
    }

    /** Plain substring search over the first {@code len} bytes of a buffer. */
    private static int indexOf(byte[] hay, int len, byte[] needle) {
        int last = len - needle.length;
        outer:
        for (int i = 0; i <= last; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    /** The message shown when the installed binary predates the conf rewrite. */
    private static String oldBinaryMessage() {
        return "BREAKING CHANGE: the installed timer is too old for this app.\n"
                + "It does not understand --conf, so it cannot be given a kernel\n"
                + "profile. Press \"Download exploit\" (or Prepare) to reinstall\n"
                + "the current timer, then try again.";
    }

    /**
     * Returns the argument that names the profile for the run, or null when
     * none applies.
     *
     * A profile the user pinned wins when the binary would accept it;
     * otherwise {@link #findAutomatic} decides:
     *  - confs directly under CONF_DIR match on {@code release == uname -r}
     *    (and, when present, {@code page_size}) alone. Stock GKI release
     *    strings are unique enough.
     *  - confs under CONF_DIR/dirty/ additionally check the device identity
     *    ({@code device_model}, {@code android_release}, optional
     *    {@code sdk_int}). A dirty build's release string is not unique to
     *    one vendor build, so the extra check keeps another device's
     *    constants from being applied.
     *
     * This selection logic is ported from rikumi/TimerRoot.
     */
    private String confArg(boolean samsung) {
        String release;
        long pageSize;
        try {
            release = Os.uname().release;
            pageSize = Os.sysconf(OsConstants._SC_PAGESIZE);
        } catch (Throwable t) {
            Log.w(TAG, "cannot read kernel identity: " + t);
            return null;
        }

        /*
         * A profile the user picked wins over automatic selection and over
         * the mode: the pick is a deliberate override for a kernel that cannot
         * be identified, or for trying a profile the automatic rules would
         * never choose. The profile's own samsung_mode decides the endgame,
         * and every difference is logged rather than refused. The binary
         * still enforces the release and page size, so a profile that cannot
         * load fails there.
         */
        String pinned = profileOverride;
        pendingOverrideNote = null;
        if (!TextUtils.isEmpty(pinned)) {
            File conf = resolveProfile(pinned);
            String problem = ProfileRules.pinnedProblem(conf.isFile());
            if (problem == null) {
                Map<String, String> fields = readConfFields(conf);
                /*
                 * A pin cannot make the binary able to run an exploit it was
                 * not built with, so such a pin is dropped like a missing file
                 * rather than handed to a loader that would misread its keys.
                 */
                if (!binaryHasExploit(fields.get("exploit"))) {
                    problem = "the installed timer has no "
                            + fields.get("exploit") + " endgame";
                }
                if (problem == null) {
                    boolean pinSamsung = ProfileRules.isSamsungProfile(fields);
                    // Compare against the stored mode, not the pin-derived
                    // one, or a pin can never disagree with itself.
                    logOverrideUse(conf, fields, release, pageSize,
                            configuredSamsungMode());
                    return confArgFor(conf, pinSamsung);
                }
            }
            Log.w(TAG, "ignoring profile override " + pinned + ": " + problem);
            /*
             * The run falls back to automatic selection, so the profile in the
             * debug log would be the fallback with no hint that the pin was
             * dropped. Note it here; captureDebugLog() writes it out.
             */
            pendingOverrideNote = "profile override " + pinned + " ignored: " + problem;
        }

        File conf = findAutomatic(release, pageSize, samsung);
        if (conf == null) {
            Log.w(TAG, "no " + (samsung ? "Samsung " : "")
                    + "conf matched uname -r = " + release
                    + ", page size = " + pageSize);
            return null;
        }
        Log.i(TAG, "using conf " + conf);
        return confArgFor(conf, samsung);
    }

    /** The run arguments for one conf, Samsung or generic. */
    private static String confArgFor(File conf, boolean samsung) {
        return samsung
                ? samsungConfArg(conf)
                : "--conf " + conf.getAbsolutePath() + " --protocol " + APP_PROTOCOL;
    }

    /**
     * The profile automatic selection picks, or null when none matches.
     *
     * This is the single definition of automatic selection: confArg() runs
     * with it, and {@link #listProfiles()} marks the same file as the
     * picker's "automatic" entry, so the list can never disagree with what a
     * run actually uses.
     *
     * Every exploit owns a directory, conf/&lt;exploit&gt;/, and the scan walks
     * them in name order; within one the scan order is the rank order. In
     * Samsung mode an identity-pinned profile beats the unpinned fallback,
     * because several 6.1.162 Exynos models share a release prefix. In generic
     * mode the exploit root is tried before dirty/, so a generic profile wins
     * over a dirty one that also matches; a dirty profile must match its
     * identity pin, which is what {@link ProfileRules#matchRank} enforces.
     */
    private File findAutomatic(String release, long pageSize, boolean samsung) {
        /*
         * The scan order is the preference order between differently ranked
         * matches: the directory a conf lives in is what makes it generic,
         * dirty or Samsung, and the picker labels it the same way.
         */
        String[][] dirs = samsung
                ? new String[][]{{SAMSUNG_CONF_SUBDIR, "samsung"}}
                : new String[][]{{"", "generic"}, {DIRTY_CONF_SUBDIR, "dirty"}};
        File best = null;
        int bestRank = Integer.MAX_VALUE;
        for (File exploit : listExploitDirs()) {
            /*
             * A profile for an exploit the installed binary does not carry is
             * not a candidate: the timer loader cannot run a DirtyWrap conf and
             * would fail on the missing timer fields, so selecting one would
             * turn a working build into a broken run.
             */
            if (!binaryHasExploit(exploit.getName())) {
                continue;
            }
            for (String[] entry : dirs) {
                File dir = entry[0].isEmpty()
                        ? exploit : new File(exploit, entry[0]);
                for (File f : listConfFiles(dir)) {
                    int rank = ProfileRules.matchRank(readConfFields(f), entry[1],
                            release, pageSize, samsung, Build.MODEL,
                            Build.VERSION.RELEASE, Build.VERSION.SDK_INT);
                    if (rank == ProfileRules.RANK_NONE) {
                        continue;
                    }
                    /*
                     * A lower rank wins; on a tie the first file in name order
                     * wins, which is the order listConfFiles() returns and keeps
                     * the choice stable across devices and reinstalls.
                     */
                    if (rank < bestRank) {
                        best = f;
                        bestRank = rank;
                    }
                }
            }
        }
        return best;
    }

    /**
     * The published exploit directories, conf/&lt;exploit&gt;/, in preference
     * order: the exploits named in {@link #EXPLOIT_PREFERENCE} first, then any
     * other by name. A flat conf directly under CONF_DIR belongs to no exploit
     * and is ignored by selection; only the per-CVE subtrees are scanned.
     */
    private static List<File> listExploitDirs() {
        ArrayList<File> out = new ArrayList<>();
        File[] children = new File(CONF_DIR).listFiles(File::isDirectory);
        if (children == null) {
            return out;
        }
        for (File dir : children) {
            if (dir.getName().startsWith(CONF_EXPLOIT_PREFIX)) {
                out.add(dir);
            }
        }
        out.sort((a, b) -> {
            int ra = exploitRank(a.getName());
            int rb = exploitRank(b.getName());
            if (ra != rb) {
                return Integer.compare(ra, rb);
            }
            return a.getName().compareTo(b.getName());
        });
        return out;
    }

    /** Position in {@link #EXPLOIT_PREFERENCE}, or the end for an unknown one. */
    private static int exploitRank(String name) {
        for (int i = 0; i < EXPLOIT_PREFERENCE.length; i++) {
            if (EXPLOIT_PREFERENCE[i].equals(name)) {
                return i;
            }
        }
        return EXPLOIT_PREFERENCE.length;
    }

    /**
     * A conf's name relative to {@link #CONF_DIR}, which is what a pin stores
     * and what the picker's `automatic` marker compares: "dirty/x.conf",
     * "samsung/y.conf" or "z.conf".
     */
    private static String relativeConfName(File conf) {
        String pushedBase = PUSHED_CONF_DIR + "/";
        if (conf.getPath().startsWith(pushedBase)) {
            return pushedPrefix() + conf.getPath().substring(pushedBase.length());
        }
        String base = CONF_DIR + "/";
        String path = conf.getPath();
        return path.startsWith(base) ? path.substring(base.length()) : conf.getName();
    }

    /**
     * Records how a pinned profile differs from the configured mode and the
     * device. Nothing here refuses the pin; the profile is used as chosen and
     * the note lands in the debug log so a failed run can be explained.
     */
    private static void logOverrideUse(File conf, Map<String, String> fields,
                                       String release, long pageSize,
                                       boolean samsung) {
        StringBuilder line = new StringBuilder("profile override: ")
                .append(conf.getAbsolutePath())
                .append(" (mode=").append(samsung ? "samsung" : "generic")
                .append(", profile=")
                .append(ProfileRules.isSamsungProfile(fields)
                        ? "samsung" : "generic")
                .append(", running=").append(release)
                .append(", pagesize=").append(pageSize).append(')');
        List<String> notes = ProfileRules.pinnedMismatches(fields, samsung,
                release, pageSize, Build.MODEL, Build.VERSION.RELEASE,
                Build.VERSION.SDK_INT);
        if (!notes.isEmpty()) {
            line.append(" override=").append(TextUtils.join("; ", notes));
        }
        Log.i(TAG, line.toString());
        /*
         * The probe truncates the debug log after selection runs, so the text
         * is held here and written by captureDebugLog() once the log exists.
         */
        pendingOverrideNote = line.toString();
    }

    /** The `--conf ... --samsung` argument for a matched Samsung profile. */
    private static String samsungConfArg(File conf) {
        return "--conf " + conf.getAbsolutePath()
                + " --protocol " + APP_PROTOCOL + " --samsung";
    }

    /** Regular .conf files directly inside {@code dir} (no recursion). */
    private static File[] listConfFiles(File dir) {
        File[] files = dir.listFiles((d, name) -> name.endsWith(".conf"));
        if (files == null) {
            return new File[0];
        }
        ArrayList<File> out = new ArrayList<>();
        for (File f : files) {
            if (f.isFile()) {
                out.add(f);
            }
        }
        /*
         * Directory order is filesystem-dependent, and the picker marks the
         * first matching profile as the automatic one, so the list is sorted
         * to keep that answer stable across devices and reinstalls.
         */
        out.sort((a, b) -> a.getName().compareTo(b.getName()));
        return out.toArray(new File[0]);
    }

    /**
     * The published profiles as JSON, newest information the app has to work
     * with when the picker opens. Everything here is read from the conf files
     * themselves, so a profile is described by the same fields the binary
     * will enforce: the release it matches, its page size, the identity pins
     * and whether it is a Samsung profile.
     *
     * Only fields already used for selection are reported. A conf is a key/
     * value file with comments; unknown keys are ignored, so this never
     * rejects a profile the exploit would accept.
     */
    @Override
    public String listProfiles() {
        String release;
        long pageSize;
        try {
            release = Os.uname().release;
            pageSize = Os.sysconf(OsConstants._SC_PAGESIZE);
        } catch (Throwable t) {
            release = "unknown";
            pageSize = 0;
        }
        JSONArray out = new JSONArray();
        boolean samsung = samsungMode();
        /*
         * Ask the same routine the run uses, so the picker marks exactly the
         * profile a run would take. Computing it by comparing each conf
         * against the rules separately would let a tie pick a different file.
         */
        File automaticConf = findAutomatic(release, pageSize, samsung);
        /*
         * Identified by its conf-relative name ("dirty/x.conf"), not just the
         * file name, so a name shared by two directories cannot mark both.
         */
        String automatic = automaticConf == null
                ? null : relativeConfName(automaticConf);
        for (File exploit : listExploitDirs()) {
            String group = exploit.getName();
            addProfileJson(out, exploit, group + "/", "generic",
                    automatic, release, pageSize);
            addProfileJson(out, new File(exploit, DIRTY_CONF_SUBDIR),
                    group + "/" + DIRTY_CONF_SUBDIR + "/", "dirty",
                    automatic, release, pageSize);
            addProfileJson(out, new File(exploit, SAMSUNG_CONF_SUBDIR),
                    group + "/" + SAMSUNG_CONF_SUBDIR + "/", "samsung",
                    automatic, release, pageSize);
        }
        addProfileJson(out, new File(PUSHED_CONF_DIR), pushedPrefix(),
                "pushed", automatic, release, pageSize);
        try {
            JSONObject root = new JSONObject();
            root.put("running_release", release);
            root.put("running_page_size", pageSize);
            root.put("device_model", Build.MODEL);
            root.put("android_release", Build.VERSION.RELEASE);
            root.put("sdk_int", Build.VERSION.SDK_INT);
            root.put("override", profileOverride == null ? "" : profileOverride);
            root.put("profiles", out);
            return root.toString();
        } catch (Throwable t) {
            Log.w(TAG, "cannot render profiles: " + t);
            return "{\"profiles\":[]}";
        }
    }

    /**
     * Appends every conf in {@code dir} to {@code out} as one JSON object.
     * {@code automatic} is the conf-relative name of the profile a run would
     * pick, as decided by {@link #findAutomatic}, so the marker cannot drift
     * from the run and two directories holding the same file name cannot both
     * be marked.
     */
    private void addProfileJson(JSONArray out, File dir, String prefix,
                                String kind, String automatic,
                                String runningRelease, long runningPageSize) {
        for (File f : listConfFiles(dir)) {
            Map<String, String> fields = readConfFields(f);
            try {
                JSONObject o = new JSONObject();
                o.put("name", prefix + f.getName());
                o.put("kind", kind);
                String wantRelease = fields.get("release");
                String prefixRelease = fields.get("release_prefix");
                o.put("release", TextUtils.isEmpty(wantRelease)
                        ? (prefixRelease == null ? "" : prefixRelease)
                        : wantRelease);
                o.put("release_prefix", prefixRelease == null ? "" : prefixRelease);
                o.put("page_size", fields.get("page_size") == null
                        ? "" : fields.get("page_size"));
                o.put("device_model", fields.get("device_model") == null
                        ? "" : fields.get("device_model"));
                o.put("android_release", fields.get("android_release") == null
                        ? "" : fields.get("android_release"));
                o.put("sdk_int", fields.get("sdk_int") == null
                        ? "" : fields.get("sdk_int"));
                o.put("ksu_kmi", fields.get("ksu_kmi") == null
                        ? "" : fields.get("ksu_kmi"));
                o.put("exploit", fields.get("exploit") == null
                        ? "" : fields.get("exploit"));
                /*
                 * Whether the installed binary carries this exploit's endgame.
                 * A profile can be listed (so the user sees it exists) but a
                 * timer-only build cannot run a DirtyWrap one.
                 */
                String exploitKey = fields.get("exploit");
                o.put("exploit_supported",
                        binaryHasExploit(exploitKey));
                o.put("label", confLabel(f));
                /*
                 * Reported from the conf itself rather than inferred from the
                 * directory, because an imported profile can declare
                 * samsung_mode wherever it is staged.
                 */
                o.put("samsung", ProfileRules.isSamsungProfile(fields));
                /*
                 * Whether the binary would accept this profile at all on the
                 * running kernel. Reported rather than recomputed by the app so
                 * there is one implementation of the release/page-size gate,
                 * and the picker can say plainly that a pin cannot run.
                 */
                o.put("matches_kernel", ProfileRules.matchesKernel(fields,
                        runningRelease, runningPageSize));
                o.put("automatic", (prefix + f.getName()).equals(automatic));
                out.put(o);
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * The human-readable name of a profile. It comes from the conf's own
     * "# Device:" comment, which is why every generated profile starts with
     * one; a conf without it falls back to the file name so the picker still
     * lists something usable.
     */
    private static String confLabel(File conf) {
        return ProfileRules.label(conf);
    }

    /**
     * Minimal conf reader: {@code key = value} lines with {@code #} and
     * {@code //} comments stripped and surrounding quotes removed.
     */
    private static Map<String, String> readConfFields(File f) {
        return ProfileRules.readFields(f);
    }

    /**
     * Result of resolving the run arguments: exactly one field is set.
     */
    private static final class ConfCheck {
        final String args;
        final String error;
        final boolean samsung;

        ConfCheck(String args, String error, boolean samsung) {
            this.args = args;
            this.error = error;
            this.samsung = samsung;
        }
    }

    /**
     * Returns the {@code --conf ... --protocol ...} argument for this device,
     * or the reason it is unavailable. The binary is verified first: an
     * installed binary from before the conf rewrite must never be handed
     * {@code --conf}.
     */
    private ConfCheck resolveConfArg() {
        if (!new File(BIN).isFile()) {
            return new ConfCheck(null,
                    "timer is not installed - press \"Download exploit\""
                            + " (or Prepare) first", false);
        }
        if (!binarySpeaksProtocol()) {
            return new ConfCheck(null, oldBinaryMessage(), false);
        }
        boolean samsung = samsungMode();
        if (samsung && !binaryHasSamsungMarker()) {
            return new ConfCheck(null,
                    "the installed timer has no Samsung support - press"
                            + " \"Download exploit\" (or Prepare) to update it",
                    true);
        }
        String conf = confArg(samsung);
        if (conf == null) {
            String message = samsung
                    ? "no Samsung kernel conf matched uname -r = "
                            + kernelRelease() + " (pick one under Settings ->"
                            + " Kernel profile, or switch Samsung mode off)"
                    : "no kernel conf matched uname -r = "
                            + kernelRelease()
                            + " (install the app or press Prepare again)";
            return new ConfCheck(null, message, samsung);
        }
        /*
         * --force goes on here, at the one place every run path takes its
         * arguments from, so a forced run cannot happen on one entry point and
         * not another. It is appended last so it never lands between a flag and
         * its value.
         */
        if (forceProfile) {
            if (binaryHasForceMarker()) {
                Log.i(TAG, "force profile: profile gates will be logged,"
                        + " not enforced");
                conf = conf + " --force";
            } else {
                Log.w(TAG, "force profile requested but the installed timer"
                        + " has no --force support; running normally");
            }
        }
        return new ConfCheck(conf, null, samsung);
    }

    /**
     * Read-only diagnostic command, run as the shell user. This is what the
     * device probe uses to read /proc and /sys files the app process is
     * denied (kernel boot parameters, cpuinfo, tracing, slabinfo). Output is
     * bounded so one noisy file cannot flood the debug log.
     */
    @Override
    public String probe(String cmd) {
        if (cmd == null || cmd.isEmpty()) {
            return "";
        }
        try {
            Process p = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                    .redirectErrorStream(true).start();
            String text;
            try (InputStream in = p.getInputStream()) {
                text = readAll(in);
            }
            p.waitFor(10, TimeUnit.SECONDS);
            return text;
        } catch (Throwable t) {
            return "(probe failed: " + t + ")";
        }
    }

    @Override
    public boolean isSamsungMode() {
        return samsungMode();
    }

    /**
     * Probes every device detail the shell user can reach and appends it to
     * the latest timer debug log, truncated first so the file always holds
     * this boot's capture. Called before the exploit runs; it starts no
     * exploit stage and cannot fail one.
     */
    @Override
    public String captureDebugLog() {
        String conf = "-";
        pendingOverrideNote = null;
        ConfCheck check = resolveConfArg();
        if (check.args != null) {
            conf = check.args;
        } else if (check.error != null) {
            conf = "unresolved (" + check.error + ")";
        }
        DeviceProbe.reset();
        DeviceProbe.append(DeviceProbe.render(DeviceProbe.capture(this, conf)));
        /*
         * A pinned profile that does not match the device is the one thing
         * about a run that is not visible from the spec itself, so it is
         * written next to the probe (which reset() has just truncated).
         */
        String note = pendingOverrideNote;
        if (note != null) {
            DeviceProbe.append(DeviceProbe.renderLine("[override] " + note));
        }
        return "device probe written to " + DeviceProbe.DEBUG_LOG;
    }

    @Override
    public String readDebugLog() {
        return DeviceProbe.read();
    }

    /**
     * Appends one auto-root boot-iteration line to the latest timer debug
     * log. Append-only: it never truncates, so the device probe captured by
     * {@link #captureDebugLog()} stays intact and the iteration decisions
     * accumulate next to it. The cross-boot history still lives in
     * AutoRoot's own device-protected log.
     */
    @Override
    public String appendDebugLog(String line) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        DeviceProbe.append(DeviceProbe.renderLine(line));
        return "";
    }

    @Override
    public String run(String args) {
        ConfCheck check = resolveConfArg();
        if (check.error != null) {
            return check.error;
        }
        String conf = check.args;
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    "/system/bin/sh", "-c", BIN + " " + conf + " " + args + " 2>&1");
            pb.directory(new File("/data/local/tmp"));
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String text = readAll(p.getInputStream());
            if (!p.waitFor(420, TimeUnit.SECONDS)) {
                return text + "\n[timeout] still running after 420s - do not kill it,"
                        + " reboot to clean up";
            }
            return text;
        } catch (Throwable t) {
            return "run failed: " + t;
        }
    }

    @Override
    public String runDetached(String args) {
        ConfCheck check = resolveConfArg();
        if (check.error != null) {
            return "start failed: " + check.error;
        }
        String conf = check.args;
        try {
            /*
             * The inner shell records its pid and then execs the binary, so
             * the pid file names the stage itself rather than the shell that
             * launched it (setsid may or may not fork). stageRunning() uses it
             * to tell a refused profile, which exits at once, from a plant
             * that is still racing.
             */
            String cmd = "cd /data/local/tmp && rm -f " + STAGE_PID
                    + " && setsid /system/bin/sh -c 'echo $$ > " + STAGE_PID
                    + "; exec \"$0\" \"$@\"' " + BIN + " " + conf + " " + args
                    + " >" + LOG + " 2>&1 </dev/null &";
            Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", cmd});
            Thread.sleep(2000);
            return readLog();
        } catch (Throwable t) {
            return "start failed: " + t;
        }
    }

    /**
     * True while the detached stage is alive.
     *
     * `timer fake` parks on every path that reaches the plant, including a
     * successful late-load, so the process disappearing means it refused the
     * profile or hit a startup gate and exited. The supervisors use this to
     * stop a run that has nothing left to wait for; treating that as a slow
     * plant made a wrong-profile test look like a KernelSU failure after the
     * full budget.
     *
     * A missing or unreadable pid file answers true: "unknown" must not be
     * read as "dead", or a resume after the app process was killed would
     * abandon a plant that is still racing.
     */
    @Override
    public boolean stageRunning() {
        int pid;
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                new FileInputStream(STAGE_PID)))) {
            String line = r.readLine();
            if (line == null) {
                return true;
            }
            pid = Integer.parseInt(line.trim());
        } catch (Throwable t) {
            return true;
        }
        if (pid <= 0) {
            return true;
        }
        try {
            Os.kill(pid, 0);
            return true;
        } catch (ErrnoException e) {
            /* EPERM still means the pid exists; anything else means it is gone. */
            return e.errno == OsConstants.EPERM;
        } catch (Throwable t) {
            return true;
        }
    }

    @Override
    public String readLog() {
        try (FileInputStream in = new FileInputStream(LOG)) {
            return readAll(in);
        } catch (Throwable t) {
            return "";
        }
    }

    /**
     * Reads one of the logs the app puts in the user's issue bundle.
     *
     * The path comes over the binder, so it is matched against the published
     * list rather than opened as given: this process runs as the shell user and
     * can read plenty the app cannot, and a general reader reachable from an
     * activity would widen what a compromise of the app process buys.
     *
     * The text crosses a binder transaction, so it is bounded to
     * {@link RunDiagnostics#MAX_TEXT_CHARS} with the same both-ends rule the zip
     * uses: a probe log is truncated at the top by its next capture and its
     * iteration lines accumulate at the bottom, so keeping only the head would
     * lose the part that describes the run that just failed.
     */
    @Override
    public String readLogFile(String path) {
        boolean allowed = false;
        for (String candidate : LogBundle.SERVICE_LOGS) {
            if (candidate.equals(path)) {
                allowed = true;
                break;
            }
        }
        if (!allowed) {
            return "";
        }
        File file = new File(path);
        if (!file.isFile()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        try (java.io.BufferedReader in = new java.io.BufferedReader(
                new java.io.InputStreamReader(new FileInputStream(file),
                        java.nio.charset.StandardCharsets.UTF_8))) {
            char[] buf = new char[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                sb.append(buf, 0, n);
                // Twice the report cap is enough for boundText to cut a middle
                // out and still keep meaningful text at both ends.
                if (sb.length() > RunDiagnostics.MAX_TEXT_CHARS * 2) {
                    break;
                }
            }
        } catch (Throwable t) {
            return "";
        }
        return RunDiagnostics.boundText(sb.toString(),
                RunDiagnostics.MAX_TEXT_CHARS);
    }

    /** Opens (and truncates) the BFU-readable shell-stage log. */
    private static java.io.OutputStream openShellLog() {
        try {
            return new FileOutputStream(SHELL_LOG, false);
        } catch (Throwable t) {
            return null;
        }
    }

    @Override
    public String openRoot() {
        ConfCheck check = resolveConfArg();
        if (check.error != null) {
            return "root shell failed: " + check.error;
        }
        if (check.samsung) {
            return openRootSamsung(check.args);
        }
        if (rootProcess != null && rootProcess.isAlive()) {
            return "root shell already open";
        }
        String conf = check.args;
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    "/system/bin/sh", "-c", BIN + " " + conf + " shell");
            pb.directory(new File("/data/local/tmp"));
            pb.redirectErrorStream(true);
            rootProcess = pb.start();
            rootInput = new BufferedWriter(
                    new OutputStreamWriter(rootProcess.getOutputStream()));
            final BufferedReader reader = new BufferedReader(
                    new InputStreamReader(rootProcess.getInputStream()));
            rootLines.clear();
            /*
             * Keep a copy where adb can read it while the user is still
             * locked: this is the only record of why a plant lost its race.
             */
            final java.io.OutputStream shellLog = openShellLog();
            Thread pump = new Thread(() -> {
                try {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        rootLines.offer(line);
                        if (shellLog != null) {
                            try {
                                shellLog.write((line + "\n")
                                        .getBytes(StandardCharsets.UTF_8));
                                shellLog.flush();
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                } catch (IOException ignored) {
                } finally {
                    if (shellLog != null) {
                        try {
                            shellLog.close();
                        } catch (Throwable ignored) {
                        }
                    }
                }
            });
            pump.setDaemon(true);
            pump.start();
            /*
             * The trigger runs three plant attempts and each one has to wait
             * for its child to exec and be killed, so a success can take
             * minutes. Do not declare failure early: keep reading until the
             * exploit prints its success marker or gives up.
             *
             * `park_forever()` is the only way the trigger ends without root,
             * and it never exits, so the deadline alone used to turn every
             * failed run into a two-minute wait for a process that had
             * already parked. The parking line is terminal unless the parent
             * had already written the credentials and woken the child.
             */
            StringBuilder out = new StringBuilder();
            long deadline = System.currentTimeMillis() + 420000;
            boolean ok = false;
            boolean parked = false;
            while (System.currentTimeMillis() < deadline) {
                String line = rootLines.poll(200, TimeUnit.MILLISECONDS);
                if (line == null) {
                    if (parked || !rootProcess.isAlive()) {
                        // Drain whatever is left, then stop.
                        String rest;
                        while ((rest = rootLines.poll()) != null) {
                            out.append(rest).append('\n');
                        }
                        break;
                    }
                    continue;
                }
                out.append(line).append('\n');
                if (line.contains("ROOT_SHELL_OK")
                        || (line.contains("uid=0(root)") && line.contains("context="))) {
                    ok = true;
                    break;
                }
                if (line.contains("cred writes landed, waking child")) {
                    // The child prints its id line next; keep reading.
                    continue;
                }
                if (line.contains("parking without reap")) {
                    parked = true;
                }
            }
            return (ok ? "root shell ready\n" : "root shell failed\n") + out.toString().trim();
        } catch (Throwable t) {
            return "openRoot failed: " + t;
        }
    }

    /**
     * Samsung chain.  There is no generic shell-domain stage: `fake` plants
     * the fake full-capability cred, clears the DEFEX bucket, leaves SELinux
     * permissive, and execs the staged ksud late-load through the KDP-safe
     * logcat bind mount.  Success is the module handing out u:r:ksu:s0.
     *
     * The exploit parks after success, so the process must stay alive: never
     * destroy it here or in closeRoot().  Killing it lets init reap the
     * failed-plant zombies and corrupts kernel memory.
     */
    private String openRootSamsung(String conf) {
        if (suActiveOnce()) {
            return "root shell ready; KernelSU active (already loaded)";
        }
        if (samsungProcess != null && samsungProcess.isAlive()) {
            return "root shell failed\nSamsung exploit is still running;"
                    + " wait for it to finish or reboot";
        }
        if (!ensureSamsungKsud()) {
            return "root shell failed\nNo KernelSU ksud is staged - open"
                    + " KernelSU settings and pick a manager target, then"
                    + " download for this build";
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    "/system/bin/sh", "-c", BIN + " " + conf + " fake");
            pb.directory(new File("/data/local/tmp"));
            pb.redirectErrorStream(true);
            final Process p = pb.start();
            samsungProcess = p;
            final BufferedReader reader = new BufferedReader(
                    new InputStreamReader(p.getInputStream()));
            rootLines.clear();
            Thread pump = new Thread(() -> {
                try {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        rootLines.offer(line);
                    }
                } catch (IOException ignored) {
                }
            });
            pump.setDaemon(true);
            pump.start();

            StringBuilder out = new StringBuilder();
            long deadline = System.currentTimeMillis() + 300000;
            long nextProbe = System.currentTimeMillis() + 60000;
            boolean ok = false;
            while (System.currentTimeMillis() < deadline) {
                String line = rootLines.poll(500, TimeUnit.MILLISECONDS);
                long now = System.currentTimeMillis();
                if (line != null) {
                    out.append(line).append('\n');
                }
                boolean moduleLine = line != null
                        && (line.contains("KSU_LOADED")
                            || line.contains("module live")
                            || line.contains("parking without reap"));
                if (moduleLine || now >= nextProbe) {
                    if (suActiveOnce()) {
                        ok = true;
                        break;
                    }
                    nextProbe = now + 15000;
                }
                if (line == null && !p.isAlive() && rootLines.isEmpty()) {
                    break;
                }
            }
            if (!ok && suActiveOnce()) {
                ok = true;
            }
            if (ok) {
                String state = execOutTimeout("getenforce", 5000).trim();
                return "root shell ready; KernelSU active (selinux="
                        + state + ")";
            }
            return "root shell failed\n" + out.toString().trim();
        } catch (Throwable t) {
            return "openRoot failed: " + t;
        }
    }

    /** One cheap su probe; ksuActive() retries for the boot path. */
    private boolean suActiveOnce() {
        try {
            return execOutTimeout("/system/bin/su -c id", 3000)
                    .contains("u:r:ksu:s0");
        } catch (Throwable t) {
            return false;
        }
    }

    @Override
    public String execRoot(String cmd) {
        if (samsungMode()) {
            return execViaSu(cmd);
        }
        if (rootProcess == null || !rootProcess.isAlive()) {
            return "root shell not open";
        }
        try {
            rootInput.write(cmd + " 2>&1\necho __END__\n");
            rootInput.flush();
            StringBuilder sb = new StringBuilder();
            long deadline = System.currentTimeMillis() + 30000;
            while (System.currentTimeMillis() < deadline) {
                String line = rootLines.poll(200, TimeUnit.MILLISECONDS);
                if (line == null) {
                    continue;
                }
                if (line.equals("__END__")) {
                    break;
                }
                sb.append(line).append('\n');
            }
            return sb.toString();
        } catch (Throwable t) {
            return "execRoot failed: " + t;
        }
    }

    /**
     * Runs a command as full-capability uid 0 through KernelSU's su
     * (u:r:ksu:s0). The exploit's shell-domain root shell cannot write
     * adb_keys; this path can, so Install channel prefers it whenever a
     * module is loaded.
     */
    @Override
    public String execSu(String cmd) {
        if (!suActiveOnce()) {
            return "su is not available (is KernelSU loaded?)";
        }
        return execViaSu(cmd);
    }

    /**
     * Samsung root commands, and any command that needs full capabilities,
     * go through KernelSU's su. The command is written to a script so quoting
     * is not lost between the Java string and three layers of /bin/sh.
     */
    private String execViaSu(String cmd) {
        try {
            try (FileOutputStream out = new FileOutputStream(SU_CMD)) {
                out.write(("#!/system/bin/sh\ncd /\n" + cmd + "\n")
                        .getBytes(StandardCharsets.UTF_8));
            }
            Os.chmod(SU_CMD, 0755);
            String result = execOutTimeout(
                    "/system/bin/su -c 'sh " + SU_CMD + "'", 120000);
            if ("timeout".equals(result) || "error".equals(result)) {
                return "execRoot failed: " + result;
            }
            return result;
        } catch (Throwable t) {
            return "execRoot failed: " + t;
        }
    }

    @Override
    public String closeRoot() {
        closeRootInternal();
        return samsungMode()
                ? "root shell closed (KernelSU stays loaded until reboot)"
                : "root shell closed";
    }

    /** SELinux / Seccomp / ksud, as shown on the home card. */
    @Override
    public String info() {
        // Probe su first: it is both the ksu flag and the fallback for
        // getenforce, which the shell uid cannot read from selinuxfs.
        String ksu = execOut("/system/bin/su -c id").contains("u:r:ksu:s0")
                ? "active" : "not loaded";
        String selinux = execOut("getenforce");
        if ("active".equals(ksu)
                && !selinux.equals("Permissive")
                && !selinux.equals("Enforcing")) {
            String viaSu = execOutTimeout(
                    "/system/bin/su -c getenforce", 5000).trim();
            if (viaSu.equals("Permissive") || viaSu.equals("Enforcing")) {
                selinux = viaSu;
            }
        }
        String seccomp = execOut("grep -m1 Seccomp /proc/self/status | awk '{print $2}'");
        String ksud = "not loaded";
        if (samsungMode()) {
            // The Samsung chain loads the ksud the app staged for this build,
            // and does not print the generic log's manager-discovery line.
            if (execOutTimeout("grep -m1 '^kernelsu ' /proc/modules", 3000)
                    .contains("kernelsu")) {
                ksud = "staged KernelSU ksud (late-load)";
            }
        } else {
            Matcher m = Pattern.compile("version=(ksud[^\\n]*)").matcher(readLog());
            if (m.find()) {
                ksud = m.group(1).trim();
            } else if (selinux.contains("Permissive")) {
                ksud = "missing";
            }
        }
        return "selinux=" + selinux + "\nseccomp=" + seccomp + "\nksud=" + ksud
                + "\nksu=" + ksu + "\n";
    }

    /**
     * KernelSU's module init forces SELinux back to Enforcing about 0.4s
     * after late-load, which overwrites the exploit's write. Re-apply from
     * here (uid 2000 shell) through KSU's own su, then confirm. su is the
     * reliable path: the enforcing flag stays 0 once set from u:r:ksu:s0.
     * The first su() calls can block while KSU finishes its allowlist and
     * manager setup, so every attempt is bounded and retried.
     */
    @Override
    public String keepPermissive() {
        if (samsungMode()) {
            /*
             * The Samsung chain deliberately leaves SELinux to ksud's own
             * restore.  Re-enforcing from userspace races it and can kill
             * system_server on One UI, so there is nothing to do here.
             */
            return "selinux=left to ksud (Samsung mode)";
        }
        String state = "unknown";
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(
                KSU_ENFORCE_LOG, false)) {
            out.write(("start " + System.currentTimeMillis() + "\n").getBytes("UTF-8"));
        } catch (Throwable ignored) {
        }
        for (int i = 0; i < 12; i++) {
            try {
                Thread.sleep(1000);
            } catch (InterruptedException ignored) {
                break;
            }
            execCodeTimeout("/system/bin/su -c 'setenforce 0'", 8000);
            state = execOutTimeout("getenforce", 5000).trim();
            diag("attempt=" + (i + 1) + " enforce=" + state);
            if (state.equals("Permissive")) {
                return "selinux=" + state + " (after " + (i + 1) + "s)";
            }
        }
        return "selinux=" + state;
    }

    /**
     * True when the loaded module hands out a shell in u:r:ksu:s0. Some
     * loaders (SukiSU Ultra) tear down the stage shell right after taking
     * over, so their stage never prints KSU_LOADED. Asking the kernel is
     * then the only reliable success signal.
     */
    @Override
    public boolean ksuActive() {
        for (int i = 0; i < 10; i++) {
            if (execOutTimeout("/system/bin/su -c id", 3000).contains("u:r:ksu:s0")) {
                return true;
            }
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                break;
            }
        }
        return false;
    }

    private void diag(String line) {
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(
                KSU_ENFORCE_LOG, true)) {
            out.write((line + "\n").getBytes("UTF-8"));
        } catch (Throwable ignored) {
        }
    }

    private void execCodeTimeout(String cmd, long ms) {
        try {
            Process p = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                    .redirectErrorStream(true).start();
            if (!p.waitFor(ms, TimeUnit.MILLISECONDS)) {
                p.destroy();
            }
        } catch (Throwable ignored) {
        }
    }

    private String execOutTimeout(String cmd, long ms) {
        try {
            Process p = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                    .redirectErrorStream(true).start();
            if (!p.waitFor(ms, TimeUnit.MILLISECONDS)) {
                p.destroy();
                return "timeout";
            }
            InputStream in = p.getInputStream();
            return readAll(in);
        } catch (Throwable t) {
            return "error";
        }
    }

    @Override
    public String rebootDevice() {
        int rc = execCode("/system/bin/svc power reboot");
        if (rc != 0) {
            rc = execCode("/system/bin/su -c reboot");
        }
        if (rc != 0) {
            rc = execCode("/system/bin/reboot");
        }
        return rc == 0 ? "rebooting" : "reboot failed (rc=" + rc + ")";
    }

    /**
     * Restarts Android's userspace without rebooting the kernel, the same way
     * the KernelSU manager's "soft reboot" does: reset sys.boot_completed,
     * stop init services, run post-fs-data / services / boot-completed, start
     * again. The point is that a late-loaded module only executes its scripts
     * and starts Zygisk during those stages, so this is what makes the root
     * that {@link #ksuActive()} reports actually usable (modules mounted,
     * Zygisk injected) with no real reboot.
     *
     * This process (and the whole app) is killed by the "stop" phase, so the
     * caller must expect the binder call to fail and must not depend on the
     * return value. Everything needed afterwards lives in device-protected
     * storage and in the kernel.
     *
     * Only KernelSU 3.x+ ships the subcommand, and it daemonizes before doing
     * anything, so support is probed with "--help" first: a failure after the
     * daemonize point could not be reported anyway.
     */
    @Override
    public String softRestart() {
        String ksud = findKsud();
        if (ksud == null) {
            return "soft restart unavailable: no ksud found (is KernelSU loaded?)";
        }
        /*
         * ksud switches to the init group through su, and without that switch
         * the just-loaded module's post-fs-data scripts fail (permission
         * denied), the restarted zygote gets no Zygisk, and a Zygisk module
         * such as Vector then restarts system_server until the phone reboots.
         * Right after a late load the manager has not installed su yet, so
         * install it the way the manager does before restarting.
         */
        if (!suInstalled() && !samsungMode()) {
            execRoot(ksud + " install >/dev/null 2>&1; echo done");
        }
        for (int i = 0; i < 40 && !suInstalled(); i++) {
            try {
                Thread.sleep(250);
            } catch (InterruptedException ignored) {
                break;
            }
        }
        if (!suInstalled()) {
            return "soft restart unavailable: /system/bin/su is missing";
        }
        if (execStatus("/system/bin/su -c '" + ksud
                + " soft-reboot --help' >/dev/null 2>&1", 15000) != 0) {
            return "soft restart unavailable: " + ksud
                    + " has no soft-reboot subcommand";
        }
        /*
         * Confirm the restart actually began before the caller is torn down.
         * Both a boot-completed flip and a change of system_server's pid mean
         * init ran the "stop" phase; at BFU sys.boot_completed is already 0, so
         * the pid is what makes this reliable there. A silent skip (mismatched
         * KernelSU uapi, for example) changes neither.
         */
        String before = probeBootState();
        try {
            /*
             * setsid + & so the restart survives this process being killed by
             * its own "stop" phase. su supplies the root the subcommand needs;
             * the shell-domain root shell is not enough here because ksud
             * switches mount namespaces.
             */
            String cmd = "cd / && setsid /system/bin/su -c '" + ksud
                    + " soft-reboot' >" + SOFT_RESTART_LOG
                    + " 2>&1 </dev/null &";
            Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", cmd});
        } catch (Throwable t) {
            return "soft restart failed: " + t;
        }
        for (int i = 0; i < 40; i++) {
            String now = probeBootState();
            if (!now.equals(before) && !now.startsWith("error")) {
                return "soft restart started";
            }
            try {
                Thread.sleep(250);
            } catch (InterruptedException ignored) {
                break;
            }
        }
        return "soft restart command sent (see " + SOFT_RESTART_LOG + ")";
    }

    /** One line that changes as soon as init's stop/start phase runs. */
    private String probeBootState() {
        return execOutTimeout("getprop sys.boot_completed; pidof system_server", 3000)
                .trim().replace('\n', '/');
    }

    /**
     * Locates a ksud binary. The stage records the path it used: that is the
     * only way to find it right after a late load, because the manager has not
     * installed /system/bin/su yet and su is what makes /data/adb readable.
     * The recorded path is used as-is; it was executable when the stage ran.
     */
    private String findKsud() {
        String staged = execOut("cat " + KSUD_PATH + " 2>/dev/null").trim();
        if (staged.startsWith("/") && !staged.contains(" ")) {
            return staged;
        }
        String out = execOutTimeout("/system/bin/su -c 'command -v ksud || "
                + "ls /data/adb/ksud /data/adb/ksu/bin/ksud 2>/dev/null | head -n1'",
                15000);
        for (String line : out.split("\n")) {
            String path = line.trim();
            if (path.startsWith("/") && !path.contains(" ")) {
                return path;
            }
        }
        return null;
    }

    /**
     * True once the manager's installer has put su into /system. ksud reaches
     * the init group only through su, so its absence is what makes an early
     * restart fail (see {@link #softRestart()}).
     */
    private static boolean suInstalled() {
        java.io.File su = new java.io.File("/system/bin/su");
        return su.exists() && su.canExecute();
    }

    /** Runs a command and returns its exit status, or -1 on any failure. */
    private int execStatus(String cmd, long ms) {
        try {
            Process p = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                    .redirectErrorStream(true).start();
            if (!p.waitFor(ms, TimeUnit.MILLISECONDS)) {
                p.destroy();
                return -1;
            }
            return p.exitValue();
        } catch (Throwable t) {
            return -1;
        }
    }

    private int execCode(String cmd) {
        try {
            Process p = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                    .redirectErrorStream(true).start();
            return p.waitFor();
        } catch (Throwable t) {
            return -1;
        }
    }

    private String execOut(String cmd) {
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c", cmd);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String text = readAll(p.getInputStream()).trim();
            p.waitFor();
            return text.isEmpty() ? "unknown" : text;
        } catch (Throwable t) {
            return "unknown";
        }
    }

    private void closeRootInternal() {
        if (samsungMode()) {
            /*
             * Deliberately do not destroy the parked fake-cred process.  It
             * holds the reclaimed slab page (and any failed-plant zombies);
             * killing it lets init reap them and can panic the kernel.
             */
            samsungProcess = null;
            return;
        }
        try {
            if (rootInput != null) {
                rootInput.write("exit\n");
                rootInput.flush();
            }
        } catch (IOException ignored) {
        }
        if (rootProcess != null) {
            rootProcess.destroy();
            rootProcess = null;
        }
        rootInput = null;
        samsungProcess = null;
    }

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        int total = 0;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
            total += n;
            if (total > MAX_OUTPUT) {
                break;
            }
        }
        return bos.toString("UTF-8");
    }
}
