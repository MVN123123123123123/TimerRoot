package com.kpgc.timerroot;

import android.os.ParcelFileDescriptor;

interface IUserService {
    void destroy() = 16777114;
    void exit() = 1;
    String install(String apkPath) = 2;
    String run(String args) = 3;
    String runDetached(String args) = 4;
    String readLog() = 5;
    String openRoot() = 6;
    String execRoot(String cmd) = 7;
    String closeRoot() = 8;
    String info() = 9;
    String rebootDevice() = 10;
    String installFd(in ParcelFileDescriptor fd) = 11;
    String keepPermissive() = 12;
    boolean ksuActive() = 13;
    String softRestart() = 14;
    /**
     * Selects the Samsung endgame (DEFEX creds_hash clear + KDP-safe ksud)
     * for subsequent calls.  The app passes this explicitly because the
     * shell user service cannot read the app's device-protected preferences.
     */
    void setSamsungMode(boolean enabled) = 15;
    /**
     * Runs a command as full-capability uid 0 through KernelSU's su
     * (u:r:ksu:s0). Install channel uses this instead of the shell-domain
     * exploit shell because adb_keys needs CAP_DAC_OVERRIDE.
     */
    String execSu(String cmd) = 16;
    /**
     * Runs a read-only diagnostic command in the shell-user domain and
     * returns its output. Used by the device probe to read /proc and /sys
     * files an app process is denied (kernel boot parameters, cpuinfo,
     * tracing, slabinfo), so the latest timer debug log can carry a full
     * spec of the device the exploit is about to run on.
     */
    String probe(String cmd) = 17;
    /**
     * Probes the device and appends the capture to the latest timer debug
     * log. Called before the exploit runs (boot iteration or manual run);
     * does not start any exploit stage.
     */
    String captureDebugLog() = 18;
    /** Contents of the latest timer debug log on /data/local/tmp. */
    String readDebugLog() = 19;
    /**
     * The effective Samsung mode the service will run with, so the device
     * probe can record it alongside the rest of the spec.
     */
    boolean isSamsungMode() = 20;
    /**
     * Appends one line to the latest timer debug log without truncating it,
     * so the auto-root boot iteration can record its decisions next to the
     * device probe captured by {@link #captureDebugLog()}.
     */
    String appendDebugLog(String line) = 21;
    /**
     * Installs the timer bundled in the APK even when a binary is already
     * installed. {@link #install(String)} keeps a newer downloaded binary;
     * this is for the explicit "Prepare binary" action only.
     */
    String installForce(String apkPath) = 22;
    /**
     * Current installed binary as key=value lines: present, bytes, sha256 and
     * the number of saved backups. The app uses the hash to avoid
     * re-installing a byte-identical download and to compare against the
     * stable release asset.
     */
    String binaryInfo() = 23;
    /**
     * The saved copies of previously installed binaries as JSON:
     * {"present":bool,"bytes":n,"sha256":"...","backups":[{id,time,bytes,sha256}]}
     * Newest first, at most ten.
     */
    String listBackups() = 24;
    /** Restores one backup by the id returned from {@link #listBackups()}. */
    String restoreBackup(String id) = 25;
    /**
     * The published kernel profiles as JSON, for the app's profile picker:
     * one object per conf with name, mode, device label, release, page size
     * and identity pins. The service reads them because /data/local/tmp is
     * not readable by the app, and the picker must show what the exploit
     * can actually open.
     */
    String listProfiles() = 26;
    /**
     * Pins one published profile by its path relative to the conf directory
     * ("dirty/x.conf", "samsung/y.conf", "z.conf"), or null/empty to return
     * to automatic selection. Passed over the binder because the service
     * runs as the shell user and cannot read the app's preferences.
     */
    void setProfileOverride(String name) = 27;
    /**
     * Stages one profile handed over by the app and returns its name relative
     * to the conf directory. The app owns the file (it stores it in its own
     * private data), but the exploit can only read /data/local/tmp, so the
     * service writes a copy where the binary can open it. Only the fields a
     * conf may contain are accepted; the text is validated first and refused
     * with a message when the binary would reject it.
     */
    String pushProfile(String name, String text) = 28;
    /** Removes a profile previously staged by {@link #pushProfile}. */
    String removeProfile(String name) = 29;
    /**
     * Asks subsequent runs to pass --force, so a profile that does not match
     * this kernel is logged and then used instead of refused. Off is the
     * default and restores the pre-existing behaviour. The flag is only
     * handed to a binary that carries the force marker, so an older timer
     * cannot read it as a mode name.
     */
    void setForceProfile(boolean enabled) = 30;
    /**
     * Reads one log file for the log bundle the user attaches to a GitHub
     * issue. Only the paths in LogBundle.SERVICE_LOGS are served; anything
     * else comes back as an empty string, so this cannot be turned into a
     * general file reader from the app side.
     */
    String readLogFile(String path) = 31;
    /**
     * True while the detached `timer fake` stage started by the last
     * {@link #runDetached(String)} is still alive. That stage parks on every
     * path that reaches the plant, so a false answer means it refused the
     * profile (or otherwise aborted) before planting anything. The caller can
     * then stop waiting and report why instead of sitting out the KernelSU
     * budget. Returns true when no pid was recorded, because "unknown" must
     * not be mistaken for "dead".
     */
    boolean stageRunning() = 32;
    /**
     * Stages one KernelSU `ksud` binary handed over by the app as
     * `/data/local/tmp/w/ksud`, the file the exploit bind-mounts over
     * /system/bin/logcat and then runs for late-load.
     *
     * The binary is a release asset chosen for the exact kernel and manager
     * family, so it never comes from the APK. The service only checks what the
     * caller promises: an ELF header and a sane size. Any problem is a
     * failure string, never a partial file.
     */
    String stageKsud(in ParcelFileDescriptor fd) = 33;
    /**
     * The staged ksud as key=value lines: present, bytes and sha256. The app
     * compares the hash with the manifest to skip a download it already has.
     */
    String ksudInfo() = 34;
}
