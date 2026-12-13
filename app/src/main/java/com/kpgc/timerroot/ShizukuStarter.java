package com.kpgc.timerroot;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.concurrent.TimeUnit;

/**
 * Starts Shizuku's server without user interaction when a supported path
 * exists on the device.
 *
 * Shizuku stops on every reboot, and its own boot receiver only runs on a
 * device that already has root or a wireless-debugging setup that survives the
 * network going away. Two paths remain, and this class tries them in order:
 *
 * <ul>
 * <li><b>adb</b> - 127.0.0.1:persist.adb.tcp.port with the Chillet's Laboratory key.
 * That is the same channel {@link AutoRootService} uses at boot and needs the
 * auto-root channel installed once.</li>
 * <li><b>su</b> - KernelSU's su runs the starter as uid 0, which is Shizuku's
 * own "root" launch mode.</li>
 * </ul>
 *
 * Shizuku's starter is libshizuku.so from the manager's native library
 * directory, told which APK to read the server from. Nothing about Shizuku is
 * reimplemented here; only the way the starter is launched differs from what
 * the manager app does.
 */
final class ShizukuStarter {

    static final String PACKAGE = "moe.shizuku.privileged.api";

    /**
     * Runs the starter in a new session with its output on a file, then waits
     * for the server pid.
     *
     * adbd hangs up the shell's process group when the stream closes, and the
     * starter would take that SIGHUP mid-start and die in Z; a new session
     * detaches it from the group, so it survives the stream ending. Output goes
     * to the file because the same hangup truncates the stream before the
     * starter has printed anything useful.
     *
     * The pid is what proves the start: the starter daemonizes, so its exit
     * status says nothing about whether shizuku_server came up.
     * $L, $APK and $LOG are set by the caller.
     */
    private static final String DETACH_AND_WAIT =
            "setsid \"$L\" --apk=\"$APK\" > \"$LOG\" 2>&1 </dev/null & "
                    + "i=0; while [ $i -lt 30 ]; do sleep 0.5; P=$(pidof shizuku_server); "
                    + "[ -n \"$P\" ] && break; i=$((i+1)); done; "
                    + "echo \"pid=$P\"; cat \"$LOG\" 2>/dev/null";

    private ShizukuStarter() {
    }

    static final class Result {
        /** shizuku_server is up. */
        final boolean started;
        /** adbd asked for a key that is not in adb_keys, so nothing was run. */
        final boolean needsAuthorization;
        /** No path could even attempt a start: no adb channel, no su. */
        final boolean noPath;
        /** Which path ran, for the log: "adb", "su" or "-". */
        final String path;
        /** Raw starter output, for the log. */
        final String output;
        /** One line a user can act on. */
        final String detail;

        Result(boolean started, boolean needsAuthorization, boolean noPath,
               String path, String output, String detail) {
            this.started = started;
            this.needsAuthorization = needsAuthorization;
            this.noPath = noPath;
            this.path = path;
            this.output = output == null ? "" : output;
            this.detail = detail;
        }
    }

    /** True when Shizuku's manager app is installed at all. */
    static boolean installed(Context context) {
        return info(context) != null;
    }

    private static ApplicationInfo info(Context context) {
        try {
            return context.getPackageManager().getPackageInfo(PACKAGE, 0).applicationInfo;
        } catch (Throwable t) {
            return null;
        }
    }

    /** The starter binary and the APK it should read the server from. */
    private static final class Starter {
        final String library;
        final String apk;
        /** Where the detached starter writes its banner, in this app's cache. */
        final String log;

        Starter(String library, String apk, String log) {
            this.library = library;
            this.apk = apk;
            this.log = log;
        }

        boolean usable() {
            /*
             * Existence only: the file is never executed by the app process.
             * The adb path runs it as the shell user and the su path as uid 0,
             * so untrusted_app's own x bit is irrelevant here.
             */
            return library != null && apk != null && new File(library).exists();
        }
    }

    private static Starter starter(Context context) {
        ApplicationInfo ai = info(context);
        if (ai == null) {
            return new Starter(null, null, null);
        }
        String library = new File(new File(ai.nativeLibraryDir), "libshizuku.so")
                .getAbsolutePath();
        String log = new File(context.getCacheDir(), "shizuku-start.log")
                .getAbsolutePath();
        return new Starter(library, ai.sourceDir, log);
    }

    /**
     * True when shizuku_server is alive. The server daemonizes, so its pid is
     * not a child of the starter call and pidof is the only cheap probe.
     */
    static boolean serverRunning(Context context) {
        try {
            java.security.KeyPair pair = AutoRoot.keyPair(context);
            AdbLocal.Result result = AdbLocal.shell("127.0.0.1",
                    AutoRoot.adbPort(context), pair.getPrivate(),
                    (java.security.interfaces.RSAPublicKey) pair.getPublic(),
                    "pidof shizuku_server", 15000);
            return result.finished && isPid(result.output);
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * Waits for shizuku_server to appear. Each probe opens its own ADB stream,
     * so the interval is a full second: a probe costs a whole handshake.
     */
    static boolean awaitServer(Context context, long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (serverRunning(context)) {
                return true;
            }
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                return false;
            }
        }
        return serverRunning(context);
    }

    /**
     * Tries the adb path, then su. adb comes first because it is the path
     * Shizuku itself uses and needs no root.
     */
    static Result start(Context context) {
        return start(context, true);
    }

    /**
     * The boot path passes {@code false}: it runs before the user is at the
     * device, and a KernelSU prompt for su would sit there unanswered while
     * the whole auto-root sequence waits. su is a UI-time fallback only.
     */
    static Result start(Context context, boolean allowSu) {
        if (!installed(context)) {
            return new Result(false, false, true, "-", "",
                    "Shizuku is not installed on this device");
        }
        Starter starter = starter(context);
        if (!starter.usable()) {
            return new Result(false, false, true, "-", "",
                    "Shizuku's starter binary is missing from its APK"
                            + " (reinstalling Shizuku restores it)");
        }
        try {
            Result adb = startOverAdb(context, starter);
            /*
             * A refused key means adbd is there and only needs one approval.
             * Trying root instead would start the server while hiding the fact
             * that the Chillet's Laboratory key is still unwritten, which is the state the
             * boot path depends on.
             */
            if (adb.started || adb.needsAuthorization || !allowSu) {
                return adb;
            }
            Result su = startOverSu(starter);
            if (su.started) {
                return su;
            }
            if (adb.noPath && su.noPath) {
                return new Result(false, false, true, "-", "",
                        "No path to start Shizuku: the Chillet's Laboratory ADB channel is not"
                                + " installed and there is no root");
            }
            return su.noPath ? adb : su;
        } finally {
            //noinspection ResultOfMethodCallIgnored
            new File(starter.log).delete();
        }
    }

    /**
     * Runs the starter as the shell user over adbd: what Shizuku's
     * wireless-debugging path does, except the port is fixed
     * (persist.adb.tcp.port) and comes from adb_keys rather than mDNS.
     */
    private static Result startOverAdb(Context context, Starter starter) {
        try {
            java.security.KeyPair pair = AutoRoot.keyPair(context);
            String command = "L=\"" + starter.library + "\"; "
                    + "APK=\"" + starter.apk + "\"; "
                    + "LOG=\"" + starter.log + "\"; "
                    + DETACH_AND_WAIT;
            AdbLocal.Result result = AdbLocal.shell("127.0.0.1",
                    AutoRoot.adbPort(context), pair.getPrivate(),
                    (java.security.interfaces.RSAPublicKey) pair.getPublic(),
                    command, 45000);
            String output = result.output == null ? "" : result.output.trim();
            if (result.needsAuthorization) {
                return new Result(false, true, false, "adb", output,
                        "the Chillet's Laboratory ADB key is not authorized yet - connect it"
                                + " once from a computer or tap Allow on the device");
            }
            if (pidLine(output) != null) {
                return new Result(true, false, false, "adb", output, "started over adb");
            }
            if (!result.finished) {
                String error = result.error == null ? "no response" : result.error;
                return new Result(false, false, channelDown(error), "adb", output,
                        "adb: " + error + (output.isEmpty() ? "" : " / " + output));
            }
            return new Result(false, false, false, "adb", output,
                    "adb: the starter ran but shizuku_server did not come up"
                            + (output.isEmpty() ? "" : " / " + output));
        } catch (Throwable t) {
            return new Result(false, false, true, "adb", "", "adb failed: " + t);
        }
    }

    /**
     * Runs the starter through KernelSU's su as uid 0: Shizuku's root launch
     * mode. Detached the same way, because su's own session dies with the
     * command it ran.
     *
     * The output is drained on its own thread: su may sit waiting for a
     * KernelSU prompt, and a read loop on the caller's thread would block there
     * with no timeout left to enforce.
     */
    private static Result startOverSu(Starter starter) {
        String command = "L=\"" + starter.library + "\"; "
                + "APK=\"" + starter.apk + "\"; "
                + "LOG=\"" + starter.log + "\"; "
                + DETACH_AND_WAIT;
        try {
            Process p = new ProcessBuilder("/system/bin/sh", "-c", suWrapper(command))
                    .redirectErrorStream(true)
                    .start();
            final StringBuilder sb = new StringBuilder();
            Thread drain = new Thread(() -> {
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        synchronized (sb) {
                            sb.append(line).append('\n');
                        }
                    }
                } catch (Throwable ignored) {
                }
            }, "shizuku-su-output");
            drain.setDaemon(true);
            drain.start();

            if (!p.waitFor(45, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return new Result(false, false, false, "su", output(sb),
                        "su: the starter did not finish in 45 s");
            }
            String text = output(sb);
            if (pidLine(text) != null) {
                return new Result(true, false, false, "su", text, "started over su");
            }
            /*
             * 127 and "not found" both mean the su binary is absent, which is
             * the same situation as no channel: there is no way in from here.
             */
            if (text.isEmpty() || p.exitValue() == 127 || text.contains("not found")
                    || text.contains("inaccessible")) {
                return new Result(false, false, true, "su", text,
                        "su is not available (is KernelSU installed and"
                                + " Chillet's Laboratory authorized?)");
            }
            return new Result(false, false, false, "su", text,
                    "su: " + (text.length() > 200
                            ? text.substring(text.length() - 200) : text));
        } catch (Throwable t) {
            return new Result(false, false, true, "su", "", "su failed: " + t);
        }
    }

    private static String output(StringBuilder sb) {
        synchronized (sb) {
            return sb.toString().trim();
        }
    }

    /**
     * KernelSU's su takes one command string, so the starter command is
     * quoted for it and the whole thing is handed to sh: the app process is
     * untrusted_app and can do nothing else with the binary.
     */
    private static String suWrapper(String command) {
        return "su -c '" + command.replace("'", "'\\''") + "'";
    }

    /** The pid the detached shell reported, or null when it reported none. */
    private static String pidLine(String output) {
        for (String line : output.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("pid=")) {
                String pid = trimmed.substring("pid=".length()).trim();
                return isPid(pid) ? pid : null;
            }
        }
        return null;
    }

    private static boolean isPid(String value) {
        return value != null && value.trim().matches("[0-9]+(\\s+[0-9]+)*");
    }

    /**
     * Opens Shizuku's own UI. When no automatic path works, this is the only
     * thing left: the manager's start button is one tap away instead of a
     * written instruction to go find the app.
     */
    static boolean openManager(Context context) {
        try {
            Intent intent = context.getPackageManager()
                    .getLaunchIntentForPackage(PACKAGE);
            if (intent == null) {
                return false;
            }
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * The loopback port had no adbd behind it. Distinguished from other
     * failures because the fix is different: there is nothing to run the
     * starter with until the channel exists.
     */
    private static boolean channelDown(String error) {
        return error.contains("adb connection timed out")
                || error.contains("Connection refused")
                || error.contains("Network is unreachable")
                || error.contains("No route to host")
                || error.contains("wants TLS");
    }
}
