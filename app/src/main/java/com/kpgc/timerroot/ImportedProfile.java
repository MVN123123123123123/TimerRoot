package com.kpgc.timerroot;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;

/**
 * The one profile the user imported from storage in Settings.
 *
 * The authoritative copy lives in the app's device-protected files, so both
 * the activity and the boot service can read it before the first unlock. The
 * exploit, however, runs as shell and can only open files under
 * /data/local/tmp, so the service is handed the text over the binder
 * ({@link IUserService#pushProfile(String, String)}) and stages it there.
 *
 * Because the staged copy is a side effect that a reboot, an app update or a
 * reinstall can undo, every entry point re-stages it: after binding, before a
 * run, and after a catalog reload finds the pin pointing at a missing file.
 */
final class ImportedProfile {

    /** A fixed name keeps the stored copy, the staged copy and the pin in step. */
    private static final String FILE_NAME = "imported-profile.conf";
    /**
     * The service's limit, not a larger app-side one: a file this app accepts
     * has to be a file the service will stage, or the import looks successful
     * and the pin silently has no file behind it.
     */
    private static final int MAX_BYTES = UserService.MAX_CONF_BYTES;

    private ImportedProfile() {
    }

    /** The app-private file holding the imported profile. */
    static File file(Context context) {
        return new File(context.createDeviceProtectedStorageContext().getFilesDir(),
                FILE_NAME);
    }

    /** The name the service stages it under, i.e. the name a pin refers to. */
    static String name() {
        return FILE_NAME;
    }

    /**
     * The conf-relative name a pin stores: imported profiles are staged in
     * the service's own subdirectory, so the pin carries that prefix. Remove
     * import compares against this, not against {@link #name()}.
     */
    static String pinnedName() {
        return UserService.PUSHED_CONF_SUBDIR + "/" + FILE_NAME;
    }

    /** The imported profile's text, or null when nothing was imported. */
    static String read(Context context) {
        File src = file(context);
        if (!src.isFile()) {
            return null;
        }
        try (InputStream in = new FileInputStream(src)) {
            return readAll(in);
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Reads a profile chosen from storage. Bounded, because a profile is a few
     * KiB of text and an accidentally picked image should not be buffered.
     */
    static String read(InputStream in) throws Exception {
        return readAll(in);
    }

    private static String readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            /*
             * Bounded as bytes: the service refuses a profile over the same
             * limit, and decoding chunk by chunk would also split a multi-byte
             * character across two strings.
             */
            if (out.size() + n > MAX_BYTES) {
                throw new Exception("file is too large for a profile (over "
                        + MAX_BYTES + " bytes)");
            }
            out.write(buf, 0, n);
        }
        return out.toString("UTF-8");
    }

    /**
     * Stores an imported profile, refusing text the exploit would reject.
     * Returns the validation problem, or null when the file was written.
     */
    static String store(Context context, String text) {
        String invalid = ProfileRules.validate(ProfileRules.fieldsFromText(text));
        if (invalid != null) {
            return invalid;
        }
        try {
            File dest = file(context);
            File parent = dest.getParentFile();
            if (parent != null) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            try (FileOutputStream out = new FileOutputStream(dest)) {
                out.write(text.getBytes("UTF-8"));
            }
        } catch (Throwable t) {
            return "cannot store the profile (" + t + ")";
        }
        return null;
    }

    /** Deletes the stored copy. */
    static void delete(Context context) {
        //noinspection ResultOfMethodCallIgnored
        file(context).delete();
    }

    /**
     * Pushes the stored copy to the service so the exploit can open it.
     * Returns the conf-relative name the pin should use ("pushed/x.conf"), or
     * null when there was nothing to stage, no service to stage it with, or
     * the service refused the profile.
     */
    static String stage(Context context, IUserService service) {
        if (service == null) {
            return null;
        }
        String text = read(context);
        if (text == null) {
            return null;
        }
        if (ProfileRules.validate(ProfileRules.fieldsFromText(text)) != null) {
            return null;
        }
        try {
            String staged = service.pushProfile(FILE_NAME, text);
            if (staged == null || !staged.startsWith(UserService.PUSHED_CONF_SUBDIR + "/")) {
                return null;
            }
            return staged;
        } catch (Throwable t) {
            return null;
        }
    }
}
