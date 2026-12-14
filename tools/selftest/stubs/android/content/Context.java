package android.content;

/**
 * Host stub of the two Context calls RunDiagnostics and LogBundle make.
 *
 * The real classes are Android-only, so the selftest compiles the app's own
 * copy of those two files against this. Nothing here is shipped: the point is
 * to exercise the failure-threshold and scrubbing logic off-device, where there
 * is no phone to run it on.
 */
public class Context {

    public static final int MODE_PRIVATE = 0;

    private final java.util.Map<String, SharedPreferences> prefs =
            new java.util.HashMap<>();
    private java.io.File files;

    /** The directory the bundle falls back to when MediaStore is absent. */
    public void setFilesDir(java.io.File dir) {
        this.files = dir;
    }

    public Context createDeviceProtectedStorageContext() {
        return this;
    }

    public synchronized SharedPreferences getSharedPreferences(String name, int mode) {
        return prefs.computeIfAbsent(name, k -> new Prefs());
    }

    public android.content.pm.PackageManager getPackageManager() {
        return new android.content.pm.PackageManager();
    }

    public String getPackageName() {
        return "com.kpgc.timerroot";
    }

    public ContentResolver getContentResolver() {
        return new ContentResolver();
    }

    public java.io.File getExternalFilesDir(String type) {
        return files;
    }

    public java.io.File getFilesDir() {
        return files;
    }
}
