package android.content.pm;

/** Host stub: reports a fixed versionName so prompts can be version-scoped. */
public class PackageManager {

    public PackageInfo getPackageInfo(String name, int flags)
            throws NameNotFoundException {
        PackageInfo info = new PackageInfo();
        info.versionName = "0.51";
        return info;
    }

    public static class NameNotFoundException extends Exception {
        private static final long serialVersionUID = 1L;
    }
}
