package android.net;

/** Host stub: only Uri.fromFile is used, for the private-storage fallback. */
public class Uri {

    private final java.io.File file;

    private Uri(java.io.File file) {
        this.file = file;
    }

    public static Uri fromFile(java.io.File file) {
        return new Uri(file);
    }

    @Override
    public String toString() {
        return file == null ? "" : file.getAbsolutePath();
    }
}
