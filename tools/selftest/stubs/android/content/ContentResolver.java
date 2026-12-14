package android.content;

import android.net.Uri;

import java.io.OutputStream;

/**
 * Host stub that always declines the insert, which is the fallback path: the
 * bundle is then written to app storage where the test can read it back.
 */
public class ContentResolver {
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    public OutputStream openOutputStream(Uri uri, String mode) {
        return null;
    }

    public int delete(Uri uri, String where, String[] args) {
        return 0;
    }

    public int update(Uri uri, ContentValues values, String where, String[] args) {
        return 0;
    }

    public android.content.res.AssetFileDescriptor openAssetFileDescriptor(
            Uri uri, String mode) {
        return null;
    }
}
