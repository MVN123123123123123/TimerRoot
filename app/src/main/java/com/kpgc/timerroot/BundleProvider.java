package com.kpgc.timerroot;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Hands one saved log bundle to the app the user shares it with.
 *
 * The primary copy goes into Downloads through MediaStore, which any app can
 * already open. This exists for the fallback: when MediaStore refuses, the zip
 * lands in the app's own files, where nothing else may read it, and a file://
 * URI has been refused by the framework since API 24. So the fallback is
 * exposed here instead, read-only, one flat file name at a time, with access
 * granted per share by the caller's intent.
 *
 * Written as a platform provider rather than androidx's FileProvider because
 * the Gradle-free build in scripts/build.ps1 has android.jar and nothing else.
 */
public final class BundleProvider extends ContentProvider {

    /** Authority, matched in AndroidManifest.xml. */
    static final String AUTHORITY = "com.kpgc.timerroot.files";

    /**
     * Resolves a URI to a bundle in the private directory, or null when it is
     * not one. The name rule and the directory come from {@link LogBundle}, so
     * the off-device selftest covers the traversal check that matters here.
     */
    private File resolve(Uri uri) {
        String name = uri.getLastPathSegment();
        if (!LogBundle.validBundleName(name)) {
            return null;
        }
        Context context = getContext();
        if (context == null) {
            return null;
        }
        File file = new File(LogBundle.privateDir(context), name);
        return file.isFile() ? file : null;
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public String getType(Uri uri) {
        return resolve(uri) == null ? null : "application/zip";
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode)
            throws FileNotFoundException {
        // Sharing hands out a read grant; a provider that also honoured "w"
        // would let the receiving app rewrite the user's own evidence.
        if (!"r".equals(mode)) {
            throw new FileNotFoundException("bundle provider is read-only");
        }
        File file = resolve(uri);
        if (file == null) {
            throw new FileNotFoundException("no such bundle: " + uri);
        }
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        /*
         * Some receivers ask for the display name and size before opening the
         * stream, and read a null cursor as "this URI is broken". Answer with
         * the one row that describes the file.
         */
        File file = resolve(uri);
        if (file == null) {
            return null;
        }
        String[] columns = projection != null ? projection
                : new String[]{android.provider.OpenableColumns.DISPLAY_NAME,
                android.provider.OpenableColumns.SIZE};
        android.database.MatrixCursor cursor =
                new android.database.MatrixCursor(columns);
        Object[] row = new Object[columns.length];
        for (int i = 0; i < columns.length; i++) {
            if (android.provider.OpenableColumns.DISPLAY_NAME.equals(columns[i])) {
                row[i] = file.getName();
            } else if (android.provider.OpenableColumns.SIZE.equals(columns[i])) {
                row[i] = file.length();
            } else {
                row[i] = null;
            }
        }
        cursor.addRow(row);
        return cursor;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection,
                      String[] selectionArgs) {
        return 0;
    }
}
