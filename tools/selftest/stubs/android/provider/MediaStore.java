package android.provider;

import android.net.Uri;

/** Host stub: no downloads provider, so the bundle uses the fallback. */
public class MediaStore {

    public static class MediaColumns {
        public static final String DISPLAY_NAME = "display_name";
        public static final String MIME_TYPE = "mime_type";
        public static final String RELATIVE_PATH = "relative_path";
        public static final String IS_PENDING = "is_pending";
    }

    public static class Downloads {
        public static final Uri EXTERNAL_CONTENT_URI = null;
    }
}
