package android.content;

import java.util.HashMap;
import java.util.Map;

/** Host stub: an in-memory preferences store, copy-on-edit like the real one. */
public class Prefs implements SharedPreferences {

    private final Map<String, Object> values = new HashMap<>();

    @Override
    public String getString(String key, String fallback) {
        Object v = values.get(key);
        return v == null ? fallback : (String) v;
    }

    @Override
    public int getInt(String key, int fallback) {
        Object v = values.get(key);
        return v == null ? fallback : (Integer) v;
    }

    @Override
    public Editor edit() {
        return new Editor() {
            private final Map<String, Object> next = new HashMap<>(values);

            @Override
            public Editor putString(String key, String value) {
                next.put(key, value);
                return this;
            }

            @Override
            public Editor putInt(String key, int value) {
                next.put(key, value);
                return this;
            }

            @Override
            public Editor remove(String key) {
                next.remove(key);
                return this;
            }

            @Override
            public void apply() {
                values.clear();
                values.putAll(next);
            }
        };
    }
}
