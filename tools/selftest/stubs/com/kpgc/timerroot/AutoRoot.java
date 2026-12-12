package com.kpgc.timerroot;

import android.content.Context;

/** Host stub: the cross-boot log and the two settings the manifest names. */
final class AutoRoot {
    static String readLog(Context context) {
        return "03-11 02:14:11  boot iteration 1\n";
    }

    static boolean isSamsungMode(Context context) {
        return false;
    }

    static String profileOverride(Context context) {
        return "dirty/x.conf";
    }
}
