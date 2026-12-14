package com.kpgc.timerroot;

import android.app.Activity;
import android.os.Bundle;

/**
 * A throwaway foreground process, used to make Shizuku push its binder.
 *
 * Shizuku's server sends the binder to a pid it has not sent to before, at the
 * moment that pid goes foreground. An app that starts the server while it is
 * already in front never produced that transition for its own pid, so it holds
 * no binder. A second pid does produce one - and the binder is addressed to the
 * package, so it lands in the provider, which lives in the main process.
 *
 * The activity is transparent and finishes at once; only its trip to the front
 * matters. It runs in :kick so the main process is not itself resumed again.
 */
public class BinderKickActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        finish();
    }
}
