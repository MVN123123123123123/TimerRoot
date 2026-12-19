package com.kpgc.timerroot;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.NotificationManager;
import android.content.ComponentName;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import rikka.shizuku.Shizuku;

/**
 * Front end for CVE-2026-98260 (posix CPU timer UAF).
 *
 * The exploit cannot run in this process (an app is untrusted_app and cannot
 * read /sys/kernel/tracing), so it runs through a Shizuku user service that
 * Shizuku starts as the shell user (uid 2000, u:r:shell:s0).
 */
public class MainActivity extends Activity {

    private static final String TAG = "ChilletLab";
    private static final int REQUEST_CODE = 1001;
    private static final int REQUEST_NOTIFICATIONS = 1002;
    private static final int REQUEST_BOOT_MEDIA = 1003;
    /**
     * Prebuilt exploit for this exact device build. The upstream timer/timer
     * targets a 6.12.69 OnePlus kernel and must not be used here: its timer
     * call site, cred layout and task offsets are all different.
     */
    static final String TIMER_URL =
            "https://github.com/MVN123123123123123/chillets-laboratory/releases/download/bingchiling/timer";
    private static final String TIMER_TARGET = "target=lynx";

    /**
     * Beta builds only (the beta workflow flips this to true): re-download and
     * force-install the rolling beta timer on every run. The shell service
     * keeps any installed protocol-3 binary, so an APK update alone cannot
     * replace a binary that predates an exploit fix. Leave the source value
     * false so main/stable builds never silently switch channels.
     */
    static final boolean AUTO_REFRESH_BETA = false;

    /*
     * Material You 3 color roles, resolved from the activity theme once at
     * startup. On Android 12+ the theme carries the dynamic color overlay
     * applied in onCreate, so these follow the wallpaper palette; on API 30
     * they fall back to the brand-green tokens in colors.xml.
     */
    private int cSurface;
    private int cSurfaceContainerLow;
    private int cSurfaceContainer;
    private int cSurfaceContainerHigh;
    private int cSurfaceContainerHighest;
    private int cOnSurface;
    private int cOnSurfaceVariant;
    private int cOutline;
    private int cOutlineVariant;
    private int cPrimary;
    private int cOnPrimary;
    private int cPrimaryContainer;
    private int cOnPrimaryContainer;
    private int cSecondaryContainer;
    private int cOnSecondaryContainer;
    private int cError;
    private int cErrorContainer;
    private int cOnErrorContainer;

    private static final int TAB_BAR_HEIGHT = 80;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final SimpleDateFormat clock = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private IUserService service;
    private boolean bound;
    /** A bindUserService call is in flight, its callback has not landed yet. */
    private boolean binding;
    private boolean rootOpen;
    private boolean downloading;
    private boolean autoRefreshRunning;
    private static boolean autoRefreshDone;
    private Runnable pendingServiceAction;
    /** True while a Shizuku start attempt owns the button. */
    private boolean shizukuStarting;
    /** The next binder arrival should raise the permission dialog. */
    private boolean askPermissionOnBind;
    /** The binder kick was already tried for this start attempt. */
    private boolean binderKicked;
    /*
     * MaterialAlertDialogBuilder builds the appcompat AlertDialog, not the
     * framework one, and this file already imports the framework type.
     */
    private androidx.appcompat.app.AlertDialog roundTripDialog;

    private LinearLayout statusCard;
    private TextView statusTitle;
    private TextView statusSubtitle;
    private TextView statusBadge;
    private TextView detailModel;
    private TextView detailMode;
    private TextView detailKernel;
    private TextView detailProfile;
    private TextView detailKsud;
    private TextView detailKsu;
    private TextView detailSelinux;
    private TextView detailSeccomp;
    private TextView logText;
    private ScrollView logScroll;
    private LinearLayout homePage;
    private LinearLayout logPage;
    private LinearLayout settingsPage;
    private BottomNavigationView nav;
    private MaterialSwitch autoToggle;
    private MaterialSwitch samsungToggle;
    private MaterialSwitch bootToggle;
    private MaterialSwitch softToggle;
    private MaterialSwitch updateToggle;
    private MaterialSwitch permissiveToggle;
    private MaterialSwitch forceProfileToggle;
    private TextView updateStatus;
    /** Failed-run count and last diagnosis, shown above the export button. */
    private TextView logRunStatus;
    private TextView profileSelection;
    private volatile KernelProfiles.Catalog profileCatalog;
    /** Open picker overlay; GONE unless the profile picker is on screen. */
    private FrameLayout pickerHost;
    /** Settings part shown in the overlay, or null while the index is. */
    private String settingsSubPage;
    private KernelProfiles.Catalog pickerCatalog;
    private String pickerPinned;
    /** The group page being shown, or null while the index is. */
    private List<KernelProfiles.Profile> pickerGroup;
    private String pickerGroupTitle;
    /** Guards the one re-stage attempt per session (see renderProfileSelection). */
    private volatile boolean restageTried;
    private TextView updateBannerTitle;
    private TextView updateBannerDetail;
    private LinearLayout updateBanner;
    private volatile int latestKnownCode;
    private boolean updateChecking;
    /*
     * Stable exploit-binary update reminder and the on-device backup list.
     * Beta builds never run the network check (the workflow patches
     * BinaryUpdateChecker.BINARY_UPDATE_CHECK to false).
     */
    private LinearLayout binaryBanner;
    private TextView binaryBannerTitle;
    private TextView binaryBannerDetail;
    private TextView binaryUpdateStatus;
    private TextView backupStatus;
    private LinearLayout backupList;
    private String installedBinarySha;
    private String latestBinarySha;
    private boolean binaryInfoKnown;
    private int backupLoadGeneration;
    private boolean restoringBackup;
    /** Guards switch state restores so programmatic setChecked() does not
     *  re-trigger the user-facing checked listener. */
    private boolean applyingSwitchState;
    private boolean inShowTab;
    private String installedVersion = "?";
    private String ksud = "-";
    private String ksu = "unknown";
    private String selinux = "-";
    private String seccomp = "-";

    /** Root-dependent Settings action; disabled until a uid-0 path exists. */
    private MaterialButton installChannelButton;
    /** Settings card text: which KernelSU target is chosen and staged. */
    private TextView ksuTargetStatus;
    /** Guards a target download already in flight. */
    private boolean ksuDownloading;

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = IUserService.Stub.asInterface(binder);
            bound = true;
            binding = false;
            addLog("user service connected");
            refreshDetails();
            maybeAutoRefreshBeta();
            loadBackups();
            /*
             * The pin names a file the exploit opens, and an imported one is
             * only a copy in app storage until the service stages it. Stage
             * first, then push the mode and pin, so a freshly connected
             * service never receives a pin for a file that is not there yet.
             */
            restoreImportedProfile(() -> {
                applySamsungModeToService();
                loadProfileCatalog(null);
            });
            if (pendingServiceAction != null) {
                Runnable action = pendingServiceAction;
                pendingServiceAction = null;
                ui.post(action);
            }
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            bound = false;
            binding = false;
            addLog("user service disconnected");
            refreshDetails();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i(TAG, "onCreate");

        /*
         * Material You: on Android 12+ apply the library's dynamic color
         * overlay straight onto the activity theme, so the wallpaper's
         * tonal palette replaces every color role before the UI is built.
         * On API 30 the theme's own brand-green tokens are used unchanged.
         * (Applied directly rather than through DynamicColors: the style is
         * empty below v31 and fully dynamic on v31+, and applyStyle on the
         * activity theme is deterministic.)
         */
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            getTheme().applyStyle(
                    com.google.android.material.R.style
                            .ThemeOverlay_Material3_DynamicColors_Dark, true);
        }
        initColors();

        final FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(cSurface);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(0, insets.getSystemWindowInsetTop(), 0,
                    insets.getSystemWindowInsetBottom());
            return insets;
        });

        homePage = buildHome();
        logPage = buildLog();
        settingsPage = buildSettings();
        logPage.setVisibility(View.GONE);
        settingsPage.setVisibility(View.GONE);

        FrameLayout.LayoutParams fill = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        fill.bottomMargin = dp(TAB_BAR_HEIGHT);
        root.addView(homePage, fill);
        root.addView(logPage, fill);
        root.addView(settingsPage, fill);

        BottomNavigationView bottom = buildBottomNav();
        FrameLayout.LayoutParams barParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM);
        root.addView(bottom, barParams);

        /*
         * The profile picker is an overlay rather than a dialog: it covers
         * the tabs, and Back means "up one page" while it is open.
         */
        pickerHost = new FrameLayout(this);
        pickerHost.setBackgroundColor(cSurface);
        pickerHost.setVisibility(View.GONE);
        pickerHost.setClickable(true);
        root.addView(pickerHost, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        setContentView(root);
        attachShizukuListeners();
        showTab(0);
        refreshDetails();
        addLog("Chillet's Laboratory ready");
        maybeOfferLogBundle();
        updateAutoRootUi();
        updateUpdateUi();
        maybeAutoCheckUpdates();
        if (AUTO_REFRESH_BETA) {
            /* Beta builds bind through the refresh path (it retries from
             * onServiceConnected); avoid a second bindUserService call here. */
            maybeAutoRefreshBeta();
        } else if (safePing() && safePermission() == 0 && !binding && !bound) {
            /* The sticky binder listener has already connected us if the
             * binder was there at attach time; bindService() twice would leave
             * two connections for one service. */
            bindService();
        }
    }

    /**
     * MainActivity is the only place the user can start Shizuku from, so it
     * has to notice the binder arriving late. Without these listeners
     * pingBinder() stays false for the whole process after a start: the
     * Shizuku server pushes a binder only when a uid goes idle -> active or an
     * app process starts, and a start triggered from inside this activity does
     * neither.
     */
    private void attachShizukuListeners() {
        try {
            Shizuku.addBinderReceivedListenerSticky(binderReceivedListener);
            Shizuku.addBinderDeadListener(binderDeadListener);
            Shizuku.addRequestPermissionResultListener(permissionListener);
        } catch (Throwable t) {
            addLog("Shizuku listeners unavailable: " + t);
        }
    }

    /**
     * Binds the user service when the binder is there and access is granted.
     * Everything queued waits for this: onServiceConnected() runs the pending
     * action, and the service-connected callback is the single place that
     * happens.
     */
    private void bindIfReady() {
        if (!safePing() || safePermission() != 0) {
            return;
        }
        if (service == null && !bound && !binding) {
            bindService();
        }
    }

    private void requestShizukuPermission() {
        try {
            Shizuku.requestPermission(REQUEST_CODE);
            addLog("permission requested");
        } catch (Throwable t) {
            addLog("permission request failed: " + t);
        }
    }

    private final Shizuku.OnBinderReceivedListener binderReceivedListener = () -> {
        addLog("Shizuku binder received");
        dismissRoundTripDialog();
        refreshDetails();
        /*
         * The permission dialog only appears when a button asked for it: a
         * sticky call at activity start would otherwise prompt on every launch
         * just because the server happens to be alive.
         */
        if (askPermissionOnBind && safePermission() != 0) {
            askPermissionOnBind = false;
            requestShizukuPermission();
            return;
        }
        bindIfReady();
    };

    private final Shizuku.OnBinderDeadListener binderDeadListener = () -> {
        addLog("Shizuku binder lost");
        binding = false;
        bound = false;
        service = null;
        pendingServiceAction = null;
        refreshDetails();
    };

    private final Shizuku.OnRequestPermissionResultListener permissionListener =
            (code, grantResult) -> {
                boolean granted = grantResult == PackageManager.PERMISSION_GRANTED;
                addLog("Shizuku permission " + (granted ? "granted" : "denied"));
                toast(granted ? "Shizuku access granted" : "Shizuku access denied");
                if (granted) {
                    bindIfReady();
                } else {
                    // Nothing queued behind a permission that was refused can
                    // run; say so now instead of leaving it to a timeout.
                    if (pendingServiceAction != null) {
                        pendingServiceAction = null;
                        toast("Shizuku access is required for that");
                    }
                }
            };

    // ------------------------------------------------------------------ UI

    private LinearLayout buildHome() {
        LinearLayout page = page();

        LinearLayout body = scrollBody(page);
        body.addView(brandHeader("temp-root lab · root shell & KernelSU"));

        body.addView(spacer(20));
        updateBanner = buildUpdateBanner();
        updateBanner.setVisibility(View.GONE);
        body.addView(updateBanner);

        binaryBanner = buildBinaryUpdateBanner();
        binaryBanner.setVisibility(View.GONE);
        LinearLayout.LayoutParams binaryBannerParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        binaryBannerParams.topMargin = dp(10);
        body.addView(binaryBanner, binaryBannerParams);

        body.addView(spacer(20));

        statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.HORIZONTAL);
        statusCard.setGravity(Gravity.CENTER_VERTICAL);
        statusCard.setPadding(dp(20), dp(20), dp(20), dp(20));
        statusCard.setBackground(cardBackground(cSurfaceContainer));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView label = new TextView(this);
        label.setText("STATUS");
        label.setTextColor(cOnSurfaceVariant);
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        label.setTypeface(Typeface.DEFAULT_BOLD);
        label.setLetterSpacing(0.16f);
        statusTitle = new TextView(this);
        statusTitle.setText("Not connected");
        statusTitle.setTextColor(cOnSurface);
        statusTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        statusTitle.setTypeface(Typeface.DEFAULT_BOLD);
        statusSubtitle = new TextView(this);
        statusSubtitle.setText("Start Shizuku first");
        statusSubtitle.setTextColor(cOnSurfaceVariant);
        statusSubtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        statusSubtitle.setLineSpacing(dp(2), 1f);
        texts.addView(label);
        texts.addView(spacer(6));
        texts.addView(statusTitle);
        texts.addView(spacer(4));
        texts.addView(statusSubtitle);
        statusCard.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        statusBadge = new TextView(this);
        statusBadge.setGravity(Gravity.CENTER);
        statusBadge.setMinWidth(dp(58));
        statusBadge.setMinHeight(dp(58));
        statusBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        statusBadge.setTypeface(Typeface.DEFAULT_BOLD);
        LinearLayout.LayoutParams badgeParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        badgeParams.leftMargin = dp(14);
        statusCard.addView(statusBadge, badgeParams);
        body.addView(statusCard);

        addSection(body, "Actions");
        body.addView(primaryButton("Get root shell", v -> confirmRoot()));
        body.addView(spacer(10));
        body.addView(secondaryButton("Load KernelSU", v -> confirmKsu()));
        body.addView(spacer(10));
        body.addView(dangerButton("Stop root", v -> stopRoot()));

        addSection(body, "Device");
        LinearLayout details = card();
        detailMode = addRow(details, "MODE", "-", true);
        detailModel = addRow(details, "MODEL", "-", true);
        detailKernel = addRow(details, "KERNEL", "-", true);
        detailProfile = addRow(details, "PROFILE", "-", true);
        detailKsud = addRow(details, "KSUD", "-", true);
        detailKsu = addRow(details, "KERNELSU", "-", true);
        detailSelinux = addRow(details, "SELINUX", "-", true);
        detailSeccomp = addRow(details, "SECCOMP", "-", false);
        body.addView(details);

        addSection(body, "Tools");
        body.addView(buttonRow(
                compactButton("Shizuku", v -> showShizuku()),
                compactButton("Diagnose", v -> run("ids", "ids"))));
        body.addView(spacer(10));
        body.addView(compactButton("Device debug log", v -> showDebugLog()));

        body.addView(spacer(24));
        body.addView(hintCard("First run: start Shizuku, grant access, then press "
                + "Get root shell. Prepare or download the exploit binary under Settings."));

        return page;
    }

    /*
     * The five Settings parts. The page itself is an index; each part opens
     * as a full page in the same overlay the profile picker uses, so Back
     * means "up one page" everywhere in Settings.
     */
    private static final String SETTINGS_EXPLOIT = "exploit";
    private static final String SETTINGS_PROFILE = "profile";
    private static final String SETTINGS_ROOT = "root";
    private static final String SETTINGS_MISC = "misc";
    private static final String SETTINGS_ABOUT = "about";

    private LinearLayout buildSettings() {
        LinearLayout page = page();

        LinearLayout body = scrollBody(page);
        body.addView(pageHeader("Settings",
                "Exploit, profiles, root and maintenance"));

        body.addView(spacer(14));
        body.addView(settingsRow("Exploit settings",
                "Binary, downloads, Shizuku access and binary backups",
                SETTINGS_EXPLOIT));
        body.addView(spacer(10));
        body.addView(settingsRow("Profile settings",
                "Kernel profile, Samsung mode and force profile",
                SETTINGS_PROFILE));
        body.addView(spacer(10));
        body.addView(settingsRow("Root settings",
                "Auto-root, SELinux, restarts and module recovery",
                SETTINGS_ROOT));
        body.addView(spacer(10));
        body.addView(settingsRow("Misc",
                "Boot screen, logs and updates",
                SETTINGS_MISC));
        body.addView(spacer(10));
        body.addView(settingsRow("About",
                "Oh that me? Pure aura",
                SETTINGS_ABOUT));

        body.addView(spacer(28));
        TextView footer = new TextView(this);
        footer.setText("Chillet's Laboratory " + versionName());
        footer.setTextColor(cOnSurfaceVariant);
        footer.setAlpha(0.6f);
        footer.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        footer.setGravity(Gravity.CENTER);
        body.addView(footer);
        body.addView(spacer(8));

        return page;
    }

    /** One tappable entry on the Settings index. */
    private LinearLayout settingsRow(String title, String summary, String key) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(18), dp(16), dp(18), dp(16));
        row.setMinimumHeight(dp(72));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView name = new TextView(this);
        name.setText(title);
        name.setTextColor(cOnSurface);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        texts.addView(name);

        TextView sub = new TextView(this);
        sub.setText(summary);
        sub.setTextColor(cOnSurfaceVariant);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        sub.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams subParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        subParams.topMargin = dp(3);
        texts.addView(sub, subParams);
        row.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView chevron = new TextView(this);
        chevron.setText("\u203a");
        chevron.setTextColor(cOnSurfaceVariant);
        chevron.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        chevron.setPadding(dp(12), 0, 0, 0);
        row.addView(chevron);

        row.setBackground(new RippleDrawable(
                ColorStateList.valueOf((cOnSurface & 0x00FFFFFF) | 0x1F000000),
                roundRect(cSurfaceContainer, 20, 0),
                roundRect(cOnSurface, 20, 0)));
        row.setOnClickListener(v -> openSettingsSub(key));
        return row;
    }

    // ------------------------------------------------- settings sub-pages

    private void openSettingsSub(String key) {
        settingsSubPage = key;
        renderSettingsSub();
        if (nav != null) {
            nav.setVisibility(View.GONE);
        }
        pickerHost.setVisibility(View.VISIBLE);
    }

    private void renderSettingsSub() {
        String key = settingsSubPage;
        if (key == null) {
            return;
        }
        String title;
        String subtitle;
        if (SETTINGS_EXPLOIT.equals(key)) {
            title = "Exploit settings";
            subtitle = "Binary, access and backups";
        } else if (SETTINGS_PROFILE.equals(key)) {
            title = "Profile settings";
            subtitle = "Which kernel offsets the exploit uses";
        } else if (SETTINGS_ROOT.equals(key)) {
            title = "Root settings";
            subtitle = "Automation, SELinux and restarts";
        } else if (SETTINGS_MISC.equals(key)) {
            title = "Misc";
            subtitle = "Boot screen, logs and updates";
        } else {
            title = "About";
            subtitle = "pure aura";
        }

        LinearLayout page = pickerPage();
        page.addView(pickerHeader(this::closeSettingsSub, "Settings", title,
                subtitle, this::closeSettingsSub));
        LinearLayout body = pickerBody(page);
        if (SETTINGS_EXPLOIT.equals(key)) {
            buildExploitSettings(body);
            loadBackups();
        } else if (SETTINGS_PROFILE.equals(key)) {
            buildProfileSettings(body);
        } else if (SETTINGS_ROOT.equals(key)) {
            buildRootSettings(body);
        } else if (SETTINGS_MISC.equals(key)) {
            buildMiscSettings(body);
            updateUpdateUi();
            updateBinaryUpdateUi();
            updateLogRunStatus();
        } else {
            buildAboutSettings(body);
        }
    }

    private void closeSettingsSub() {
        settingsSubPage = null;
        if (pickerHost != null) {
            pickerHost.setVisibility(View.GONE);
        }
        if (nav != null) {
            nav.setVisibility(View.VISIBLE);
        }
    }

    private void buildExploitSettings(LinearLayout body) {
        addSection(body, "Shizuku");
        LinearLayout shizuku = paddedCard();
        shizuku.addView(bodyText("Shizuku runs the exploit as the shell user. "
                + "Start it from its app, then grant Chillet's Laboratory access here."));
        shizuku.addView(spacer(14));
        shizuku.addView(compactButton("Check & grant access", v -> showShizuku()));
        body.addView(shizuku);

        addSection(body, "Exploit binary");
        LinearLayout exploit = paddedCard();
        exploit.addView(bodyText("The binary is built for this kernel. Prepare "
                + "installs the copy bundled in the APK (replacing any newer "
                + "download); Download fetches the latest build from GitHub. "
                + "Change exploit installs a timer binary you pick or download "
                + "from a URL, for an exploit newer than the app ships. "
                + "Auto-root keeps the installed binary and only refreshes the "
                + "profiles. The last 10 distinct binaries are kept on the "
                + "device, so a bad update can be rolled back here."));
        exploit.addView(spacer(14));
        exploit.addView(buttonRow(
                compactButton("Prepare binary", v -> prepare()),
                compactButton("Download exploit", v -> downloadTimer())));
        exploit.addView(spacer(10));
        exploit.addView(secondaryButton("Change exploit",
                v -> showChangeExploit()));
        body.addView(exploit);

        addSection(body, "Binary backups");
        LinearLayout backups = paddedCard();
        backupStatus = bodyText("Connect Shizuku to read the saved binaries.");
        backups.addView(backupStatus);
        backups.addView(spacer(12));
        backupList = new LinearLayout(this);
        backupList.setOrientation(LinearLayout.VERTICAL);
        backups.addView(backupList);
        body.addView(backups);
        body.addView(spacer(10));
        body.addView(compactButton("Refresh backups", v -> loadBackups()));
    }

    private void buildProfileSettings(LinearLayout body) {
        addSection(body, "Device mode");
        LinearLayout samsungCard = card();
        samsungToggle = addToggleRow(samsungCard, "Samsung mode",
                "DEFEX/KDP chain for Samsung kernels (auto-detected)",
                (b, on) -> applySamsungMode(on));
        body.addView(samsungCard);
        body.addView(spacer(10));
        body.addView(compactButton("Use automatic detection",
                v -> useAutoSamsungMode()));
        body.addView(spacer(12));
        body.addView(hintCard("Samsung mode is selected automatically on "
                + "Samsung devices. It clears the DEFEX creds hash and execs a"
                + " KernelSU `ksud` through a KDP-safe mount. A different"
                + " KernelSU manager is rejected. Turn it off to use the"
                + " generic profile on a Samsung device, or on to try the"
                + " Samsung chain elsewhere."));

        addSection(body, "KernelSU manager");
        LinearLayout ksuCard = paddedCard();
        ksuTargetStatus = bodyText(ksuTargetSummary());
        ksuCard.addView(ksuTargetStatus);
        ksuCard.addView(spacer(12));
        ksuCard.addView(buttonRow(
                compactButton("Choose target", v -> showKsuTargetPicker()),
                compactButton("Download pair", v -> downloadKsuPair())));
        body.addView(ksuCard);
        body.addView(spacer(12));
        body.addView(hintCard("A Samsung KernelSU module only accepts the"
                + " manager whose signing certificate it was built against,"
                + " and both published managers share the app id"
                + " me.weishu.kernelsu. Choose which one this phone runs; the"
                + " app then downloads the ksud built for that manager and this"
                + " exact kernel build. Nothing is guessed and nothing is"
                + " bundled in the APK."));

        addSection(body, "Kernel profile");
        LinearLayout profileCard = paddedCard();
        profileCard.addView(bodyText("The exploit reads every kernel offset "
                + "from a per-build profile. Normally the app picks the one "
                + "whose release matches uname -r. Some kernels cannot be told "
                + "apart that way - a vendor build tagged \"maybe-dirty\", or "
                + "several Samsung models sharing one 6.1.162 release - so "
                + "choose the profile yourself."));
        profileCard.addView(spacer(12));
        profileSelection = bodyText("Connect Shizuku to list the profiles.");
        profileCard.addView(profileSelection);
        profileCard.addView(spacer(12));
        profileCard.addView(buttonRow(
                compactButton("Choose profile", v -> showProfilePicker()),
                compactButton("Automatic", v -> useAutomaticProfile())));
        profileCard.addView(spacer(10));
        profileCard.addView(buttonRow(
                compactButton("Import profile", v -> pickProfileFile()),
                compactButton("Remove import", v -> removeImportedProfile())));
        body.addView(profileCard);
        body.addView(spacer(12));
        body.addView(hintCard("A chosen profile overrides Samsung mode and every "
                + "device check: it is the profile the exploit is handed. Any "
                + "mismatch is logged instead of blocked, and the binary still "
                + "refuses a profile whose release or page size cannot load. "
                + "Automatic selection is fail-closed.\n\n"
                + "Import adds one .conf from storage for a kernel the app "
                + "does not ship yet, so a new build can be tried without a "
                + "new APK. It is checked against the same required fields "
                + "the exploit enforces before it is accepted."));

        body.addView(spacer(12));
        LinearLayout forceCard = card();
        forceProfileToggle = addToggleRow(forceCard, "Force profile",
                "Run even when the profile does not match this kernel",
                (b, on) -> applyForceProfile(on));
        body.addView(forceCard);
        body.addView(spacer(12));
        body.addView(hintCard("With this on, the exploit logs a profile"
                + " mismatch and then runs anyway, instead of refusing the"
                + " profile. It is what you want when trying a build on a"
                + " device nobody has ported yet, or when reproducing a"
                + " failure with a deliberately wrong profile.\n\n"
                + "What it cannot skip: a profile missing a required field,"
                + " a slab size that is not page_size << slab_order, or a"
                + " timer site that does not fit the 21-bit filter. Those"
                + " profiles cannot describe a plant at all, so they are"
                + " still refused - forcing past them would write outside the"
                + " object it just freed rather than fail cleanly.\n\n"
                + "A profile whose offsets belong to another kernel will"
                + " usually miss the slab and stop. The log says which gates"
                + " were skipped."));

        updateAutoRootUi();
        loadProfileCatalog(null);
    }

    private void buildRootSettings(LinearLayout body) {
        addSection(body, "Auto-root");
        LinearLayout autoCard = card();
        autoToggle = addToggleRow(autoCard, "Auto-root",
                "Run the exploit on every boot", (b, on) -> applyAutoRoot(on));
        body.addView(autoCard);
        body.addView(spacer(10));
        installChannelButton = compactButton("Install channel", v -> installChannel());
        // Single-color tints ignore setEnabled(false); give this button
        // explicit disabled-state colors so the gate is visible to the user.
        installChannelButton.setBackgroundTintList(new ColorStateList(
                new int[][]{{-android.R.attr.state_enabled}, {}},
                new int[]{cSurfaceContainerHighest, cSecondaryContainer}));
        installChannelButton.setTextColor(new ColorStateList(
                new int[][]{{-android.R.attr.state_enabled}, {}},
                new int[]{cOnSurfaceVariant, cOnSecondaryContainer}));
        installChannelButton.setEnabled(rootAvailable());
        body.addView(buttonRow(
                compactButton("Run now", v -> confirmAutoRootNow()),
                installChannelButton));
        body.addView(spacer(10));
        body.addView(buttonRow(
                compactButton("View auto-root log", v -> showAutoRootLog()),
                compactButton("View debug log", v -> showDebugLog())));
        body.addView(spacer(12));
        body.addView(hintCard("Auto-root reruns the exploit once per real boot. "
                + "Install the channel once so later boots can reach Shizuku without "
                + "Wi-Fi; unlocking is still required. Install channel needs an "
                + "active root shell or KernelSU - get root first."));

        addSection(body, "SELinux");
        LinearLayout permissiveCard = card();
        permissiveToggle = addToggleRow(permissiveCard, "Keep SELinux permissive",
                "Re-apply setenforce 0 through su after KernelSU loads",
                (b, on) -> applyKeepPermissive(on));
        body.addView(permissiveCard);
        body.addView(spacer(12));
        body.addView(hintCard("KernelSU's module init forces SELinux back to "
                + "Enforcing about half a second after it late-loads, which "
                + "overwrites the exploit's own write. With this on, Chillet's Laboratory "
                + "runs setenforce 0 through su and confirms it afterwards. "
                + "Turn it off to leave the kernel at whatever state KernelSU "
                + "settles on; the exploit's own permissive write still happens. "
                + "Does not affect Samsung mode, which leaves SELinux to ksud."));

        addSection(body, "Restart");
        LinearLayout softCard = card();
        softToggle = addToggleRow(softCard, "Auto soft restart",
                "Restart Android after a successful root",
                (b, on) -> applySoftRestart(on));
        body.addView(softCard);
        body.addView(spacer(10));
        body.addView(secondaryButton("Restart Android", v -> confirmSoftRestart()));
        body.addView(spacer(10));
        body.addView(dangerButton("Reboot device", v -> reboot()));
        body.addView(spacer(12));
        body.addView(hintCard("A soft restart keeps the kernel and root alive while "
                + "reloading modules and Zygisk. It closes every app and takes about a minute."));

        addSection(body, "Recovery");
        LinearLayout recoveryCard = paddedCard();
        recoveryCard.addView(bodyText("Disables every KernelSU module by writing "
                + "the module system's \"disable\" marker into /data/adb/modules. "
                + "Nothing is deleted: remove a marker to bring that module back. "
                + "If no uid 0 path is open it gets a root shell first - KernelSU "
                + "does not have to be loaded for that, the exploit's own root "
                + "shell will do. Use it when a module breaks the boot after root "
                + "is loaded - the Vector daemon restarting zygote is the known "
                + "one. Reboot afterwards to unload the modules that are already "
                + "running."));
        recoveryCard.addView(spacer(14));
        recoveryCard.addView(dangerButton("Disable all modules",
                v -> confirmRecovery()));
        body.addView(recoveryCard);

        updateAutoRootUi();
    }

    private void buildMiscSettings(LinearLayout body) {
        addSection(body, "Boot screen");
        LinearLayout bootCard = card();
        bootToggle = addToggleRow(bootCard, "Boot status screen",
                "Show progress over the lock screen", (b, on) -> applyBootUi(on));
        body.addView(bootCard);
        body.addView(spacer(10));
        body.addView(buttonRow(
                compactButton("Background", v -> pickBootMedia()),
                compactButton("Preview", v -> previewBootUi())));
        body.addView(spacer(10));
        body.addView(buttonRow(
                compactButton("Allow overlay", v -> requestOverlay()),
                compactButton("Full-screen", v -> requestFullScreen())));
        body.addView(spacer(10));
        body.addView(compactButton("Clear background", v -> clearBootMedia()));
        body.addView(spacer(12));
        body.addView(hintCard("The background is copied into device-protected "
                + "storage, so it can be shown while the device is still locked."));

        addSection(body, "Logs");
        LinearLayout logsCard = paddedCard();
        logsCard.addView(bodyText("Chillet's Laboratory keeps every log it writes on the"
                + " phone. \"Export logs\" packs them into one zip to attach to a"
                + " GitHub issue, which is how a broken kernel profile or a failed"
                + " boot gets looked at."));
        logsCard.addView(spacer(14));
        logsCard.addView(bodyText("Serials, IMEIs, MAC addresses and 15-digit"
                + " numbers are redacted on the way in. Nothing is uploaded: the"
                + " zip is written to Downloads, and Share hands it to another"
                + " app when Downloads is not writable."));
        body.addView(logsCard);
        body.addView(spacer(10));
        logRunStatus = bodyText("-");
        LinearLayout logRunCard = paddedCard();
        logRunCard.addView(logRunStatus);
        body.addView(logRunCard);
        body.addView(spacer(10));
        body.addView(secondaryButton("Export logs", v -> exportLogs()));
        body.addView(spacer(10));
        body.addView(bodyText("The prompt for this appears on its own after a"
                + " structural failure, or after more than "
                + RunDiagnostics.FAILED_RUN_PROMPT_AFTER + " failed runs in a row."));

        addSection(body, "Updates");
        LinearLayout updateCard = card();
        updateToggle = addToggleRow(updateCard, "Check for updates",
                "Look for a newer build once a day",
                (b, on) -> applyAutoUpdate(on));
        body.addView(updateCard);
        body.addView(spacer(10));
        updateStatus = bodyText("Not checked yet.");
        binaryUpdateStatus = bodyText("Exploit binary: not checked yet.");
        LinearLayout statusCardUpdate = paddedCard();
        statusCardUpdate.addView(updateStatus);
        statusCardUpdate.addView(spacer(8));
        statusCardUpdate.addView(binaryUpdateStatus);
        body.addView(statusCardUpdate);
        body.addView(spacer(10));
        body.addView(buttonRow(
                compactButton("Check now", v -> checkForUpdates()),
                compactButton("Open releases", v -> openReleases())));
    }

    private void buildAboutSettings(LinearLayout body) {
        addSection(body, "Chillet's Laboratory");
        LinearLayout info = card();
        addRow(info, "VERSION", versionName(), true);
        addRow(info, "PACKAGE", getPackageName(), true);
        body.addView(info);
        body.addView(spacer(12));
        body.addView(hintCard("Project's owner: MVN123123123123123 (github) or ddiieeddii (XDA), phobochienxu (discord)"));
        body.addView(spacer(12));
        body.addView(hintCard("Project's co-owner: Chillet, on the Palpagos Islands"));
        body.addView(spacer(12));
        body.addView(hintCard("Project's maintainer: Niko, on the desolated world "));

        addSection(body, "Links");
        LinearLayout links = paddedCard();
        links.addView(bodyText("Downloads, release notes and the issue tracker "
                + "live in the project repository. A kernel that is not ported "
                + "yet can be added with Import profile under Profile settings."));
        links.addView(spacer(12));
        links.addView(buttonRow(
                compactButton("Open releases", v -> openReleases()),
                compactButton("Report an issue", v -> openNewIssue())));
        body.addView(links);

        addSection(body, "Credits");
        body.addView(hintCard("KernelSU and the ksud builds it hands out are the "
                + "work of their respective projects; Shizuku by Rikka."));
    }


    private LinearLayout buildLog() {
        LinearLayout page = page();
        page.setPadding(dp(20), dp(16), dp(20), dp(16));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("Log");
        title.setTextColor(cOnSurface);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 30);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        TextView subtitle = new TextView(this);
        subtitle.setText("App and shell service activity");
        subtitle.setTextColor(cOnSurfaceVariant);
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        titles.addView(title);
        titles.addView(subtitle);
        header.addView(titles, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(compactButton("Copy", v -> copyLog()),
                new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
        header.addView(hspace(8));
        header.addView(compactButton("Clear", v -> {
            logText.setText("");
            addLog("log cleared");
        }), new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        page.addView(header);
        page.addView(spacer(16));

        logText = new TextView(this);
        logText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        logText.setTypeface(Typeface.MONOSPACE);
        logText.setTextColor(cOnSurfaceVariant);
        logText.setTextIsSelectable(true);
        logText.setLineSpacing(dp(2), 1f);
        logScroll = new ScrollView(this);
        logScroll.setFillViewport(true);
        logScroll.setVerticalScrollBarEnabled(false);
        LinearLayout card = card();
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.addView(logText);
        logScroll.addView(card, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        page.addView(logScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return page;
    }

    /**
     * Material 3 navigation bar: surface container background, pill-shaped
     * active indicator in the secondary container color and tinted icons,
     * painted from the resolved tokens so the bar matches the rest of the
     * UI in every wallpaper palette.
     */
    private BottomNavigationView buildBottomNav() {
        BottomNavigationView bar = new BottomNavigationView(this);
        bar.getMenu()
                .add(0, 1, 0, "Home")
                .setIcon(R.drawable.ic_home);
        bar.getMenu()
                .add(0, 2, 0, "Log")
                .setIcon(R.drawable.ic_log);
        bar.getMenu()
                .add(0, 3, 0, "Settings")
                .setIcon(R.drawable.ic_settings);
        bar.setOnItemSelectedListener(item -> {
            showTab((int) item.getItemId() - 1);
            return true;
        });
        bar.setBackgroundColor(cSurfaceContainer);
        int[][] states = {{android.R.attr.state_checked}, {}};
        int[] labelColors = {cOnSurface, cOnSurfaceVariant};
        ColorStateList tint = new ColorStateList(states, labelColors);
        bar.setItemIconTintList(tint);
        bar.setItemTextColor(tint);
        bar.setItemActiveIndicatorColor(ColorStateList.valueOf(cSecondaryContainer));
        bar.setItemRippleColor(ColorStateList.valueOf(
                (cOnSurface & 0x00FFFFFF) | 0x1F000000));
        nav = bar;
        return bar;
    }

    /**
     * Back closes the picker one page at a time. Android 13+ would otherwise
     * finish the activity through the predictive-back dispatcher, which is why
     * the manifest opts MainActivity out of it.
     */
    @Override
    public void onBackPressed() {
        if (pickerHost == null || pickerHost.getVisibility() != View.VISIBLE) {
            super.onBackPressed();
            return;
        }
        if (pickerGroup != null) {
            renderPickerIndex();
        } else if (pickerCatalog != null) {
            closeProfilePicker();
        } else if (settingsSubPage != null) {
            closeSettingsSub();
        } else {
            super.onBackPressed();
        }
    }

    private void showTab(int index) {
        if (inShowTab) {
            return;
        }
        inShowTab = true;
        homePage.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        logPage.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        settingsPage.setVisibility(index == 2 ? View.VISIBLE : View.GONE);
        try {
            if (nav != null && nav.getSelectedItemId() != index + 1) {
                nav.setSelectedItemId(index + 1);
            }
        } finally {
            inShowTab = false;
        }
    }

    // ------------------------------------------------------------ widgets

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density);
    }

    /** Resolves the Material You color roles from the (dynamic) theme. */
    private void initColors() {
        cSurface = token(com.google.android.material.R.attr.colorSurface);
        cSurfaceContainerLow = token(
                com.google.android.material.R.attr.colorSurfaceContainerLow);
        cSurfaceContainer = token(
                com.google.android.material.R.attr.colorSurfaceContainer);
        cSurfaceContainerHigh = token(
                com.google.android.material.R.attr.colorSurfaceContainerHigh);
        cSurfaceContainerHighest = token(
                com.google.android.material.R.attr.colorSurfaceContainerHighest);
        cOnSurface = token(com.google.android.material.R.attr.colorOnSurface);
        cOnSurfaceVariant = token(
                com.google.android.material.R.attr.colorOnSurfaceVariant);
        cOutline = token(com.google.android.material.R.attr.colorOutline);
        cOutlineVariant = token(
                com.google.android.material.R.attr.colorOutlineVariant);
        cPrimary = token(com.google.android.material.R.attr.colorPrimary);
        cOnPrimary = token(com.google.android.material.R.attr.colorOnPrimary);
        cPrimaryContainer = token(
                com.google.android.material.R.attr.colorPrimaryContainer);
        cOnPrimaryContainer = token(
                com.google.android.material.R.attr.colorOnPrimaryContainer);
        cSecondaryContainer = token(
                com.google.android.material.R.attr.colorSecondaryContainer);
        cOnSecondaryContainer = token(
                com.google.android.material.R.attr.colorOnSecondaryContainer);
        cError = token(com.google.android.material.R.attr.colorError);
        cErrorContainer = token(
                com.google.android.material.R.attr.colorErrorContainer);
        cOnErrorContainer = token(
                com.google.android.material.R.attr.colorOnErrorContainer);
    }

    private int token(int attr) {
        TypedValue value = new TypedValue();
        if (!getTheme().resolveAttribute(attr, value, true)) {
            return 0xFFFFFFFF;
        }
        return value.data;
    }

    private LinearLayout page() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(cSurface);
        return page;
    }

    private LinearLayout scrollBody(LinearLayout page) {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setVerticalScrollBarEnabled(false);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(20), dp(16), dp(20), dp(28));
        scroll.addView(body, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        page.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        return body;
    }

    /**
     * Home header. The title uses the pal's rounded display face and blue
     * gradient; the Settings header keeps the ordinary Material type.
     */
    private LinearLayout brandHeader(String subtitle) {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        AppTitleView name = new AppTitleView(this);
        name.setText("Chillet's Laboratory");
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 34);
        TextView sub = new TextView(this);
        sub.setText(subtitle);
        sub.setTextColor(cOnSurfaceVariant);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        sub.setLineSpacing(dp(2), 1f);
        header.addView(name);
        header.addView(spacer(6));
        header.addView(sub);
        return header;
    }

    private LinearLayout pageHeader(String title, String subtitle) {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        TextView name = new TextView(this);
        name.setText(title);
        name.setTextColor(cOnSurface);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 30);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        TextView sub = new TextView(this);
        sub.setText(subtitle);
        sub.setTextColor(cOnSurfaceVariant);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        sub.setLineSpacing(dp(2), 1f);
        header.addView(name);
        header.addView(spacer(6));
        header.addView(sub);
        return header;
    }

    private View spacer(int height) {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(height)));
        return view;
    }

    private View hspace(int width) {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(dp(width), 1));
        return view;
    }

    private TextView sectionLabel(String text) {
        TextView view = new TextView(this);
        view.setText(text.toUpperCase(Locale.US));
        view.setTextColor(cOnSurfaceVariant);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        view.setLetterSpacing(0.14f);
        return view;
    }

    private void addSection(LinearLayout body, String title) {
        body.addView(spacer(26));
        body.addView(sectionLabel(title));
        body.addView(spacer(10));
    }

    private LinearLayout card() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(cardBackground(cSurfaceContainer));
        return card;
    }

    private LinearLayout paddedCard() {
        LinearLayout card = card();
        card.setPadding(dp(18), dp(18), dp(18), dp(18));
        return card;
    }

    /** M3 filled tonal card: surface container low, soft 20dp corners. */
    private LinearLayout hintCard(String text) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(cSurfaceContainerLow);
        bg.setCornerRadius(dp(20));
        bg.setStroke(dp(1), cOutlineVariant);
        card.setBackground(bg);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        card.addView(bodyText(text));
        return card;
    }

    /**
     * Tonal banner on Home announcing a newer release, painted with the
     * secondary container role. Hidden until a check actually finds one, so
     * Home stays unchanged for most users.
     */
    private LinearLayout buildUpdateBanner() {
        LinearLayout banner = new LinearLayout(this);
        banner.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(cSecondaryContainer);
        bg.setCornerRadius(dp(20));
        banner.setBackground(bg);
        banner.setPadding(dp(18), dp(16), dp(18), dp(16));

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        updateBannerTitle = new TextView(this);
        updateBannerTitle.setText("Update available");
        updateBannerTitle.setTextColor(cOnSecondaryContainer);
        updateBannerTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        updateBannerTitle.setTypeface(Typeface.DEFAULT_BOLD);
        updateBannerDetail = new TextView(this);
        updateBannerDetail.setText("");
        updateBannerDetail.setTextColor(cOnSecondaryContainer);
        updateBannerDetail.setAlpha(0.8f);
        updateBannerDetail.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        updateBannerDetail.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams detailParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        detailParams.topMargin = dp(3);
        texts.addView(updateBannerTitle);
        texts.addView(updateBannerDetail, detailParams);
        top.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView dismiss = new TextView(this);
        dismiss.setText("Dismiss");
        dismiss.setTextColor(cOnSecondaryContainer);
        dismiss.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        dismiss.setTypeface(Typeface.DEFAULT_BOLD);
        dismiss.setGravity(Gravity.CENTER);
        dismiss.setPadding(dp(12), dp(8), dp(12), dp(8));
        dismiss.setBackground(pressable(roundRect(cSecondaryContainer, 14, 0)));
        dismiss.setOnClickListener(v -> {
            if (latestKnownCode > 0) {
                UpdateChecker.dismiss(this, latestKnownCode);
            }
            updateBanner.setVisibility(View.GONE);
        });
        top.addView(dismiss, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        banner.addView(top);

        banner.addView(spacer(14));
        banner.addView(primaryButton("Get the update", v -> openReleases()));
        return banner;
    }

    /**
     * Stable-only reminder that the published exploit binary differs from the
     * installed one. It never installs by itself: the button starts the same
     * Download exploit action the user would run from Settings.
     */
    private LinearLayout buildBinaryUpdateBanner() {
        LinearLayout banner = new LinearLayout(this);
        banner.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(cSurfaceContainerHigh);
        bg.setCornerRadius(dp(20));
        banner.setBackground(bg);
        banner.setPadding(dp(18), dp(16), dp(18), dp(16));

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        binaryBannerTitle = new TextView(this);
        binaryBannerTitle.setText("Exploit binary update available");
        binaryBannerTitle.setTextColor(cOnSurface);
        binaryBannerTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        binaryBannerTitle.setTypeface(Typeface.DEFAULT_BOLD);
        binaryBannerDetail = new TextView(this);
        binaryBannerDetail.setText("");
        binaryBannerDetail.setTextColor(cOnSurfaceVariant);
        binaryBannerDetail.setAlpha(0.85f);
        binaryBannerDetail.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        binaryBannerDetail.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams detailParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        detailParams.topMargin = dp(3);
        texts.addView(binaryBannerTitle);
        texts.addView(binaryBannerDetail, detailParams);
        top.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView dismiss = new TextView(this);
        dismiss.setText("Dismiss");
        dismiss.setTextColor(cOnSecondaryContainer);
        dismiss.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        dismiss.setTypeface(Typeface.DEFAULT_BOLD);
        dismiss.setGravity(Gravity.CENTER);
        dismiss.setPadding(dp(12), dp(8), dp(12), dp(8));
        dismiss.setBackground(pressable(roundRect(cSurfaceContainerHigh, 14, 0)));
        dismiss.setOnClickListener(v -> {
            if (latestBinarySha != null) {
                BinaryUpdateChecker.dismiss(this, latestBinarySha);
            }
            binaryBanner.setVisibility(View.GONE);
        });
        top.addView(dismiss, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        banner.addView(top);

        banner.addView(spacer(14));
        banner.addView(primaryButton("Update binary", v -> downloadTimer()));
        return banner;
    }

    private TextView bodyText(String text) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(cOnSurfaceVariant);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        view.setLineSpacing(dp(3), 1f);
        return view;
    }

    private GradientDrawable cardBackground(int color) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(20));
        return drawable;
    }

    private GradientDrawable roundRect(int color, int radius, int stroke) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(radius));
        if (stroke != 0) {
            bg.setStroke(dp(1), stroke);
        }
        return bg;
    }

    private Drawable pressable(Drawable content) {
        // A quiet veil of the on-surface color keeps the M3 state layer
        // readable on every container tone the palette can produce.
        return new RippleDrawable(ColorStateList.valueOf(
                (cOnSurface & 0x00FFFFFF) | 0x1F000000), content, null);
    }

    /*
     * Material 3 buttons. Shape, ripple and corner radius come from the
     * theme's widget styles; the fill and text colors are painted from the
     * resolved Material You tokens so buttons always match the palette the
     * rest of the UI uses.
     */
    private MaterialButton styledButton(int themeOverlay) {
        return new MaterialButton(
                new android.view.ContextThemeWrapper(this, themeOverlay), null,
                com.google.android.material.R.attr.materialButtonStyle);
    }

    private MaterialButton decorate(MaterialButton button, int minHeight,
                                    View.OnClickListener click) {
        button.setMinHeight(dp(minHeight));
        button.setOnClickListener(click);
        button.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        return button;
    }

    private MaterialButton primaryButton(String text, View.OnClickListener click) {
        MaterialButton button = styledButton(R.style.AppTheme_FilledButton);
        button.setText(text);
        button.setBackgroundTintList(ColorStateList.valueOf(cPrimary));
        button.setTextColor(cOnPrimary);
        button.setRippleColor(ColorStateList.valueOf(
                (cOnPrimary & 0x00FFFFFF) | 0x33000000));
        return decorate(button, 56, click);
    }

    private MaterialButton secondaryButton(String text, View.OnClickListener click) {
        MaterialButton button = styledButton(R.style.AppTheme_TonalButton);
        button.setText(text);
        button.setBackgroundTintList(ColorStateList.valueOf(cSecondaryContainer));
        button.setTextColor(cOnSecondaryContainer);
        return decorate(button, 56, click);
    }

    private MaterialButton dangerButton(String text, View.OnClickListener click) {
        MaterialButton button = styledButton(R.style.AppTheme_OutlinedButton);
        button.setText(text);
        button.setBackgroundTintList(ColorStateList.valueOf(cSurfaceContainerLow));
        button.setTextColor(cError);
        button.setStrokeColor(ColorStateList.valueOf(cError));
        return decorate(button, 56, click);
    }

    private MaterialButton compactButton(String text, View.OnClickListener click) {
        MaterialButton button = styledButton(R.style.AppTheme_TonalButton);
        button.setText(text);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        button.setBackgroundTintList(ColorStateList.valueOf(cSecondaryContainer));
        button.setTextColor(cOnSecondaryContainer);
        return decorate(button, 44, click);
    }

    private LinearLayout buttonRow(MaterialButton left, MaterialButton right) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams leftParams = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        leftParams.rightMargin = dp(10);
        row.addView(left, leftParams);
        row.addView(right, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        return row;
    }

    /**
     * An M3 list item: title, supporting text and a Material switch. The
     * whole row toggles the switch, and the switch's checked listener is
     * the single source of truth for the setting.
     */
    private MaterialSwitch addToggleRow(LinearLayout parent, String title,
                                        String subtitle,
                                        MaterialSwitch.OnCheckedChangeListener change) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(18), dp(14), dp(18), dp(14));
        row.setMinimumHeight(dp(72));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView name = new TextView(this);
        name.setText(title);
        name.setTextColor(cOnSurface);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        texts.addView(name);

        TextView sub = new TextView(this);
        sub.setText(subtitle);
        sub.setTextColor(cOnSurfaceVariant);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        sub.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams subParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        subParams.topMargin = dp(3);
        texts.addView(sub, subParams);
        row.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        MaterialSwitch state = new MaterialSwitch(this);
        // Checked track/thumb in the primary container roles, unchecked in
        // the outline roles — painted from tokens like every other control.
        state.setThumbTintList(new ColorStateList(new int[][]{
                {android.R.attr.state_checked}, {}},
                new int[]{cPrimary, cOutlineVariant}));
        state.setTrackTintList(new ColorStateList(new int[][]{
                {android.R.attr.state_checked}, {}},
                new int[]{cPrimaryContainer, cSurfaceContainerHighest}));
        state.setOnCheckedChangeListener(suppressible(change));
        LinearLayout.LayoutParams stateParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        stateParams.leftMargin = dp(12);
        row.addView(state, stateParams);

        /*
         * The card holds a single row, so the press feedback can reuse the
         * card's own rounded shape as both content and ripple mask.
         */
        row.setBackground(new RippleDrawable(
                ColorStateList.valueOf((cOnSurface & 0x00FFFFFF) | 0x1F000000),
                roundRect(cSurfaceContainer, 20, 0),
                roundRect(cOnSurface, 20, 0)));
        row.setOnClickListener(v -> state.toggle());
        parent.addView(row);
        setToggleState(state, false);
        return state;
    }

    private void setToggleState(MaterialSwitch view, boolean on) {
        applyingSwitchState = true;
        view.setChecked(on);
        applyingSwitchState = false;
    }

    /**
     * Restoring a switch's persisted state with setChecked() would replay
     * the user-facing side effects (logs, permission requests). This wrapper
     * drops listener callbacks issued while a state is being restored.
     */
    private MaterialSwitch.OnCheckedChangeListener suppressible(
            MaterialSwitch.OnCheckedChangeListener listener) {
        return (button, on) -> {
            if (!applyingSwitchState) {
                listener.onCheckedChanged(button, on);
            }
        };
    }

    /** Round status glyph: a solid tonal circle with a high-contrast mark. */
    private void styleBadge(String text, int glyphColor, int circleColor) {
        if (statusBadge == null) {
            return;
        }
        statusBadge.setText(text);
        statusBadge.setTextColor(glyphColor);
        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.OVAL);
        bg.setColor(circleColor);
        statusBadge.setBackground(bg);
    }

    private TextView addRow(LinearLayout parent, String label, String value,
                            boolean divider) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setPadding(dp(18), dp(13), dp(18), dp(13));

        TextView name = new TextView(this);
        name.setText(label);
        name.setTextColor(cOnSurfaceVariant);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        name.setLetterSpacing(0.1f);

        TextView val = new TextView(this);
        val.setText(value);
        val.setTextColor(cOnSurface);
        val.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        val.setLineSpacing(dp(2), 1f);

        row.addView(name);
        row.addView(spacer(4));
        row.addView(val);
        parent.addView(row);
        if (divider) {
            View line = new View(this);
            line.setBackgroundColor(cOutlineVariant);
            LinearLayout.LayoutParams lineParams = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, 1);
            lineParams.leftMargin = dp(18);
            lineParams.rightMargin = dp(18);
            parent.addView(line, lineParams);
        }
        return val;
    }

    private String versionName() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Throwable t) {
            return "0.39";
        }
    }

    // ------------------------------------------------------------- updates

    /** Reflects the stored update settings; called on create and on resume. */
    private void updateUpdateUi() {
        if (updateToggle == null) {
            return;
        }
        setToggleState(updateToggle, UpdateChecker.isAutoEnabled(this));
        // Paint the banner from the last check so it survives a relaunch even
        // when the daily interval has not elapsed yet.
        if (updateBanner != null) {
            boolean cached = UpdateChecker.hasCachedUpdate(this);
            if (cached) {
                latestKnownCode = UpdateChecker.cachedLatestCode(this);
                showUpdateBanner(UpdateChecker.cachedLatestName(this),
                        latestKnownCode);
            }
            updateBanner.setVisibility(cached ? View.VISIBLE : View.GONE);
        }
        if (updateStatus == null) {
            return;
        }
        long last = UpdateChecker.lastCheck(this);
        String message = UpdateChecker.lastMessage(this);
        if (last == 0 || message == null) {
            updateStatus.setText("Installed " + versionName()
                    + ". Automatic checks run at most once a day while the app "
                    + "is open.");
            return;
        }
        String when = android.text.format.DateUtils.getRelativeTimeSpanString(
                last, System.currentTimeMillis(),
                android.text.format.DateUtils.MINUTE_IN_MILLIS).toString();
        updateStatus.setText(capitalize(message) + ".\nLast checked " + when
                + ". Installed " + versionName() + ".");
        updateBinaryUpdateUi();
    }

    /**
     * Paints the stable-binary reminder from the cached remote hash. The
     * comparison is re-run against the installed binary each time, so a
     * restore or download immediately clears or raises the banner without
     * another network request.
     */
    private void updateBinaryUpdateUi() {
        if (binaryBanner == null) {
            return;
        }
        if (!binaryUpdateChecksEnabled()) {
            binaryBanner.setVisibility(View.GONE);
            if (binaryUpdateStatus != null) {
                binaryUpdateStatus.setText("Exploit binary: stable update checks"
                        + " are disabled in this build; the beta channel refreshes"
                        + " the binary automatically.");
            }
            return;
        }
        String remote = BinaryUpdateChecker.cachedSha(this);
        latestBinarySha = remote;
        boolean differs = binaryInfoKnown && remote != null
                && (installedBinarySha == null || installedBinarySha.isEmpty()
                    || !remote.equalsIgnoreCase(installedBinarySha));
        boolean update = differs
                && !BinaryUpdateChecker.isDismissed(this, remote);
        if (binaryBanner != null) {
            if (update) {
                showBinaryUpdateBanner(remote);
            }
            binaryBanner.setVisibility(update ? View.VISIBLE : View.GONE);
        }
        if (binaryUpdateStatus == null) {
            return;
        }
        if (!binaryInfoKnown) {
            binaryUpdateStatus.setText("Exploit binary: connect Shizuku to"
                    + " compare the installed binary with the stable release.");
        } else if (differs) {
            binaryUpdateStatus.setText("Exploit binary update available: stable "
                    + BinaryUpdateChecker.shortSha(remote) + " vs installed "
                    + BinaryUpdateChecker.shortSha(installedBinarySha) + "."
                    + (update ? "" : " Reminder dismissed."));
        } else if (remote == null) {
            String message = BinaryUpdateChecker.lastMessage(this);
            binaryUpdateStatus.setText(message == null
                    ? "Exploit binary: not checked yet."
                    : capitalize(message) + ".");
        } else {
            binaryUpdateStatus.setText("Exploit binary up to date ("
                    + BinaryUpdateChecker.shortSha(remote) + ").");
        }
    }

    private void showBinaryUpdateBanner(String remote) {
        if (binaryBannerTitle == null || binaryBannerDetail == null) {
            return;
        }
        StringBuilder detail = new StringBuilder();
        detail.append("Stable ").append(BinaryUpdateChecker.shortSha(remote))
                .append(" · installed ")
                .append(BinaryUpdateChecker.shortSha(installedBinarySha));
        long published = BinaryUpdateChecker.cachedTime(this);
        if (published > 0) {
            String when = android.text.format.DateUtils.getRelativeTimeSpanString(
                    published, System.currentTimeMillis(),
                    android.text.format.DateUtils.DAY_IN_MILLIS).toString();
            detail.append(" · published ").append(when);
        }
        binaryBannerTitle.setText("Exploit binary update available");
        binaryBannerDetail.setText(detail.toString());
    }

    private void applyAutoUpdate(boolean enabled) {
        UpdateChecker.setAutoEnabled(this, enabled);
        updateUpdateUi();
        addLog("automatic update checks " + (enabled ? "enabled" : "disabled"));
        if (enabled) {
            maybeAutoCheckUpdates();
        }
    }

    /**
     * Runs a silent check when auto-checks are on and the last one is more
     * than a day old. A check fetches the small release APK when the release
     * changed, which is what makes the version comparison trustworthy.
     */
    private void maybeAutoCheckUpdates() {
        if (!UpdateChecker.isAutoEnabled(this)) {
            return;
        }
        boolean appDue = UpdateChecker.isCheckDue(this);
        boolean binaryDue = binaryUpdateChecksEnabled()
                && BinaryUpdateChecker.isCheckDue(this);
        if (!appDue && !binaryDue) {
            return;
        }
        runUpdateCheck(false);
    }

    /**
     * The stable binary reminder is for stable builds only. The beta build
     * force-refreshes its own asset, and the workflow also patches the flag
     * off; this second gate keeps a mispatched build from offering a
     * downgrade to the stable asset.
     */
    private static boolean binaryUpdateChecksEnabled() {
        return BinaryUpdateChecker.BINARY_UPDATE_CHECK && !AUTO_REFRESH_BETA;
    }

    /** The manual button: one at a time, with a toast telling it is running. */
    private void checkForUpdates() {
        if (updateChecking) {
            toast("A check is already running");
            return;
        }
        runUpdateCheck(true);
    }

    private void runUpdateCheck(boolean manual) {
        if (updateChecking) {
            return;
        }
        updateChecking = true;
        if (updateStatus != null && manual) {
            updateStatus.setText("Checking GitHub…");
        }
        if (binaryUpdateStatus != null && manual
                && binaryUpdateChecksEnabled()) {
            binaryUpdateStatus.setText("Exploit binary: checking the stable release…");
        }
        final String installedBinary = installedBinarySha;
        new Thread(() -> {
            UpdateChecker.Result result = UpdateChecker.check(this);
            BinaryUpdateChecker.Result binary = null;
            if (binaryUpdateChecksEnabled()) {
                binary = BinaryUpdateChecker.check(this, installedBinary);
            }
            final BinaryUpdateChecker.Result binaryResult = binary;
            ui.post(() -> {
                updateChecking = false;
                addLog("update check: " + result.message);
                if (binaryResult != null) {
                    addLog("binary update check: " + binaryResult.message);
                }
                applyUpdateResult(result, manual);
                updateUpdateUi();
            });
        }).start();
    }

    private void showUpdateBanner(String remoteVersion, int remoteCode) {
        if (updateBannerTitle == null || updateBannerDetail == null) {
            return;
        }
        updateBannerTitle.setText("A newer build is available");
        updateBannerDetail.setText("Version "
                + UpdateChecker.versionLabel(remoteVersion, remoteCode)
                + " · you have " + versionName());
    }

    private void applyUpdateResult(UpdateChecker.Result result, boolean manual) {
        latestKnownCode = result.remoteCode;
        boolean show = result.available
                && !UpdateChecker.isDismissed(this, result.remoteCode);
        if (updateBanner != null) {
            if (show) {
                showUpdateBanner(result.remoteVersion, result.remoteCode);
            }
            updateBanner.setVisibility(show ? View.VISIBLE : View.GONE);
        }
        if (manual) {
            toast(result.available
                    ? "Update available: " + UpdateChecker.versionLabel(
                    result.remoteVersion, result.remoteCode)
                    : result.message);
        }
    }

    private static String capitalize(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        return Character.toUpperCase(text.charAt(0)) + text.substring(1);
    }

    private void openReleases() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW,
                    Uri.parse(UpdateChecker.RELEASES_PAGE)));
        } catch (Throwable t) {
            addLog("could not open the releases page: " + t);
            toast("No browser available");
        }
    }

    // ------------------------------------------------------- binary backups

    /**
     * Reads the installed binary identity and the rolling backup list from
     * the shell service. Both are shell-owned files, so the app cannot list
     * them directly. Blocking; runs off the UI thread.
     */
    private void loadBackups() {
        if (backupStatus == null || backupList == null) {
            return;
        }
        if (service == null) {
            backupLoadGeneration++;
            backupStatus.setText("Connect Shizuku to read the saved binaries.");
            return;
        }
        final IUserService svc = service;
        final int generation = ++backupLoadGeneration;
        new Thread(() -> {
            String info = null;
            String list = null;
            String error = null;
            try {
                info = svc.binaryInfo();
            } catch (Throwable t) {
                error = t.toString();
            }
            try {
                list = svc.listBackups();
            } catch (Throwable t) {
                if (error == null) {
                    error = t.toString();
                }
            }
            final String infoJson = info;
            final String listJson = list;
            final String failure = error;
            ui.post(() -> {
                if (generation != backupLoadGeneration) {
                    return;
                }
                applyBackupData(infoJson, listJson, failure);
            });
        }, "binary-backup-list").start();
    }

    private void applyBackupData(String infoJson, String listJson, String error) {
        if (backupStatus == null || backupList == null) {
            return;
        }
        if (error != null) {
            backupStatus.setText("Could not read the binary backups: " + error);
            return;
        }
        boolean present = false;
        long bytes = 0;
        String sha = null;
        JSONArray backups = new JSONArray();
        try {
            if (infoJson != null && !infoJson.isEmpty()) {
                JSONObject info = new JSONObject(infoJson);
                present = info.optBoolean("present", false);
                bytes = info.optLong("bytes", 0);
                sha = info.optString("sha256", "");
            }
            if (listJson != null && !listJson.isEmpty()) {
                JSONObject list = new JSONObject(listJson);
                present = list.optBoolean("present", present);
                if (list.has("bytes")) {
                    bytes = list.optLong("bytes", bytes);
                }
                String listedSha = list.optString("sha256", "");
                if (!listedSha.isEmpty()) {
                    sha = listedSha;
                }
                JSONArray arr = list.optJSONArray("backups");
                if (arr != null) {
                    backups = arr;
                }
            }
        } catch (Throwable t) {
            backupStatus.setText("Could not parse the binary backups: " + t);
            return;
        }
        if (sha != null && sha.isEmpty()) {
            sha = null;
        }
        installedBinarySha = present ? sha : null;
        binaryInfoKnown = true;

        String count = backups.length() == 1 ? "1 saved copy"
                : backups.length() + " saved copies";
        if (present) {
            backupStatus.setText("Installed " + formatBytes(bytes)
                    + " · sha256 " + BinaryUpdateChecker.shortSha(sha)
                    + " · " + count + ". A copy is saved before every binary"
                    + " replacement; newest is first.");
        } else {
            backupStatus.setText("No binary is installed. " + count
                    + " are still saved below.");
        }

        backupList.removeAllViews();
        if (backups.length() == 0) {
            backupList.addView(bodyText("No backups yet. This list fills when"
                    + " a binary is replaced by a download or a new APK."));
        }
        for (int i = 0; i < backups.length(); i++) {
            JSONObject item = backups.optJSONObject(i);
            if (item == null) {
                continue;
            }
            final String id = item.optString("id", "");
            if (id.isEmpty()) {
                continue;
            }
            long time = item.optLong("time", 0);
            long size = item.optLong("bytes", 0);
            String itemSha = item.optString("sha256", "");
            final String label = backupTimeLabel(time) + " · "
                    + formatBytes(size) + "\nsha256 "
                    + BinaryUpdateChecker.shortSha(itemSha);

            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(12), dp(10), dp(12), dp(10));
            row.setBackground(roundRect(cSurfaceContainerLow, 14, 0));
            TextView text = bodyText(label);
            text.setTextColor(cOnSurface);
            row.addView(text, new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            MaterialButton restore = compactButton("Restore",
                    v -> confirmRestoreBackup(id, label));
            /*
             * compactButton() asks for MATCH_PARENT width, which is right for
             * a standalone button but would eat the whole row here and leave
             * the label zero-width (and measured absurdly tall).  Give it its
             * own wrap-content params before adding it.
             */
            LinearLayout.LayoutParams restoreParams =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            restoreParams.leftMargin = dp(12);
            restore.setLayoutParams(restoreParams);
            row.addView(restore);
            backupList.addView(row);
            backupList.addView(spacer(8));
        }
        updateBinaryUpdateUi();
    }

    private void confirmRestoreBackup(String id, String label) {
        if (restoringBackup) {
            toast("A restore is already running");
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Restore this binary?")
                .setMessage("Installs the saved copy:\n\n" + label
                        + "\n\nThe current /data/local/tmp/timer is saved first,"
                        + " so this switch is reversible. Kernel profiles are not"
                        + " changed. A parked exploit process keeps running until"
                        + " the next reboot.")
                .setPositiveButton("Restore", (d, w) -> restoreBackup(id))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void restoreBackup(String id) {
        if (service == null) {
            toast("Bind the service first");
            return;
        }
        if (restoringBackup) {
            return;
        }
        final IUserService svc = service;
        restoringBackup = true;
        addLog("restoring binary backup " + id);
        new Thread(() -> {
            String result;
            boolean ok = false;
            try {
                result = svc.restoreBackup(id);
                ok = result != null && result.startsWith("restored");
                if (ok) {
                    String target = svc.run("target");
                    addLog(target.trim());
                    if (!target.contains(TIMER_TARGET)) {
                        ok = false;
                        addLog("restored binary rejected for this kernel");
                    }
                }
            } catch (Throwable t) {
                result = "restore failed: " + t;
            }
            final String message = result;
            final boolean restored = ok;
            ui.post(() -> {
                restoringBackup = false;
                addLog(message);
                toast(restored ? "Binary restored" : message);
                refreshDetails();
                loadBackups();
            });
        }, "binary-restore").start();
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1024L * 1024L) {
            return String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0));
        }
        if (bytes >= 1024L) {
            return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        }
        return bytes + " B";
    }

    private static String backupTimeLabel(long millis) {
        if (millis <= 0) {
            return "Saved copy";
        }
        return new SimpleDateFormat("MMM d, HH:mm", Locale.US)
                .format(new Date(millis));
    }

    // ------------------------------------------------------------- state

    private void refreshDetails() {
        detailModel.setText(Build.MODEL + " / " + Build.PRODUCT);
        detailKernel.setText(System.getProperty("os.version", "?"));
        if (service != null) {
            new Thread(() -> {
                try {
                    parseInfo(service.info());
                    ui.post(this::applyDetails);
                } catch (Throwable t) {
                    Log.i(TAG, "info failed: " + t);
                }
            }).start();
        }
        applyDetails();
    }

    private void parseInfo(String raw) {
        for (String line : raw.split("\n")) {
            int eq = line.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String key = line.substring(0, eq);
            String value = line.substring(eq + 1).trim();
            if (key.equals("selinux")) {
                selinux = value;
            } else if (key.equals("seccomp")) {
                seccomp = value;
            } else if (key.equals("ksud")) {
                ksud = value;
            } else if (key.equals("ksu")) {
                ksu = value;
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateAutoRootUi();
        updateUpdateUi();
        maybeAutoCheckUpdates();
        refreshDetails();
        // A boot failure is recorded with no UI to show it on, so the prompt it
        // arms is picked up here as well as at launch. A no-op unless a run
        // since the last time actually armed one.
        maybeOfferLogBundle();
    }

    /**
     * A uid-0 path is required for root-dependent actions. Install channel
     * writes /data/property and /data/misc/adb: the exploit's shell root shell
     * (rootOpen) or KernelSU's su (ksu=active) are the only supported ways.
     * The service must also be bound, otherwise neither path can be used.
     */
    private boolean rootAvailable() {
        return service != null && (rootOpen || "active".equals(ksu));
    }

    private void applyDetails() {
        boolean active = rootOpen || "active".equals(ksu);
        if (installChannelButton != null) {
            installChannelButton.setEnabled(rootAvailable());
        }
        if (statusCard != null) {
            statusCard.setBackground(cardBackground(
                    active ? cPrimaryContainer : cSurfaceContainer));
        }
        if (detailMode != null) {
            detailMode.setText(effectiveSamsungMode()
                    ? "Samsung (DEFEX/KDP chain)" : "Generic (kernel conf)");
        }
        if (detailProfile != null) {
            KernelProfiles.Catalog catalog = profileCatalog;
            detailProfile.setText(catalog == null ? "-" : catalog.summary());
        }
        detailKsud.setText(ksud);
        detailKsu.setText("active".equals(ksu) ? "jailbreak mode (u:r:ksu:s0)" : ksu);
        detailSelinux.setText(selinux);
        detailSeccomp.setText(seccomp);
        boolean shizuku = safePing();
        if ("active".equals(ksu)) {
            statusTitle.setText("Jailbreak mode");
            statusSubtitle.setText("KernelSU loaded · su in u:r:ksu:s0 · gone after reboot");
            styleStatus(cOnPrimaryContainer, cOnPrimaryContainer);
            styleBadge("\u2713", cOnPrimary, cPrimary);
        } else if (rootOpen) {
            statusTitle.setText("Root shell");
            statusSubtitle.setText("uid=0 · u:r:shell:s0 · gone after reboot");
            styleStatus(cOnPrimaryContainer, cOnPrimaryContainer);
            styleBadge("\u2713", cOnPrimary, cPrimary);
        } else if (shizuku && bound) {
            statusTitle.setText("Ready");
            statusSubtitle.setText("Shizuku connected · no root yet");
            styleStatus(cOnSurface, cOnSurfaceVariant);
            styleBadge("\u2022", cOnSecondaryContainer, cSecondaryContainer);
        } else {
            statusTitle.setText("Not connected");
            statusSubtitle.setText(shizuku
                    ? (safePermission() == 0
                        ? "Shizuku is running · connecting..."
                        : "Shizuku is running · grant permission")
                    : "Start Shizuku first");
            styleStatus(cOnSurface, cOnSurfaceVariant);
            styleBadge("?", cOnSurfaceVariant, cSurfaceContainerHighest);
        }
    }

    /** Status card text tones; the failure helper uses the error roles. */
    private void styleStatus(int titleColor, int subtitleColor) {
        if (statusTitle != null) {
            statusTitle.setTextColor(titleColor);
        }
        if (statusSubtitle != null) {
            statusSubtitle.setTextColor(subtitleColor);
        }
    }

    /**
     * Failure state for the status card: error container surface with the
     * error roles for text and badge, so a failed exploit never looks
     * like success.
     */
    private void showFailure(String title, String subtitle) {
        if (statusCard != null) {
            statusCard.setBackground(cardBackground(cErrorContainer));
        }
        if (statusTitle != null) {
            statusTitle.setText(title);
            statusTitle.setTextColor(cOnErrorContainer);
        }
        if (statusSubtitle != null) {
            statusSubtitle.setText(subtitle);
            statusSubtitle.setTextColor(cOnErrorContainer);
        }
        styleBadge("!", cOnErrorContainer, cError);
    }

    private boolean safePing() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * The one button a user presses to connect. It reports the state, starts
     * Shizuku when it is not running, then waits for the binder, requests
     * permission and binds the user service - in that order, because each step
     * needs the one before it.
     */
    private void showShizuku() {
        if (shizukuStarting) {
            toast("Starting Shizuku...");
            return;
        }
        addLog(shizukuState());
        if (safePing()) {
            if (safePermission() != 0) {
                requestShizukuPermission();
                toast("Grant Shizuku access, then press again");
                return;
            }
            if (service == null && !bound && !binding) {
                bindService();
                toast("Connecting to Shizuku...");
                return;
            }
            toast("Shizuku is connected");
            return;
        }
        startShizukuThenConnect();
    }

    private String shizukuState() {
        StringBuilder sb = new StringBuilder();
        try {
            sb.append("running: ").append(Shizuku.pingBinder()).append('\n');
            sb.append("permission: ").append(Shizuku.checkSelfPermission()).append('\n');
            sb.append("pre-v11: ").append(Shizuku.isPreV11()).append('\n');
            sb.append("bound: ").append(bound);
        } catch (Throwable t) {
            sb.append("Shizuku not available: ").append(t);
        }
        return sb.toString();
    }

    /**
     * Brings the server up and then finishes the connect once its binder
     * arrives. Both waits are bounded, so a start that goes nowhere reports
     * where it stopped instead of leaving the button spinning.
     */
    private void startShizukuThenConnect() {
        if (!ShizukuStarter.installed(this)) {
            addLog("Shizuku is not installed");
            toast("Install Shizuku first");
            new MaterialAlertDialogBuilder(this)
                    .setTitle("Shizuku is not installed")
                    .setMessage("Chillet's Laboratory runs the exploit through Shizuku, and"
                            + " Shizuku is not on this device.\n\n"
                            + "Install it from github.com/RikkaApps/Shizuku/"
                            + "releases, open it once and give it"
                            + " wireless-debugging access, then press this"
                            + " button again.")
                    .setPositiveButton("OK", null)
                    .show();
            return;
        }
        shizukuStarting = true;
        askPermissionOnBind = true;
        binderKicked = false;
        toast("Starting Shizuku...");
        addLog("Shizuku is not running - trying to start it");
        new Thread(() -> {
            ShizukuStarter.Result result = ShizukuStarter.start(this);
            if (!result.output.isEmpty()) {
                addLog("starter output: " + tailText(result.output));
            }
            addLog("start path " + result.path + ": " + result.detail);
            boolean up = waitForBinder(result);
            /*
             * The round-trip question is decided here, on this thread: it costs
             * an ADB probe, and a probe on the UI thread is a 15 s ANR window.
             */
            boolean serverUp = result.started
                    && (up || ShizukuStarter.awaitServer(this, 5000));
            ui.post(() -> {
                shizukuStarting = false;
                if (up) {
                    toast("Shizuku started");
                    refreshDetails();
                    if (askPermissionOnBind && safePermission() != 0) {
                        askPermissionOnBind = false;
                        requestShizukuPermission();
                    } else {
                        bindIfReady();
                    }
                    return;
                }
                if (serverUp) {
                    /*
                     * The server is up but this process holds no binder: it
                     * pushes one per pid, when that pid comes to the front, and
                     * this process was already there when the server started.
                     */
                    addLog("shizuku_server is running but its binder has not"
                            + " been delivered");
                    toast("Finishing the Shizuku connection...");
                    kickBinder();
                    return;
                }
                askPermissionOnBind = false;
                toast(result.started ? "Shizuku did not answer" : result.detail);
                failShizuku(result);
            });
        }, "shizuku-start").start();
    }

    /**
     * Asks Shizuku to push its binder again, without the user leaving the app.
     *
     * The server pushes the binder when a pid it has not pushed to before goes
     * foreground - once per pid. Chillet's Laboratory started the server while it was
     * already in front, so its own pid never made that transition. Leaving and
     * returning would make one, but Android blocks a backgrounded app from
     * bringing itself back (startActivity, moveTaskToFront and an alarm's
     * PendingIntent all end in BAL_BLOCK), so the app makes a different pid go
     * foreground instead: a transparent activity in a second process. The
     * server addresses the push to the package, so this process receives it.
     */
    private void kickBinder() {
        if (binderKicked) {
            addLog("binder kick already tried; asking the user to switch apps");
            showBinderRoundTripDialog();
            return;
        }
        binderKicked = true;
        toast("Finishing the Shizuku connection...");
        addLog("shizuku_server is up but its binder was not pushed; bringing a"
                + " second process to the front so the server pushes to it");
        try {
            startActivity(new Intent(this, BinderKickActivity.class));
        } catch (Throwable t) {
            addLog("helper process could not start: " + t);
            showBinderRoundTripDialog();
            return;
        }
        ui.postDelayed(() -> {
            if (!safePing()) {
                addLog("the helper process did not bring the binder");
                showBinderRoundTripDialog();
            }
        }, 15000);
    }

    /**
     * Last-resort instructions, shown only when the automatic kick failed.
     * The gesture stays the same: leave, come back.
     */
    private void showBinderRoundTripDialog() {
        dismissRoundTripDialog();
        roundTripDialog = new MaterialAlertDialogBuilder(this)
                .setTitle("Shizuku is running")
                .setMessage("Shizuku has started but has not handed Chillet's Laboratory"
                        + " access yet, and the automatic reconnect did not"
                        + " take.\n\n"
                        + "Leave Chillet's Laboratory and come back once - home, then the"
                        + " app icon or Recents - and it connects on its own:"
                        + " no permission tap, no Shizuku app."
                        + "\n\nThis happens once per start, not on every use.")
                .setPositiveButton("OK", (d, w) -> roundTripDialog = null)
                .setOnDismissListener(d -> roundTripDialog = null)
                .show();
    }

    /**
     * Clears the round-trip prompt once its advice has been followed, so the
     * user is not left with a dialog telling them to do what they just did.
     */
    private void dismissRoundTripDialog() {
        androidx.appcompat.app.AlertDialog dialog = roundTripDialog;
        if (dialog != null && dialog.isShowing()) {
            roundTripDialog = null;
            dialog.dismiss();
        }
    }

    private static final long START_BINDER_WAIT_MS = 40000;

    /**
     * Polls for the binder after a start attempt. The loopback channel lets
     * the wait check whether the server process is actually there, which tells
     * "still starting" apart from "never started", and lets a hopless wait end
     * early instead of burning the full timeout.
     */
    private boolean waitForBinder(ShizukuStarter.Result result) {
        final long began = System.currentTimeMillis();
        final long deadline = began + START_BINDER_WAIT_MS;
        boolean sawServer = false;
        while (System.currentTimeMillis() < deadline) {
            if (safePing()) {
                return true;
            }
            if (result.started && !sawServer) {
                sawServer = ShizukuStarter.serverRunning(this);
                if (sawServer) {
                    addLog("shizuku_server is up, waiting for its binder");
                }
            }
            /*
             * The server pushes at start if it is going to push at all. Once it
             * is up and the binder is still missing a moment later, waiting on
             * only delays the kick that does deliver it.
             */
            if (sawServer && System.currentTimeMillis() - began > 2500) {
                return safePing();
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                return false;
            }
        }
        return safePing();
    }

    /**
     * Drops the action a caller queued before starting Shizuku and explains
     * why. A queued action that silently never runs is worse than a dialog:
     * the button looks like it did nothing.
     */
    private void failShizuku(ShizukuStarter.Result result) {
        pendingServiceAction = null;
        showShizukuHelp(result);
    }

    private int safePermission() {
        try {
            return Shizuku.checkSelfPermission();
        } catch (Throwable t) {
            return -1;
        }
    }

    private void showShizukuHelp() {
        showShizukuHelp(null);
    }

    /**
     * The manual steps, for the case where no automatic path exists. The
     * dialog names why, so "not working" turns into a specific next action
     * instead of the same instructions every time.
     */
    private void showShizukuHelp(ShizukuStarter.Result result) {
        StringBuilder message = new StringBuilder();
        if (result != null && !result.detail.isEmpty()) {
            message.append(result.detail).append("\n\n");
        }
        message.append("Start Shizuku by hand:\n\n")
                .append("1. open the Shizuku app\n")
                .append("2. use Start via wireless debugging (or pair over USB)\n")
                .append("3. come back here and press the button again");
        if (result != null && result.needsAuthorization) {
            message.append("\n\nChillet's Laboratory also has an ADB key waiting to be"
                    + " authorized: it can only be approved from a computer"
                    + " (adb devices) or from the prompt the device shows on"
                    + " its own after a reboot.");
        }
        if (result != null && result.noPath) {
            message.append("\n\n").append(
                    "Once Chillet's Laboratory has a root shell or KernelSU, Settings ->"
                            + " Install channel makes this button start Shizuku"
                            + " by itself with no app switch.");
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Could not start Shizuku")
                .setMessage(message.toString())
                .setPositiveButton("Open Shizuku", (d, w) -> {
                    if (!ShizukuStarter.openManager(this)) {
                        toast("Shizuku is not installed");
                    }
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void prepare() {
        if (!safePing()) {
            pendingServiceAction = this::prepare;
            startShizukuThenConnect();
            return;
        }
        if (safePermission() != 0) {
            pendingServiceAction = this::prepare;
            requestShizukuPermission();
            toast("Grant Shizuku access, then press Prepare again");
            return;
        }
        if (service == null) {
            pendingServiceAction = this::prepare;
            bindService();
            toast("Connecting to Shizuku...");
            return;
        }
        toast("Preparing...");
        new Thread(() -> {
            try {
                final String result = service.installForce(getPackageCodePath());
                addLog(result);
                if (result.startsWith("installed")) {
                    String target = service.run("target");
                    addLog(target.trim());
                    if (!target.contains(TIMER_TARGET)) {
                        addLog("rejected: bundled binary is not built for this kernel");
                    }
                }
                ui.post(() -> {
                    toast(result);
                    refreshDetails();
                    loadBackups();
                });
            } catch (Throwable t) {
                addLog("prepare failed: " + t);
                ui.post(() -> toast("prepare failed: " + t));
            }
        }).start();
    }

    /**
     * Beta-channel only: pull the rolling beta asset once per app process and
     * force-install it before any exploit stage can run. Silent on purpose -
     * no permission prompt, no toast - because this runs at startup. If
     * Shizuku is not ready yet the service-connected callback retries; if it
     * never is, the manual Download/Prepare actions still work.
     */
    private void maybeAutoRefreshBeta() {
        if (!AUTO_REFRESH_BETA || autoRefreshDone || autoRefreshRunning) {
            return;
        }
        if (downloading) {
            return; // a manual download owns /data/local/tmp/timer right now
        }
        if (!safePing() || safePermission() != 0) {
            return;
        }
        if (service == null) {
            if (!bound) {
                bindService();
            }
            return; // onServiceConnected() calls us again
        }
        autoRefreshDone = true;
        autoRefreshRunning = true;
        final IUserService svc = service;
        addLog("beta binary auto-refresh: downloading " + TIMER_URL);
        new Thread(() -> {
            BetaBinaryRefresh.Result result =
                    BetaBinaryRefresh.refresh(this, svc, TIMER_URL);
            ui.post(() -> {
                addLog(result.message);
                autoRefreshRunning = false;
                refreshDetails();
                loadBackups();
            });
        }, "beta-binary-refresh").start();
    }

    /**
     * Same job as scripts/fetch-timer.ps1, but on the phone: download the
     * upstream prebuilt binary and hand it to the shell-domain service.
     */
    private void downloadTimer() {
        if (downloading) {
            return;
        }
        if (!safePing()) {
            pendingServiceAction = this::downloadTimer;
            startShizukuThenConnect();
            return;
        }
        if (safePermission() != 0) {
            pendingServiceAction = this::downloadTimer;
            requestShizukuPermission();
            toast("Grant Shizuku access, then press Download again");
            return;
        }
        if (service == null) {
            pendingServiceAction = this::downloadTimer;
            bindService();
            toast("Connecting to Shizuku...");
            return;
        }

        final IUserService svc = service;
        downloading = true;
        addLog("downloading exploit from " + TIMER_URL);
        toast("Downloading...");
        new Thread(() -> {
            File file = new File(getCacheDir(), "timer-download");
            try {
                TimerFetcher.Result result = TimerFetcher.download(TIMER_URL, file);
                addLog("downloaded " + result.bytes + " bytes, sha256 " + result.sha256);
                // Publish the per-kernel confs from the APK before the binary:
                // installFd() only replaces /data/local/tmp/timer and leaves
                // the extracted profiles alone.
                addLog(svc.install(getPackageCodePath()));
                String installed;
                try (ParcelFileDescriptor fd = ParcelFileDescriptor.open(
                        file, ParcelFileDescriptor.MODE_READ_ONLY)) {
                    installed = svc.installFd(fd);
                }
                addLog(installed);
                final String message = installed;
                boolean ok = installed.startsWith("installed");
                if (ok) {
                    // Refuse a binary built for another kernel: the timer call
                    // site and cred layout are build-specific, and using the
                    // wrong one corrupts the kernel instead of failing safely.
                    String target = svc.run("target");
                    addLog(target.trim());
                    if (!target.contains(TIMER_TARGET)) {
                        ok = false;
                        addLog("rejected: binary is not built for this kernel");
                    }
                }
                final boolean good = ok;
                ui.post(() -> {
                    downloading = false;
                    toast(good ? "Exploit installed" : message);
                    refreshDetails();
                    loadBackups();
                    loadProfileCatalog(null);
                });
            } catch (Throwable t) {
                addLog("download failed: " + t);
                final String message = "download failed: " + t;
                ui.post(() -> {
                    downloading = false;
                    toast(message);
                });
            } finally {
                //noinspection ResultOfMethodCallIgnored
                file.delete();
            }
        }).start();
    }

    /**
     * Offers the log bundle when the last runs add up to a real problem.
     *
     * Nothing about this is a consent flow: there is no upload to consent to.
     * A failure the device cannot name on its own - a structural gate, or a
     * phone that has failed more than {@link RunDiagnostics#FAILED_RUN_PROMPT_AFTER}
     * times without reaching root - is exactly the case where a maintainer
     * needs the logs and the user has no way to know which files matter. So the
     * app says which files, packs them, and points at the issue tracker.
     *
     * Once per app version: a phone that will never work should be told once,
     * and a new build is a new question because the fix may be in it.
     */
    // ---------------------------------------------------- changing exploit

    /**
     * A newer exploit than the app ships. A binary from storage or a URL
     * download both go through the same installFd() path as the GitHub
     * download, so the current binary is backed up first and the target
     * probe still runs afterwards.
     */
    private void showChangeExploit() {
        new MaterialAlertDialogBuilder(this)
                .setTitle("Change exploit")
                .setItems(new String[]{"Pick a timer binary...",
                        "Download from a URL..."}, (d, which) -> {
                    if (which == 0) {
                        pickExploitFile();
                    } else {
                        promptExploitUrl();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void pickExploitFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQUEST_EXPLOIT_FILE);
        } catch (Throwable t) {
            toast("No file picker available");
        }
    }

    private void promptExploitUrl() {
        EditText input = new EditText(this);
        input.setHint("https://github.com/.../timer");
        input.setSingleLine(true);
        input.setTextColor(cOnSurface);
        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.setPadding(dp(20), dp(8), dp(20), 0);
        wrap.addView(input);
        new MaterialAlertDialogBuilder(this)
                .setTitle("Download exploit")
                .setMessage("The binary replaces the installed one for this "
                        + "kernel; the previous copy stays in Binary backups.")
                .setView(wrap)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Download", (d, w) ->
                        installExploitUrl(input.getText().toString().trim()))
                .show();
    }

    private void installExploitUrl(final String url) {
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            toast("Enter an http(s) URL");
            return;
        }
        if (downloading) {
            toast("Another install is running");
            return;
        }
        withService(() -> {
            downloading = true;
            addLog("changing exploit from " + url);
            toast("Downloading...");
            new Thread(() -> {
                File file = new File(getCacheDir(), "timer-change");
                try {
                    TimerFetcher.Result result = TimerFetcher.download(url, file);
                    addLog("downloaded " + result.bytes + " bytes, sha256 "
                            + result.sha256);
                    String installed;
                    try (ParcelFileDescriptor fd = ParcelFileDescriptor.open(
                            file, ParcelFileDescriptor.MODE_READ_ONLY)) {
                        installed = service.installFd(fd);
                    }
                    reportExploitInstall(installed);
                } catch (Throwable t) {
                    addLog("change exploit failed: " + t);
                    final String message = "change exploit failed: " + t;
                    ui.post(() -> {
                        downloading = false;
                        toast(message);
                    });
                } finally {
                    //noinspection ResultOfMethodCallIgnored
                    file.delete();
                }
            }, "change-exploit").start();
        });
    }

    private void installExploitUri(final Uri uri) {
        if (downloading) {
            toast("Another install is running");
            return;
        }
        withService(() -> {
            addLog("changing exploit from " + uri);
            toast("Installing...");
            new Thread(() -> {
                /*
                 * installFd() trusts its input, so refuse a file that is not
                 * an ELF here: picking a profile, a zip or a photo must not
                 * replace a working timer.
                 */
                byte[] magic = new byte[4];
                try (InputStream in = getContentResolver().openInputStream(uri)) {
                    if (in == null || in.read(magic) != magic.length) {
                        throw new Exception("cannot read " + uri);
                    }
                } catch (Throwable t) {
                    addLog("change exploit failed: " + t);
                    ui.post(() -> toast("Could not read the binary"));
                    return;
                }
                if (magic[0] != 0x7f || magic[1] != 'E'
                        || magic[2] != 'L' || magic[3] != 'F') {
                    addLog("change exploit refused: not an ELF binary");
                    ui.post(() -> toast("That file is not an ELF binary"));
                    return;
                }
                downloading = true;
                String installed;
                try (ParcelFileDescriptor fd =
                             getContentResolver().openFileDescriptor(uri, "r")) {
                    if (fd == null) {
                        throw new Exception("cannot open " + uri);
                    }
                    installed = service.installFd(fd);
                } catch (Throwable t) {
                    addLog("change exploit failed: " + t);
                    final String message = "change exploit failed: " + t;
                    ui.post(() -> {
                        downloading = false;
                        toast(message);
                    });
                    return;
                }
                reportExploitInstall(installed);
            }, "change-exploit").start();
        });
    }

    /** Shared tail: probe the target, then refresh the binary cards. */
    private void reportExploitInstall(final String installed) {
        addLog(installed);
        boolean ok = installed.startsWith("installed");
        if (ok) {
            try {
                String target = service.run("target");
                addLog(target.trim());
                if (!target.contains(TIMER_TARGET)) {
                    ok = false;
                    addLog("rejected: binary is not built for this kernel");
                }
            } catch (Throwable t) {
                ok = false;
                addLog("target probe failed: " + t);
            }
        }
        final boolean good = ok;
        ui.post(() -> {
            downloading = false;
            toast(good ? "Exploit installed" : installed);
            refreshDetails();
            loadBackups();
        });
    }

    // ------------------------------------------------------------ recovery

    /**
     * Writes the module system's `disable` marker into every KernelSU module.
     * Nothing is deleted, so removing a marker brings that module back. This
     * is the way out when a module breaks the boot after root is loaded: the
     * Vector daemon restarting zygote is the known one.
     */
    private static final String RECOVERY_SCRIPT =
            "n=0; already=0; failed=0\n"
            + "for d in /data/adb/modules/*; do\n"
            + "  [ -d \"$d\" ] || continue\n"
            + "  if [ -e \"$d/disable\" ]; then already=$((already+1)); continue; fi\n"
            + "  if : > \"$d/disable\" 2>/dev/null; then n=$((n+1)); else failed=$((failed+1)); fi\n"
            + "done\n"
            + "echo \"disabled=$n already=$already failed=$failed\"";

    private androidx.appcompat.app.AlertDialog recoveryProgress;

    private void confirmRecovery() {
        new MaterialAlertDialogBuilder(this)
                .setTitle("Disable all KernelSU modules?")
                .setMessage("Writes a \"disable\" marker into every module under "
                        + "/data/adb/modules. Nothing is deleted: a module comes "
                        + "back when its marker is removed.\n\n"
                        + "Recovery needs uid 0 itself. If KernelSU's su is not "
                        + "loaded it gets the exploit's root shell first: that can "
                        + "take a few minutes, and a failed attempt parks the "
                        + "process until you reboot. Reboot afterwards to unload "
                        + "the modules that are already running.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Disable modules", (d, w) -> runRecovery())
                .show();
    }

    private void runRecovery() {
        withService(() -> new Thread(() -> {
            String out;
            String failure = null;
            try {
                // KernelSU's su is the cheapest uid-0 path: no exploit run.
                out = service.execSu(RECOVERY_SCRIPT);
                if (!out.contains("disabled=")) {
                    /*
                     * No su. The exploit's own root shell is uid 0 with full
                     * capabilities and sets SELinux permissive, which is all
                     * writing the markers needs - KernelSU does not have to be
                     * late-loaded, and loading it is the opposite of recovery.
                     */
                    String probe = service.execRoot("id");
                    if (!probe.contains("uid=0")) {
                        addLog("recovery: no root yet - getting a root shell first");
                        ui.post(() -> showRecoveryProgress(
                                "Getting a root shell first."
                                        + " This can take a few minutes."));
                        String open = service.openRoot();
                        addLog(open);
                        boolean ready = open.startsWith("root shell ready")
                                || open.contains("root shell already open");
                        final boolean rootReady = ready;
                        ui.post(() -> {
                            rootOpen = rootReady;
                            applyDetails();
                        });
                        if (!ready) {
                            failure = "could not get a root shell: " + open.trim();
                        }
                    }
                    if (failure == null) {
                        out = service.execRoot(RECOVERY_SCRIPT);
                    }
                }
            } catch (Throwable t) {
                out = "recovery failed: " + t;
            }
            if (failure != null) {
                out = failure;
            }
            addLog("[recovery]\n" + out);
            final String result = out.trim();
            ui.post(() -> {
                dismissRecoveryProgress();
                updateLogRunStatus();
                toast(result.contains("disabled=")
                        ? "Modules disabled - reboot to unload them.\n" + result
                        : result);
            });
        }, "recovery").start());
    }

    private void showRecoveryProgress(String message) {
        if (isFinishing() || recoveryProgress != null) {
            return;
        }
        recoveryProgress = new MaterialAlertDialogBuilder(this)
                .setTitle("Recovery")
                .setMessage(message)
                .setCancelable(false)
                .show();
    }

    private void dismissRecoveryProgress() {
        if (recoveryProgress != null) {
            recoveryProgress.dismiss();
            recoveryProgress = null;
        }
    }

    private static final int REQUEST_EXPLOIT_FILE = 1005;

    private void maybeOfferLogBundle() {
        String reason = RunDiagnostics.pendingPrompt(this);
        if (reason == null) {
            return;
        }
        RunDiagnostics.markPromptShown(this);
        String opening = Character.toUpperCase(reason.charAt(0)) + reason.substring(1);
        new MaterialAlertDialogBuilder(this)
                .setTitle("Export the logs for a bug report?")
                .setMessage(opening + ".\n\n"
                        + "Export packs every log this app keeps - the exploit's"
                        + " output, the device probe, the boot history and this"
                        + " session - into one zip in Downloads/ChilletLab.\n\n"
                        + "Then attach the zip to a new issue at "
                        + "github.com/" + UpdateChecker.REPO + "/issues so the"
                        + " profile can be fixed. Serials, IMEIs, MAC addresses"
                        + " and 15-digit numbers are redacted.\n\n"
                        + "Nothing is uploaded by the app itself.")
                .setPositiveButton("Export logs", (d, w) -> exportLogs())
                .setNegativeButton("Not now", null)
                .show();
    }

    private void toast(String text) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show();
    }

    /**
     * The conf-relative name of the profile a run will use, or "" when
     * selection failed. Sent with a report so the row names the file to fix.
     * Never throws: a missing service just means an empty label.
     */
    private String resolveConfLabel() {
        try {
            if (service == null) {
                return "";
            }
            String json = service.listProfiles();
            JSONObject root = new JSONObject(json);
            String pin = root.optString("override", "");
            if (!pin.isEmpty()) {
                return pin;
            }
            JSONArray profiles = root.optJSONArray("profiles");
            if (profiles == null) {
                return "";
            }
            /*
             * The service marks the profile a run would pick; reading that
             * marker keeps the report aligned with the file the exploit was
             * actually handed, rather than re-deriving the match here.
             */
            for (int i = 0; i < profiles.length(); i++) {
                JSONObject p = profiles.optJSONObject(i);
                if (p != null && p.optBoolean("automatic", false)) {
                    return p.optString("name", "");
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    /**
     * sha256 of the installed exploit, read through the user service because
     * /data/local/tmp/timer is not readable from the app process and cannot be.
     * Empty when the service is not bound or the binary is missing; the report
     * then says nothing rather than guessing.
     */
    private String resolveBinarySha() {
        try {
            if (service == null) {
                return "";
            }
            JSONObject root = new JSONObject(service.binaryInfo());
            return root.optString("sha256", "");
        } catch (Throwable ignored) {
        }
        return "";
    }

    private void confirmRoot() {
        String message;
        if (effectiveSamsungMode()) {
            message = "Runs the Samsung DEFEX/KDP chain once.\n\n"
                    + "- Needs the KernelSU manager you selected, installed\n"
                    + "- Clears the child's DEFEX creds_fast_hash entry\n"
                    + "- Moves the worker to u:r:init:s0 and late-loads the ksud"
                    + " downloaded for this build through a private logcat bind"
                    + " mount\n"
                    + "- SELinux is left to ksud's own restore\n"
                    + "- On a failed attempt the process is parked until you reboot\n"
                    + "- Do not use the device while it runs";
        } else {
            message = "Runs the exploit once and keeps a uid=0 shell open.\n\n"
                    + "- On a failed attempt the process is parked until you reboot\n"
                    + "- Root disappears when you reboot\n"
                    + "- Do not use the device while it runs";
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Get a root shell?")
                .setMessage(message)
                .setPositiveButton("Run", (d, w) -> {
                    if (effectiveSamsungMode()
                            && requireKsuTarget(false)) {
                        return;
                    }
                    runRoot();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    /**
     * True when Samsung mode has no usable KernelSU target, after asking for
     * one. Nothing in the Samsung chain can run without a ksud built for the
     * installed manager, so every entry point passes through here instead of
     * failing later with a module its manager cannot read.
     *
     * {@code quiet} skips the toast for background paths that already log.
     */
    private boolean requireKsuTarget(boolean quiet) {
        if (KsuTargets.manager(AutoRoot.ksuManager(this)) != null) {
            return false;
        }
        if (!quiet) {
            addLog("Samsung mode needs a KernelSU manager target");
            showKsuTargetPicker();
        }
        return true;
    }

    private void runRoot() {
        if (service == null) {
            /*
             * The dialog was opened with no service bound. Queue the run behind
             * the connection instead of dropping it: pressing Get root shell is
             * an ask to get root, and "bind the service first" in the log does
             * nothing for the person who pressed it.
             */
            addLog("no user service yet - connecting first, then running");
            withService(this::runRoot);
            return;
        }
        new Thread(() -> {
            try {
                /*
                 * The pin travels with the mode; the service prefers the pin,
                 * so this also seeds the endgame a chosen profile implies.
                 */
                applySamsungModeToService();
                boolean samsung;
                try {
                    samsung = service.isSamsungMode();
                } catch (Throwable t) {
                    samsung = AutoRoot.isSamsungMode(this);
                }
                if (samsung) {
                    String problem = AutoRoot.samsungManagerProblem(this);
                    if (problem != null) {
                        addLog(problem);
                        ui.post(() -> toast(problem));
                        return;
                    }
                    /*
                     * Every Samsung run late-loads a specific ksud, and a
                     * fresh install or a manager change leaves none staged.
                     * Fetch it here so "Get root shell" works without the
                     * user knowing about the separate download action; a
                     * failure is reported and the run does not start, because
                     * the plant would otherwise reach ksud and find nothing.
                     */
                    String staged = ensureKsuStaged(service);
                    if (staged != null) {
                        addLog(staged);
                        ui.post(() -> toast(staged));
                        return;
                    }
                }
                service.setSamsungMode(samsung);
                /*
                 * Probe the device into the latest timer debug log before the
                 * exploit runs, so a manual run leaves the same spec behind as
                 * an auto-root boot (kernel boot parameters, SELinux state,
                 * resolved profile). It starts no exploit stage.
                 */
                try {
                    addLog(service.captureDebugLog());
                } catch (Throwable t) {
                    addLog("device probe failed: " + t);
                }
                String out = service.openRoot();
                // Only a real uid=0 shell counts; a failed attempt parks the
                // exploit and prints diagnostics that must not look like
                // success. A shell left over from an earlier run (activity
                // recreated, service still bound) is still usable.
                rootOpen = out.startsWith("root shell ready")
                        || out.contains("root shell already open");
                addLog(out);
                /*
                 * Classify before the UI reacts. Nothing is sent: the verdict
                 * decides whether this run is a real failure (a structural gate
                 * or a cascade) or just a lost race the exploit itself retries,
                 * which is what tells the app when to offer the user a log
                 * bundle for the issue tracker.
                 */
                FailureClassifier.Verdict verdict = RunDiagnostics.offer(
                        this, out, rootOpen, "shell", resolveConfLabel(),
                        resolveBinarySha());
                if (!verdict.ok) {
                    addLog("diagnosis: " + verdict.why
                            + (verdict.real ? " (offer the log bundle)"
                            : " (needs more evidence)"));
                }
                ui.post(() -> {
                    updateLogRunStatus();
                    maybeOfferLogBundle();
                });
                ui.post(this::applyDetails);
                if (rootOpen && samsung) {
                    /*
                     * The Samsung chain has no separate shell-domain stage:
                     * the same `fake` plant already cleared DEFEX and loaded
                     * ksud, so openRoot() returned the final KernelSU state.
                     */
                    if (out.contains("KernelSU active")) {
                        ksu = "active";
                    }
                    addLog("Samsung chain complete");
                    ui.post(() -> {
                        applyDetails();
                        refreshDetails();
                    });
                } else if (rootOpen && !"active".equals(ksu)) {
                    addLog("root shell ready - loading KernelSU...");
                    runKsu();
                } else if (!rootOpen) {
                    addLog("no root shell: the exploit did not reach uid=0."
                            + " Reboot before retrying.");
                    ui.post(() -> showFailure("Root failed",
                            "exploit did not reach uid=0 - reboot, then retry"));
                }
            } catch (Throwable t) {
                addLog("root failed: " + t);
            }
        }).start();
    }

    private void confirmKsu() {
        new MaterialAlertDialogBuilder(this)
                .setTitle("Load KernelSU?")
                .setMessage("Late-loads ksud through a fake credential.\n\n"
                        + "- On success su works in u:r:ksu:s0\n"
                        + "- The parent process parks; reboot to clean up\n"
                        + "- Do not use the device while it runs")
                .setPositiveButton("Run", (d, w) -> runKsu())
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void runKsu() {
        if (service == null) {
            addLog("no user service yet - connecting first, then loading");
            withService(this::runKsu);
            return;
        }
        if (effectiveSamsungMode()) {
            /*
             * Samsung has one chain, not two: `fake` does the fake cred,
             * DEFEX clear, SELinux and ksud late-load in a single plant.
             * Replanting it here would consume another trigger on a kernel
             * that only tolerates one per boot.
             */
            addLog("Samsung mode: KernelSU loads with the main exploit chain");
            runRoot();
            return;
        }
        new Thread(() -> {
            try {
                String started = service.runDetached("fake");
                addLog(started);
                if (started.startsWith("start failed")) {
                    final String why = started.substring("start failed: ".length());
                    addLog("KernelSU stage did not start: " + why);
                    ui.post(() -> {
                        showFailure("Exploit did not start", why);
                        toast("Exploit did not start: " + why);
                    });
                    return;
                }
                final long start = System.currentTimeMillis();
                boolean loaded = false;
                String failure = null;
                boolean aborted = false;
                boolean sawLateLoad = false;
                int lastLen = -1;
                long lastChange = System.currentTimeMillis();
                while (System.currentTimeMillis() - start
                        < AutoRoot.KSU_STAGE_BUDGET_MS) {
                    Thread.sleep(1000);
                    String tail = service.readLog();
                    /*
                     * The marker is checked first: DirtyWrap's `fake` reports
                     * and exits rather than parking, so the exit test below
                     * would otherwise turn a loaded module into an abort.
                     */
                    if (tail.contains("KSU_LOADED")) {
                        /*
                         * The stage's own marker is not proof: a loader can
                         * print it and still not hand out root. Ask the kernel,
                         * the same way the late-load paths below do.
                         */
                        if (service.ksuActive()) {
                            loaded = true;
                        } else {
                            failure = "the stage printed KSU_LOADED but su does"
                                    + " not hand out u:r:ksu:s0";
                        }
                        break;
                    }
                    /*
                     * `timer fake` parks on every path that reaches the
                     * plant, including a successful late-load, so the process
                     * disappearing means it refused the profile or hit a
                     * startup gate. The run has nothing left to wait for:
                     * without this a refused profile looked exactly like a
                     * silent plant, and the app sat out the full budget
                     * before blaming KernelSU for processes that never
                     * parked.
                     */
                    if (!tail.isEmpty() && !service.stageRunning()) {
                        String reason = FailureClassifier.abortReason(tail);
                        failure = reason != null ? reason
                                : "the exploit exited before it planted anything";
                        aborted = true;
                        break;
                    }
                    sawLateLoad |= tail.contains("[ksu] late-load rc=0");
                    if (tail.length() != lastLen) {
                        lastLen = tail.length();
                        lastChange = System.currentTimeMillis();
                    }
                    if (tail.contains("selinux write failed")) {
                        failure = "the selinux stage missed its race";
                        break;
                    }
                    if (tail.contains("KSU_STALE")) {
                        failure = "an old KernelSU module is still loaded - reboot, then retry";
                        break;
                    }
                    if (tail.contains("[ksu] ksud missing")) {
                        failure = "no supported manager (KernelSU, KernelSU-Next, SukiSU, BakaSU)";
                        break;
                    }
                    if (tail.contains("KSU_MISSING")) {
                        failure = "ksud late-load failed - see the [ksu] log lines";
                        break;
                    }
                    /*
                     * The fake-cred stage gave up before ksud could run: the
                     * child never reached euid 0, so the credential swap did
                     * not land.  Check this before the generic "parked"
                     * branch, which would otherwise blame ksud for a failure
                     * that happened during the exploit's own writes.
                     */
                    if (tail.contains("child did not reach euid 0")
                            || tail.contains("fake cred write failed")
                            || tail.contains("no KASLR slide")) {
                        failure = "the fake credential did not take effect, so"
                                + " ksud never ran - see the plant/stage lines"
                                + " in the log";
                        break;
                    }
                    /*
                     * The exploit parent always parks (and says so) once the
                     * stage is done, even when the late-load succeeded - the
                     * line alone means nothing. What matters is whether the
                     * module that is now loaded actually hands out root.
                     */
                    if (tail.contains("parking without reap")) {
                        if (sawLateLoad) {
                            if (service.ksuActive()) {
                                loaded = true;
                            } else {
                                failure = "ksud late-load finished but su is not"
                                        + " available - see the [ksu] log lines";
                            }
                        } else {
                            failure = "the exploit parked before loading ksud";
                        }
                        break;
                    }
                    if (tail.contains("[ksu] late-load rc=0")) {
                        sawLateLoad = true;
                    }
                    /*
                     * SukiSU's loader can take the module and terminate the
                     * stage shell before it prints KSU_LOADED. Once the log
                     * has been quiet for a few seconds after a late-load,
                     * ask the kernel whether root actually works.
                     */
                    if (sawLateLoad
                            && System.currentTimeMillis() - lastChange > 5000) {
                        if (service.ksuActive()) {
                            loaded = true;
                        } else {
                            failure = "ksud late-load finished but su is not"
                                    + " available - see the [ksu] log lines";
                        }
                        break;
                    }
                    final long secs = (System.currentTimeMillis() - start) / 1000;
                    if (secs % 5 == 0) {
                        ui.post(() -> {
                            if (statusSubtitle != null) {
                                statusSubtitle.setText("Loading KernelSU... " + secs + "s");
                            }
                        });
                    }
                }
                if (!loaded && failure == null) {
                    /* Last chance: the stage may have lost its output. */
                    if (service.ksuActive()) {
                        loaded = true;
                    } else {
                        failure = "did not finish within "
                                + (AutoRoot.KSU_STAGE_BUDGET_MS / 60000) + " minutes";
                    }
                }
                String selinux = "";
                if (loaded) {
                    if (AutoRoot.keepPermissiveEnabled(this)) {
                        selinux = service.keepPermissive();
                    } else {
                        selinux = "selinux left as KernelSU set it"
                                + " (keep permissive off)";
                    }
                    addLog("KernelSU loaded: " + selinux);
                    parseInfo(service.info());
                }
                addLog(service.readLog());
                final boolean ok = loaded;
                final boolean stopped = aborted;
                final String reason = failure;
                final String selinuxState = selinux;
                ui.post(() -> {
                    applyDetails();
                    if (ok) {
                        toast("KernelSU loaded: " + selinuxState);
                        refreshDetails();
                        offerSoftRestart();
                    } else if (stopped) {
                        /*
                         * The stage exited instead of parking, so it never
                         * reached the kernel: a reboot would clean up nothing,
                         * and saying "parked processes remain" would send the
                         * user looking for a problem that does not exist.
                         */
                        showFailure("Exploit stopped", reason);
                        toast("Exploit stopped: " + reason);
                        addLog("the exploit exited before it planted anything: "
                                + reason + " - nothing was parked");
                    } else {
                        showFailure("KernelSU failed",
                                reason + " - reboot, then retry");
                        toast("KernelSU failed: " + reason);
                        addLog("KernelSU failed: " + reason
                                + " - parked processes remain; reboot to clean up");
                    }
                });
            } catch (Throwable t) {
                addLog("ksu failed: " + t);
            }
        }).start();
    }

    private void stopRoot() {
        if (service == null) {
            return;
        }
        new Thread(() -> {
            try {
                addLog(service.closeRoot());
                rootOpen = false;
                ui.post(this::applyDetails);
            } catch (Throwable t) {
                addLog("stop failed: " + t);
            }
        }).start();
    }

    // ---------------------------------------------------------- auto-root

    private void updateAutoRootUi() {
        if (autoToggle != null) {
            setToggleState(autoToggle, AutoRoot.isEnabled(this));
        }
        if (samsungToggle != null) {
            setToggleState(samsungToggle, AutoRoot.isSamsungMode(this));
        }
        if (bootToggle != null) {
            setToggleState(bootToggle, AutoRoot.bootUiEnabled(this));
        }
        if (softToggle != null) {
            setToggleState(softToggle, AutoRoot.softRestartEnabled(this));
        }
        if (permissiveToggle != null) {
            setToggleState(permissiveToggle, AutoRoot.keepPermissiveEnabled(this));
        }
        if (forceProfileToggle != null) {
            setToggleState(forceProfileToggle, AutoRoot.forceProfileEnabled(this));
        }
        updateLogRunStatus();
    }

    /** Pushes the effective mode to the bound shell service. */
    private void applySamsungModeToService() {
        if (service == null) {
            return;
        }
        try {
            service.setSamsungMode(AutoRoot.isSamsungMode(this));
            // The selection itself lives in the app's preferences; the shell
            // service cannot read them, so the pin travels beside the mode.
            service.setProfileOverride(AutoRoot.profileOverride(this));
            /*
             * Travels with the mode for the same reason: every path that is
             * about to run pushes this first, so a forced run cannot start from
             * one entry point and quietly not from another.
             */
            service.setForceProfile(AutoRoot.forceProfileEnabled(this));
        } catch (Throwable t) {
            addLog("could not set Samsung mode: " + t);
        }
    }

    // ------------------------------------------------------ KernelSU targets

    /**
     * The settings line for the KernelSU target.
     *
     * It names the chosen manager and, when the kernel can be matched to the
     * published list, the build whose pair would be downloaded. Kept short: it
     * sits in a card, not a paragraph.
     */
    private String ksuTargetSummary() {
        KsuTargets.Manager manager =
                KsuTargets.manager(AutoRoot.ksuManager(this));
        String release = KsuDownloader.kernelRelease();
        String build = release == null ? "unknown kernel" : release;
        if (manager == null) {
            return "No manager target chosen.\nThis kernel: " + build;
        }
        return "Target: " + manager.label + "\nThis kernel: " + build;
    }

    private void refreshKsuTargetStatus() {
        if (ksuTargetStatus != null) {
            ksuTargetStatus.setText(ksuTargetSummary());
        }
    }

    /**
     * The warning that has to sit between the user and a target choice.
     *
     * Picking the wrong family is not a soft failure: the module only accepts
     * the manager certificate it was compiled against, so the phone would run
     * a late-load that its manager cannot talk to. The dialog names both
     * families and what each one installs, then the real choice is the next
     * dialog - no target is ever preselected.
     */
    private void showKsuTargetPicker() {
        String message = "A Samsung KernelSU module only works with the manager"
                + " it was built for, and both managers use the same app id"
                + " (me.weishu.kernelsu). Pick the one that is installed on"
                + " this phone, or install one of them first.\n\n"
                + "\u2022 KernelSU v3.2.5 - upstream KernelSU plus the Root My"
                + " Galaxy Samsung (KDP/RKP/DEFEX) build. Manager version"
                + " v3.2.5.\n\n"
                + "\u2022 diabl0w/KernelSU samsung-v2.2 - the Samsung fork."
                + " Manager version samsung-v2.2.\n\n"
                + "The app then downloads the ksud built for that manager and"
                + " this exact kernel. A mismatch shows up as a manager that"
                + " never reports KernelSU as working.";
        new MaterialAlertDialogBuilder(this)
                .setTitle("Which KernelSU manager do you run?")
                .setMessage(message)
                .setPositiveButton("Choose", (d, w) -> showKsuTargetList())
                .setNegativeButton("Cancel", null)
                .show();
    }

    /** The actual choice: one row per published family, nothing preselected. */
    private void showKsuTargetList() {
        String[] labels = new String[KsuTargets.MANAGERS.size()];
        for (int i = 0; i < labels.length; i++) {
            labels[i] = KsuTargets.MANAGERS.get(i).describe();
        }
        final String current = AutoRoot.ksuManager(this);
        int checked = -1;
        for (int i = 0; i < labels.length; i++) {
            if (KsuTargets.MANAGERS.get(i).id.equals(current)) {
                checked = i;
            }
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("KernelSU manager target")
                .setSingleChoiceItems(labels, checked, (d, which) -> {
                    KsuTargets.Manager picked = KsuTargets.MANAGERS.get(which);
                    d.dismiss();
                    applyKsuTarget(picked);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void applyKsuTarget(KsuTargets.Manager manager) {
        AutoRoot.setKsuManager(this, manager.id);
        refreshKsuTargetStatus();
        addLog("KernelSU target: " + manager.label);
        String problem = AutoRoot.samsungManagerProblem(this);
        if (problem != null) {
            addLog(problem);
            toast("Manager target saved. " + problem);
        } else {
            toast("KernelSU target saved - download the pair for this build");
        }
        /*
         * The previous ksud is for the other manager family, so it must not be
         * reused: the next run would late-load it into a module its manager
         * cannot read. The staged file stays until a download replaces it,
         * because deleting it here would break a run on the old target.
         */
    }

    /**
     * Downloads the manifest and the ksud for the chosen target and stages it
     * in the shell service. Runs off the UI thread: the ksud is about 5 MB.
     */
    private void downloadKsuPair() {
        KsuTargets.Manager manager =
                KsuTargets.manager(AutoRoot.ksuManager(this));
        if (manager == null) {
            showKsuTargetPicker();
            return;
        }
        if (ksuDownloading) {
            toast("A KernelSU download is already running");
            return;
        }
        if (!safePing()) {
            pendingServiceAction = this::downloadKsuPair;
            startShizukuThenConnect();
            return;
        }
        if (safePermission() != 0) {
            pendingServiceAction = this::downloadKsuPair;
            requestShizukuPermission();
            toast("Grant Shizuku access, then download again");
            return;
        }
        if (service == null) {
            pendingServiceAction = this::downloadKsuPair;
            bindService();
            toast("Connecting to Shizuku...");
            return;
        }
        final IUserService svc = service;
        ksuDownloading = true;
        addLog("downloading the KernelSU pair for " + manager.label);
        toast("Downloading KernelSU ksud...");
        new Thread(() -> {
            KsuDownloader.Result result;
            try {
                result = KsuDownloader.install(this, svc, manager.id);
            } catch (Throwable t) {
                result = new KsuDownloader.Result(false,
                        "KernelSU download failed: " + t);
            }
            final KsuDownloader.Result done = result;
            ui.post(() -> {
                ksuDownloading = false;
                addLog(done.message);
                toast(done.message);
                refreshKsuTargetStatus();
                refreshDetails();
            });
        }, "ksu-download").start();
    }

    /**
     * Makes sure the chosen target's ksud is staged, downloading it when it is
     * not. Returns null when a run may proceed, or a user-facing reason it may
     * not.
     *
     * Called on the worker thread of every Samsung run, so it may block on the
     * network; `KsuDownloader.install` restages a cached copy without one when
     * the staged hash already matches the manifest.
     */
    private String ensureKsuStaged(IUserService svc) {
        KsuTargets.Manager manager =
                KsuTargets.manager(AutoRoot.ksuManager(this));
        if (manager == null) {
            return "Samsung mode needs a KernelSU manager target - open"
                    + " Settings, pick one and download it";
        }
        try {
            KsuDownloader.Result result =
                    KsuDownloader.install(this, svc, manager.id);
            if (!result.ok) {
                return result.message;
            }
            return null;
        } catch (Throwable t) {
            return "KernelSU ksud download failed: " + t;
        }
    }

    private void applySamsungMode(boolean enabled) {
        AutoRoot.setSamsungMode(this, enabled);
        applySamsungModeToService();
        updateAutoRootUi();
        /*
         * A pin survives a mode change on purpose: it overrides the toggle,
         * so the mode flips underneath it and the run keeps the profile. The
         * reload only refreshes which profiles are marked automatic.
         */
        loadProfileCatalog(this::reconcilePinnedProfile);
        addLog("Samsung mode " + (enabled ? "enabled" : "disabled")
                + (AutoRoot.isSamsungDevice() ? "" : " (device is not Samsung)"));
        if (enabled) {
            String problem = AutoRoot.samsungManagerProblem(this);
            if (problem != null) {
                addLog(problem);
                toast(problem);
            }
            if (!AutoRoot.isSamsungDevice()) {
                toast("Samsung mode needs a matching Samsung kernel profile");
            }
        }
    }

    private void useAutoSamsungMode() {
        AutoRoot.useAutoSamsungMode(this);
        applySamsungModeToService();
        updateAutoRootUi();
        loadProfileCatalog(this::reconcilePinnedProfile);
        addLog("Samsung mode follows automatic detection: "
                + (AutoRoot.isSamsungMode(this) ? "on" : "off"));
    }

    /**
     * Answers the one question the app cannot answer alone: is this profile a
     * Samsung one? The directory says so for shipped profiles, but an imported
     * .conf can declare samsung_mode itself, so the pin's own file is what
     * decides. Null when the catalog has no such profile.
     */
    private Boolean pinnedIsSamsung(String pinned) {
        KernelProfiles.Catalog catalog = profileCatalog;
        KernelProfiles.Profile p = catalog == null ? null : catalog.find(pinned);
        return p == null ? null : p.samsung;
    }

    /**
     * The endgame the run will use. A pinned profile overrides the Samsung
     * toggle, so the flow that prepares the chain has to follow the profile
     * too, not just the stored mode.
     *
     * This mirrors UserService.samsungMode() without a binder call: it is read
     * from UI paths, and a synchronous transaction to the shell user service
     * would block behind whatever the service is running. The catalog's
     * {@code samsung} flag comes from the service's own conf parse, and a pin
     * naming an unlisted profile falls back exactly as the service does.
     */
    private boolean effectiveSamsungMode() {
        Boolean pinned = pinnedIsSamsung(AutoRoot.profileOverride(this));
        return pinned != null ? pinned : AutoRoot.isSamsungMode(this);
    }

    /** Notes a pin that disagrees with the mode or this kernel; the pin wins. */
    private void logPinnedProfileWarnings(KernelProfiles.Profile profile) {
        boolean modeSamsung = AutoRoot.isSamsungMode(this);
        if (profile.samsung != modeSamsung) {
            addLog("profile " + profile.name + " overrides Samsung mode ("
                    + (profile.samsung ? "Samsung" : "generic") + " profile, "
                    + (modeSamsung ? "Samsung" : "generic") + " mode)");
        }
        if (!profile.matchesKernel) {
            KernelProfiles.Catalog catalog = profileCatalog;
            addLog("profile " + profile.name + " does not match this kernel ("
                    + (catalog == null ? "unknown" : catalog.runningRelease)
                    + ", " + (catalog == null
                            ? "?" : catalog.runningPageSize / 1024)
                    + "K pages); using it anyway - the binary may refuse it");
        }
    }

    /**
     * Only reports a pin the catalog can no longer see. Clearing it here would
     * silently undo an override; the service falls back on its own and logs
     * why, and the next run may still restore an imported copy.
     */
    private void reconcilePinnedProfile() {
        String pinned = AutoRoot.profileOverride(this);
        if (pinned == null) {
            return;
        }
        KernelProfiles.Catalog catalog = profileCatalog;
        if (catalog != null && catalog.find(pinned) == null) {
            addLog("profile pin " + pinned + " is not published; the service"
                    + " falls back to automatic until it is restored");
        }
    }

    // ------------------------------------------------------- kernel profile

    /**
     * Loads the published profile list from the service and redraws the
     * summary. The list lives on /data/local/tmp, which only the shell user
     * service can read, so this needs a bound service; the caller's thread is
     * never the UI thread.
     */
    private void loadProfileCatalog(Runnable then) {
        IUserService svc = service;
        if (svc == null) {
            if (profileSelection != null) {
                profileSelection.setText("Connect Shizuku to list the profiles.");
            }
            if (then != null) {
                ui.post(then);
            }
            return;
        }
        new Thread(() -> {
            KernelProfiles.Catalog catalog = null;
            String error = null;
            try {
                catalog = KernelProfiles.parse(svc.listProfiles());
                if (catalog == null) {
                    error = "the installed timer has no profile list";
                }
            } catch (Throwable t) {
                error = "cannot read the profile list: " + t;
            }
            final KernelProfiles.Catalog loaded = catalog;
            final String failure = error;
            profileCatalog = loaded;
            ui.post(() -> {
                renderProfileSelection();
                applyDetails();
                if (failure != null && profileSelection != null) {
                    profileSelection.setText(failure);
                }
                if (then != null) {
                    then.run();
                }
            });
        }).start();
    }

    /** The Settings summary line for the current selection. */
    private void renderProfileSelection() {
        if (profileSelection == null) {
            return;
        }
        KernelProfiles.Catalog catalog = profileCatalog;
        if (catalog == null) {
            profileSelection.setText("Connect Shizuku to list the profiles.");
            return;
        }
        String pinned = AutoRoot.profileOverride(this);
        KernelProfiles.Profile chosen = catalog.find(pinned);
        StringBuilder sb = new StringBuilder();
        if (pinned != null) {
            if (chosen != null) {
                sb.append("Pinned: ").append(chosen.label);
                if (!chosen.matchesKernel) {
                    sb.append("\nOverrides the device checks, but does not match"
                            + " this kernel - the binary may refuse it.");
                } else if (chosen.samsung != AutoRoot.isSamsungMode(this)) {
                    sb.append("\nOverrides Samsung mode.");
                }
            } else {
                sb.append("Pinned profile is missing: ").append(pinned);
                /*
                 * The staged copy does not outlive a reinstall or an app
                 * update, but the app's own copy does. Try once per session so
                 * a profile that cannot be staged does not spawn a thread on
                 * every redraw.
                 */
                if (!restageTried && ImportedProfile.file(this).isFile()) {
                    restageTried = true;
                    sb.append("\nRe-staging the imported profile...");
                    // Reload once the push lands: the profile the pin names
                    // only exists for the service after this completes.
                    restoreImportedProfile(() -> loadProfileCatalog(null));
                }
            }
        } else {
            KernelProfiles.Profile auto = catalog.automatic();
            sb.append(auto == null
                    ? "No profile matches this kernel."
                    : "Automatic: " + auto.label);
        }
        sb.append("\nKernel ").append(catalog.runningRelease)
                .append(" · ").append(catalog.runningPageSize / 1024).append("K pages")
                .append(" · ").append(catalog.profiles.size()).append(" profiles");
        profileSelection.setText(sb.toString());
    }

    /**
     * Opens the picker. Every published profile is offered: a pin overrides
     * the mode, so hiding a group would only hide part of the override.
     */
    private void showProfilePicker() {
        if (service == null) {
            toast("Connect Shizuku first - the profile list lives on the device");
            return;
        }
        loadProfileCatalog(() -> {
            KernelProfiles.Catalog catalog = profileCatalog;
            if (catalog == null) {
                toast("Could not read the profile list");
                return;
            }
            showProfilePicker(catalog);
        });
    }

    /**
     * Opens the picker over everything else. It is a view in the activity
     * rather than a dialog: a dialog's window has to fight the activity for
     * the system bars, and Back is dispatched to it before any key listener,
     * which is exactly the button that has to mean "one level up" here.
     */
    private void showProfilePicker(KernelProfiles.Catalog catalog) {
        pickerCatalog = catalog;
        pickerPinned = AutoRoot.profileOverride(this);
        pickerGroup = null;
        renderPickerIndex();
        // The tab bar is a sibling with an elevation of its own, so it is
        // hidden rather than painted over: a picker that stops above it reads
        // as a half-open sheet.
        if (nav != null) {
            nav.setVisibility(View.GONE);
        }
        pickerHost.setVisibility(View.VISIBLE);
    }

    private void closeProfilePicker() {
        pickerGroup = null;
        pickerCatalog = null;
        /*
         * The picker opens on top of Profile settings, so closing it goes
         * back to that page instead of all the way out of Settings.
         */
        if (settingsSubPage != null) {
            renderSettingsSub();
            return;
        }
        pickerHost.setVisibility(View.GONE);
        if (nav != null) {
            nav.setVisibility(View.VISIBLE);
        }
    }

    private LinearLayout pickerPage() {
        pickerHost.removeAllViews();
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(cSurface);
        pickerHost.addView(page, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        return page;
    }

    /**
     * The first page: what a run uses right now, the automatic entry, and one
     * card per group. A shipped build publishes well over a hundred profiles,
     * so a flat list buries two thirds of them below the fold; the group is
     * the unit and its page holds the rows.
     */
    private void renderPickerIndex() {
        pickerGroup = null;
        KernelProfiles.Catalog catalog = pickerCatalog;
        if (catalog == null) {
            return;
        }
        List<KernelProfiles.Profile> dirty = new ArrayList<>();
        List<KernelProfiles.Profile> samsung = new ArrayList<>();
        List<KernelProfiles.Profile> normal = new ArrayList<>();
        /*
         * Group by what the conf declares, not by the directory it sits in:
         * an imported profile is staged under pushed/ but is a Samsung one or
         * a generic one, and only its own samsung_mode decides the endgame.
         */
        for (KernelProfiles.Profile p : catalog.profiles) {
            if ("dirty".equals(p.kind)) {
                dirty.add(p);
            } else if (p.samsung) {
                samsung.add(p);
            } else {
                normal.add(p);
            }
        }
        /*
         * The generic profiles are one group per exploit: the conf directory
         * names the CVE, and a merged binary runs whichever endgame that CVE
         * provides. Keeping them apart is what lets a reader see which exploit
         * a build actually has a profile for.
         */
        Map<String, List<KernelProfiles.Profile>> byExploit = new LinkedHashMap<>();
        for (KernelProfiles.Profile p : normal) {
            byExploit.computeIfAbsent(p.exploit, k -> new ArrayList<>()).add(p);
        }
        sortProfileGroup(dirty, pickerPinned);
        sortProfileGroup(samsung, pickerPinned);
        sortProfileGroup(normal, pickerPinned);

        LinearLayout page = pickerPage();
        page.addView(pickerHeader(null, "Kernel profile", "Choose a profile",
                "Kernel " + catalog.runningRelease + " · "
                        + catalog.runningPageSize / 1024 + "K pages · "
                        + (effectiveSamsungMode() ? "Samsung chain"
                                : "generic chain"), this::closeProfilePicker));

        LinearLayout body = pickerBody(page);
        body.addView(pickerCurrentCard());
        body.addView(spacer(10));
        body.addView(pickerAutomaticRow());
        body.addView(spacer(26));
        body.addView(sectionLabel("Profiles"));
        body.addView(spacer(10));

        body.addView(pickerGroupCard("Dirty kernels",
                "Vendor builds whose release string another device shares."
                        + " Automatic selection also needs the model and"
                        + " Android version to match; a pin does not.",
                dirty, () -> openPickerGroup("Dirty kernels", dirty)));
        body.addView(spacer(8));
        body.addView(pickerGroupCard("Samsung",
                "DEFEX/KDP profiles. Picking one runs the Samsung chain even"
                        + " with Samsung mode off.",
                samsung, () -> openPickerGroup("Samsung", samsung)));
        for (Map.Entry<String, List<KernelProfiles.Profile>> entry
                : byExploit.entrySet()) {
            String title = exploitTitle(entry.getKey());
            List<KernelProfiles.Profile> group = entry.getValue();
            body.addView(spacer(8));
            body.addView(pickerGroupCard(title, exploitHint(entry.getKey()),
                    group, () -> openPickerGroup(title, group)));
        }
    }

    /** A profile group's title: the CVE id, or "Other" when it names none. */
    private static String exploitTitle(String exploit) {
        return exploit == null || exploit.isEmpty() ? "Other" : exploit;
    }

    /** One line on what the exploit a group belongs to does. */
    private static String exploitHint(String exploit) {
        if (ProfileRules.EXPLOIT_TIMER.equals(exploit)) {
            return "POSIX CPU timer UAF: the original kernel profile set.";
        }
        if (ProfileRules.EXPLOIT_DIRTYWRAP.equals(exploit)) {
            return "kTLS page-cache write. Needs a kernel with CONFIG_TLS and"
                    + " its matching tls.ko on the device.";
        }
        return "Profiles whose conf names no known exploit.";
    }

    private void openPickerGroup(String title,
                                 List<KernelProfiles.Profile> profiles) {
        pickerGroup = profiles;
        pickerGroupTitle = title;
        renderPickerGroup();
    }

    /** One group's own page, with a filter once the group is long enough. */
    private void renderPickerGroup() {
        KernelProfiles.Catalog catalog = pickerCatalog;
        List<KernelProfiles.Profile> profiles = pickerGroup;
        if (catalog == null || profiles == null) {
            renderPickerIndex();
            return;
        }
        LinearLayout page = pickerPage();
        page.addView(pickerHeader(this::renderPickerIndex, "Kernel profile",
                pickerGroupTitle, pickerGroupCounts(profiles),
                this::closeProfilePicker));

        LinearLayout body = pickerBody(page);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        if (profiles.size() > 10) {
            body.addView(pickerSearch(profiles, list));
            body.addView(spacer(12));
        }
        body.addView(list);
        fillProfileRows(list, profiles,
                "No profile published in this group.");
    }

    /** The scrolling content of the current picker page. */
    private LinearLayout pickerBody(LinearLayout page) {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setVerticalScrollBarEnabled(false);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(20), dp(6), dp(20), dp(24));
        scroll.addView(body, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        page.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return body;
    }

    private LinearLayout pickerHeader(Runnable back, String eyebrow,
                                      String title, String subtitle,
                                      Runnable close) {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setPadding(dp(16), dp(14), dp(16), dp(6));

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        if (back != null) {
            top.addView(pickerHeaderButton("\u2190", back));
            top.addView(hspace(8));
        }

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.addView(sectionLabel(eyebrow));
        TextView name = new TextView(this);
        name.setText(title);
        name.setTextColor(cOnSurface);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        titles.addView(name);
        top.addView(titles, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        top.addView(pickerHeaderButton("\u2715", close));
        header.addView(top);

        TextView sub = bodyText(subtitle);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        LinearLayout.LayoutParams subParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        subParams.topMargin = dp(4);
        // Line the subtitle up with the title when a back button shifts it.
        subParams.leftMargin = back == null ? 0 : dp(44);
        header.addView(sub, subParams);
        return header;
    }

    private TextView pickerHeaderButton(String glyph, Runnable action) {
        TextView view = new TextView(this);
        view.setText(glyph);
        view.setTextColor(cOnSurfaceVariant);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        view.setGravity(Gravity.CENTER);
        view.setBackground(pressable(roundRect(cSurfaceContainerHigh, 18, 0)));
        view.setOnClickListener(v -> action.run());
        view.setLayoutParams(new LinearLayout.LayoutParams(dp(36), dp(36)));
        return view;
    }

    /**
     * What a run will use right now. It anchors the page: the picker is the
     * only place the override is visible, since the profile deliberately need
     * not agree with the toggle above it.
     */
    private LinearLayout pickerCurrentCard() {
        KernelProfiles.Catalog catalog = pickerCatalog;
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundRect(cPrimaryContainer, 20, 0));
        card.setPadding(dp(18), dp(16), dp(18), dp(16));

        TextView label = new TextView(this);
        label.setText("IN USE");
        label.setTextColor(cOnPrimaryContainer);
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        label.setTypeface(Typeface.DEFAULT_BOLD);
        label.setLetterSpacing(0.14f);
        card.addView(label);
        card.addView(spacer(6));

        KernelProfiles.Profile chosen = catalog.find(pickerPinned);
        String line;
        String detail;
        if (chosen != null) {
            line = chosen.label;
            detail = "Picked by you. A run uses it whatever the toggle says,"
                    + " and runs the " + (chosen.samsung ? "Samsung" : "plain")
                    + " chain.";
        } else if (pickerPinned != null) {
            line = pickerPinned + " (missing)";
            detail = "The file is not published any more, so a run falls back"
                    + " to automatic selection.";
        } else {
            KernelProfiles.Profile auto = catalog.automatic();
            line = auto == null ? "No automatic match" : auto.label;
            detail = auto == null
                    ? "Nothing published accepts this kernel. Pin a profile to"
                            + " try one anyway."
                    : "Matched on release and page size, failing closed.";
        }

        TextView title = new TextView(this);
        title.setText(line);
        title.setTextColor(cOnPrimaryContainer);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setLineSpacing(dp(2), 1f);
        card.addView(title);
        card.addView(spacer(5));

        TextView hint = new TextView(this);
        hint.setText(detail);
        hint.setTextColor(cOnPrimaryContainer);
        hint.setAlpha(0.82f);
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hint.setLineSpacing(dp(2), 1f);
        card.addView(hint);
        return card;
    }

    private LinearLayout pickerAutomaticRow() {
        boolean active = pickerPinned == null;
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(16), dp(14), dp(16), dp(14));
        row.setBackground(new RippleDrawable(ColorStateList.valueOf(
                (cOnSurface & 0x00FFFFFF) | 0x1F000000),
                roundRect(cSurfaceContainer, 18, 0),
                roundRect(cOnSurface, 18, 0)));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("Automatic selection");
        title.setTextColor(cOnSurface);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        texts.addView(title);
        TextView sub = new TextView(this);
        sub.setText(active
                ? "Active - release and page size decide"
                : "Clear the pin and go back to matching this kernel");
        sub.setTextColor(cOnSurfaceVariant);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        sub.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams subParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        subParams.topMargin = dp(3);
        texts.addView(sub, subParams);
        row.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        LinearLayout.LayoutParams markParams = new LinearLayout.LayoutParams(
                dp(22), dp(22));
        markParams.leftMargin = dp(12);
        row.addView(pickerTrailingMark(active), markParams);

        row.setOnClickListener(v -> {
            if (!active) {
                useAutomaticProfile();
            }
            closeProfilePicker();
        });
        return row;
    }

    /**
     * One group on the index. The profile count and how many of them accept
     * this kernel are what the group is worth opening for, so both are on the
     * card instead of behind the tap.
     */
    private LinearLayout pickerGroupCard(String title, String hint,
                                         List<KernelProfiles.Profile> profiles,
                                         Runnable open) {
        int matches = 0;
        for (KernelProfiles.Profile p : profiles) {
            if (p.matchesKernel) {
                matches++;
            }
        }

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        GradientDrawable background = roundRect(cSurfaceContainer, 18, 0);
        if (profiles.isEmpty()) {
            card.setBackground(background);
        } else {
            card.setBackground(new RippleDrawable(ColorStateList.valueOf(
                    (cOnSurface & 0x00FFFFFF) | 0x1F000000), background,
                    roundRect(cOnSurface, 18, 0)));
            card.setOnClickListener(v -> open.run());
        }

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView name = new TextView(this);
        name.setText(title);
        name.setTextColor(cOnSurface);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        top.addView(name, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        top.addView(chip(String.valueOf(profiles.size()), cOnSurfaceVariant,
                cSurfaceContainerHigh));
        TextView chevron = new TextView(this);
        chevron.setText("\u203A");
        chevron.setTextColor(cOnSurfaceVariant);
        chevron.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        chevron.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams chevronParams = new LinearLayout.LayoutParams(
                dp(18), ViewGroup.LayoutParams.WRAP_CONTENT);
        chevronParams.leftMargin = dp(8);
        top.addView(chevron, chevronParams);
        card.addView(top);
        card.addView(spacer(4));

        TextView detail = new TextView(this);
        detail.setText(profiles.isEmpty()
                ? "None published in this group."
                : matches == 0
                        ? "None accepts this kernel - pinning one may still run"
                        : matches + (matches == 1
                                ? " accepts this kernel"
                                : " accept this kernel"));
        detail.setTextColor(cOnSurfaceVariant);
        detail.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        card.addView(detail);

        TextView footnote = new TextView(this);
        footnote.setText(hint);
        footnote.setTextColor(cOnSurfaceVariant);
        footnote.setAlpha(0.75f);
        footnote.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        footnote.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams footnoteParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        footnoteParams.topMargin = dp(6);
        card.addView(footnote, footnoteParams);
        return card;
    }

    private static String pickerGroupCounts(List<KernelProfiles.Profile> profiles) {
        int matches = 0;
        for (KernelProfiles.Profile p : profiles) {
            if (p.matchesKernel) {
                matches++;
            }
        }
        return profiles.size() + " published · " + matches
                + (matches == 1 ? " accepts this kernel" : " accept this kernel");
    }

    /**
     * Filters the open group. The Samsung group alone holds most of the
     * shipped profiles, and the one being looked for is named after a model,
     * not after a directory listing order.
     */
    private EditText pickerSearch(List<KernelProfiles.Profile> all,
                                  LinearLayout list) {
        EditText field = new EditText(this);
        field.setSingleLine(true);
        field.setHint("Filter by model, release or file");
        field.setHintTextColor(cOnSurfaceVariant);
        field.setTextColor(cOnSurface);
        field.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        field.setBackground(roundRect(cSurfaceContainerHigh, 16, 0));
        field.setPadding(dp(16), dp(12), dp(16), dp(12));
        field.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {
            }

            @Override
            public void onTextChanged(CharSequence s, int a, int b, int c) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                String query = s.toString();
                fillProfileRows(list, filterProfiles(all, query),
                        query.trim().isEmpty()
                                ? "No profile published in this group."
                                : "No profile matches \u201C" + query.trim()
                                        + "\u201D");
            }
        });
        return field;
    }

    private static List<KernelProfiles.Profile> filterProfiles(
            List<KernelProfiles.Profile> profiles, String query) {
        String needle = query.trim().toLowerCase(Locale.US);
        if (needle.isEmpty()) {
            return profiles;
        }
        List<KernelProfiles.Profile> out = new ArrayList<>();
        for (KernelProfiles.Profile p : profiles) {
            String identity = p.identity();
            String haystack = (p.label + " " + p.name + " " + p.banner() + " "
                    + p.pages() + " " + (identity == null ? "" : identity))
                    .toLowerCase(Locale.US);
            if (haystack.contains(needle)) {
                out.add(p);
            }
        }
        return out;
    }

    private void fillProfileRows(LinearLayout list,
                                 List<KernelProfiles.Profile> profiles,
                                 String empty) {
        list.removeAllViews();
        if (profiles.isEmpty()) {
            list.addView(bodyText(empty));
            return;
        }
        for (KernelProfiles.Profile profile : profiles) {
            list.addView(profileRow(profile));
            list.addView(spacer(8));
        }
    }

    private LinearLayout profileRow(KernelProfiles.Profile profile) {
        KernelProfiles.Catalog catalog = pickerCatalog;
        boolean selected = profile.name.equals(pickerPinned);
        int titleColor = selected ? cOnSecondaryContainer : cOnSurface;
        int subColor = selected ? cOnSecondaryContainer : cOnSurfaceVariant;

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(14), dp(13), dp(14), dp(13));
        GradientDrawable background = roundRect(
                selected ? cSecondaryContainer : cSurfaceContainer, 16, 0);
        if (selected) {
            background.setStroke(dp(1), cPrimary);
        }
        row.setBackground(new RippleDrawable(ColorStateList.valueOf(
                (cOnSurface & 0x00FFFFFF) | 0x1F000000), background,
                roundRect(cOnSurface, 16, 0)));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);

        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView name = new TextView(this);
        name.setText(profile.label);
        name.setTextColor(titleColor);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        name.setLineSpacing(dp(2), 1f);
        titleRow.addView(name, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        if (selected) {
            titleRow.addView(chip("PINNED", cOnSecondaryContainer,
                    cSurfaceContainerHighest));
        } else if (profile.automatic) {
            titleRow.addView(chip("AUTO", cOnSecondaryContainer,
                    cSecondaryContainer));
        }
        if ("pushed".equals(profile.kind)) {
            titleRow.addView(chip("IMPORTED", cOnSurfaceVariant,
                    cSurfaceContainerHigh));
        }
        texts.addView(titleRow);

        TextView metaView = new TextView(this);
        metaView.setText(shortBanner(profile.banner()) + " · " + profile.pages());
        metaView.setTextColor(subColor);
        metaView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        metaView.setLineSpacing(dp(2), 1f);
        LinearLayout.LayoutParams metaParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        metaParams.topMargin = dp(4);
        texts.addView(metaView, metaParams);

        String identity = profile.identity();
        if (identity != null) {
            TextView identityView = new TextView(this);
            identityView.setText(identity);
            identityView.setTextColor(subColor);
            identityView.setAlpha(0.8f);
            identityView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
            identityView.setLineSpacing(dp(2), 1f);
            LinearLayout.LayoutParams identityParams = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT);
            identityParams.topMargin = dp(2);
            texts.addView(identityView, identityParams);
        }
        /*
         * The binary checks release and page size itself, so a profile that
         * fails here can be pinned but never run. Saying so in the row is
         * cheaper than a failed attempt under a parked process.
         */
        if (!profile.matchesKernel) {
            TextView warning = new TextView(this);
            warning.setText("Not for this kernel ("
                    + (catalog == null ? "?" : catalog.runningRelease)
                    + " · " + (catalog == null ? "?"
                            : String.valueOf(catalog.runningPageSize / 1024)
                                    + "K")
                    + ") - the binary refuses it");
            warning.setTextColor(cError);
            warning.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
            warning.setLineSpacing(dp(2), 1f);
            LinearLayout.LayoutParams warningParams = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT);
            warningParams.topMargin = dp(4);
            texts.addView(warning, warningParams);
        }
        if (!profile.exploitSupported) {
            TextView warning = new TextView(this);
            warning.setText("The installed timer has no " + profile.exploit
                    + " endgame - reinstall it to run this profile");
            warning.setTextColor(cError);
            warning.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
            warning.setLineSpacing(dp(2), 1f);
            LinearLayout.LayoutParams warningParams = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT);
            warningParams.topMargin = dp(4);
            texts.addView(warning, warningParams);
        }
        row.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        LinearLayout.LayoutParams markParams = new LinearLayout.LayoutParams(
                dp(22), dp(22));
        markParams.leftMargin = dp(12);
        row.addView(pickerTrailingMark(selected), markParams);

        row.setOnClickListener(v -> {
            applyProfileOverride(profile);
            closeProfilePicker();
        });
        return row;
    }

    private TextView pickerTrailingMark(boolean selected) {
        GradientDrawable dot = new GradientDrawable();
        dot.setShape(GradientDrawable.OVAL);
        dot.setColor(selected ? cPrimary : Color.TRANSPARENT);
        dot.setStroke(dp(1), selected ? cPrimary : cOutline);
        TextView mark = new TextView(this);
        mark.setText(selected ? "\u2713" : "");
        mark.setTextColor(cOnPrimary);
        mark.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        mark.setTypeface(Typeface.DEFAULT_BOLD);
        mark.setGravity(Gravity.CENTER);
        mark.setBackground(dot);
        return mark;
    }

    /**
     * Orders a group the way it is read: the pin, then what a run would pick
     * automatically, then the profiles that at least fit this kernel, then
     * the ones that cannot load at all.
     */
    private void sortProfileGroup(List<KernelProfiles.Profile> list,
                                  String pinned) {
        list.sort((a, b) -> {
            int byRank = Integer.compare(rank(a, pinned), rank(b, pinned));
            if (byRank != 0) {
                return byRank;
            }
            int byLabel = a.label.compareToIgnoreCase(b.label);
            return byLabel != 0 ? byLabel : a.name.compareTo(b.name);
        });
    }

    private static int rank(KernelProfiles.Profile profile, String pinned) {
        if (profile.name.equals(pinned)) {
            return 0;
        }
        if (profile.automatic) {
            return 1;
        }
        return profile.matchesKernel ? 2 : 3;
    }

    private TextView chip(String text, int textColor, int backgroundColor) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(textColor);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        view.setLetterSpacing(0.08f);
        view.setPadding(dp(8), dp(3), dp(8), dp(3));
        view.setBackground(roundRect(backgroundColor, 9, 0));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        params.leftMargin = dp(6);
        view.setLayoutParams(params);
        return view;
    }

    /**
     * Keeps a long release banner from dominating a list row. The
     * distinguishing part of a banner is the version and the vendor build
     * suffix, so the middle is elided rather than the end.
     */
    private static String shortBanner(String banner) {
        if (banner.length() <= 48) {
            return banner;
        }
        return banner.substring(0, 22) + "…"
                + banner.substring(banner.length() - 22);
    }

    /**
     * Applies a chosen profile. It is used as-is: mode and kernel differences
     * are written to the log, not turned into a confirmation dialog, because
     * the pick is the override.
     */
    private void applyProfileOverride(KernelProfiles.Profile profile) {
        AutoRoot.setProfileOverride(this, profile.name);
        applySamsungModeToService();
        addLog("profile pinned: " + profile.name + " (" + profile.label + ")");
        logPinnedProfileWarnings(profile);
        renderProfileSelection();
        applyDetails();
        toast("Using " + profile.label);
    }

    private void useAutomaticProfile() {
        AutoRoot.setProfileOverride(this, null);
        applySamsungModeToService();
        addLog("kernel profile follows automatic selection again");
        renderProfileSelection();
        applyDetails();
        toast("Automatic profile selection");
    }

    // --------------------------------------------------- imported profiles

    private static final int REQUEST_PROFILE_FILE = 1004;

    private void pickProfileFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQUEST_PROFILE_FILE);
        } catch (Throwable t) {
            toast("No file picker available");
        }
    }

    /**
     * Reads a chosen .conf, stores it and stages it with the service. The
     * profile is kept as a file rather than only as a pin so a reboot, which
     * recreates the shell user service, can put it back without the user
     * having to pick it again.
     */
    private void importProfile(String text) {
        String problem = ImportedProfile.store(this, text);
        if (problem != null) {
            addLog("profile import refused: " + problem);
            ui.post(() -> toast("Profile refused: " + problem));
            return;
        }
        final String name = ImportedProfile.name();
        // A new import deserves its own re-stage attempt.
        restageTried = false;
        IUserService svc = service;
        if (svc == null) {
            addLog("profile import stored; connect Shizuku to stage it");
            ui.post(() -> toast("Stored - connect Shizuku to stage it"));
            return;
        }
        new Thread(() -> {
            String staged;
            try {
                staged = ImportedProfile.stage(this, svc);
            } catch (Throwable t) {
                staged = null;
            }
            final String result = staged;
            ui.post(() -> {
                if (result == null) {
                    addLog("profile import could not be staged");
                    toast("Stored, but the profile could not be staged");
                    return;
                }
                addLog("profile import: " + result);
                toast("Imported " + name);
                loadProfileCatalog(() -> {
                    KernelProfiles.Catalog catalog = profileCatalog;
                    KernelProfiles.Profile profile = catalog == null
                            ? null : catalog.find(result);
                    if (profile != null) {
                        applyProfileOverride(profile);
                    }
                });
            });
        }).start();
    }

    /** Deletes the imported profile from app storage and from the service. */
    private void removeImportedProfile() {
        final String name = ImportedProfile.name();
        ImportedProfile.delete(this);
        restageTried = false;
        if (ImportedProfile.pinnedName().equals(AutoRoot.profileOverride(this))) {
            useAutomaticProfile();
        }
        IUserService svc = service;
        if (svc == null) {
            addLog("removed the imported profile");
            return;
        }
        new Thread(() -> {
            try {
                svc.removeProfile(name);
            } catch (Throwable ignored) {
            }
            ui.post(() -> {
                addLog("removed the imported profile");
                loadProfileCatalog(null);
            });
        }).start();
    }

    /**
     * Re-stages the stored import when the service no longer has it: after a
     * reboot, an app update, or a reinstall of the shell user service. Runs
     * {@code then} on the UI thread when there was nothing to do, or after the
     * push finishes, so the caller can push the pin only once the file the pin
     * names actually exists.
     */
    private void restoreImportedProfile(Runnable then) {
        IUserService svc = service;
        if (svc == null || !ImportedProfile.file(this).isFile()) {
            if (then != null) {
                ui.post(then);
            }
            return;
        }
        new Thread(() -> {
            String staged = ImportedProfile.stage(this, svc);
            if (staged != null) {
                addLog("re-staged the imported profile: " + staged);
            }
            if (then != null) {
                ui.post(then);
            }
        }).start();
    }

    /** Convenience for the paths that only want the staging to happen. */
    private void restoreImportedProfile() {
        restoreImportedProfile(null);
    }

    private void applySoftRestart(boolean enabled) {
        AutoRoot.setSoftRestartEnabled(this, enabled);
        updateAutoRootUi();
        addLog("auto soft restart " + (enabled ? "enabled" : "disabled"));
        if (!enabled) {
            toast("Android will not restart after root - modules load on the"
                    + " next real reboot");
        }
    }

    private void confirmSoftRestart() {
        if (service == null) {
            toast("bind the service first");
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Restart Android?")
                .setMessage("Restarts the Android userspace, like the KernelSU "
                        + "manager's soft reboot.\n\n"
                        + "- Root and the kernel stay up; su keeps working\n"
                        + "- Modules, Zygisk and the root manager's own service "
                        + "start as they would on a real boot\n"
                        + "- Every app closes and the lock screen comes back; "
                        + "it takes about a minute\n"
                        + "- Chillet's Laboratory is killed while it runs, so this screen "
                        + "will disappear\n\n"
                        + "Requires KernelSU 3.x for the 'ksud soft-reboot' "
                        + "subcommand.")
                .setPositiveButton("Restart Android", (d, w) -> softRestartNow())
                .setNegativeButton("Cancel", null)
                .show();
    }

    /**
     * Stores the user's choice for the post-KernelSU SELinux re-apply. The
     * exploit's own permissive write is unaffected; only the {@code setenforce
     * 0} that Chillet's Laboratory repeats through su is skipped.
     */
    private void applyKeepPermissive(boolean enabled) {
        AutoRoot.setKeepPermissiveEnabled(this, enabled);
        updateAutoRootUi();
        addLog("keep SELinux permissive " + (enabled ? "enabled" : "disabled"));
        if (!enabled) {
            toast("SELinux will stay at whatever state KernelSU sets");
        }
    }

    private void applyForceProfile(boolean enabled) {
        AutoRoot.setForceProfileEnabled(this, enabled);
        if (service != null) {
            try {
                service.setForceProfile(enabled);
            } catch (Throwable t) {
                addLog("could not set force profile: " + t);
            }
        }
        updateAutoRootUi();
        addLog("force profile " + (enabled ? "enabled" : "disabled"));
        if (enabled) {
            toast("Mismatched profiles now run instead of being refused;"
                    + " the exploit log records what it skipped");
        }
    }

    private void applyBootUi(boolean enabled) {
        AutoRoot.setBootUiEnabled(this, enabled);
        updateAutoRootUi();
        addLog("boot status screen " + (enabled ? "enabled" : "disabled"));
        if (enabled) {
            requestNotificationPermission();
            if (!BootStatusActivity.canStartDirectly(this)
                    && !fullScreenAllowed()) {
                toast("Allow overlay or full-screen access, or the screen "
                        + "cannot appear over the lock screen");
            }
        }
    }

    private boolean fullScreenAllowed() {
        if (Build.VERSION.SDK_INT < 34) {
            return true;
        }
        NotificationManager manager = getSystemService(NotificationManager.class);
        try {
            return manager == null || manager.canUseFullScreenIntent();
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * Offers the userspace restart after a manual KernelSU load. It is what
     * makes the module's scripts and Zygisk take effect, but it closes every
     * app and takes a minute, so it is never done without asking here. The
     * boot path does it automatically (see AutoRootService).
     */
    private void offerSoftRestart() {
        if (service == null) {
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Restart Android now?")
                .setMessage("KernelSU is loaded, but modules and Zygisk only "
                        + "start after a userspace restart.\n\n"
                        + "This closes every app and shows the lock screen again, "
                        + "like a reboot, but it keeps the kernel running, so root "
                        + "survives and the parked exploit processes stay parked. "
                        + "It takes about a minute.\n\n"
                        + "Skip it if you are only using su on the command line.")
                .setPositiveButton("Restart Android", (d, w) -> softRestartNow())
                .setNegativeButton("Not now", null)
                .show();
    }

    private void softRestartNow() {
        if (service == null) {
            toast("bind the service first");
            return;
        }
        addLog("soft restart: requesting a userspace restart...");
        toast("Restarting Android...");
        new Thread(() -> {
            try {
                final String result = service.softRestart();
                addLog("soft restart: " + result);
            } catch (Throwable t) {
                /*
                 * Expected: the restart kills this process, so the binder call
                 * dies mid-flight. Nothing to report.
                 */
                addLog("soft restart returned: " + t);
            }
        }).start();
    }

    private void requestOverlay() {        if (Settings.canDrawOverlays(this)) {
            toast("Display over other apps is already allowed");
            return;
        }
        try {
            startActivity(new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                    Uri.parse("package:" + getPackageName())));
        } catch (Throwable t) {
            addLog("overlay settings failed: " + t);
            toast("Could not open the overlay settings");
        }
    }

    private void requestFullScreen() {
        if (Build.VERSION.SDK_INT < 34) {
            toast("Full-screen notifications are always allowed before Android 14");
            return;
        }
        if (fullScreenAllowed()) {
            toast("Full-screen notification access is already allowed");
            return;
        }
        try {
            startActivity(new Intent(
                    Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT,
                    Uri.parse("package:" + getPackageName())));
        } catch (Throwable t) {
            addLog("full-screen settings failed: " + t);
            toast("Could not open the full-screen notification settings");
        }
    }

    private void previewBootUi() {
        try {
            startActivity(BootStatusActivity.intent(this));
        } catch (Throwable t) {
            addLog("boot screen preview failed: " + t);
            toast("Could not open the boot screen");
        }
    }

    private void pickBootMedia() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_MIME_TYPES,
                new String[]{"image/*", "video/*"});
        try {
            startActivityForResult(intent, REQUEST_BOOT_MEDIA);
        } catch (Throwable t) {
            addLog("media picker failed: " + t);
            toast("No file picker available");
        }
    }

    private void clearBootMedia() {
        File[] files = AutoRoot.bootUiDir(this)
                .listFiles((dir, name) -> name.startsWith("background."));
        int removed = 0;
        if (files != null) {
            for (File file : files) {
                //noinspection ResultOfMethodCallIgnored
                if (file.delete()) {
                    removed++;
                }
            }
        }
        toast(removed > 0 ? "Boot background cleared" : "No boot background set");
        addLog("boot background cleared (" + removed + " file(s))");
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_BOOT_MEDIA && resultCode == RESULT_OK
                && data != null && data.getData() != null) {
            copyBootMedia(data.getData());
        } else if (requestCode == REQUEST_PROFILE_FILE && resultCode == RESULT_OK
                && data != null && data.getData() != null) {
            final Uri uri = data.getData();
            new Thread(() -> {
                try (InputStream in = getContentResolver().openInputStream(uri)) {
                    if (in == null) {
                        throw new Exception("cannot open " + uri);
                    }
                    importProfile(ImportedProfile.read(in));
                } catch (Throwable t) {
                    addLog("profile import failed: " + t);
                    ui.post(() -> toast("Could not read the profile"));
                }
            }).start();
        } else if (requestCode == REQUEST_EXPLOIT_FILE && resultCode == RESULT_OK
                && data != null && data.getData() != null) {
            installExploitUri(data.getData());
        }
    }

    /**
     * Copies the chosen image or video into device-protected storage. The
     * boot status screen runs before the first unlock, when normal app files
     * (credential-encrypted) are not readable.
     */
    private void copyBootMedia(Uri uri) {
        final String type;
        try {
            type = getContentResolver().getType(uri);
        } catch (Throwable t) {
            toast("Could not read the selected file");
            return;
        }
        final boolean video = type != null && type.startsWith("video/");
        addLog("copying boot background (" + (video ? "video" : "image") + ")...");
        new Thread(() -> {
            File dest = null;
            try {
                File dir = AutoRoot.bootUiDir(this);
                File[] old = dir.listFiles((d, name) -> name.startsWith("background."));
                if (old != null) {
                    for (File file : old) {
                        //noinspection ResultOfMethodCallIgnored
                        file.delete();
                    }
                }
                dest = new File(dir, video ? "background.video"
                        : "background.image0");
                InputStream in = getContentResolver().openInputStream(uri);
                if (in == null) {
                    throw new IllegalStateException("no stream for " + uri);
                }
                try (InputStream source = in;
                     OutputStream out = new FileOutputStream(dest)) {
                    byte[] buffer = new byte[1 << 16];
                    int read;
                    while ((read = source.read(buffer)) > 0) {
                        out.write(buffer, 0, read);
                    }
                }
                long size = dest.length();
                final File saved = dest;
                ui.post(() -> {
                    toast("Boot background set");
                    addLog("boot background ready: " + saved.getName()
                            + " (" + (size / 1024) + " KiB)");
                });
            } catch (Throwable t) {
                AutoRoot.log(this, "boot background copy failed: " + t);
                final File failed = dest;
                ui.post(() -> {
                    toast("Could not save the boot background");
                    addLog("boot background copy failed: " + t);
                    if (failed != null) {
                        //noinspection ResultOfMethodCallIgnored
                        failed.delete();
                    }
                });
            }
        }).start();
    }

    private void applyAutoRoot(boolean enabled) {
        AutoRoot.setEnabled(this, enabled);
        updateAutoRootUi();
        addLog("auto-root " + (enabled ? "enabled" : "disabled"));
        if (enabled) {
            requestNotificationPermission();
            if (!AutoRoot.prefs(this).getBoolean(AutoRoot.KEY_SETUP_DONE, false)) {
                new MaterialAlertDialogBuilder(this)
                        .setTitle("One-time setup left")
                        .setMessage("The first root always needs one manual run.\n\n"
                                + "1. Get a root shell (or just press Install channel)\n"
                                + "2. Install channel clears SELinux and pins a "
                                + "persistent localhost ADB port\n"
                                + "3. Authorize the Chillet's Laboratory ADB key once (tap Always allow)\n"
                                + "4. Reboot\n\n"
                                + "After that every boot is automatic as soon as the "
                                + "device is unlocked - Shizuku is started early at the "
                                + "lock screen, and the exploit runs once you unlock. "
                                + "Without the channel, auto-root can still work when "
                                + "Shizuku starts on its own over Wi-Fi.")
                        .setPositiveButton("OK", null)
                        .show();
            }
        }
    }

    private void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[]{android.Manifest.permission.POST_NOTIFICATIONS},
                    REQUEST_NOTIFICATIONS);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
                                           int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQUEST_NOTIFICATIONS) {
            addLog(grantResults.length > 0 && grantResults[0]
                    == android.content.pm.PackageManager.PERMISSION_GRANTED
                    ? "notification permission granted"
                    : "notification permission denied (auto-root still runs)");
        }
    }

    /**
     * One-time setup for the no-Wi-Fi boot path.
     *
     * A uid-0 shell from the exploit has no capabilities, so it cannot write
     * /data/misc/adb/adb_keys and cannot switch SELinux off through sysfs.
     * The exploit can clear the kernel's enforcing flag itself (its
     * "permissive" mode), and /data/property is owned by root, so the uid-0
     * shell can then append persist.adb.tcp.port to the protobuf that init
     * reads at the next boot.
     *
     * adb_keys is a different matter: it is 0640 system:shell and appending
     * needs CAP_DAC_OVERRIDE. When KernelSU is already loaded, run the whole
     * setup through its su (full uid-0 capabilities) so the key lands without
     * any dialog. Without a module the shell-domain root cannot touch the
     * file; the key then has to be authorized once by the normal ADB dialog
     * and stays in adb_keys afterwards.
     */
    private void installChannel() {
        if (service == null) {
            toast("Bind the service first");
            return;
        }
        if (!rootAvailable()) {
            toast("Get root first - Install channel needs a root shell or KernelSU");
            addLog("install channel skipped: no root shell and KernelSU is not active");
            return;
        }
        final String key = AutoRoot.publicKeyLine(this);
        if (key == null) {
            toast("Could not create the ADB key");
            return;
        }
        final int port = AutoRoot.adbPort(this);
        addLog("installing the auto-root channel (port " + port + ")...");
        new Thread(() -> {
            try {
                String installed = service.install(getPackageCodePath());
                addLog(installed);

                boolean samsung = effectiveSamsungMode();
                if (samsung) {
                    String problem = AutoRoot.samsungManagerProblem(this);
                    if (problem != null) {
                        addLog(problem);
                        ui.post(() -> toast(problem));
                        return;
                    }
                    String staged = ensureKsuStaged(service);
                    if (staged != null) {
                        addLog(staged);
                        ui.post(() -> toast(staged));
                        return;
                    }
                }
                service.setSamsungMode(samsung);

                String info = service.info();
                addLog(info.trim());
                // KernelSU's su gives a full-capability uid 0 (u:r:ksu:s0),
                // unlike the exploit shell (u:r:shell:s0, no capabilities).
                // Use it when it is there: adb_keys needs CAP_DAC_OVERRIDE.
                boolean ksuActive = info.contains("ksu=active");

                // 1. SELinux permissive: property_data_file is only writable
                //    while the kernel's enforcing flag is clear.
                if (samsung) {
                    // The Samsung chain leaves SELinux to ksud's own restore;
                    // the generic "permissive" plant is a second trigger and
                    // is deliberately not used here.
                    addLog("Samsung mode: SELinux is managed by the ksud chain");
                } else if (!info.contains("selinux=Permissive")) {
                    addLog("clearing SELinux through the exploit"
                            + " (this can take a few minutes)...");
                    String out = service.run("permissive");
                    boolean done = out.contains("permissive done");
                    addLog(done ? "permissive ok" : tailText(out));
                    if (!done) {
                        ui.post(() -> {
                            toast("Could not clear SELinux - reboot and retry");
                            addLog("channel install failed before writing the property."
                                    + " A failed plant parks a zombie, so reboot first.");
                        });
                        return;
                    }
                }

                // 2. root: when KernelSU is already loaded, use su instead of
                //    running the exploit again (each plant parks a process).
                //    Otherwise use the shell-domain stage; Samsung runs the
                //    unified fake/DEFEX/KDP chain.
                if (ksuActive) {
                    addLog("KernelSU is active - running the channel setup"
                            + " through su");
                } else {
                    String out = service.openRoot();
                    boolean ready = out.startsWith("root shell ready")
                            || out.contains("root shell already open");
                    rootOpen = ready;
                    addLog(out);
                    ui.post(this::applyDetails);
                    if (!ready) {
                        ui.post(() -> {
                            toast("Could not get a root shell - reboot and retry");
                            addLog("channel install failed: no root shell.");
                        });
                        return;
                    }
                }

                // 3. Append one PersistentProperties record:
                //      field 1 (record) { field 1 (name), field 2 (value) }
                String name = "persist.adb.tcp.port";
                String value = String.valueOf(port);
                int recordLen = 2 + name.length() + 2 + value.length();
                String record = String.format("\\%03o\\%03o\\%03o\\%03o",
                        0x0a, recordLen, 0x0a, name.length())
                        + name
                        + String.format("\\%03o\\%03o", 0x12, value.length())
                        + value;
                String command = "F=/data/property/persistent_properties; "
                        + "if grep -aq '" + name + "' \"$F\"; then echo PROP_PRESENT; "
                        + "else printf '" + record + "' >> \"$F\" && echo PROP_WRITTEN; fi; "
                        + "echo size=$(wc -c < \"$F\"); "
                        + "echo records=$(grep -ac '" + name + "' \"$F\"); "
                        + "settings put global adb_allowed_connection_time 0; "
                        + "echo settings=$?; "
                        + "K='" + key + "'; A=/data/misc/adb/adb_keys; "
                        // Presence first, then write. The exploit shell cannot
                        // write this file (0640 system:shell, no capabilities),
                        // so the attempt is silent and reported as locked
                        // instead of leaking a shell "Permission denied".
                        + "if grep -qF \"$K\" \"$A\" 2>/dev/null; then echo KEY_PRESENT; "
                        + "elif echo \"$K\" 2>/dev/null >> \"$A\"; then "
                        + "chown system:shell \"$A\" 2>/dev/null; "
                        + "chmod 0640 \"$A\" 2>/dev/null; echo KEY_WRITTEN; "
                        + "else echo KEY_LOCKED; fi; "
                        + "key_count=$(grep -cF timerroot \"$A\" 2>/dev/null) "
                        + "|| key_count=unreadable; echo key_count=$key_count; "
                        + "appops set com.kpgc.timerroot android:use_full_screen_intent allow; "
                        + "appops set com.kpgc.timerroot android:system_alert_window allow; "
                        + "echo CHANNEL_DONE";
                String result = ksuActive
                        ? service.execSu(command)
                        : service.execRoot(command);
                addLog(result);
                boolean written = result.contains("PROP_WRITTEN")
                        || result.contains("PROP_PRESENT");
                boolean keyReady = result.contains("KEY_PRESENT")
                        || result.contains("KEY_WRITTEN");
                ui.post(() -> {
                    if (written) {
                        AutoRoot.prefs(this).edit()
                                .putBoolean(AutoRoot.KEY_SETUP_DONE, true).apply();
                        if (keyReady) {
                            toast("Channel installed - reboot to test auto-root");
                            addLog("auto-root channel installed: "
                                    + "persist.adb.tcp.port=" + port
                                    + " and the ADB key is authorized"
                                    + " (active after the next boot).");
                        } else {
                            toast("Channel installed - authorize the ADB key once");
                            addLog("auto-root channel installed: "
                                    + "persist.adb.tcp.port=" + port
                                    + " (active after the next boot)."
                                    + " The ADB key could not be written from the"
                                    + " exploit shell; tap \"Always allow\" once"
                                    + " when the ADB prompt appears after the reboot.");
                        }
                    } else {
                        toast("Could not write the persistent property");
                        addLog("channel install failed: " + tailText(result));
                    }
                });
            } catch (Throwable t) {
                addLog("install channel failed: " + t);
                ui.post(() -> toast("Install channel failed"));
            }
        }).start();
    }

    private static String tailText(String text) {
        if (text == null) {
            return "";
        }
        return text.length() <= 800 ? text : text.substring(text.length() - 800);
    }

    private void confirmAutoRootNow() {
        if (effectiveSamsungMode() && requireKsuTarget(false)) {
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Run auto-root now?")
                .setMessage("Runs the boot sequence immediately: start Shizuku, bind "
                        + "it, install timer and run the exploit once.\n\n"
                        + "Do not use this if the exploit already ran this boot - "
                        + "each boot gets a single attempt.")
                .setPositiveButton("Run", (d, w) -> startAutoRoot())
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void startAutoRoot() {
        Intent intent = new Intent(this, AutoRootService.class)
                .setAction(AutoRootService.ACTION_RUN_NOW);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(intent);
            } else {
                startService(intent);
            }
            toast("Auto-root started");
        } catch (Throwable t) {
            addLog("auto-root start failed: " + t);
            toast("Could not start auto-root");
        }
    }

    private void reboot() {
        new MaterialAlertDialogBuilder(this)
                .setTitle("Reboot the device?")
                .setMessage("This is the only way to clean up parked processes.")
                .setPositiveButton("Reboot", (d, w) -> {
                    if (service == null) {
                        toast("bind the service first");
                        return;
                    }
                    new Thread(() -> {
                        try {
                            final String result = service.rebootDevice();
                            ui.post(() -> toast(result));
                        } catch (Throwable t) {
                            ui.post(() -> toast("reboot failed: " + t));
                        }
                    }).start();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void run(String label, String args) {
        if (service == null) {
            addLog("bind the service first");
            return;
        }
        new Thread(() -> {
            try {
                addLog("[" + label + "]\n" + service.run(args));
            } catch (Throwable t) {
                addLog("[" + label + "] failed: " + t);
            }
        }).start();
    }

    /** Opens the rotating auto-root history in the Log tab. */
    private void showAutoRootLog() {
        String log = AutoRoot.readLog(this);
        addLog(log.isEmpty() ? "auto-root log is empty" : log);
        showTab(1);
    }

    /**
     * Writes the log bundle and tells the user what to do with it.
     *
     * The run logs live on /data/local/tmp, which only the shell user service
     * can read, so the service is bound first when it is already reachable. It
     * is not started here: an "Export logs" tap should not launch Shizuku and
     * wait for a binder. Without it the bundle still gets written, with the
     * auto-root history and the session log, which is what a device where
     * Shizuku itself is the problem can offer.
     */
    private void exportLogs() {
        if (service == null && safePing() && safePermission() == 0) {
            withService(this::buildAndSaveBundle);
            return;
        }
        buildAndSaveBundle();
    }

    /**
     * The zip itself, off the UI thread.
     *
     * It reads a few hundred kilobytes of log text over the binder and out of
     * the app's own storage, which is not work for the main thread.
     */
    private void buildAndSaveBundle() {
        toast("Building the log bundle...");
        final String session = logText == null ? "" : logText.getText().toString();
        // Captured here: the bound service can go away mid-export, and reading
        // the field from the worker would be a race against the binder callback.
        final IUserService svc = service;
        new Thread(() -> {
            String message;
            try {
                LogBundle.Saved saved = LogBundle.build(this, svc, session);
                message = saved.publicLocation()
                        ? "Saved " + saved.name + " to Downloads/ChilletLab"
                        + " (" + (saved.bytes / 1024) + " KB). Attach it to a new"
                        + " issue at github.com/" + UpdateChecker.REPO + "/issues"
                        : "Saved " + saved.name + " ("
                        + (saved.bytes / 1024) + " KB) to this app's own files,"
                        + " because Downloads is not writable on this device."
                        + " Use Share to attach it to a new issue at"
                        + " github.com/" + UpdateChecker.REPO + "/issues";
                final String shown = message;
                ui.post(() -> {
                    addLog(shown);
                    showExportReady(shown, saved);
                });
            } catch (Throwable t) {
                final String failed = "log export failed: " + t;
                ui.post(() -> {
                    addLog(failed);
                    toast(failed);
                    updateLogRunStatus();
                });
            }
        }, "log-export").start();
    }

    /**
     * The follow-up to the export: where the zip went, plus a way into the
     * issue tracker. Share is always offered, because it is the shortest path
     * from the zip to whatever the user actually attaches it with - and it is
     * the only way out when Downloads was not writable.
     */
    private void showExportReady(String message, LogBundle.Saved saved) {
        updateLogRunStatus();
        MaterialAlertDialogBuilder builder = new MaterialAlertDialogBuilder(this)
                .setTitle("Log bundle ready")
                .setMessage(message)
                .setPositiveButton("Open new issue", (d, w) -> openNewIssue())
                .setNegativeButton("Close", null);
        builder.setNeutralButton("Share", (d, w) -> shareBundle(saved));
        builder.show();
    }

    private void openNewIssue() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW,
                    Uri.parse("https://github.com/" + UpdateChecker.REPO
                            + "/issues/new")));
        } catch (Throwable t) {
            addLog("could not open the issue tracker: " + t);
            toast("No browser available");
        }
    }

    private void shareBundle(LogBundle.Saved saved) {
        try {
            /*
             * A MediaStore row is already readable by whoever the grant names.
             * The fallback file lives in app storage, which no other app may
             * open, so it goes out through BundleProvider instead of file://.
             */
            Uri stream = saved.uri;
            if (stream == null && saved.file != null) {
                stream = new Uri.Builder()
                        .scheme("content")
                        .authority(BundleProvider.AUTHORITY)
                        .appendPath(saved.file.getName())
                        .build();
            }
            if (stream == null) {
                toast("The bundle is not shareable on this device");
                return;
            }
            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType("application/zip");
            send.putExtra(Intent.EXTRA_STREAM, stream);
            send.putExtra(Intent.EXTRA_SUBJECT, "Chillet's Laboratory log bundle");
            send.setClipData(ClipData.newRawUri("bundle", stream));
            send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(send, "Share the log bundle"));
        } catch (Throwable t) {
            addLog("could not share the bundle: " + t);
            toast("No app to share with");
        }
    }

    /** The failure count and last diagnosis above the export button. */
    private void updateLogRunStatus() {
        if (logRunStatus == null) {
            return;
        }
        int failed = RunDiagnostics.failedRuns(this);
        String last = RunDiagnostics.lastRun(this);
        StringBuilder sb = new StringBuilder();
        if (failed == 0) {
            sb.append("No failures since the last successful run.");
        } else {
            sb.append(failed).append(failed == 1 ? " failed run" : " failed runs")
                    .append(" since the last successful run.");
        }
        if (!last.isEmpty()) {
            sb.append("\n\nLast: ").append(last);
        }
        logRunStatus.setText(sb.toString());
    }

    /**
     * Opens the latest device-probe capture. The file lives on
     * /data/local/tmp, so the shell user service reads it (and can capture a
     * fresh one when none exists yet), then the text is shown on the Log tab.
     * Binds the service first when needed, so the debug log is as reachable
     * as the auto-root log.
     */
    private void showDebugLog() {
        withService(() -> new Thread(() -> {
            final IUserService svc = service;
            if (svc == null) {
                return;
            }
            try {
                String log = svc.readDebugLog();
                if (log == null || log.trim().isEmpty()) {
                    addLog("no device probe yet - capturing one now...");
                    addLog(svc.captureDebugLog());
                    log = svc.readDebugLog();
                }
                final String text = log == null || log.trim().isEmpty()
                        ? "device debug log is empty (" + DeviceProbe.DEBUG_LOG + ")"
                        : log;
                ui.post(() -> {
                    addLog(text);
                    showTab(1);
                });
            } catch (Throwable t) {
                addLog("device debug log failed: " + t);
            }
        }).start());
    }

    // ------------------------------------------------------------ plumbing

    /** Runs {@code action} now, or after the user service binds. */
    private void withService(Runnable action) {
        if (service != null) {
            action.run();
            return;
        }
        pendingServiceAction = action;
        if (!safePing()) {
            startShizukuThenConnect();
            return;
        }
        if (safePermission() != 0) {
            requestShizukuPermission();
            toast("Grant Shizuku access, then try again");
            return;
        }
        bindService();
    }

    private void bindService() {
        try {
            binding = true;
            Shizuku.bindUserService(serviceArgs(), connection);
            addLog("binding user service...");
        } catch (Throwable t) {
            binding = false;
            pendingServiceAction = null;
            addLog("bind failed: " + t);
            toast("Could not bind Shizuku: " + t);
        }
    }

    private Shizuku.UserServiceArgs serviceArgs() {
        /*
         * One source of truth with the auto-root path. Pinning version 8 here
         * while AutoRoot binds 11 made the server thrash the single
         * per-app user-service record: every auto-path bind removed the
         * MainActivity record ("version code not matched"), killed the
         * running shell, and its own v11 callback never landed in time.
         * MainActivity also calls v11-only methods (execSu, ksuActive).
         */
        return AutoRoot.serviceArgs(this);
    }

    private void copyLog() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("Chillet's Laboratory", logText.getText()));
                addLog("log copied");
            }
        } catch (Throwable t) {
            addLog("copy failed: " + t);
        }
    }

    /**
     * Drops the Shizuku listeners when the activity goes away. They hold a
     * reference to this instance and are static in the library, so a rotation
     * would otherwise leak the old activity and keep firing into it.
     */
    @Override
    protected void onDestroy() {
        dismissRecoveryProgress();
        try {
            Shizuku.removeBinderReceivedListener(binderReceivedListener);
            Shizuku.removeBinderDeadListener(binderDeadListener);
            Shizuku.removeRequestPermissionResultListener(permissionListener);
        } catch (Throwable ignored) {
        }
        super.onDestroy();
    }

    private void addLog(String text) {
        String stamp = clock.format(new Date());
        StringBuilder sb = new StringBuilder();
        for (String line : text.split("\n")) {
            sb.append(stamp).append("  ").append(line).append('\n');
        }
        Log.i(TAG, text.replace('\n', ' '));
        ui.post(() -> {
            if (logText != null) {
                logText.append(sb.toString());
            }
            if (logScroll != null) {
                logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
            }
        });
    }
}