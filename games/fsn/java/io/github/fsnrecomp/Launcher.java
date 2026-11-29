package io.github.fsnrecomp;

import android.animation.ObjectAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.content.pm.ShortcutInfo;
import android.content.pm.ShortcutManager;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.Icon;
import android.graphics.drawable.InsetDrawable;
import android.graphics.drawable.StateListDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.Switch;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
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
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * Launcher for FSN, modelled on games/p5r/java Launcher.java with everything
 * P5R-specific removed: NO shader preparation, NO spirv/import.txt gate, NO build-ID check (the glue's
 * main_build_id is null, so any base version is accepted for logging), NO prepared() gate.
 * It only: asks for all-files access, lets the player pick their own .nsp/.xci and prod.keys (both stay
 * on the phone: keys are copied to the app's private files/keys/, exactly like P5R, never into the APK
 * and never sent anywhere), then sets NX_GAME_FD / NX_GAME_NAME / NX_KEYS and starts NativeActivity.
 * The runtime (libfsn.so) then reads ExeFS (main, sdk) and RomFS in place from that NSP descriptor
 * (runtime/src/game_image.cpp). If the game file is unreadable or the keys are missing, Play just
 * re-asks for the missing item instead of starting the game.
 * The data folder name matches game.cpp's title so platform_android.cpp's
 * default data_root (Internal storage/<title>) and its /exefs/main probe stay consistent if the player
 * later pre-extracts exefs instead of picking an NSP.
 * v3.02: settings rows (display mode + on-screen controls, button size/opacity, kidal, FPS counter,
 * frame rate, pad layout, resolution), a gamepad indicator, and an Import-save button (emulator save
 * .zip or folder -> user/save/). Settings are stored in prefs "game" and applied at Play via GameEnv
 * (v3.07; the :game process's own setenv, before the native library loads).
 * v3.03: an Export-save button (user/save/ -> a .zip with a data/ folder, the import's format), a
 * position editor for the on-screen buttons (ControlsEditor, NX_TOUCH_LAYOUT in config.txt), and the
 * stale "Game ready: ... generic boot test" status text is gone.
 * v3.04: the settings rows move to a separate SettingsActivity (p5r's Option-list pattern — one row per
 * setting, label left, current value as a button that opens a single-choice menu; the Option list is the
 * single source for the UI and the setenv loop in openGameForRuntime, so they can't drift). The main
 * screen is minimal and clean: Title, Status, Play (top), Pengaturan, Save, Log. Portrait, like the
 * user's choice; the game stays landscape. Plus: a one-tap Export log (LogProvider + a share intent),
 * a backup of user/save/ before every Import save, and (v3.04–v3.08) a home-screen shortcut with a
 * picture the player picks — v3.09 REMOVED the shortcut: the NSP's own icon is now extracted natively
 * and shown in the Launcher header instead (see the v3.09 note above); the app-drawer icon never
 * changes, Android does not let an app change its own icon.
 * Play starts GameActivity now (the NativeActivity subclass that owns the Back "Menu").
 * v3.07: GameActivity runs in android:process=":game" (see AndroidManifest.xml), so the env/fd setup
 * moved to GameEnv.setupGameEnv() in :game (the Launcher's openGameForRuntime is validation only now);
 * Back "Keluar dari aplikasi" is now "Kembali ke Launcher" (finish() kills only :game, the Launcher
 * comes back); a clean-exit marker distinguishes a menu exit from a crash; a "Batalkan update" row
 * clears the stored update (base-only); long-press Play = safe mode (defaults, no update); a
 * "Reset setting ke default" row clears only the SettingsActivity OPTIONS keys (game/keys picks stay).
 * v3.08: the update is an on/off toggle ("Pakai update", prefs "update_enabled", default true) — Play
 * never opens the update file picker any more; no update stored = base-only, no prompt. A "Pilih
 * update"/"Ganti update" button picks on demand (picking also turns the toggle on; the pick result no
 * longer starts the game). An unreadable stored update is KEPT (never forgotten) and the status warns
 * about it; GameEnv.setupGameEnv() skips the update when the toggle is off. The v0.37 cleanup hook's
 * blind jump to main+0x12c304 now verifies the frame first (see game.cpp) — it crashed v3.07.
 * v3.09: Launcher cleanup (the crash note + clean-exit markers, the safe-mode long-press, the gamepad
 * status line and the gallery shortcut are all gone — the note was clutter, safe mode's jobs are
 * covered by "Reset setting ke default" + the "Pakai update" toggle, and the shortcut needed a
 * prepared photo while the app icon never changed). The game's own icon now comes from the NSP
 * itself: the :game process extracts icon.jpg from the base game's Control NCA (native code in the
 * importer, reusing its NCA/PFS0/CTR machinery — see nxgame.h control_icon) and writes it to
 * icon.jpg in the data folder; the Launcher shows it in the header row (appears after the first
 * Play; hidden while there is no icon yet). The app-drawer icon still never changes (Android).
 * v3.50 (agy design B): the header icon is REMOVED entirely (the slot was empty dead space);
 * the Launcher is one Activity with two tabs (Game | Setting) via a 58dp bottom bar — the
 * Setting tab is built here from SettingsActivity.OPTIONS (the data holder; the SettingsActivity
 * screen is never opened any more). Pure black background (AMOLED), 16dp padding, rounded
 * separated buttons (Play 56dp red, secondary 50dp, utility 46dp, 8dp gaps). "Atur posisi
 * tombol" and "Reset setting ke default" moved to the Setting tab; Reset now asks first
 * (AlertDialog). "Batalkan update" is kept (the only way to remove a stored update).
 */
public class Launcher extends Activity {
    // v3.02: slash -> space (the old name made NESTED folders on the phone:
    // Fate/ -> stay night REMASTERED/). MUST match game.cpp's kInfo.title —
    // platform_android.cpp builds the default data root from that title.
    // CODE SIDE ONLY: the player renames the folder himself AFTER installing
    // this build (install -> rename folder -> play); nothing migrates it.
    static final String DATA = "Fate Stay Night REMASTERED";

    static final int PICK_GAME = 3, PICK_KEYS = 4, PICK_UPDATE = 5, PICK_SAVE_ZIP = 6, PICK_SAVE_DIR = 7, PICK_EXPORT_SAVE = 8, PICK_SHORTCUT_PHOTO = 9;

    // v3.49: the status is two lines — the game name (line 1) and the update
    // state (line 2) — so the long filename no longer wraps into a dense block.
    TextView statusGame;
    TextView statusUpdate;
    Button play;
    Button cancelUpdateBtn;
    Button pickUpdateBtn;
    Button pickGameBtn;
    Switch updateSwitch;

    // v3.59 Material 3: the Launcher holds THREE tabs — Main, Data,
    // Pengaturan — in one Activity, switched by a Material 3 Navigation
    // Bar (64dp, active indicator 56x32dp). The Pengaturan tab reuses
    // SettingsActivity.OPTIONS (still the single source for the option
    // data + the GameEnv setenv loop); SettingsActivity.java itself is
    // untouched and its Activity screen is simply never opened any more.
    // v3.59: tonal palette from Fate red seed #7F1D2D (hand-derived tone
    // roles; dark surface pure black #0D0D0F for AMOLED). Light/dark via
    // prefs "theme" ("dark" default). Play keeps the Fate red #7F1D2D (v3.62).
    ScrollView mainScroll;
    ScrollView dataScroll;
    ScrollView settingScroll;
    View mainTabBtn;
    View dataTabBtn;
    View settingTabBtn;
    int currentTab = 0;  // 0 = Main, 1 = Data, 2 = Pengaturan

    // v3.59: controls of the Pengaturan tab, one per OPTIONS row, so
    // refreshSettingsTab() can re-read prefs into them.
    TextView[][] segmentedValues;   // per option index: segment labels (null when not segmented)
    LinearLayout[] segmentedRows;   // per option index: the segmented container (null when not segmented)
    Switch[] switchValues;          // per option index: the Switch (null when not a switch)
    SeekBar[] sliderValues;         // per option index: the SeekBar (null when not a slider)
    TextView[] sliderLabels;        // per option index: the value label next to a slider
    ImageView touchPreviewDisc;     // shared live preview of touch_size + touch_opacity
    LinearLayout themeSegmented;    // Terang/Gelap segmented container
    TextView[] themeSegments;       // the two theme segments
    TextView lastPlayedMain;        // Main tab: last-played line
    TextView hoursMain;             // Main tab: total-hours line
    TextView lastPlayedData;        // Data tab: last-played line
    TextView hoursData;             // Data tab: total-hours line
    TextView diagText;              // Pengaturan tab: diagnostics lines
    long sessionStartMs = 0;        // v3.59: Play pressed at this wall time; onResume banks the session
    View logoBlob;                  // v3.61: Expressive title blob (animated, see F23)
    ObjectAnimator logoBlobAnimator; // v3.61 F23: blob float animator (field, cancelled on tab change/onPause)
    SaveStats saveStats;            // v3.61 F27: cached per refresh(); null = recompute on demand
    boolean gameOk;                 // v3.61 F28: cached game readability from refresh()

    // v3.59 Material 3 palette (tone roles hand-derived from seed #7F1D2D;
    // NOT computed with Material Color Utilities — the preview visual gate
    // is the check that the on-phone result matches the preview).
    boolean isDarkTheme() { return !"light".equals(prefs().getString("theme", "dark")); }
    int cSurface() { return isDarkTheme() ? 0xFF0D0D0F : 0xFFFFF8F6; }
    int cOnSurface() { return isDarkTheme() ? 0xFFF5EFF0 : 0xFF201A19; }
    int cOnSurfaceVar() { return isDarkTheme() ? 0xFFA8A0A2 : 0xFF534341; }
    int cSurfaceContainer() { return isDarkTheme() ? 0xFF1C1C1F : 0xFFF3E5E1; }
    int cSurfaceContainerHigh() { return isDarkTheme() ? 0xFF242428 : 0xFFEAD9D4; }
    // v3.62: cPrimary() dark was pink #FFB3AC (leaked into the active nav
    // icon+label and outlined-button text). Now white #FFFFFF, per the
    // preview (active nav = white icon+label on the #7F1D2D pill).
    int cPrimary() { return isDarkTheme() ? 0xFFFFFFFF : 0xFF8C1F1A; }
    int cOnPrimary() { return isDarkTheme() ? 0xFF5F1417 : 0xFFFFFFFF; }
    int cPrimaryContainer() { return isDarkTheme() ? 0xFF7E2A24 : 0xFFFFDAD6; }
    int cSecondaryContainer() { return isDarkTheme() ? 0xFF5D1A1C : 0xFFF8E0DC; }
    int cOnSecondaryContainer() { return isDarkTheme() ? 0xFFFFDAD5 : 0xFF410002; }
    int cOutline() { return isDarkTheme() ? 0xFF3A3A3E : 0xFF857371; }
    // v3.62: Play is flat deep Fate red #7F1D2D now (was bright #B40014);
    // pressed state is the darker Fate #5E1421. (No gradient in slim.)
    int cPlayRed() { return 0xFF7F1D2D; }
    int cPlayRedPressed() { return 0xFF5E1421; }
    // v3.61: switch/slider accent — deep Fate red #7F1D2D in BOTH themes.
    // (v3.59 used cPrimary() here, which is pink #FFB3AC in dark theme —
    // the visual-gate failure. cPrimary stays for nav/buttons.)
    int cControlAccent() { return 0xFF7F1D2D; }
    // v3.61: squiggle color — deep Fate red in light theme, light pink
    // #E58A97 in dark theme (per the approved preview).
    int cSquiggle() { return isDarkTheme() ? 0xFFE58A97 : 0xFF7F1D2D; }

    // v3.61 F27: one recursive traversal of user/save per refresh — count,
    // newest mtime, and up to 5 file names (relative). Replaces the 4
    // separate scans in v3.59 (2x newestMtime + 2x countFiles).
    static class SaveStats {
        int files;
        long newest;
        ArrayList<String> names = new ArrayList<>();
    }

    SaveStats collectSaveStats() {
        SaveStats s = new SaveStats();
        collectSaveStats(new File(dataDir(), "user/save"), "", s);
        return s;
    }

    void collectSaveStats(File dir, String rel, SaveStats s) {
        File[] kids = dir.listFiles();
        if (kids == null) return;
        for (File f : kids) {
            if (f.isDirectory()) {
                collectSaveStats(f, rel + f.getName() + "/", s);
            } else {
                s.files++;
                long m = f.lastModified();
                if (m > s.newest) s.newest = m;
                if (s.names.size() < 5) s.names.add(rel + f.getName());
            }
        }
    }

    // Cached aggregate for this refresh(); null = recompute on demand.
    SaveStats saveStats() {
        if (saveStats == null) saveStats = collectSaveStats();
        return saveStats;
    }

    // v3.61: Expressive title squiggle — a sine wave drawn with plain
    // Canvas (no library, no vector asset).
    static class SquiggleView extends View {
        final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        SquiggleView(Context ctx, int color, float strokePx) {
            super(ctx);
            paint.setColor(color);
            paint.setStrokeWidth(strokePx);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeCap(Paint.Cap.ROUND);
        }
        @Override protected void onDraw(Canvas c) {
            float w = getWidth(), h = getHeight();
            float amp = h * 0.32f;
            Path p = new Path();
            p.moveTo(0, h / 2);
            for (float x = 0; x <= w; x += 6) {
                float y = h / 2 + (float) (amp * Math.sin(x / w * Math.PI * 4));
                p.lineTo(x, y);
            }
            c.drawPath(p, paint);
        }
    }

    // v3.61 F23: blob float animator lifecycle — start only while the Main
    // tab is visible and the Activity is resumed; cancel everywhere else.
    void startLogoBlobAnim() {
        if (logoBlob == null) return;
        if (logoBlobAnimator == null) {
            logoBlobAnimator = ObjectAnimator.ofFloat(logoBlob, "translationY", 0f, -dp(8), 0f);
            logoBlobAnimator.setDuration(3000);
            logoBlobAnimator.setRepeatCount(ObjectAnimator.INFINITE);
            logoBlobAnimator.setRepeatMode(ObjectAnimator.REVERSE);
        }
        if (!logoBlobAnimator.isRunning()) logoBlobAnimator.start();
    }

    void stopLogoBlobAnim() {
        if (logoBlobAnimator != null) logoBlobAnimator.cancel();
    }

    // v3.59: last played = newest mtime under user/save/ (real save data);
    // "Belum pernah main" when there is no save yet.
    String lastPlayedText(long newest) {
        if (newest <= 0) return "Never played";
        return new SimpleDateFormat("d MMM yyyy, HH.mm", Locale.US).format(new Date(newest));
    }

    // v3.59: total play time = launcher-observed sessions (Play pressed ->
    // back in the Launcher), banked in prefs "play_seconds_total". A session
    // is LOST if the Launcher process is killed while the game runs; the
    // game itself does not expose a play-time counter the launcher can read.
    String totalHoursText() {
        long s = prefs().getLong("play_seconds_total", 0);
        if (s < 60) return "Not recorded";
        long h = s / 3600, m = (s % 3600) / 60;
        return h > 0 ? h + " hr " + m + " min" : m + " min";
    }

    // v3.50: a rounded button background (GradientDrawable, plain Android — no
    // library). radiusDp is the corner radius; normal/pressed are the colors.
    StateListDrawable roundedBtnBg(int normal, int pressed, int radiusDp) {
        GradientDrawable n = new GradientDrawable();
        n.setColor(normal);
        n.setCornerRadius(dp(radiusDp));
        GradientDrawable p = new GradientDrawable();
        p.setColor(pressed);
        p.setCornerRadius(dp(radiusDp));
        StateListDrawable s = new StateListDrawable();
        s.addState(new int[]{android.R.attr.state_pressed}, p);
        s.addState(new int[]{}, n);
        return s;
    }

    // v3.59 Material 3: a section header ("Data simpan", "Log debug", ...).
    TextView sectionHeader(String text) {
        TextView h = new TextView(this);
        h.setText(text);
        h.setTextColor(cOnSurfaceVar());
        h.setTextSize(12);
        h.setTypeface(null, Typeface.BOLD);
        h.setPadding(0, dp(12), 0, dp(6));
        return h;
    }

    // v3.59 Material 3 button backgrounds, 40dp buttons, fully rounded
    // (20dp radius). Plain Android drawables — no library (manual route,
    // see the build report).
    GradientDrawable m3TonalBg() {
        GradientDrawable g = new GradientDrawable();
        g.setColor(cSecondaryContainer());
        g.setCornerRadius(dp(20));
        return g;
    }

    GradientDrawable m3OutlinedBg() {
        GradientDrawable g = new GradientDrawable();
        g.setColor(Color.TRANSPARENT);
        g.setCornerRadius(dp(20));
        g.setStroke(dp(1), cOutline());
        return g;
    }

    GradientDrawable m3CardBg() {
        GradientDrawable g = new GradientDrawable();
        g.setColor(cSurfaceContainer());
        g.setCornerRadius(dp(12));
        return g;
    }

    // style: 0 filled red (Play), 1 tonal, 2 outlined. All 40dp tall.
    void styleM3Button(Button b, int style) {
        b.setTextSize(15);
        b.setAllCaps(false);
        if (style == 0) {
            b.setTextColor(Color.WHITE);
            b.setBackground(roundedBtnBg(cPlayRed(), cPlayRedPressed(), 20));
        } else if (style == 1) {
            b.setTextColor(cOnSecondaryContainer());
            b.setBackground(m3TonalBg());
        } else {
            b.setTextColor(cPrimary());
            b.setBackground(m3OutlinedBg());
        }
    }

    LinearLayout.LayoutParams m3BtnLp() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(40));
        lp.bottomMargin = dp(8);
        return lp;
    }

    // v3.59 Material 3 segmented button (40dp): outline container, the
    // selected segment gets the secondary-container pill. `labels` is the
    // shown text; onPick gets the chosen index. The segment views live in
    // the container's tag for refresh.
    interface SegPick { void onPick(int index); }

    LinearLayout segmented(String[] labels, int selected, SegPick onPick) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.HORIZONTAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.TRANSPARENT);
        bg.setCornerRadius(dp(20));
        bg.setStroke(dp(1), cOutline());
        box.setBackground(bg);
        box.setPadding(dp(2), dp(2), dp(2), dp(2));
        final TextView[] segs = new TextView[labels.length];
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            TextView s = new TextView(this);
            s.setText(labels[i]);
            s.setTextSize(13);
            s.setGravity(Gravity.CENTER);
            s.setPadding(dp(4), 0, dp(4), 0);
            s.setOnClickListener(v -> {
                paintSegments(segs, idx);
                onPick.onPick(idx);
            });
            segs[i] = s;
            box.addView(s, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f));
        }
        paintSegments(segs, selected);
        box.setTag(segs);
        return box;
    }

    void paintSegments(TextView[] segs, int selected) {
        for (int i = 0; i < segs.length; i++) {
            GradientDrawable pill = new GradientDrawable();
            pill.setCornerRadius(dp(16));
            if (i == selected) {
                pill.setColor(cSecondaryContainer());
                segs[i].setTextColor(cOnSecondaryContainer());
                segs[i].setTypeface(null, Typeface.BOLD);
            } else {
                pill.setColor(Color.TRANSPARENT);
                segs[i].setTextColor(cOnSurfaceVar());
                segs[i].setTypeface(null, Typeface.NORMAL);
            }
            segs[i].setBackground(pill);
        }
    }

    // v3.59 Material 3 switch (52x32dp): platform Switch with a custom
    // track/thumb. Track: primary when on, surface-container-high with an
    // outline when off. Thumb: white circle.
    Switch m3Switch(boolean checked, Switch.OnCheckedChangeListener cb) {
        Switch s = new Switch(this);
        GradientDrawable trackOn = new GradientDrawable();
        trackOn.setColor(cControlAccent());  // v3.61: deep Fate red, not pink
        trackOn.setCornerRadius(dp(16));
        trackOn.setSize(dp(52), dp(32));
        GradientDrawable trackOff = new GradientDrawable();
        trackOff.setColor(cSurfaceContainerHigh());
        trackOff.setCornerRadius(dp(16));
        trackOff.setStroke(dp(2), cOutline());
        trackOff.setSize(dp(52), dp(32));
        StateListDrawable track = new StateListDrawable();
        track.addState(new int[]{android.R.attr.state_checked}, trackOn);
        track.addState(new int[]{}, trackOff);
        s.setTrackDrawable(track);
        // v3.62: wrap the 24dp thumb in a 4dp InsetDrawable so the circle
        // sits with 4dp margins inside the 32dp track. The platform Switch
        // otherwise lets the thumb protrude above/below the track
        // ("rada ga pas bulatannya", Teguh 23 Nov 12:12). No custom View
        // (that is the full build); platform drawables only.
        GradientDrawable thumb = new GradientDrawable();
        thumb.setShape(GradientDrawable.OVAL);
        thumb.setColor(Color.WHITE);
        thumb.setSize(dp(24), dp(24));
        s.setThumbDrawable(new InsetDrawable(thumb, dp(4)));
        s.setSwitchMinWidth(dp(52));
        s.setSwitchPadding(0);
        s.setChecked(checked);
        s.setOnCheckedChangeListener(cb);
        return s;
    }

    // v3.59 Material 3 Navigation Bar item: icon (24dp) over a label
    // (12sp), with a 56x32dp active-indicator pill behind the icon when
    // selected. The tag holds {ImageView icon, TextView label, View pill}.
    LinearLayout navItem(String label, int iconRes) {
        LinearLayout item = new LinearLayout(this);
        item.setOrientation(LinearLayout.VERTICAL);
        item.setGravity(Gravity.CENTER_HORIZONTAL);
        FrameLayout iconBox = new FrameLayout(this);
        View pill = new View(this);
        GradientDrawable pillBg = new GradientDrawable();
        pillBg.setColor(cSecondaryContainer());
        pillBg.setCornerRadius(dp(16));
        pill.setBackground(pillBg);
        FrameLayout.LayoutParams pillLp = new FrameLayout.LayoutParams(dp(56), dp(32));
        pillLp.gravity = Gravity.CENTER;
        iconBox.addView(pill, pillLp);
        ImageView icon = new ImageView(this);
        icon.setImageResource(iconRes);
        // v3.62: icons display at 20dp, like the preview (was 24dp).
        FrameLayout.LayoutParams iconLp = new FrameLayout.LayoutParams(dp(20), dp(20));
        iconLp.gravity = Gravity.CENTER;
        iconBox.addView(icon, iconLp);
        LinearLayout.LayoutParams iconBoxLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(32));
        iconBoxLp.topMargin = dp(8);
        item.addView(iconBox, iconBoxLp);
        TextView lab = new TextView(this);
        lab.setText(label);
        lab.setTextSize(12);
        lab.setGravity(Gravity.CENTER);
        lab.setPadding(0, dp(4), 0, 0);
        item.addView(lab);
        item.setTag(new Object[]{icon, lab, pill});
        return item;
    }

    void paintNavItem(View item, boolean active) {
        Object[] parts = (Object[]) item.getTag();
        ImageView icon = (ImageView) parts[0];
        TextView lab = (TextView) parts[1];
        View pill = (View) parts[2];
        int c = active ? cPrimary() : cOnSurfaceVar();
        icon.setImageTintList(ColorStateList.valueOf(c));
        lab.setTextColor(c);
        lab.setTypeface(null, active ? Typeface.BOLD : Typeface.NORMAL);
        pill.setVisibility(active ? View.VISIBLE : View.INVISIBLE);
    }

    void showTab(int tab) {
        currentTab = tab;
        if (mainScroll != null) mainScroll.setVisibility(tab == 0 ? View.VISIBLE : View.GONE);
        if (dataScroll != null) dataScroll.setVisibility(tab == 1 ? View.VISIBLE : View.GONE);
        if (settingScroll != null) settingScroll.setVisibility(tab == 2 ? View.VISIBLE : View.GONE);
        if (mainTabBtn != null) paintNavItem(mainTabBtn, tab == 0);
        if (dataTabBtn != null) paintNavItem(dataTabBtn, tab == 1);
        if (settingTabBtn != null) paintNavItem(settingTabBtn, tab == 2);
        // v3.61 F23: blob floats only while the Main tab is visible.
        if (tab == 0) startLogoBlobAnim(); else stopLogoBlobAnim();
        if (tab == 0) refreshMainTab();
        if (tab == 1) refreshDataTab();
        if (tab == 2) refreshSettingsTab();
    }

    int optIndex(String prefKey) {
        for (int i = 0; i < SettingsActivity.OPTIONS.length; i++)
            if (SettingsActivity.OPTIONS[i].prefKey.equals(prefKey)) return i;
        return -1;
    }

    // v3.59: rebuild the Pengaturan tab's controls from prefs (after a
    // Reset, or when switching to the tab).
    void refreshSettingsTab() {
        if (segmentedRows == null) return;
        for (int i = 0; i < SettingsActivity.OPTIONS.length; i++) {
            SettingsActivity.Option o = SettingsActivity.OPTIONS[i];
            int cur = SettingsActivity.pickIndex(o, prefs().getString(o.prefKey, o.def));
            if (segmentedRows[i] != null)
                paintSegments((TextView[]) segmentedRows[i].getTag(), cur);
            if (switchValues[i] != null && switchValues[i].isChecked() != "1".equals(o.values[cur]))
                switchValues[i].setChecked("1".equals(o.values[cur]));
            if (sliderValues[i] != null) {
                sliderValues[i].setProgress(cur);
                if (sliderLabels[i] != null) sliderLabels[i].setText(o.labels[cur]);
            }
        }
        if (themeSegments != null) paintSegments(themeSegments, isDarkTheme() ? 1 : 0);
        updateTouchPreview();
        if (diagText != null) diagText.setText(diagnosticsText());
    }

    void refreshMainTab() {
        // v3.61 F27: one SaveStats aggregate per refresh (cached in
        // saveStats()) — no separate newestMtime/countFiles scans.
        SaveStats s = saveStats();
        if (lastPlayedMain != null) lastPlayedMain.setText("Last played: " + lastPlayedText(s.newest));
        if (hoursMain != null) hoursMain.setText("Total playtime: " + totalHoursText());
    }

    void refreshDataTab() {
        // v3.61 F27: same single aggregate as the Main tab.
        // v3.62: the save-file list and "N file save di [path]" line are
        // gone — only last played + total hours are shown here.
        SaveStats s = saveStats();
        if (lastPlayedData != null) lastPlayedData.setText("Last played: " + lastPlayedText(s.newest));
        if (hoursData != null) hoursData.setText("Total playtime: " + totalHoursText());
    }

    String diagnosticsText() {
        File log = logFile();
        String logInfo = log.exists() ? ("nx.log: " + (log.length() / 1024) + " KB") : "nx.log: not found";
        return "Build 3.66 (vc 368)\n" + logInfo + "\nFolder: " + dataDir().getPath();
    }

    // v3.59: the shared touch preview disc follows the touch_size and
    // touch_opacity sliders (a real gamepad button image, scaled + faded).
    void updateTouchPreview() {
        if (touchPreviewDisc == null) return;
        int sizeIdx = optIndex("touch_size"), opIdx = optIndex("touch_opacity");
        if (sizeIdx < 0 || opIdx < 0) return;
        SettingsActivity.Option sizeO = SettingsActivity.OPTIONS[sizeIdx];
        SettingsActivity.Option opO = SettingsActivity.OPTIONS[opIdx];
        int s = SettingsActivity.pickIndex(sizeO, prefs().getString(sizeO.prefKey, sizeO.def));
        int o = SettingsActivity.pickIndex(opO, prefs().getString(opO.prefKey, opO.def));
        float size = Float.parseFloat(sizeO.values[s]) / 100f;
        float op = Float.parseFloat(opO.values[o]) / 100f;
        touchPreviewDisc.setScaleX(size);
        touchPreviewDisc.setScaleY(size);
        touchPreviewDisc.setAlpha(op);
    }

    // v3.59 Material 3: the Pengaturan tab — the same 10 OPTIONS (same pref
    // keys, same values, same GameEnv setenv), rendered as Material 3
    // controls: segmented buttons for choices, switches for on/off, sliders
    // with a live preview for touch size/opacity. Plus the theme selector
    // (Terang/Gelap), a diagnostics section, Send/Delete log, and Reset.
    // Built here so the Launcher owns all three tabs; SettingsActivity.java
    // is not touched (its OPTIONS list is the data source).
    LinearLayout buildSettingsTab() {
        LinearLayout tab = new LinearLayout(this);
        tab.setOrientation(LinearLayout.VERTICAL);
        tab.setPadding(dp(16), dp(16), dp(16), dp(16));
        TextView title = new TextView(this);
        title.setText("Settings");
        title.setTextColor(cOnSurface());
        title.setTextSize(22);
        tab.addView(title);
        TextView hint = new TextView(this);
        hint.setText("Applies from the next launch.");
        hint.setTextColor(cOnSurfaceVar());
        hint.setTextSize(14);
        hint.setPadding(0, dp(4), 0, dp(12));
        tab.addView(hint);

        // v3.59: theme selector (segmented Terang/Gelap). Applies at once
        // via recreate(); the pref key is "theme" ("dark" default).
        TextView themeHeader = new TextView(this);
        themeHeader.setText("Theme");
        themeHeader.setTextColor(cOnSurface());
        themeHeader.setTextSize(16);
        themeHeader.setTypeface(null, Typeface.BOLD);
        themeHeader.setPadding(0, dp(12), 0, dp(4));
        tab.addView(themeHeader);
        themeSegmented = segmented(new String[]{"Light", "Dark"}, isDarkTheme() ? 1 : 0, idx -> {
            String want = idx == 0 ? "light" : "dark";
            if (!want.equals(prefs().getString("theme", "dark"))) {
                prefs().edit().putString("theme", want).apply();
                recreate();
            }
        });
        themeSegments = (TextView[]) themeSegmented.getTag();
        tab.addView(themeSegmented, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(40)));

        int n = SettingsActivity.OPTIONS.length;
        segmentedRows = new LinearLayout[n];
        switchValues = new Switch[n];
        sliderValues = new SeekBar[n];
        sliderLabels = new TextView[n];
        segmentedValues = new TextView[n][];
        for (int i = 0; i < n; i++) {
            final SettingsActivity.Option o = SettingsActivity.OPTIONS[i];
            final String rowLabel = SettingsActivity.ROW_LABELS[i];
            if (SettingsActivity.SECTION[i] != null) {
                TextView header = new TextView(this);
                header.setText(SettingsActivity.SECTION[i]);
                header.setTextColor(cOnSurface());
                header.setTextSize(16);
                header.setTypeface(null, Typeface.BOLD);
                header.setPadding(0, dp(12), 0, dp(4));
                tab.addView(header);
            }
            final int cur = SettingsActivity.pickIndex(o, prefs().getString(o.prefKey, o.def));
            if (o.prefKey.equals("display_mode")) {
                // segmented Pas/Penuh/Asli (short labels; stored values unchanged)
                tab.addView(optionLabel(rowLabel));
                LinearLayout seg = segmented(new String[]{"Fit", "Fill", "Original"}, cur, idx -> {
                    prefs().edit().putString(o.prefKey, o.values[idx]).apply();
                });
                segmentedRows[i] = seg;
                segmentedValues[i] = (TextView[]) seg.getTag();
                tab.addView(seg, new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, dp(40)));
            } else if (o.prefKey.equals("pad_layout")) {
                tab.addView(optionLabel(rowLabel));
                LinearLayout seg = segmented(new String[]{"Nintendo", "Xbox"}, cur, idx -> {
                    prefs().edit().putString(o.prefKey, o.values[idx]).apply();
                });
                segmentedRows[i] = seg;
                segmentedValues[i] = (TextView[]) seg.getTag();
                tab.addView(seg, new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, dp(40)));
            } else if (o.prefKey.equals("handheld") || o.prefKey.equals("fps_cap")) {
                tab.addView(optionLabel(rowLabel));
                LinearLayout seg = segmented(o.labels, cur, idx -> {
                    prefs().edit().putString(o.prefKey, o.values[idx]).apply();
                });
                segmentedRows[i] = seg;
                segmentedValues[i] = (TextView[]) seg.getTag();
                tab.addView(seg, new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, dp(40)));
            } else if (o.prefKey.equals("touch_show") || o.prefKey.equals("touch_native")
                    || o.prefKey.equals("show_fps")) {
                // on/off switch row
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(0, dp(8), 0, dp(8));
                TextView lab = new TextView(this);
                lab.setText(rowLabel);
                lab.setTextColor(cOnSurface());
                lab.setTextSize(14);
                row.addView(lab, new LinearLayout.LayoutParams(0, -2, 1f));
                Switch sw = m3Switch("1".equals(o.values[cur]), (buttonView, isChecked) -> {
                    String want = isChecked ? "1" : "0";
                    if (!want.equals(prefs().getString(o.prefKey, o.def)))
                        prefs().edit().putString(o.prefKey, want).apply();
                });
                switchValues[i] = sw;
                row.addView(sw);
                tab.addView(row);
            } else if (o.prefKey.equals("touch_size") || o.prefKey.equals("touch_opacity")) {
                // slider with live value label (3 steps); the shared preview
                // disc below the two sliders follows both.
                tab.addView(optionLabel(rowLabel));
                LinearLayout srow = new LinearLayout(this);
                srow.setOrientation(LinearLayout.HORIZONTAL);
                srow.setGravity(Gravity.CENTER_VERTICAL);
                final SeekBar sb = new SeekBar(this);
                sb.setMax(o.values.length - 1);
                sb.setProgress(cur);
                sb.setProgressTintList(ColorStateList.valueOf(cControlAccent()));  // v3.61: deep Fate red, not pink
                sb.setThumbTintList(ColorStateList.valueOf(cControlAccent()));
                final TextView valLab = new TextView(this);
                valLab.setText(o.labels[cur]);
                valLab.setTextColor(cOnSurface());
                valLab.setTextSize(14);
                valLab.setMinWidth(dp(64));
                valLab.setGravity(Gravity.END);
                sb.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
                    @Override public void onProgressChanged(SeekBar s, int p, boolean fromUser) {
                        valLab.setText(o.labels[p]);
                        updateTouchPreview();
                    }
                    @Override public void onStartTrackingTouch(SeekBar s) {}
                    @Override public void onStopTrackingTouch(SeekBar s) {
                        int p = s.getProgress();
                        prefs().edit().putString(o.prefKey, o.values[p]).apply();
                        updateTouchPreview();
                    }
                });
                sliderValues[i] = sb;
                sliderLabels[i] = valLab;
                srow.addView(sb, new LinearLayout.LayoutParams(0, dp(40), 1f));
                srow.addView(valLab);
                tab.addView(srow);
                // v3.62: the shared live preview of touch_size + touch_opacity
                // sits directly below the Opasitas slider now (a real gamepad
                // button image, scaled + faded by the two sliders). It used
                // to live at the bottom of the tab, too far from the sliders
                // it previews.
                if (o.prefKey.equals("touch_opacity")) {
                    TextView prevHeader = new TextView(this);
                    prevHeader.setText("Button preview");
                    prevHeader.setTextColor(cOnSurface());
                    prevHeader.setTextSize(16);
                    prevHeader.setTypeface(null, Typeface.BOLD);
                    prevHeader.setPadding(0, dp(12), 0, dp(4));
                    tab.addView(prevHeader);
                    LinearLayout prevCard = new LinearLayout(this);
                    prevCard.setOrientation(LinearLayout.HORIZONTAL);
                    prevCard.setGravity(Gravity.CENTER);
                    prevCard.setBackground(m3CardBg());
                    prevCard.setPadding(dp(16), dp(16), dp(16), dp(16));
                    touchPreviewDisc = new ImageView(this);
                    touchPreviewDisc.setImageResource(R.drawable.btn_a);
                    prevCard.addView(touchPreviewDisc, new LinearLayout.LayoutParams(dp(64), dp(64)));
                    tab.addView(prevCard, new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
                }
            }
            // v3.59: "Atur posisi tombol" after pad_layout (Kontrol area).
            if (o.prefKey.equals("pad_layout")) {
                Button editControlsBtn = new Button(this);
                editControlsBtn.setText("Adjust button positions");
                styleM3Button(editControlsBtn, 1);
                editControlsBtn.setOnClickListener(v -> {
                    if (!hasAccess()) { askAccess(); return; }
                    startActivity(new Intent(Launcher.this, ControlsEditor.class));
                });
                LinearLayout.LayoutParams ecLp = m3BtnLp();
                ecLp.topMargin = dp(8);
                tab.addView(editControlsBtn, ecLp);
            }
        }
        // v3.62: the touch preview now lives right below the Opasitas
        // slider (inserted in the OPTIONS loop above); refresh the disc.
        updateTouchPreview();

        // v3.59: diagnostics + Reset. (v3.62: Kirim/Hapus log moved to the
        // Data tab, next to the save info.)
        tab.addView(sectionHeader("Diagnostics"));
        diagText = new TextView(this);
        diagText.setTextColor(cOnSurfaceVar());
        diagText.setTextSize(14);
        diagText.setText(diagnosticsText());
        diagText.setPadding(0, 0, 0, dp(8));
        tab.addView(diagText);
        // v3.62: Kirim log / Hapus log now live in the Data tab (see
        // buildDataTab), next to the save info — Main stays clean.

        // Reset at the bottom, with confirmation. Clears ONLY the
        // SettingsActivity OPTIONS keys; game/keys/update picks stay.
        Button resetBtn = new Button(this);
        resetBtn.setText("Reset settings to default");
        styleM3Button(resetBtn, 2);
        resetBtn.setTextColor(Color.rgb(255, 107, 107));
        resetBtn.setOnClickListener(v -> {
            new AlertDialog.Builder(this)
                    .setTitle("Reset settings?")
                    .setMessage("All settings will be restored to their defaults and apply from the next launch.\nYour game, prod.keys, and update file picks will not be deleted.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Reset", (dialog, which) -> {
                        SharedPreferences.Editor e = prefs().edit();
                        for (SettingsActivity.Option o : SettingsActivity.OPTIONS) e.remove(o.prefKey);
                        e.apply();
                        refresh();
                        tell("Settings reset", "All settings are back to default and apply from the next launch. "
                                + "Your game, prod.keys, and update picks are unchanged.");
                    })
                    .show();
        });
        LinearLayout.LayoutParams resetLp = m3BtnLp();
        resetLp.topMargin = dp(16);
        tab.addView(resetBtn, resetLp);
        return tab;
    }

    // v3.59: small label above a full-width control (segmented / slider).
    TextView optionLabel(String text) {
        TextView lab = new TextView(this);
        lab.setText(text);
        lab.setTextColor(cOnSurface());
        lab.setTextSize(14);
        lab.setPadding(0, dp(8), 0, dp(4));
        return lab;
    }

    // v3.66: the "Hapus log" button is GONE — the log manages itself now
    // (each run starts a fresh nx.log, the previous run rotates to
    // nx.log.prev, ~20 MB rotation, native side). The app never deletes
    // log files; "Kirim log" is the only log action left.
    // v0.97: log files live in the shared data folder (same folder the
    // native side writes nx.log / nx.log.prev into).
    File logFile() { return new File(dataDir(), "nx.log"); }

    File logPrevFile() { return new File(dataDir(), "nx.log.prev"); }

    static File dataDir() { return new File(Environment.getExternalStorageDirectory(), DATA); }

    boolean hasAccess() { return Build.VERSION.SDK_INT < 30 || Environment.isExternalStorageManager(); }

    SharedPreferences prefs() { return getSharedPreferences("game", MODE_PRIVATE); }

    String gameUri() { return prefs().getString("uri", null); }

    String gameName() { return prefs().getString("name", ""); }

    // v2.49 DUAL-MOUNT: the update NSP (picked once, remembered like
    // the base game). Null = base-only run; the native side then
    // serves base files only, exactly as before.
    String updateUri() { return prefs().getString("update_uri", null); }

    String updateName() { return prefs().getString("update_name", ""); }

    // v3.08: the "Pakai update" on/off toggle. Default true, so an update picked before v3.08
    // (no key stored yet) stays on; the toggle only shows while an update is stored.
    boolean updateEnabled() { return prefs().getBoolean("update_enabled", true); }

    // v3.04: the settings live in SettingsActivity (its OPTIONS list is the
    // single source for the UI and the setenv loop in openGameForRuntime).
    // The display mode is one of those options (display_mode -> NX_DISPLAY_MODE).

    // v3.04 item 7 (p5r's pattern): before importing a save, copy the
    // existing user/save/ aside to user/save_backup_<date> first, so a bad
    // import cannot wipe a good save with no way back. Returns the backup
    // folder's name, or null when there was nothing to keep.
    // v3.64 item 1 (Bug 8): THROWS on copy failure — a failed backup must
    // abort the import with a visible error, never silently return null
    // (null used to mean "nothing to keep", so a swallowed copyTree()
    // exception let the import overwrite user/save/ with no safe copy).
    String backupSave() throws Exception {
        File saveDir = new File(dataDir(), "user/save");
        if (countFiles(saveDir) == 0) return null;
        String name = "save_backup_" + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
        copyTree(saveDir, new File(dataDir(), "user/" + name));
        return name;
    }

    static void copyTree(File from, File to) throws Exception {
        if (from.isDirectory()) {
            if (!to.isDirectory() && !to.mkdirs()) throw new Exception("cannot make " + to);
            File[] kids = from.listFiles();
            if (kids != null) for (File k : kids) copyTree(k, new File(to, k.getName()));
        } else {
            try (InputStream in = new FileInputStream(from); OutputStream out = new FileOutputStream(to)) {
                byte[] tmp = new byte[1 << 16];
                int r;
                while ((r = in.read(tmp)) > 0) out.write(tmp, 0, r);
            }
        }
    }

    // v3.02 item 7: read the .zip once (the save is ~56 KB; refuse anything
    // over 64 MB total), find the data/ folder inside it (the emulator export
    // wraps it as <title-id>/data/...; a bare export has data/... at the top;
    // without any data/ wrapper the top-level files ARE the data), then copy
    // those files into <dataDir>/user/save/, creating subfolders as needed.
    // The existing user/save/ is never deleted first, so a failed import
    // cannot wipe a working save.
    // v3.64 item 1 (Bug 8): validate the ZIP FIRST (read it fully into
    // memory and check it holds at least one save file) BEFORE backing
    // up — a bad ZIP no longer creates a pointless save_backup_* folder.
    // The backup runs only for a valid ZIP, and a backup failure throws
    // here, aborting the import with an error dialog (the old save is
    // never overwritten without a safe copy).
    void importSaveZip(Uri uri) {
        File saveDir = new File(dataDir(), "user/save");
        try (InputStream raw = getContentResolver().openInputStream(uri);
             ZipInputStream zin = new ZipInputStream(raw)) {
            LinkedHashMap<String, byte[]> files = new LinkedHashMap<>();
            long total = 0;
            ZipEntry e;
            while ((e = zin.getNextEntry()) != null) {
                if (e.isDirectory()) continue;
                String name = e.getName();
                if (name.contains("..")) continue;  // never write outside user/save/
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                byte[] tmp = new byte[1 << 16];
                int r;
                while ((r = zin.read(tmp)) > 0) {
                    buf.write(tmp, 0, r);
                    total += r;
                    if (total > 64L * 1024 * 1024) throw new Exception("file too large (>64 MB)");
                }
                files.put(name, buf.toByteArray());
            }
            String prefix = saveDataPrefix(files.keySet());
            int willCopy = 0;
            for (String k : files.keySet()) {
                if (k.startsWith(prefix) && k.length() > prefix.length()) willCopy++;
            }
            if (willCopy == 0) throw new Exception("no save files inside the zip (look for a data/ folder)");
            String backup = backupSave();  // v3.04: the old save aside first (null: there was nothing to keep); v3.64: throws on copy failure, aborting the import
            int copied = 0;
            for (Map.Entry<String, byte[]> kv : files.entrySet()) {
                if (!kv.getKey().startsWith(prefix)) continue;
                String rel = kv.getKey().substring(prefix.length());
                if (rel.isEmpty()) continue;
                File out = new File(saveDir, rel);
                out.getParentFile().mkdirs();
                try (OutputStream o = new FileOutputStream(out)) {
                    o.write(kv.getValue());
                }
                copied++;
            }
            if (copied == 0) throw new Exception("no save files inside the zip (look for a data/ folder)");
            tell("Save import complete", copied + " files copied to " + saveDir.getPath()
                    + (backup == null ? "" : "\nOld save backed up in user/" + backup + ".")
                    + ". Open Load in the game.");
        } catch (Exception ex) {
            tell("Save import failed", String.valueOf(ex.getMessage()));
        }
    }

    // The data/ folder inside the zip: "<title-id>/data/" (emulator export),
    // "data/" (bare export), or "" (no wrapper — top-level files are the data).
    String saveDataPrefix(Set<String> names) {
        for (String n : names) {
            int i = n.indexOf("/data/");
            if (i >= 0) return n.substring(0, i + 6);  // includes the trailing slash
        }
        for (String n : names) {
            if (n.startsWith("data/")) return "data/";
        }
        return "";
    }

    // v3.02 item 7 (folder): walk the picked folder the same way — a child
    // folder named "data" is the save's data/ folder, otherwise the picked
    // folder itself is. Files are copied into <dataDir>/user/save/; the
    // existing save is never deleted first.
    void importSaveDir(Uri treeUri) {
        File saveDir = new File(dataDir(), "user/save");
        try {
            getContentResolver().takePersistableUriPermission(treeUri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (Exception ignored) {
        }
        try {
            String backup = backupSave();  // v3.04: the old save aside first (null: there was nothing to keep); v3.64: throws on copy failure, aborting the import
            String rootId = DocumentsContract.getTreeDocumentId(treeUri);
            String dataId = findChildDir(treeUri, rootId, "data");
            int copied = copyDocumentTree(treeUri, dataId != null ? dataId : rootId, saveDir);
            if (copied == 0) throw new Exception("no save files inside the folder (look for a data/ folder)");
            tell("Save import complete", copied + " files copied to " + saveDir.getPath()
                    + (backup == null ? "" : "\nOld save backed up in user/" + backup + ".")
                    + ". Open Load in the game.");
        } catch (Exception ex) {
            tell("Save import failed", String.valueOf(ex.getMessage()));
        }
    }

    // Find a direct child directory named `name` under (treeUri, parentId)
    // (DocumentsContract), or null. Returns the child's document id.
    String findChildDir(Uri treeUri, String parentId, String name) {
        Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentId);
        try (Cursor c = getContentResolver().query(children,
                new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE},
                null, null, null)) {
            if (c == null) return null;
            while (c.moveToNext()) {
                if (!DocumentsContract.Document.MIME_TYPE_DIR.equals(c.getString(2))) continue;
                if (!name.equals(c.getString(1))) continue;
                return c.getString(0);
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    // Recursively copy a DocumentsContract tree (treeUri, docId) into `out`.
    // Returns the number of files copied.
    int copyDocumentTree(Uri treeUri, String docId, File out) {
        int copied = 0;
        Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId);
        try (Cursor c = getContentResolver().query(children,
                new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE},
                null, null, null)) {
            if (c == null) return 0;
            while (c.moveToNext()) {
                String id = c.getString(0);
                String disp = c.getString(1);
                String mime = c.getString(2);
                if (disp == null || disp.contains("..")) continue;
                if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) {
                    copied += copyDocumentTree(treeUri, id, new File(out, disp));
                } else {
                    File f = new File(out, disp);
                    f.getParentFile().mkdirs();
                    Uri child = DocumentsContract.buildDocumentUriUsingTree(treeUri, id);
                    try (InputStream in = getContentResolver().openInputStream(child);
                         OutputStream o = new FileOutputStream(f)) {
                        byte[] tmp = new byte[1 << 16];
                        int r;
                        while (in != null && (r = in.read(tmp)) > 0) o.write(tmp, 0, r);
                        copied++;
                    } catch (Exception ignored) {
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return copied;
    }

    // v3.03 item F: config.txt helpers (copied from P5R's Launcher — the
    // position editor reads/writes NX_TOUCH_LAYOUT here). KEY=value lines,
    // in order. Note the split: the launcher's own settings live in prefs
    // "game"; only NX_TOUCH_LAYOUT (and the v3.01 NX_TOUCH_NATIVE probe)
    // live in config.txt, because the native side reads config.txt's NX_*
    // lines as environment variables at startup.
    static Map<String, String> readConfig(File f) {
        Map<String, String> out = new LinkedHashMap<>();
        if (!f.canRead()) return out;
        try (java.io.BufferedReader r = new java.io.BufferedReader(new java.io.FileReader(f))) {
            for (String line; (line = r.readLine()) != null; ) {
                line = line.trim();
                int eq = line.indexOf('=');
                if (eq > 0) out.put(line.substring(0, eq), line.substring(eq + 1));
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    static boolean writeConfig(File f, Map<String, String> config) {
        try {
            f.getParentFile().mkdirs();
            try (java.io.FileWriter w = new java.io.FileWriter(f)) {
                for (Map.Entry<String, String> e : config.entrySet()) w.write(e.getKey() + "=" + e.getValue() + "\n");
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // v3.55 item 1 (trap T2): the launcher's setenv wins over config.txt, so the
    // new "Sentuhan native" option (default Mati) would silently override a
    // config.txt NX_TOUCH_NATIVE=1 to OFF on upgrade. When no pref is stored
    // yet, seed it from config.txt so the player's existing setting survives.
    // Runs at every Launcher start while the pref is absent (first run, and
    // after "Reset setting ke default" clears it); a stored value (Nyala or
    // Mati, chosen in Settings) is never overwritten. A missing config.txt
    // or no NX_TOUCH_NATIVE line means: keep the default (Mati).
    void seedTouchNativeFromConfig() {
        if (prefs().contains("touch_native")) return;
        String v = readConfig(new File(dataDir(), "config.txt")).get("NX_TOUCH_NATIVE");
        if ("1".equals(v)) prefs().edit().putString("touch_native", "1").apply();
    }

    // v3.03 item E: export the save — zip the CONTENTS of
    // <dataDir>/user/save/ into the file the player picks
    // (ACTION_CREATE_DOCUMENT), with the same structure the import expects:
    // a <title-id>/data/ folder containing the save files
    // (010023301E41C000/data/.locale, .../data/system/...,
    // .../data/udat_rel.bin, ...), so an export round-trips through
    // Import save AND is readable by Sudachi/Yuzu (their export format
    // is <title-id>/data/...; a bare data/ folder is not recognized).
    // v3.64 item 6: prefix changed from "data/" to
    // "010023301E41C000/data/" (title ID 010023301E41C000). The import
    // already accepts <title-id>/data/ (saveDataPrefix), so round-trip
    // export -> import still works. The save itself is never modified
    // or deleted.
    void exportSaveZip(Uri uri) {
        File saveDir = new File(dataDir(), "user/save");
        if (!saveDir.isDirectory() || countFiles(saveDir) == 0) {
            tell("Save export failed", "no save files in " + saveDir.getPath() + ".");
            return;
        }
        int count = 0;
        try (OutputStream raw = getContentResolver().openOutputStream(uri);
             ZipOutputStream zout = new ZipOutputStream(raw)) {
            count = zipSaveDir(zout, saveDir, "010023301E41C000/data/");
            tell("Save export complete", count + " files copied to " + displayName(uri) + ".");
        } catch (Exception ex) {
            tell("Save export failed", String.valueOf(ex.getMessage()));
        }
    }

    // Count the files under `dir`, recursively.
    int countFiles(File dir) {
        int n = 0;
        File[] kids = dir.listFiles();
        if (kids == null) return 0;
        for (File f : kids) n += f.isDirectory() ? countFiles(f) : 1;
        return n;
    }

    // Recursively add `dir`'s files to the zip under `prefix` (the import
    // looks for a <title-id>/data/ folder, so the prefix is
    // "010023301E41C000/data/"). Returns the number of files added.
    // Paths with ".." are never written.
    int zipSaveDir(ZipOutputStream zout, File dir, String prefix) throws Exception {
        int count = 0;
        File[] kids = dir.listFiles();
        if (kids == null) return 0;
        for (File f : kids) {
            if (f.getName().contains("..")) continue;
            if (f.isDirectory()) {
                count += zipSaveDir(zout, f, prefix + f.getName() + "/");
            } else {
                zout.putNextEntry(new ZipEntry(prefix + f.getName()));
                try (InputStream in = new FileInputStream(f)) {
                    byte[] tmp = new byte[1 << 16];
                    int r;
                    while ((r = in.read(tmp)) > 0) zout.write(tmp, 0, r);
                }
                zout.closeEntry();
                count++;
            }
        }
        return count;
    }

    // v3.04 item 6: one-tap log export (p5r's LogProvider pattern). Shares
    // nx.log through LogProvider (a content:// URI — the file itself stays
    // in the shared data folder), so the player no longer has to hunt the
    // file by hand. No upload anywhere: the share sheet sends it where the
    // player chooses. The deleted Litterbox upload (v0.97) is NOT back.
    void exportLog() {
        File log = logFile();
        if (!log.exists() || log.length() == 0) {
            tell("Send log failed", "no log at " + log.getPath() + ". Play first, then send the log.");
            return;
        }
        Uri uri = LogProvider.uriForFile(this, log);
        Intent i = new Intent(Intent.ACTION_SEND);
        i.setType("text/plain");
        i.putExtra(Intent.EXTRA_STREAM, uri);
        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        i.putExtra(Intent.EXTRA_SUBJECT, "FSN nx.log");
        startActivity(Intent.createChooser(i, "Send log"));
    }

    static File keysFile(Context c, String name) { return new File(new File(c.getFilesDir(), "keys"), name); }

    boolean hasKeys() { return keysFile(this, "prod.keys").length() > 0; }

    boolean gameReadable() {
        try (ParcelFileDescriptor f = getContentResolver().openFileDescriptor(Uri.parse(gameUri()), "r")) {
            return f != null;
        } catch (Exception e) {
            return false;
        }
    }

    // v0.93: auto-clear REMOVED (see game.cpp v0.93 note). The launcher
    // must NOT truncate nx.log at open or at Play: on-device evidence
    // after v0.92 showed nx.log at 0B with a timestamp NEWER than the
    // run while the app was still open, consistent with truncation
    // after the run, not only at open/Play. Log handling is back to
    // the proven v0.91 behaviour: the player deletes nx.log by hand
    // before Play, and the native side rotates the previous log to
    // nx.log.prev at the first log of a fresh process (loader.cpp,
    // unchanged since v0.91).

    String displayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) return c.getString(0);
        } catch (Exception ignored) {
        }
        String last = uri.getLastPathSegment();
        return last == null ? "" : last.substring(last.lastIndexOf('/') + 1);
    }

    void pick(int request, boolean multiple) {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        if (multiple) i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        startActivityForResult(i, request);
    }

    // v3.66: photo shortcut — image picker (MIME image/*, separate from
    // pick() which uses */* for game/keys/save files).
    void pickPhoto() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("image/*");
        startActivityForResult(i, PICK_SHORTCUT_PHOTO);
    }

    // v3.66: photo shortcut revival (v3.04–v3.08, removed v3.09) — adapted
    // from P5R's onIconPicked(): crop the picked picture to a centered
    // square, scale to 432, pin a home-screen shortcut with it. The
    // app-drawer icon never changes (Android does not let an app change
    // its own icon).
    void onShortcutPhotoPicked(Uri uri) {
        try {
            Bitmap src;
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                src = BitmapFactory.decodeStream(in);
            }
            if (src == null) throw new IllegalArgumentException("not a picture");
            int side = Math.min(src.getWidth(), src.getHeight());
            Bitmap square = Bitmap.createBitmap(src, (src.getWidth() - side) / 2, (src.getHeight() - side) / 2, side, side);
            Bitmap icon = Bitmap.createScaledBitmap(square, 432, 432, true);
            ShortcutManager sm = getSystemService(ShortcutManager.class);
            if (sm == null || !sm.isRequestPinShortcutSupported()) {
                tell("Shortcut", "The home screen does not support shortcuts.");
                return;
            }
            Intent launch = new Intent(this, Launcher.class).setAction(Intent.ACTION_MAIN);
            ShortcutInfo info = new ShortcutInfo.Builder(this, "picture_" + System.currentTimeMillis())
                    .setShortLabel("FSN").setLongLabel("Fate/stay night REMASTERED").setIcon(Icon.createWithAdaptiveBitmap(icon))
                    .setIntent(launch).build();
            sm.requestPinShortcut(info, null);
            tell("Shortcut", "Accept the prompt to pin a shortcut with your photo on the home screen. "
                            + "The app drawer icon does not change: Android does not let an app change its own icon.");
        } catch (Exception e) {
            tell("Shortcut", "That picture can't be used.");
        }
    }

    void tell(String title, String msg) {
        new AlertDialog.Builder(this).setTitle(title).setMessage(msg)
                .setPositiveButton("OK", null).show();
    }

    void onGamePicked(Uri uri) {
        String name = displayName(uri);
        String lower = name.toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".nsp") && !lower.endsWith(".xci")) {
            tell("Not a game file", "Choose the base game's .nsp or .xci file (not the update's).");
            return;
        }
        // v3.19: reject update files as the base game — picking the update
        // NSP as the game once forced an uninstall (it cannot be played).
        // Filename/URI comparisons only; no file reading, no native code.
        if (updateUri() != null && uri.toString().equals(updateUri())) {
            tell("Not a base file", "This is your update NSP, not the base game. Choose a base game file (.nsp/.xci, usually with [v0] in its name).");
            return;
        }
        if (lower.contains("update")) {
            tell("Not a base file", "The file name contains 'update' — this is an update file, not the base game. Choose a base game file (.nsp/.xci).");
            return;
        }
        try {
            getContentResolver().takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (Exception ignored) {
        }
        // v3.07: commit(), not apply() — the values must be on disk before startActivity() forks the
        // :game process, which reads prefs fresh from disk (see GameEnv).
        prefs().edit().putString("uri", uri.toString()).putString("name", name).commit();
        refresh();
    }

    // v2.49 DUAL-MOUNT: same pick-and-remember pattern as the base
    // game, for the update NSP (e.g. 1.4.2.b391). Only the URI is
    // stored; the file itself stays where the player keeps it.
    void onUpdatePicked(Uri uri) {
        String name = displayName(uri);
        String lower = name.toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".nsp") && !lower.endsWith(".xci")) {
            tell("Not an update file", "Choose the update's .nsp file (not the base game's).");
            return;
        }
        try {
            getContentResolver().takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (Exception ignored) {
        }
        // v3.07: commit(), not apply() — see onGamePicked (the PICK_UPDATE result starts the game
        // immediately, so the update URI must already be on disk for the :game process).
        // v3.08: picking an update also turns the "Pakai update" toggle on (a newly picked update
        // is meant to be used); the PICK_UPDATE result no longer starts the game — Play does.
        prefs().edit().putString("update_uri", uri.toString()).putString("update_name", name)
                .putBoolean("update_enabled", true).commit();
        refresh();
    }

    // v3.07: explicit CANCEL-UPDATE — clears the stored update NSP so the game plays base-only.
    // (Picking an update only ever ADDED one; before this there was no way to remove it except
    // forgetting it via a failed read.) The launch wiring needs no change: openGameForRuntime /
    // GameEnv.setupGameEnv already treat a null update as base-only.
    // v3.08: also clears the toggle pref, so a later pick starts from a clean on-state.
    void cancelUpdate() {
        prefs().edit().remove("update_uri").remove("update_name").remove("update_enabled").apply();
        refresh();
    }

    void onKeysPicked(Intent data) {
        List<Uri> uris = new ArrayList<>();
        ClipData clip = data.getClipData();
        if (clip != null)
            for (int k = 0; k < clip.getItemCount(); k++) uris.add(clip.getItemAt(k).getUri());
        else if (data.getData() != null) uris.add(data.getData());
        boolean prod = false;
        for (Uri uri : uris) {
            String name = displayName(uri).toLowerCase(Locale.ROOT);
            String target = name.contains("title") ? "title.keys" : "prod.keys";
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                byte[] buf = new byte[1 << 20];
                int n = 0, r;
                while (in != null && n < buf.length && (r = in.read(buf, n, buf.length - n)) > 0) n += r;
                String text = new String(buf, 0, n, "UTF-8");
                if (target.equals("prod.keys") && !text.contains("header_key") && !text.contains("master_key_00")) continue;
                File f = keysFile(this, target);
                f.getParentFile().mkdirs();
                try (OutputStream out = new FileOutputStream(f)) {
                    out.write(buf, 0, n);
                }
                prod |= target.equals("prod.keys");
            } catch (Exception ignored) {
            }
        }
        if (!prod && !hasKeys())
            tell("Not a keys file", "That file has no keys (header_key). Choose your console's prod.keys.");
        refresh();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == PICK_UPDATE) {
            // v3.08: picking an update only stores it (onUpdatePicked turns the toggle on) and
            // refreshes the UI. It NEVER starts the game any more — Play is the only way to start.
            // A cancelled pick changes nothing; Play stays base-only until an update is picked.
            if (result == RESULT_OK && data != null && data.getData() != null) onUpdatePicked(data.getData());
            return;
        }
        // v3.03 item E: export save — writes the zip, never starts the game.
        if (request == PICK_EXPORT_SAVE) {
            if (result == RESULT_OK && data != null && data.getData() != null) exportSaveZip(data.getData());
            return;
        }
        // v3.02 item 7: import save — never starts the game, just reports.
        if (request == PICK_SAVE_ZIP || request == PICK_SAVE_DIR) {
            if (result == RESULT_OK && data != null && data.getData() != null) {
                if (request == PICK_SAVE_ZIP) importSaveZip(data.getData());
                else importSaveDir(data.getData());
            }
            return;
        }
        // v3.66: photo shortcut — never starts the game, just pins the shortcut.
        if (request == PICK_SHORTCUT_PHOTO) {
            if (result == RESULT_OK && data != null && data.getData() != null) onShortcutPhotoPicked(data.getData());
            return;
        }
        if (result != RESULT_OK || data == null) return;
        if (request == PICK_GAME && data.getData() != null) onGamePicked(data.getData());
        else if (request == PICK_KEYS) onKeysPicked(data);
    }

    // v3.07: VALIDATION ONLY now. GameActivity runs in :game, a different process: Os.setenv calls
    // and fds opened here would not exist there, so the real setup lives in GameEnv.setupGameEnv(),
    // called from GameActivity.onCreate before the native library loads. This method only checks the
    // base game files are readable (opening the game fd and closing it again, without detaching —
    // so nothing leaks in the Launcher process). It returns true when a launch may proceed.
    // v3.08: an unreadable stored update is KEPT (never forgotten) — the game just launches
    // base-only (GameEnv.setupGameEnv skips it) and refresh() shows the warning; the player
    // re-picks it with "Ganti update" or turns the toggle off. Play never prompts for a file.
    boolean openGameForRuntime() {
        return GameEnv.validateGameFiles(this);
    }

    // v3.09: safe mode is GONE (long-press Play removed with it). Its jobs are covered by
    // "Reset setting ke default" (bad settings) and the "Pakai update" toggle (bad update).
    void startGame() {
        if (openGameForRuntime()) {
            dataDir().mkdirs();
            sessionStartMs = System.currentTimeMillis();  // v3.59: play-time tracking
            // v3.63 item 11: persist the session start too — sessionStartMs
            // is in-memory only, so a Launcher process killed while the game
            // runs lost the whole session. onResume recovers it (below).
            prefs().edit().putLong("play_session_start_ms", sessionStartMs).apply();
            // v3.07: loading indicator — the :game process takes a moment to start, and until its
            // window appears this Launcher stays visible, so the player sees "Memuat game..." instead
            // of a blank screen. (A splash inside GameActivity cannot work: NativeActivity replaces
            // the content view in super.onCreate, so anything set before it never shows.) onResume's
            // refresh() restores Play when the player comes back.
            statusGame.setText("Loading game...");
            statusUpdate.setText("");
            play.setText("Loading...");
            play.setEnabled(false);
            // v3.04: GameActivity, not the stock NativeActivity — it owns the Back "Menu".
            Intent game = new Intent(Launcher.this, GameActivity.class);
            startActivity(game);
        } else {
            tell("The game could not be opened", gameName());
        }
    }

    void askAccess() {
        try {
            startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.parse("package:" + getPackageName())));
        } catch (Exception e) {
            startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
        }
    }

    void refresh() {
        // v3.07: re-enable Play (startGame disables it while showing "Memuat...").
        play.setEnabled(true);
        // v3.61 F27/F28: fresh SaveStats for this refresh, and cache the
        // game readability once (onPlayPressed reuses it instead of opening
        // the descriptor a second time).
        saveStats = null;
        gameOk = gameUri() != null && gameReadable();
        if (!hasAccess()) {
            statusGame.setText("All-files access is needed to read the game data.");
            statusUpdate.setText("");
            play.setText("Grant access");
        } else if (gameUri() == null) {
            statusGame.setText("No game selected yet.");
            statusUpdate.setText("Choose your own FSN REMASTERED .nsp/.xci and your prod.keys (both stay on this phone).");
            play.setText("Choose the game");
        } else if (!gameOk) {
            statusGame.setText("The game file can no longer be read:");
            statusUpdate.setText(gameName() + " — choose it again.");
            play.setText("Choose the game");
        } else if (!hasKeys()) {
            statusGame.setText("Game: Fate Stay Night REMASTERED");
            statusUpdate.setText("Your prod.keys file is missing.");
            play.setText("Choose prod.keys");
        } else {
            statusGame.setText("Game: Fate Stay Night REMASTERED");
            statusUpdate.setText(updateStatusLine());
            play.setText("Play now");  // v3.62: was "Play"
        }
        // v3.08: the update rows show only while an update is stored (toggle + Batalkan update);
        // the "Pilih update"/"Ganti update" button always shows. All are checked here so onResume
        // (returning from the game) picks them up; setChecked only when the state differs, so it
        // cannot re-trigger the toggle listener. v3.09: the crash note is gone (see the class note),
        // and the NSP icon is refreshed here too (it appears after the first Play writes icon.jpg).
        if (updateSwitch != null) {
            // v3.59: hide the WHOLE update row (label included) while no
            // update is stored — the switch's parent is the row.
            int vis = updateUri() == null ? Button.GONE : Button.VISIBLE;
            updateSwitch.setVisibility(vis);
            if (updateSwitch.getParent() instanceof View) ((View) updateSwitch.getParent()).setVisibility(vis);
            if (updateUri() != null && updateSwitch.isChecked() != updateEnabled())
                updateSwitch.setChecked(updateEnabled());
        }
        if (pickUpdateBtn != null) pickUpdateBtn.setText(updateUri() == null ? "Choose update" : "Change update");
        if (cancelUpdateBtn != null) cancelUpdateBtn.setVisibility(updateUri() == null ? Button.GONE : Button.VISIBLE);
        refreshMainTab();
        refreshDataTab();
        refreshSettingsTab();  // v3.59: the three tabs live here now — their controls must follow prefs.
    }

    // v3.08: one line describing the update state for the status text. An unreadable stored update
    // is a warning, not a silent base-only run — the pick is kept so the player can re-pick it.
    String updateStatusLine() {
        if (updateUri() == null) return "No update selected — playing base-only. Choose one with the Choose update button.";
        if (!updateEnabled()) return "Update: " + updateName() + " (disabled)";
        if (!GameEnv.updateReadable(this))
            return "Update: " + updateName() + " (unreadable — playing base-only. Pick it again with Change update.)";
        return "Update: " + updateName() + " (active)";
    }

    int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    @Override
    protected void onResume() {
        super.onResume();
        // v3.59: bank the finished game session into the total play time
        // (only when a game was actually started; returning from a file
        // picker or the editor leaves sessionStartMs at 0).
        if (sessionStartMs != 0) {
            long elapsed = (System.currentTimeMillis() - sessionStartMs) / 1000;
            sessionStartMs = 0;
            // v3.63 item 11: session banked — clear the persisted marker too,
            // so the recovery below does not count it a second time.
            prefs().edit().remove("play_session_start_ms").apply();
            if (elapsed > 0) {
                long total = prefs().getLong("play_seconds_total", 0) + elapsed;
                prefs().edit().putLong("play_seconds_total", total).apply();
            }
        } else {
            // v3.63 item 11: recover a session lost when the Launcher process
            // died while the game ran (in-memory sessionStartMs was 0, but the
            // persisted marker survived). Bank it once, then clear it.
            long persisted = prefs().getLong("play_session_start_ms", 0);
            if (persisted != 0) {
                prefs().edit().remove("play_session_start_ms").apply();
                long elapsed = (System.currentTimeMillis() - persisted) / 1000;
                if (elapsed > 0) {
                    long total = prefs().getLong("play_seconds_total", 0) + elapsed;
                    prefs().edit().putLong("play_seconds_total", total).apply();
                }
            }
        }
        // v3.07: returning from the game (Back -> Kembali ke Launcher, or a crash) restores Play from
        // its "Memuat..." state; refresh() picks up the update rows and the NSP icon.
        refresh();
        // v3.61 F23: resume the blob float when back on the Main tab.
        if (currentTab == 0) startLogoBlobAnim();
    }

    // v3.62: remember the tab across recreate() — changing the theme
    // recreates the Activity, and onCreate used to always showTab(0), so
    // the player was thrown back to Main. Now the theme change stays on
    // the Pengaturan tab.
    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt("current_tab", currentTab);
    }

    @Override
    protected void onPause() {
        super.onPause();
        // v3.61 F23: stop the blob float while the Activity is not visible.
        stopLogoBlobAnim();
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // v3.59 Material 3: the Activity theme follows the theme pref
        // (dark = platform Material NoActionBar, light = the Light one),
        // so dialogs and platform widgets follow the theme too.
        if (!isDarkTheme()) setTheme(android.R.style.Theme_Material_Light_NoActionBar);
        else setTheme(android.R.style.Theme_Material_NoActionBar);
        // v3.04: portrait — the launcher is vertical; the game stays landscape (GameActivity).
        setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_PORTRAIT);
        // v3.55 item 1 (trap T2): seed the "Sentuhan native" pref from config.txt
        // before the tabs are built, so the Setting tab shows the seeded value.
        seedTouchNativeFromConfig();
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN | WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        // v3.59 Material 3: surface background (dark = pure black #0D0D0F,
        // AMOLED), content top-aligned.
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(cSurface());
        FrameLayout content = new FrameLayout(this);
        root.addView(content, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        // v3.59: THREE ScrollViews (Main | Data | Pengaturan) in one
        // FrameLayout, switched by the Navigation Bar (showTab).
        mainScroll = new ScrollView(this);
        mainScroll.setFillViewport(true);
        mainScroll.addView(buildMainTab(), new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT));
        content.addView(mainScroll, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        dataScroll = new ScrollView(this);
        dataScroll.setFillViewport(true);
        dataScroll.addView(buildDataTab(), new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT));
        dataScroll.setVisibility(View.GONE);
        content.addView(dataScroll, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        settingScroll = new ScrollView(this);
        settingScroll.setFillViewport(true);
        settingScroll.addView(buildSettingsTab(), new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT));
        settingScroll.setVisibility(View.GONE);
        content.addView(settingScroll, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        // v3.59: Material 3 Navigation Bar (64dp, flexible height per
        // m3.material.io — the old 80dp baseline variant is deprecated),
        // surface-container background, 1dp top border.
        View barBorder = new View(this);
        barBorder.setBackgroundColor(cOutline());
        root.addView(barBorder, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(1)));
        LinearLayout bottomBar = new LinearLayout(this);
        bottomBar.setOrientation(LinearLayout.HORIZONTAL);
        bottomBar.setBackgroundColor(cSurfaceContainer());
        mainTabBtn = navItem("Home", R.drawable.ic_tab_game);
        dataTabBtn = navItem("Data", R.drawable.ic_tab_data);
        settingTabBtn = navItem("Settings", R.drawable.ic_tab_setting);
        mainTabBtn.setOnClickListener(v -> showTab(0));
        dataTabBtn.setOnClickListener(v -> showTab(1));
        settingTabBtn.setOnClickListener(v -> showTab(2));
        bottomBar.addView(mainTabBtn, new LinearLayout.LayoutParams(0, dp(64), 1f));
        bottomBar.addView(dataTabBtn, new LinearLayout.LayoutParams(0, dp(64), 1f));
        bottomBar.addView(settingTabBtn, new LinearLayout.LayoutParams(0, dp(64), 1f));
        root.addView(bottomBar, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(64)));
        setContentView(root);
        // v3.62: restore the tab the player was on (theme change recreates
        // the Activity); default Main on a fresh start.
        showTab(state != null ? state.getInt("current_tab", 0) : 0);
        refresh();
    }

    // v3.61 Material 3: the Main tab — Expressive title (blob + squiggle),
    // version, status, Play (filled red), game/keys/
    // update rows, last-played + hours card. (Hero, Lanjutkan and the
    // Main-tab Kirim log were removed per Teguh.)
    LinearLayout buildMainTab() {
        LinearLayout tab = new LinearLayout(this);
        tab.setOrientation(LinearLayout.VERTICAL);
        tab.setPadding(dp(16), dp(16), dp(16), dp(16));
        // v3.61: Expressive title block (manual, no library) — big serif
        // "Fate/stay night" with a floating yellow blob + red dot and a
        // squiggle underline, per the approved preview. (Hero image removed
        // per Teguh's decision; the hero_fuyuki drawable is unused now.)
        FrameLayout logoBlock = new FrameLayout(this);
        logoBlob = new View(this);
        GradientDrawable blobBg = new GradientDrawable();
        blobBg.setShape(GradientDrawable.OVAL);
        // v3.62: blob is deep Fate red #7F1D2D now (was yellow #FFE08A),
        // per Teguh — the theme is FSN red. Shape/position unchanged.
        blobBg.setColor(0xFF7F1D2D);
        logoBlob.setBackground(blobBg);
        FrameLayout.LayoutParams blobLp = new FrameLayout.LayoutParams(dp(84), dp(84));
        blobLp.gravity = Gravity.TOP | Gravity.END;
        blobLp.topMargin = dp(4);
        blobLp.rightMargin = dp(20);
        logoBlock.addView(logoBlob, blobLp);
        View blobDot = new View(this);
        GradientDrawable dotBg = new GradientDrawable();
        dotBg.setShape(GradientDrawable.OVAL);
        // v3.63 item 12: dot is yellow #FFE08A now (was #7F1D2D, invisible
        // against the #7F1D2D blob). Blob stays #7F1D2D.
        dotBg.setColor(0xFFFFE08A);
        blobDot.setBackground(dotBg);
        FrameLayout.LayoutParams dotLp = new FrameLayout.LayoutParams(dp(12), dp(12));
        dotLp.gravity = Gravity.TOP | Gravity.END;
        dotLp.topMargin = dp(72);
        dotLp.rightMargin = dp(92);
        logoBlock.addView(blobDot, dotLp);
        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        FrameLayout.LayoutParams titleLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        titleLp.gravity = Gravity.BOTTOM | Gravity.START;
        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.BOTTOM);
        TextView fate = new TextView(this);
        fate.setText("Fate");
        fate.setTextColor(cOnSurface());
        fate.setTextSize(44);
        fate.setTypeface(Typeface.SERIF, Typeface.BOLD);
        titleRow.addView(fate);
        TextView slash = new TextView(this);
        slash.setText("/");
        slash.setTextColor(cOnSurface());
        slash.setTextSize(22);
        slash.setTypeface(Typeface.SERIF, Typeface.ITALIC);
        slash.setPadding(dp(4), 0, dp(4), 0);
        titleRow.addView(slash);
        TextView stayNight = new TextView(this);
        stayNight.setText("stay night");
        stayNight.setTextColor(cOnSurface());
        stayNight.setTextSize(20);
        stayNight.setTypeface(Typeface.SERIF, Typeface.NORMAL);
        titleRow.addView(stayNight);
        titleCol.addView(titleRow);
        TextView remastered = new TextView(this);
        remastered.setText("REMASTERED");
        remastered.setTextColor(cOnSurfaceVar());
        remastered.setTextSize(12);
        remastered.setTypeface(Typeface.MONOSPACE, Typeface.NORMAL);
        remastered.setLetterSpacing(0.38f);
        titleCol.addView(remastered);
        logoBlock.addView(titleCol, titleLp);
        // v3.62: block height 148 -> 124dp, raising the title so it sits
        // higher, closer to the preview (font and sizes unchanged).
        tab.addView(logoBlock, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(124)));
        SquiggleView squiggle = new SquiggleView(this, cSquiggle(), dp(3));
        LinearLayout.LayoutParams sqLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(16));
        sqLp.bottomMargin = dp(4);
        tab.addView(squiggle, sqLp);
        // v0.10: version label inside the launcher (NOT the home-screen icon
        // label). Keep in sync with AndroidManifest versionName. This is the
        // ONLY "Versi 3.66" string in the dex — do not repeat it elsewhere.
        TextView version = new TextView(this);
        version.setText("Version 3.66");
        version.setTextColor(cOnSurfaceVar());
        version.setTextSize(14);
        tab.addView(version);
        // v3.49: the status is two lines — the game name (line 1) and the update
        // state (line 2) — so the long filename no longer wraps into a dense block.
        statusGame = new TextView(this);
        statusGame.setTextColor(cOnSurface());
        statusGame.setTextSize(16);
        statusGame.setPadding(0, dp(12), 0, 0);
        tab.addView(statusGame);
        statusUpdate = new TextView(this);
        statusUpdate.setTextColor(cOnSurfaceVar());
        statusUpdate.setTextSize(14);
        statusUpdate.setPadding(0, 0, 0, dp(12));
        tab.addView(statusUpdate);
        // v3.59: last-played + total-hours card (same data as the Data tab).
        LinearLayout infoCard = new LinearLayout(this);
        infoCard.setOrientation(LinearLayout.VERTICAL);
        infoCard.setBackground(m3CardBg());
        infoCard.setPadding(dp(16), dp(12), dp(16), dp(12));
        lastPlayedMain = new TextView(this);
        lastPlayedMain.setTextColor(cOnSurface());
        lastPlayedMain.setTextSize(14);
        infoCard.addView(lastPlayedMain);
        hoursMain = new TextView(this);
        hoursMain.setTextColor(cOnSurface());
        hoursMain.setTextSize(14);
        infoCard.addView(hoursMain);
        LinearLayout.LayoutParams infoLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        infoLp.bottomMargin = dp(12);
        tab.addView(infoCard, infoLp);
        // Play (filled deep Fate red, 40dp). v3.08: Play NEVER asks for the update any
        // more. No update stored = base-only, no prompt, no picker.
        // v3.62: label "Main sekarang" + white play-triangle icon (flat
        // #7F1D2D — no gradient in the slim build).
        play = new Button(this);
        play.setTextSize(18);
        play.setTypeface(null, Typeface.BOLD);
        styleM3Button(play, 0);
        play.setCompoundDrawablesWithIntrinsicBounds(R.drawable.ic_play, 0, 0, 0);
        play.setCompoundDrawablePadding(dp(12));
        tab.addView(play, m3BtnLp());
        play.setOnClickListener(v -> onPlayPressed());
        // v3.61: Lanjutkan REMOVED per Teguh (no different from Play/Mulai).
        // v3.19: "Ganti game" — change the base game NSP after it is set.
        // v3.37: moved to right below Play (was below "Batalkan update").
        pickGameBtn = new Button(this);
        pickGameBtn.setText("Change game");
        styleM3Button(pickGameBtn, 1);
        pickGameBtn.setOnClickListener(v -> pick(PICK_GAME, false));
        tab.addView(pickGameBtn, m3BtnLp());
        // v3.49: "Pilih prod.keys" — a permanent keys button, so prod.keys
        // can be replaced any time. Same tonal style.
        Button pickKeysBtn = new Button(this);
        pickKeysBtn.setText("Choose prod.keys");
        styleM3Button(pickKeysBtn, 1);
        pickKeysBtn.setOnClickListener(v -> pick(PICK_KEYS, false));
        tab.addView(pickKeysBtn, m3BtnLp());
        // v3.08: update on/off toggle + on-demand pick. The toggle hides
        // while no update is stored (whole row, label included).
        LinearLayout updateRow = new LinearLayout(this);
        updateRow.setOrientation(LinearLayout.HORIZONTAL);
        updateRow.setGravity(Gravity.CENTER_VERTICAL);
        updateRow.setPadding(0, dp(8), 0, dp(8));
        TextView updateLab = new TextView(this);
        updateLab.setText("Use update");
        updateLab.setTextColor(cOnSurface());
        updateLab.setTextSize(16);
        updateRow.addView(updateLab, new LinearLayout.LayoutParams(0, -2, 1f));
        updateSwitch = m3Switch(updateEnabled(), (buttonView, isChecked) -> {
            prefs().edit().putBoolean("update_enabled", isChecked).commit();
            refresh();
        });
        updateSwitch.setVisibility(View.GONE);
        updateRow.addView(updateSwitch);
        LinearLayout.LayoutParams updateRowLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        updateRowLp.bottomMargin = dp(8);
        tab.addView(updateRow, updateRowLp);
        pickUpdateBtn = new Button(this);
        pickUpdateBtn.setText("Choose update");
        styleM3Button(pickUpdateBtn, 1);
        pickUpdateBtn.setOnClickListener(v -> pick(PICK_UPDATE, false));
        tab.addView(pickUpdateBtn, m3BtnLp());
        // v3.50: "Batalkan update" is KEPT (the only way to remove a stored
        // update — dropping it would strand the pick). Hidden while no update
        // is stored, like the toggle.
        cancelUpdateBtn = new Button(this);
        cancelUpdateBtn.setText("Cancel update (play base-only)");
        styleM3Button(cancelUpdateBtn, 1);
        cancelUpdateBtn.setOnClickListener(v -> cancelUpdate());
        cancelUpdateBtn.setVisibility(View.GONE);
        tab.addView(cancelUpdateBtn, m3BtnLp());
        // v3.62: the "Folder log: ..." info text is GONE from Main (Teguh:
        // not important, just clutter). The delete-log result line now
        // lives in the Data tab (see buildDataTab).
        return tab;
    }

    // v3.59: the Play flow. v3.61 F28: reuse the cached readability from
    // refresh() — the single descriptor open happens in startGame()'s
    // openGameForRuntime(). gameReadable() stays for refresh()'s failure path.
    void onPlayPressed() {
        if (!hasAccess()) { askAccess(); return; }
        if (gameUri() == null || !gameOk) { pick(PICK_GAME, false); return; }
        if (!hasKeys()) { pick(PICK_KEYS, true); return; }
        startGame();
    }

    // v3.59 Material 3: the Data tab — last played, total hours, save info,
    // Import/Export save.
    LinearLayout buildDataTab() {
        LinearLayout tab = new LinearLayout(this);
        tab.setOrientation(LinearLayout.VERTICAL);
        tab.setPadding(dp(16), dp(16), dp(16), dp(16));
        TextView title = new TextView(this);
        title.setText("Data");
        title.setTextColor(cOnSurface());
        title.setTextSize(22);
        tab.addView(title);
        LinearLayout infoCard = new LinearLayout(this);
        infoCard.setOrientation(LinearLayout.VERTICAL);
        infoCard.setBackground(m3CardBg());
        infoCard.setPadding(dp(16), dp(12), dp(16), dp(12));
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cardLp.topMargin = dp(12);
        lastPlayedData = new TextView(this);
        lastPlayedData.setTextColor(cOnSurface());
        lastPlayedData.setTextSize(14);
        infoCard.addView(lastPlayedData);
        hoursData = new TextView(this);
        hoursData.setTextColor(cOnSurface());
        hoursData.setTextSize(14);
        infoCard.addView(hoursData);
        // v3.62: the save-file list and the "N file save di [path]" line
        // are GONE (Teguh: not important). Only last played + total hours
        // stay in this card.
        tab.addView(infoCard, cardLp);
        tab.addView(sectionHeader("Save data"));
        // v3.02 item 7 + v3.03 item E: the save buttons, side by side.
        // Import: an emulator save (.zip or folder) into user/save/. Copies
        // the CONTENTS of the save's data/ folder; never deletes the existing
        // user/save/ first. Export: user/save/ out to a .zip with a data/
        // folder (the import's format); the save is never modified.
        LinearLayout saveRow = new LinearLayout(this);
        saveRow.setOrientation(LinearLayout.HORIZONTAL);
        Button importSaveBtn = new Button(this);
        importSaveBtn.setText("Import save");
        styleM3Button(importSaveBtn, 1);
        importSaveBtn.setOnClickListener(v -> {
            new AlertDialog.Builder(this).setTitle("Import save")
                    .setItems(new String[]{"Zip file", "Folder"}, (d, which) -> {
                        if (which == 0) {
                            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                            i.addCategory(Intent.CATEGORY_OPENABLE);
                            i.setType("*/*");
                            startActivityForResult(i, PICK_SAVE_ZIP);
                        } else {
                            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
                            startActivityForResult(i, PICK_SAVE_DIR);
                        }
                    }).show();
        });
        saveRow.addView(importSaveBtn, new LinearLayout.LayoutParams(0, dp(40), 1f));
        Button exportSaveBtn = new Button(this);
        exportSaveBtn.setText("Export save");
        styleM3Button(exportSaveBtn, 1);
        exportSaveBtn.setOnClickListener(v -> {
            String date = new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
            Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("application/zip");
            i.putExtra(Intent.EXTRA_TITLE, DATA + "_save_" + date + ".zip");
            startActivityForResult(i, PICK_EXPORT_SAVE);
        });
        LinearLayout.LayoutParams exportLp = new LinearLayout.LayoutParams(0, dp(40), 1f);
        exportLp.leftMargin = dp(8);
        saveRow.addView(exportSaveBtn, exportLp);
        tab.addView(saveRow);
        // v3.62: Kirim log / Hapus log moved here from Pengaturan >
        // Diagnostik (next to the save info, so Main stays clean).
        tab.addView(sectionHeader("Log"));
        LinearLayout logRow = new LinearLayout(this);
        logRow.setOrientation(LinearLayout.HORIZONTAL);
        Button sendLogBtn = new Button(this);
        sendLogBtn.setText("Send log");
        styleM3Button(sendLogBtn, 2);
        sendLogBtn.setOnClickListener(v -> exportLog());
        logRow.addView(sendLogBtn, new LinearLayout.LayoutParams(0, dp(40), 1f));
        tab.addView(logRow);
        // v3.66: photo shortcut revival (v3.04–v3.08, removed v3.09).
        // A home-screen shortcut with a picture the player picks; the
        // app-drawer icon never changes (Android does not let an app
        // change its own icon).
        tab.addView(sectionHeader("Shortcut"));
        Button shortcutBtn = new Button(this);
        shortcutBtn.setText("Create photo shortcut");
        styleM3Button(shortcutBtn, 2);
        shortcutBtn.setOnClickListener(v -> pickPhoto());
        tab.addView(shortcutBtn, m3BtnLp());
        return tab;
    }

}
