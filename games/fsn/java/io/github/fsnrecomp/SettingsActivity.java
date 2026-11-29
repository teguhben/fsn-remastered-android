package io.github.fsnrecomp;

import android.app.Activity;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/**
 * The settings screen (v3.04): the launcher's settings, moved out of the main screen so it stays minimal and
 * clean. One row per setting — the label on the left, the current value as a button on the right; tapping the
 * button cycles to the next value directly (v3.49, no dialog). A choice is stored in prefs "game"
 * immediately and applies at the NEXT launch (the native side reads the env vars before the engine starts).
 *
 * The OPTIONS list is the single source for the UI AND for the setenv loop (Launcher.openGameForRuntime
 * iterates this list), so the two can't drift. The stored value IS the env value (e.g. "1"/"0",
 * "75"/"100"/"125"). A stored value that is no longer in `values` falls back to the default, never throws.
 * Settings stay in SharedPreferences "game" — they are NOT migrated to config.txt (trap T2: the launcher's
 * setenv wins over config.txt, so a config.txt copy would be silently ignored). The display mode is one
 * option here ("Layar"). fit = centred 16:9 box + symmetric black bars, no distortion (DEFAULT); stretch =
 * picture fills the surface (horizontal distortion); original = the game 1280x720 bottom-left of the surface.
 *
 * Portrait, like the Launcher (the game and the ControlsEditor stay landscape). This activity follows the
 * Launcher's orientation; it does not follow the game's.
 */
public class SettingsActivity extends Activity {
    /** One setting: its prefs key, its env var, its values (= env values), the labels shown, its default. */
    static final class Option {
        final String prefKey;
        final String envKey;
        final String[] values;
        final String[] labels;
        final String def;
        Option(String prefKey, String envKey, String[] values, String[] labels, String def) {
            this.prefKey = prefKey;
            this.envKey = envKey;
            this.values = values;
            this.labels = labels;
            this.def = def;
        }
    }

    // The settings (v3.49: nine rows in three groups — Tampilan, Kontrol, Performa;
    // v3.55 item 1: ten rows — "Sentuhan native" joins Kontrol).
    // The order is the order they show in. The left-handed-mode option was removed
    // in v3.49 (the native default is right-handed; see touch_layout.cpp).
    static final Option[] OPTIONS = {
            new Option("display_mode", "NX_DISPLAY_MODE",
                    new String[]{"fit", "stretch", "original"},
                    new String[]{"Fit (centered)", "Fill (full screen)", "Original"}, "fit"),
            new Option("handheld", "NX_HANDHELD",
                    new String[]{"1", "0"}, new String[]{"720p", "1080p"}, "1"),
            new Option("touch_show", "NX_TOUCH_SHOW",
                    new String[]{"1", "0"}, new String[]{"On", "Off"}, "1"),
            // v3.55 item 1: native-touch toggle (was a v3.01 config.txt-only probe,
            // NX_TOUCH_NATIVE). Default Mati = the old behaviour when the env var
            // is unset; trap T2 is handled by the Launcher, which seeds this pref
            // from config.txt on first run (see Launcher.seedTouchNativeFromConfig).
            new Option("touch_native", "NX_TOUCH_NATIVE",
                    new String[]{"1", "0"}, new String[]{"On", "Off"}, "0"),
            new Option("touch_size", "NX_TOUCH_SIZE",
                    new String[]{"75", "100", "125"}, new String[]{"Small", "Normal", "Large"}, "100"),
            new Option("touch_opacity", "NX_TOUCH_OPACITY",
                    new String[]{"50", "85", "100"}, new String[]{"Low", "Normal", "High"}, "85"),
            new Option("pad_layout", "NX_PAD_LAYOUT",
                    new String[]{"nintendo", "xbox"}, new String[]{"Nintendo", "Xbox"}, "nintendo"),
            new Option("show_fps", "NX_SHOW_FPS",
                    new String[]{"0", "1"}, new String[]{"Off", "On"}, "0"),
            new Option("fps_cap", "NX_FPS_CAP",
                    new String[]{"60", "30"}, new String[]{"60 fps", "30 fps"}, "60"),
    };

    // The row labels, in the same order as OPTIONS (the display mode keeps its v2.96 explanation).
    static final String[] ROW_LABELS = {
            "Display:",
            "Resolution:",
            "On-screen buttons:",
            "Native touch:",
            "Button size:",
            "Button opacity:",
            "Physical gamepad buttons:",
            "FPS counter:",
            "Frame rate:",
    };

    // Section headers (v3.49): the header shown before the row at the same index, or null.
    static final String[] SECTION = {
            "Display",
            null,
            "Controls",
            null,
            null,
            null,
            null,
            "Performance",
            null,
    };

    SharedPreferences prefs() { return getSharedPreferences("game", MODE_PRIVATE); }

    // The index of the stored value in `values`, or the default's index when the stored value is stale.
    static int pickIndex(Option o, String stored) {
        for (int i = 0; i < o.values.length; i++)
            if (o.values[i].equals(stored)) return i;
        for (int i = 0; i < o.values.length; i++)
            if (o.values[i].equals(o.def)) return i;
        return 0;
    }

    int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // Portrait, like the Launcher.
        setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_PORTRAIT);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.rgb(20, 4, 6));
        int pad = dp(32);
        root.setPadding(pad, pad, pad, pad);
        TextView title = new TextView(this);
        title.setText("Settings");
        title.setTextColor(Color.WHITE);
        title.setTextSize(22);
        root.addView(title);
        TextView hint = new TextView(this);
        hint.setText("Applies from the next launch.");
        hint.setTextColor(Color.LTGRAY);
        hint.setTextSize(14);
        hint.setPadding(0, dp(4), 0, dp(12));
        root.addView(hint);
        for (int i = 0; i < OPTIONS.length; i++) {
            final Option o = OPTIONS[i];
            final String rowLabel = ROW_LABELS[i];
            // v3.49: section header before the first row of each group.
            if (SECTION[i] != null) {
                TextView header = new TextView(this);
                header.setText(SECTION[i]);
                header.setTextColor(Color.WHITE);
                header.setTextSize(16);
                header.setTypeface(null, Typeface.BOLD);
                header.setPadding(0, dp(12), 0, dp(4));
                root.addView(header);
            }
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, dp(6), 0, dp(6));
            TextView lab = new TextView(this);
            lab.setText(rowLabel);
            lab.setTextColor(Color.LTGRAY);
            lab.setTextSize(14);
            LinearLayout.LayoutParams labLp = new LinearLayout.LayoutParams(0, -2, 1f);
            row.addView(lab, labLp);
            final Button valueBtn = new Button(this);
            valueBtn.setTextSize(14);
            valueBtn.setAllCaps(false);
            valueBtn.setTextColor(Color.WHITE);
            valueBtn.setMinWidth(dp(160));
            final int cur = pickIndex(o, prefs().getString(o.prefKey, o.def));
            valueBtn.setText(o.labels[cur]);
            valueBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    int cur = pickIndex(o, prefs().getString(o.prefKey, o.def));
                    int next = (cur + 1) % o.values.length;
                    prefs().edit().putString(o.prefKey, o.values[next]).apply();
                    valueBtn.setText(o.labels[next]);
                }
            });
            row.addView(valueBtn);
            root.addView(row);
        }
        Button back = new Button(this);
        back.setText("Back");
        back.setTextSize(16);
        back.setAllCaps(false);
        back.setPadding(0, dp(8), 0, dp(8));
        back.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) { finish(); }
        });
        LinearLayout.LayoutParams backLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(52));
        backLp.topMargin = dp(16);
        root.addView(back, backLp);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        root.setLayoutParams(new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));
        scroll.addView(root);
        setContentView(scroll);
    }
}
