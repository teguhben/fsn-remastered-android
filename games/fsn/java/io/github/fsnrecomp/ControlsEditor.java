package io.github.fsnrecomp;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.pm.ActivityInfo;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.Gravity;
import android.view.MenuItem;
import android.view.MotionEvent;
import android.view.View;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.Toast;

import java.io.File;
import java.util.Locale;
import java.util.Map;

/**
 * Drag the on-screen controls where you want them; the game draws them there (NX_TOUCH_LAYOUT in config.txt, read by
 * runtime/src/touch_layout.cpp). A B X Y move as a whole (the diamond); the D-pad moves as a whole; the stick's ring
 * moves on its own; the rest move one by one. Controls that touch each other are drawn red. Full screen like the
 * game (same theme and system bars hidden the same way), so the fractions of the screen mean the same. The faint
 * rectangle is the game picture's area in the current display mode (Fit: the centred 16:9 box — buttons outside it
 * land in the black bars; Penuh: the whole screen; Asli: the 1280x720 box at the bottom-left) — keep the buttons
 * inside it. This editor stays landscape: it positions the buttons in the landscape game's space, not the
 * portrait launcher's.
 *
 * Adapted from games/p5r/java ControlsEditor.java (same drag logic, same NX_TOUCH_LAYOUT format). Differences:
 * the FSN button set (the full 17-control gamepad: A/B/X/Y + L/ZL/R/ZR + MINUS/PLUS + the D-pad + L3/R3 + the
 * stick rest) and the kFSN defaults (the diamond middle-right, Eden default, v3.49 positions), and the button size /
 * kidal mode are read from SharedPreferences "game" (the launcher's prefs — the same place the settings rows write
 * them), NOT from config.txt: in FSN those two settings live in prefs, so reading them from config.txt would give
 * stale/empty values.
 */
public class ControlsEditor extends Activity {
    // The game's layout (a copy of kFSN and the stick's place in runtime/src/touch_layout.cpp): name, label, x, y
    // (0..1 across the landscape screen), radius (a fraction of its height), group (moved together).
    // v3.04: the full 17-control gamepad (A/B/X/Y + L/ZL/R/ZR + MINUS/PLUS + the D-pad + L3/R3 + the stick rest).
    static final String[] NAMES = {"A", "B", "X", "Y", "L", "ZL", "R", "ZR", "MINUS", "PLUS",
            "UP", "DOWN", "LEFT", "RIGHT", "L3", "R3", "STICK"};
    static final String[] LABELS = {"A", "B", "X", "Y", "L", "ZL", "R", "ZR", "−", "+",
            "▲", "▼", "◀", "▶", "L3", "R3", ""};
    // v3.49: defaults copy Eden/Yuzu landscape (integers.xml), same order as kFSN.
    static final float[][] DEFAULTS = {
            {0.760f, 0.790f, 0.057f}, {0.710f, 0.900f, 0.057f}, {0.710f, 0.680f, 0.057f}, {0.660f, 0.790f, 0.057f},
            {0.070f, 0.220f, 0.048f}, {0.070f, 0.090f, 0.048f}, {0.930f, 0.220f, 0.048f}, {0.930f, 0.090f, 0.048f},
            {0.460f, 0.950f, 0.031f}, {0.540f, 0.950f, 0.031f},
            {0.260f, 0.715f, 0.038f}, {0.260f, 0.865f, 0.038f}, {0.226f, 0.790f, 0.038f}, {0.294f, 0.790f, 0.038f},
            {0.055f, 0.450f, 0.035f}, {0.860f, 0.900f, 0.035f},
            {0.100f, 0.670f, 0.135f}};
    static final int[] GROUP = {0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 7, 7, 7, 8, 9, 10};
    static final int STICK = 16;

    float[][] pos = new float[NAMES.length][];
    // v3.49: per-button visibility. v3.50: STICK (idx 16) CAN be hidden too
    // (the v3.49 "never hidden" rule is gone — see parseHidden/serializeHidden).
    // hideMode is the "Sembunyikan tombol" mode toggle: while ON, a tap hides/shows a button.
    boolean[] hidden = new boolean[NAMES.length];
    boolean hideMode = false;
    Button menuBtn;
    float sizeScale = 1;
    EditorView view;

    SharedPreferences prefs() { return getSharedPreferences("game", MODE_PRIVATE); }

    boolean mirrored() { return "1".equals(prefs().getString("touch_mirror", "0")); }

    String displayMode() {
        String m = prefs().getString("display_mode", "fit");
        if (!m.equals("fit") && !m.equals("stretch") && !m.equals("original")) m = "fit";
        return m;
    }

    File configFile() { return new File(Launcher.dataDir(), "config.txt"); }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        // Landscape: this edits the landscape game's layout, not the portrait launcher's.
        setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE);
        Map<String, String> config = Launcher.readConfig(configFile());
        try {
            sizeScale = Math.max(50, Math.min(160, Integer.parseInt(prefs().getString("touch_size", "100")))) / 100f;
        } catch (Exception ignored) {
        }
        reset(mirrored());
        parse(config.get("NX_TOUCH_LAYOUT"));
        parseHidden(config.get("NX_TOUCH_HIDDEN"));

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.rgb(20, 4, 6));
        view = new EditorView(this);
        root.addView(view, new FrameLayout.LayoutParams(-1, -1));

        // v3.50 (option C): the bar is Simpan + a "⋯" overflow menu (Reset / Batal /
        // Sembunyikan tombol). The "⋯" button turns red while hide mode is ON.
        // v3.51: the "?" help button is GONE (it covered the R button); "Bantuan"
        // moved into the "⋯" menu below.
        LinearLayout middle = new LinearLayout(this);
        middle.setOrientation(LinearLayout.VERTICAL);
        middle.setGravity(Gravity.CENTER_HORIZONTAL);
        LinearLayout bar = new LinearLayout(this);
        bar.setGravity(Gravity.CENTER);
        bar.setPadding(0, dp(12), 0, 0);
        menuBtn = button("⋯", Color.rgb(70, 70, 70));
        Button save = button("Save", Color.rgb(230, 0, 18));
        menuBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                PopupMenu menu = new PopupMenu(ControlsEditor.this, menuBtn);
                menu.getMenu().add("Reset");
                menu.getMenu().add("Cancel");
                menu.getMenu().add("Help");  // v3.51: was the "?" button (covered R)
                MenuItem hideItem = menu.getMenu().add("Hide buttons");
                hideItem.setCheckable(true);
                hideItem.setChecked(hideMode);
                menu.setOnMenuItemClickListener(new PopupMenu.OnMenuItemClickListener() {
                    @Override
                    public boolean onMenuItemClick(MenuItem item) {
                        String t = String.valueOf(item.getTitle());
                        if (t.equals("Reset")) {
                            reset(mirrored());
                            java.util.Arrays.fill(hidden, false);
                            setHideMode(false);
                            view.invalidate();
                        } else if (t.equals("Cancel")) {
                            finish();
                        } else if (t.equals("Help")) {
                            new AlertDialog.Builder(ControlsEditor.this).setTitle("Help")
                                    .setMessage("Drag buttons to the position you want.\nA B X Y move together, the D-pad moves together. Red: overlapping.\nDouble-tap a button to hide/show it.\n\nHide mode (menu ⋯ → Hide buttons): tap a button to hide/show it.")
                                    .setPositiveButton("OK", null).show();
                        } else if (t.equals("Hide buttons")) {
                            setHideMode(!hideMode);
                        }
                        return true;
                    }
                });
                menu.show();
            }
        });
        save.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Map<String, String> config = Launcher.readConfig(configFile());
                config.put("NX_TOUCH_LAYOUT", serialize());
                config.put("NX_TOUCH_HIDDEN", serializeHidden());
                if (Launcher.writeConfig(configFile(), config)) {
                    Toast.makeText(ControlsEditor.this, "Button positions saved", Toast.LENGTH_SHORT).show();
                    finish();
                } else {
                    Toast.makeText(ControlsEditor.this, "Failed to write config.txt", Toast.LENGTH_LONG).show();
                }
            }
        });
        for (Button b : new Button[] {menuBtn, save}) {
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
            lp.leftMargin = dp(6);
            lp.rightMargin = dp(6);
            bar.addView(b, lp);
        }
        middle.addView(bar);
        root.addView(middle, new FrameLayout.LayoutParams(-2, -2, Gravity.CENTER));
        setContentView(root);
        hideSystemBars();
    }

    @Override
    public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (focus) hideSystemBars();
    }

    void hideSystemBars() {  // as the game does (runtime/src/platform_android.cpp: 0x1706)
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                | View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                | View.SYSTEM_UI_FLAG_FULLSCREEN);
    }

    // v3.49: hide mode — while ON, a tap on a button hides/shows it (no drag).
    // v3.50 (option C): the "⋯" menu button turns red (the old hide-mode button
    // is in the menu now); the mode's explanation lives in the "?" dialog.
    void setHideMode(boolean on) {
        hideMode = on;
        if (menuBtn != null)
            menuBtn.setBackgroundColor(on ? Color.rgb(230, 0, 18) : Color.rgb(70, 70, 70));
        if (view != null) view.invalidate();
    }

    Button button(String text, int color) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        b.setBackgroundColor(color);
        b.setMinWidth(dp(120));
        return b;
    }

    void reset(boolean mirrored) {
        for (int i = 0; i < NAMES.length; i++) pos[i] = DEFAULTS[i].clone();
        if (mirrored) pos[STICK][0] = 1 - pos[STICK][0];
    }

    void parse(String layout) {  // NAME:x,y,r;... (what serialize() writes; the runtime reads the same)
        if (layout == null) return;
        for (String item : layout.split(";")) {
            int colon = item.indexOf(':');
            if (colon < 0) continue;
            String[] v = item.substring(colon + 1).split(",");
            for (int i = 0; i < NAMES.length && v.length == 3; i++)
                if (NAMES[i].equals(item.substring(0, colon))) {
                    try {
                        pos[i] = new float[] {Float.parseFloat(v[0]), Float.parseFloat(v[1]), Float.parseFloat(v[2])};
                    } catch (NumberFormatException ignored) {
                    }
                }
        }
    }

    void parseHidden(String h) {  // comma-separated NAMES (what serializeHidden() writes)
        if (h == null) return;
        for (String n : h.split(",")) {
            n = n.trim();
            for (int i = 0; i < NAMES.length; i++)  // v3.50: STICK (last) can be hidden too
                if (NAMES[i].equals(n)) hidden[i] = true;
        }
    }

    String serializeHidden() {
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < NAMES.length; i++)
            if (hidden[i]) {
                if (s.length() > 0) s.append(',');
                s.append(NAMES[i]);
            }
        return s.toString();
    }

    String serialize() {
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < NAMES.length; i++) {
            if (s.length() > 0) s.append(';');
            s.append(String.format(Locale.US, "%s:%.4f,%.4f,%.4f", NAMES[i], pos[i][0], pos[i][1], pos[i][2]));
        }
        return s.toString();
    }

    int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    final class EditorView extends View {
        final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        int group = -1;
        float lastX, lastY;
        // v3.49 double-tap: the last tap without drag (button index + time) and
        // whether the current touch has moved (a drag is not a tap).
        int downButton = -1;
        int lastTap = -1;
        long lastTapTime = 0;
        boolean moved = false;
        float downX, downY;
        // v3.53: the SAME PNGs the game loads (android/res/drawable/btn_*.png) — editor = game by construction.
        // Same order as NAMES (STICK last = the stick outer ring; the knob is not drawn here).
        final Bitmap[] bitmaps;

        EditorView(Context c) {
            super(c);
            paint.setTypeface(Typeface.DEFAULT_BOLD);
            BitmapFactory.Options o = new BitmapFactory.Options();
            o.inScaled = false;  // draw at the button's own radius, not the resource density
            int[] res = {R.drawable.btn_a, R.drawable.btn_b, R.drawable.btn_x, R.drawable.btn_y,
                    R.drawable.btn_l, R.drawable.btn_zl, R.drawable.btn_r, R.drawable.btn_zr,
                    R.drawable.btn_minus, R.drawable.btn_plus,
                    R.drawable.btn_up, R.drawable.btn_down, R.drawable.btn_left, R.drawable.btn_right,
                    R.drawable.btn_l3, R.drawable.btn_r3, R.drawable.btn_stick_outer};
            bitmaps = new Bitmap[NAMES.length];
            for (int i = 0; i < NAMES.length; i++)
                bitmaps[i] = BitmapFactory.decodeResource(getResources(), res[i], o);
        }

        float radius(int i) {  // pixels: the stick's ring keeps its size, the buttons follow NX_TOUCH_SIZE
            return pos[i][2] * (i == STICK ? 1 : sizeScale) * getHeight();
        }

        boolean touches(int i) {
            if (hidden[i]) return false;  // v3.49: hidden buttons never overlap anything
            float w = getWidth(), h = getHeight();
            for (int j = 0; j < NAMES.length; j++)
                if (!hidden[j] && GROUP[j] != GROUP[i]
                        && Math.hypot((pos[i][0] - pos[j][0]) * w, (pos[i][1] - pos[j][1]) * h) < radius(i) + radius(j))
                    return true;
            return false;
        }

        // The game picture's area in the current display mode, in view pixels (x0, y0, x1, y1): the same rects the
        // native side uses (touch_map in hle_hid.cpp for the touch area, the v2.96 blit for the picture). Fit: the
        // centred 16:9 box; Penuh: the whole screen; Asli: the 1280x720 box at the bottom-left.
        float[] gameArea() {
            float w = getWidth(), h = getHeight();
            String m = displayMode();
            if (m.equals("stretch")) return new float[]{0, 0, w, h};
            if (m.equals("original")) return new float[]{0, h - 720, Math.min(w, 1280), h};
            float aspect = w / h, boxW = (16f / 9f) / aspect;
            if (boxW >= 1) {
                float boxH = aspect / (16f / 9f);
                return new float[]{0, (1 - boxH) / 2 * h, w, (1 + boxH) / 2 * h};
            }
            return new float[]{(1 - boxW) / 2 * w, 0, (1 + boxW) / 2 * w, h};
        }

        @Override
        protected void onDraw(Canvas c) {
            float w = getWidth(), h = getHeight();
            // Faint guide: the game picture's edges, so a button dragged outside them (into the black bars in Fit)
            // is visible as outside before saving.
            float[] area = gameArea();
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(dp(2));
            paint.setColor(Color.argb(90, 255, 255, 255));
            c.drawRect(area[0], area[1], area[2], area[3], paint);
            for (int i = 0; i < NAMES.length; i++) {
                float cx = pos[i][0] * w, cy = pos[i][1] * h, r = radius(i);
                boolean bad = touches(i), held = GROUP[i] == group, hid = hidden[i];
                Bitmap bmp = bitmaps[i];
                if (bmp != null) {
                    // v3.53: the same PNG the game uses — no more bold text; the PNG already has its red ring,
                    // so the stroke below is only the red warning ring (overlap / hidden).
                    paint.setAlpha(hid ? 40 : 255);
                    c.drawBitmap(bmp, null, new RectF(cx - r, cy - r, cx + r, cy + r), paint);
                    paint.setAlpha(255);
                    if (held) {  // dragging this group: brighten, like the old held fill
                        paint.setStyle(Paint.Style.FILL);
                        paint.setColor(Color.argb(60, 255, 255, 255));
                        c.drawCircle(cx, cy, r, paint);
                    }
                } else {
                    // PNG missing (should not happen): the old white circle + bold label.
                    paint.setStyle(Paint.Style.FILL);
                    // v3.49: hidden buttons are drawn dimmed with a red ✕ (still draggable here).
                    paint.setColor(hid ? Color.argb(30, 255, 255, 255)
                            : bad ? Color.argb(150, 230, 0, 18) : Color.argb(held ? 140 : 80, 255, 255, 255));
                    c.drawCircle(cx, cy, r, paint);
                    paint.setStyle(Paint.Style.FILL);
                    paint.setColor(Color.WHITE);
                    paint.setTextAlign(Paint.Align.CENTER);
                    String label = i == STICK ? "Stick" : LABELS[i];
                    paint.setTextSize(i == STICK ? r * 0.35f : r * 0.8f);
                    c.drawText(label, cx, cy - (paint.ascent() + paint.descent()) / 2, paint);
                }
                if (hid || bad) {  // overlap / hidden: red warning ring
                    paint.setStyle(Paint.Style.STROKE);
                    paint.setStrokeWidth(dp(2));
                    paint.setColor(Color.rgb(255, 60, 60));
                    c.drawCircle(cx, cy, r, paint);
                } else if (bmp == null) {  // fallback only: the old white ring
                    paint.setStyle(Paint.Style.STROKE);
                    paint.setStrokeWidth(dp(2));
                    paint.setColor(Color.argb(220, 255, 255, 255));
                    c.drawCircle(cx, cy, r, paint);
                }
                if (hid) {
                    paint.setStyle(Paint.Style.FILL);
                    paint.setColor(Color.rgb(255, 60, 60));
                    paint.setTextAlign(Paint.Align.CENTER);
                    paint.setTextSize(r * 0.5f);
                    c.drawText("✕", cx, cy + r * 0.6f - (paint.ascent() + paint.descent()) / 2, paint);
                }
            }
        }

        @Override
        public boolean onTouchEvent(MotionEvent e) {
            float w = getWidth(), h = getHeight();
            switch (e.getActionMasked()) {
                case MotionEvent.ACTION_DOWN: {
                    group = -1;
                    int tapped = -1;
                    float best = 1e9f;
                    for (int i = 0; i < NAMES.length; i++) {
                        float d = (float) Math.hypot(e.getX() - pos[i][0] * w, e.getY() - pos[i][1] * h) / radius(i);
                        if (d < 1.3f && d < best) {
                            best = d;
                            tapped = i;
                        }
                    }
                    // v3.49 hide mode: a single tap toggles the button's hidden state (no drag).
                    // v3.50: STICK can be hidden too.
                    if (hideMode) {
                        if (tapped >= 0) {
                            hidden[tapped] = !hidden[tapped];
                            invalidate();
                        }
                        return true;
                    }
                    // v3.49 double-tap: two taps <350ms on the same button (no drag between)
                    // toggle its hidden state (per button, NOT per group).
                    // v3.50: STICK can be hidden too.
                    long now = e.getEventTime();
                    if (tapped >= 0 && tapped == lastTap && now - lastTapTime < 350) {
                        hidden[tapped] = !hidden[tapped];
                        lastTap = -1;
                        downButton = -1;
                        invalidate();
                        return true;
                    }
                    if (tapped >= 0) group = GROUP[tapped];
                    downButton = tapped;
                    moved = false;
                    downX = e.getX();
                    downY = e.getY();
                    lastX = e.getX();
                    lastY = e.getY();
                    invalidate();
                    return true;
                }
                case MotionEvent.ACTION_MOVE: {
                    if (hideMode || group < 0) return true;
                    if (Math.hypot(e.getX() - downX, e.getY() - downY) > dp(8)) moved = true;
                    float dx = (e.getX() - lastX) / w, dy = (e.getY() - lastY) / h;
                    // The whole group stays on screen: the move is cut where its first member would leave it.
                    for (int i = 0; i < NAMES.length; i++) {
                        if (GROUP[i] != group) continue;
                        float rx = radius(i) / w, ry = radius(i) / h;
                        dx = Math.max(rx - pos[i][0], Math.min(1 - rx - pos[i][0], dx));
                        dy = Math.max(ry - pos[i][1], Math.min(1 - ry - pos[i][1], dy));
                    }
                    for (int i = 0; i < NAMES.length; i++)
                        if (GROUP[i] == group) {
                            pos[i][0] += dx;
                            pos[i][1] += dy;
                        }
                    lastX = e.getX();
                    lastY = e.getY();
                    invalidate();
                    return true;
                }
                default:
                    // v3.49: a tap without drag records (button, time) for the double-tap check.
                    if (!hideMode && !moved && downButton >= 0) {
                        lastTap = downButton;
                        lastTapTime = e.getEventTime();
                    }
                    group = -1;
                    invalidate();
                    return true;
            }
        }
    }
}
