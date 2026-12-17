package io.github.fsnrecomp;

import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.app.NativeActivity;
import android.content.Context;
import android.content.DialogInterface;
import android.content.pm.ActivityInfo;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.widget.Toast;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import java.io.File;

/**
 * The game's activity: the stock NativeActivity (libfsn.so, android_main) plus the Back "Menu".
 *
 * v3.07: this activity runs in android:process=":game" (see AndroidManifest.xml), a separate process
 * from the Launcher. Env vars and fds do NOT cross processes, so onCreate() re-establishes them HERE,
 * in :game, BEFORE super.onCreate() loads the native library: GameEnv.setupGameEnv() reads prefs
 * "game" (read-only — :game never writes prefs), opens its own ParcelFileDescriptors via its own
 * ContentResolver (URI permissions are per-app UID, so they apply in :game too), and setenvs
 * NX_GAME_FD / NX_GAME_NAME / the settings / NX_KEYS / NX_TITLE_KEYS / NX_UPDATE_FD / NX_UPDATE_NAME.
 * The Launcher's openGameForRuntime() is validation only; the :game setup is the real one.
 *
 * Back used to reach the game as Minus (platform_android_input.cpp key_to_button). v3.04 stops mapping it there,
 * so the key is not consumed natively and Android delivers it to Java instead — here. Back opens a menu with two
 * choices: "Lanjut" (back to the game) and "Kembali ke Launcher" (close the game and return to the
 * Launcher). The menu is called "Menu", not "Jeda": "Lanjut" does NOT pause the game — the game, its audio
 * and any auto-advance keep running behind the dialog, so the label must not promise a pause.
 *
 * "Kembali ke Launcher" finishes this activity; the runtime's android_main loop then calls
 * _exit(0), which kills ONLY the :game process, and the Launcher (same task, standard launchMode,
 * still alive in the main process) comes back to the foreground. Returning restarts the game from
 * the title on the next Play: progress not saved in-game is lost. Back never exits directly — it
 * always goes through this menu.
 *
 * v3.09: the clean-exit marker is GONE (the Launcher no longer shows a crash note), and safe mode
 * is GONE (long-press Play removed from the Launcher). "Kembali ke Launcher" just finishes.
 *
 * Back on Android 13+ (API 33, predictive back, targetSdk 35) goes through OnBackInvokedCallback; on older
 * Android it goes through onBackPressed. Both are implemented so the menu works on every supported version.
 * The game stays landscape (sensorLandscape, like the manifest): only the Launcher and the SettingsActivity
 * are portrait.
 */
public class GameActivity extends NativeActivity {
    private AlertDialog backMenu;
    private OnBackInvokedCallback backCallback;
    private boolean envOk = true;

    // v3.67: honest play-time recording. The old Launcher wall-clock counter
    // counted background / screen-off time as play time (122 h). This recorder
    // counts ONLY time the game is actually on screen: resumed + window focus
    // + screen interactive + keyguard unlocked. Seconds are banked into a
    // small atomic file in getFilesDir() (:game never writes
    // SharedPreferences("game") — cross-process prefs are not in sync).
    private boolean isResumed = false;
    private boolean hasFocus = false;
    private long activeStartElapsedMs = 0;
    private final Handler playtimeHandler = new Handler(Looper.getMainLooper());
    private static final long PLAYTIME_CHECKPOINT_MS = 30_000;
    private final Runnable playtimeCheckpoint = new Runnable() {
        @Override public void run() {
            flushActiveDelta();
            if (isActiveNow()) playtimeHandler.postDelayed(this, PLAYTIME_CHECKPOINT_MS);
        }
    };

    private boolean isActiveNow() {
        if (!isResumed || !hasFocus) return false;
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        if (pm != null && !pm.isInteractive()) return false;
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        if (km != null && km.isKeyguardLocked()) return false;
        return true;
    }

    private void updateActiveTimer() {
        if (isActiveNow()) {
            if (activeStartElapsedMs == 0) {
                activeStartElapsedMs = SystemClock.elapsedRealtime();
                playtimeHandler.removeCallbacks(playtimeCheckpoint);
                playtimeHandler.postDelayed(playtimeCheckpoint, PLAYTIME_CHECKPOINT_MS);
            }
        } else {
            playtimeHandler.removeCallbacks(playtimeCheckpoint);
            if (activeStartElapsedMs != 0) {
                flushActiveDelta();
                activeStartElapsedMs = 0;
            }
        }
    }

    // Banks the whole seconds since activeStartElapsedMs into
    // playtime_measured_sec.txt (atomic: .tmp + renameTo). The clock advances
    // by exactly the banked seconds, so a sub-second remainder is kept for
    // the next flush instead of being lost at every checkpoint.
    private void flushActiveDelta() {
        if (activeStartElapsedMs == 0) return;
        long now = SystemClock.elapsedRealtime();
        long deltaSec = (now - activeStartElapsedMs) / 1000;
        if (deltaSec <= 0) return;
        activeStartElapsedMs += deltaSec * 1000;
        try {
            File dir = getFilesDir();
            File f = new File(dir, "playtime_measured_sec.txt");
            long total = 0;
            if (f.exists()) {
                try {
                    String s = new String(java.nio.file.Files.readAllBytes(f.toPath())).trim();
                    if (!s.isEmpty()) total = Long.parseLong(s);
                } catch (Exception ignored) { total = 0; }
            }
            total += deltaSec;
            File tmp = new File(dir, "playtime_measured_sec.txt.tmp");
            java.nio.file.Files.write(tmp.toPath(),
                    Long.toString(total).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            tmp.renameTo(f);
        } catch (Exception ignored) { /* play-time only: never break the game */ }
    }

    @Override
    protected void onResume() {
        super.onResume();
        isResumed = true;
        updateActiveTimer();
    }

    @Override
    protected void onPause() {
        super.onPause();
        isResumed = false;
        updateActiveTimer();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        this.hasFocus = hasFocus;
        updateActiveTimer();
    }

    @Override
    protected void onCreate(Bundle state) {
        // Landscape, before super.onCreate loads the native library (the manifest says the same).
        setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE);
        // v3.07: re-establish the env/fd handoff in THIS (:game) process before the native library
        // loads — the Launcher process's setenv/fds do not exist here.
        envOk = GameEnv.setupGameEnv(this);
        super.onCreate(state);
        if (!envOk) {
            // The native side would die on a missing NX_KEYS (fatal in game_image.cpp) or run with no
            // game image; tell the player and go back to the Launcher instead. This should not happen
            // — the Launcher validated the same files a moment earlier — but a revoked URI permission
            // or a prefs race would land here.
            Toast.makeText(this, "The game could not be opened in the game process (game file/keys unreadable). Choose the game and prod.keys again in the Launcher.", Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        // v3.66: start the GameHold foreground service now that the game will actually
        // run — it keeps the :game process at foreground priority while the player
        // multitasks. Started here (foreground), stopped in onDestroy().
        GameHold.start(this, "Fate/stay night");
        if (Build.VERSION.SDK_INT >= 33) {
            backCallback = new OnBackInvokedCallback() {
                @Override
                public void onBackInvoked() {
                    showBackMenu();
                }
            };
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT, backCallback);
        }
    }

    @Override
    protected void onDestroy() {
        // v3.67: bank the last active seconds before the service stops.
        isResumed = false;
        updateActiveTimer();
        playtimeHandler.removeCallbacks(playtimeCheckpoint);
        // v3.66: stop the GameHold foreground service (removes its notification).
        GameHold.stop(this);
        if (Build.VERSION.SDK_INT >= 33 && backCallback != null) {
            getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(backCallback);
            backCallback = null;
        }
        if (backMenu != null) {
            backMenu.dismiss();
            backMenu = null;
        }
        super.onDestroy();
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        // Android 12 and older (and any case where the API 33+ callback is not in play): the same menu.
        showBackMenu();
    }

    void showBackMenu() {
        if (backMenu != null && backMenu.isShowing()) return;  // already open: Back dismisses it instead
        AlertDialog.Builder b = new AlertDialog.Builder(this);
        b.setTitle("Menu");
        b.setMessage("The game keeps running (not paused).\n\nGoing back to the Launcher closes the game. Save first — unsaved progress will be lost.");
        b.setPositiveButton("Continue", new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface d, int which) {
                d.dismiss();
            }
        });
        b.setNegativeButton("Back to Launcher", new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface d, int which) {
                // v3.09: just finish — no clean-exit marker any more (the Launcher shows no crash
                // note). The runtime's android_main loop calls _exit(0), killing only the :game
                // process, and the Launcher comes back to the foreground.
                finish();
            }
        });
        b.setOnDismissListener(new DialogInterface.OnDismissListener() {
            @Override
            public void onDismiss(DialogInterface d) {
                backMenu = null;
            }
        });
        backMenu = b.create();
        backMenu.show();
    }
}
