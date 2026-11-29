package io.github.fsnrecomp;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.system.Os;

import java.io.File;

/**
 * v3.07: the :game-process env/fd handoff.
 *
 * GameActivity runs in android:process=":game" (see AndroidManifest.xml), a DIFFERENT Linux process
 * from the Launcher. Two things do NOT cross that boundary:
 *   - environment variables: Os.setenv() only affects the calling process, so anything the Launcher
 *     setenv'd is invisible in :game;
 *   - file descriptors: a detached fd number is only valid in the process that opened it.
 * What DOES cross it: the app's UID (both processes run as the same UID, so the persistable URI
 * permissions the Launcher took for the NSPs apply in :game too) and the files on disk (prefs "game",
 * the copied prod.keys/title.keys under files/keys/, the shared data folder).
 *
 * So the real setup happens HERE, in :game, from GameActivity.onCreate BEFORE super.onCreate() loads
 * libfsn.so: read prefs "game" (READ ONLY — :game never writes prefs; MODE_MULTI_PROCESS is deprecated
 * and unnecessary, because each process reads the file fresh at its own start and the Launcher writes
 * prefs only at pick time, long before Play), open this process's own ParcelFileDescriptors via its own
 * ContentResolver, and setenv the same vars the Launcher used to set (NX_GAME_FD / NX_GAME_NAME / the
 * SettingsActivity.OPTIONS loop / NX_KEYS / NX_TITLE_KEYS / NX_UPDATE_FD / NX_UPDATE_NAME).
 *
 * The Launcher's openGameForRuntime() is now VALIDATION ONLY (it calls validateGameFiles()): it opens
 * the game fd, checks it is readable, and closes it again without detaching — so no fd leaks in the
 * Launcher process. The :game setup is the only place that detaches fds.
 *
 * Prefs race note: the pick handlers write prefs with commit() (synchronous), not apply(), so the
 * values are on disk before startActivity() forks :game — a :game process that read prefs a moment
 * too early could otherwise see a stale/missing update URI.
 *
 * v3.09: safe mode is GONE (long-press Play removed from the Launcher). The settings always use
 * their stored values now; a bad setting is fixed with "Reset setting ke default", a bad update
 * with the "Pakai update" toggle.
 */
public final class GameEnv {
    static final String PREFS = "game";

    private GameEnv() {
    }

    static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** Is the stored update NSP still readable? (No side effects; the Launcher decides what to do.) */
    static boolean updateReadable(Context c) {
        String uri = prefs(c).getString("update_uri", null);
        if (uri == null) return false;
        try (ParcelFileDescriptor f = c.getContentResolver().openFileDescriptor(Uri.parse(uri), "r")) {
            return f != null;
        } catch (Exception e) {
            return false;
        }
    }

    /** Can the game launch at all: base NSP readable + prod.keys present? Opens nothing permanently. */
    static boolean validateGameFiles(Context c) {
        SharedPreferences p = prefs(c);
        String uri = p.getString("uri", null);
        if (uri == null) return false;
        try (ParcelFileDescriptor f = c.getContentResolver().openFileDescriptor(Uri.parse(uri), "r")) {
            if (f == null) return false;
        } catch (Exception e) {
            return false;
        }
        return Launcher.keysFile(c, "prod.keys").length() > 0;
    }

    /**
     * The real setup, called ONLY from GameActivity.onCreate() in :game, BEFORE super.onCreate()
     * loads the native library. Opens this process's own fds and setenvs everything the runtime
     * reads (runtime/src/game_image.cpp: NX_GAME_FD/NX_GAME_NAME/NX_KEYS/NX_TITLE_KEYS/NX_UPDATE_FD).
     * Returns false when the base game or the keys cannot be opened here; the caller then shows an
     * error and finishes instead of letting the native side die on a missing NX_KEYS (fatal()).
     * Never writes prefs from :game: an unreadable stored update is simply skipped (base-only) and
     * the stored pick is KEPT (v3.08: the Launcher no longer forgets it — the player re-picks or
     * toggles it from the Launcher; a stored update that cannot be read must not silently vanish).
     */
    static boolean setupGameEnv(Context c) {
        SharedPreferences p = prefs(c);
        String uri = p.getString("uri", null);
        if (uri == null) return false;
        File keys = Launcher.keysFile(c, "prod.keys");
        if (keys.length() <= 0) return false;
        try {
            ParcelFileDescriptor f = c.getContentResolver().openFileDescriptor(Uri.parse(uri), "r");
            if (f == null) return false;
            Os.setenv("NX_GAME_FD", String.valueOf(f.detachFd()), true);
            Os.setenv("NX_GAME_NAME", p.getString("name", ""), true);
            // The settings: their stored values (v3.09: safe mode is gone, so there is no
            // defaults-only path any more). The stored value IS the env value; the defaults
            // reproduce the v3.00/v3.01 behaviour.
            for (SettingsActivity.Option o : SettingsActivity.OPTIONS) {
                Os.setenv(o.envKey, p.getString(o.prefKey, o.def), true);
            }
            Os.setenv("NX_KEYS", keys.getPath(), true);
            File tk = Launcher.keysFile(c, "title.keys");
            if (tk.exists()) Os.setenv("NX_TITLE_KEYS", tk.getPath(), true);
            // The update descriptor is optional and skipped when the Launcher's "Pakai update"
            // toggle is off (v3.08). An unreadable stored update is skipped, not fatal (the native
            // side serves base only); the stored pick is kept — the Launcher shows the warning and
            // the player re-picks.
            if (p.getBoolean("update_enabled", true)) {
                String updateUri = p.getString("update_uri", null);
                if (updateUri != null) {
                    try {
                        ParcelFileDescriptor u = c.getContentResolver().openFileDescriptor(Uri.parse(updateUri), "r");
                        if (u == null) throw new Exception("update unreadable");
                        Os.setenv("NX_UPDATE_FD", String.valueOf(u.detachFd()), true);
                        Os.setenv("NX_UPDATE_NAME", p.getString("update_name", ""), true);
                    } catch (Exception ignored) {
                        // Base-only this run; the stored pick stays for the next Play.
                    }
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
