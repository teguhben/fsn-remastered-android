package io.github.fsnrecomp;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;

/**
 * Keeps the :game process at foreground priority while the player multitasks.
 *
 * Adapted from Peanuts Native's GameHold (dev.peanuts.GameHold, by igawa6), MIT
 * License (Copyright 2026 seedds / Swap2-Native contributors). Peanuts built it for
 * the AYN Thor (lid closed = Android sleeps the process); here it serves the same
 * purpose for an ordinary app switch: without it, leaving the game drops the :game
 * process to the cached bucket (oom_score_adj 700-900) and the low-memory killer
 * reclaims it first under pressure (~2 GB resident), so returning restarts the game
 * from the intro. A process with a foreground service stays in the foreground group
 * (oom_score_adj ~200) whether its activity is visible or not, so this service runs
 * in the game's process (":game") from the game's start to its end: a media-playback
 * service, which is what a game with sound is, with a quiet notification.
 *
 * v3.66 (private): added for multitasking survival. The game itself already holds
 * when backgrounded (APP_CMD_PAUSE pauses audio and the loop waits for a window),
 * so the held process costs resident RAM but no active rendering/audio drain.
 * If the process IS still killed (HyperOS can kill even foreground-service
 * processes), the game still boots from the intro — this adds no resume.
 */
public final class GameHold extends Service {
    private static final String TAG = "fsn", CHANNEL = "fsn_game";
    private static final int NOTE = 7101;

    /**
     * GameActivity starts and stops the hold with the game's screen. Two moves in a
     * row stopped the service before it had called startForeground, and Android ended
     * the game's process for it (ForegroundServiceDidNotStartInTimeException, seen on
     * the AYN Thor, 2026-11-23). So a stop that comes before startForeground waits
     * for it (the service then goes by itself, onStartCommand), and a start while one
     * is on its way, or up and not being stopped, starts nothing more.
     * (Kept verbatim from Peanuts Native — the race is the same here.)
     */
    private static boolean wanted, pending, up, stopping;   // the main thread of ":game" only

    public static void start(Context c, String gameName) {
        wanted = true;
        if (pending || up && !stopping) return;
        try {
            c.startForegroundService(new Intent(c, GameHold.class).putExtra("name", gameName));
            pending = true;
            stopping = false;
        } catch (RuntimeException e) {   // not allowed from the background, or the manifest lacks the service
            Log.w(TAG, "game hold not started: " + e);
        }
    }

    public static void stop(Context c) {
        wanted = false;
        if (pending || !up) return;   // on its way: onStartCommand stops it once it is in the foreground
        try { c.stopService(new Intent(c, GameHold.class)); stopping = true; } catch (RuntimeException e) { Log.w(TAG, "game hold stop: " + e); }
    }

    @Override public int onStartCommand(Intent i, int flags, int startId) {
        pending = false;
        String name = i == null ? null : i.getStringExtra("name");
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) nm.createNotificationChannel(new NotificationChannel(CHANNEL, "Game running", NotificationManager.IMPORTANCE_MIN));
        Notification n = new Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.ic_media_play).setContentTitle(name == null || name.isEmpty() ? "Fate/stay night" : name)
                .setContentText("Game running").setOngoing(true).build();   // (the channel's importance is MIN: no sound, no peek)
        try {
            if (Build.VERSION.SDK_INT >= 29) startForeground(NOTE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK);
            else startForeground(NOTE, n);
        } catch (RuntimeException e) {
            Log.w(TAG, "game hold: " + e);
            up = false; stopping = true;  // v3.67 (Bug 8): never mark up before startForeground() succeeds
            stopSelf();
            return START_NOT_STICKY;
        }
        up = true;  // v3.67 (Bug 8): only now, after startForeground() succeeded
        if (!wanted) { stopping = true; stopSelf(); }   // the game's screen stopped it meanwhile (stop above)
        return START_NOT_STICKY;
    }

    @Override public void onDestroy() {
        if (!pending) up = false;   // a start after the stop is on its way: its onStartCommand comes after this
        stopping = false;
        try { stopForeground(STOP_FOREGROUND_REMOVE); } catch (RuntimeException ignored) {}
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent i) { return null; }
}
