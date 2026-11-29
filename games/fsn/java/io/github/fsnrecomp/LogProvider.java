package io.github.fsnrecomp;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Serves nx.log (and nx.log.prev) to other apps, so the Launcher's "Kirim log" button can share the log with
 * one tap (p5r's LogProvider pattern, upstream v0.5.5 — the local p5r tree has no LogProvider yet, so this
 * is written from scratch, small). Only the two log files in the shared data folder are ever served: the
 * URI's last segment must be exactly "nx.log" or "nx.log.prev", and the file is opened from
 * Launcher.dataDir(), nowhere else. No upload anywhere — the share sheet sends the log where the player
 * chooses. The deleted Litterbox upload (v0.97) is NOT back.
 */
public class LogProvider extends ContentProvider {
    static final String AUTHORITY = "io.github.fsnrecomp.public.logprovider";

    static Uri uriForFile(Context c, File f) {
        return new Uri.Builder().scheme("content").authority(AUTHORITY).path(f.getName()).build();
    }

    @Override
    public boolean onCreate() { return true; }

    File fileFor(Uri uri) throws FileNotFoundException {
        String name = uri.getLastPathSegment();
        if (!"nx.log".equals(name) && !"nx.log.prev".equals(name))
            throw new FileNotFoundException("not a log file: " + name);
        File f = new File(Launcher.dataDir(), name);
        if (!f.isFile()) throw new FileNotFoundException("no such log file: " + f.getPath());
        return f;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        try {
            File f = fileFor(uri);
            MatrixCursor c = new MatrixCursor(new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE});
            c.addRow(new Object[]{f.getName(), f.length()});
            return c;
        } catch (FileNotFoundException e) {
            return null;
        }
    }

    @Override
    public String getType(Uri uri) { return "text/plain"; }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!"r".equals(mode)) throw new FileNotFoundException("read-only: " + mode);
        return ParcelFileDescriptor.open(fileFor(uri), ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException();
    }
}
