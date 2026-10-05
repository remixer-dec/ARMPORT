package com.armport.reference;

import android.Manifest;
import android.app.*;
import android.content.pm.PackageManager;
import android.os.*;
import android.system.*;
import android.widget.TextView;
import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.security.*;
import java.util.*;

/** Same-UID export endpoint; signature permission plus an ephemeral worker token. */
public final class DataBackupActivity extends Activity {
    private volatile String state = "preparing", reason = "";
    private volatile String archiveDigest = "";
    private volatile long archiveBytes;
    private String token, backupId;
    private ServerSocket server;
    private PipedInputStream pipe;
    private PipedOutputStream producerOutput;
    private TextView display;
    private BackupStreamCursor cursor;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        token = getIntent().getStringExtra("com.armport.backup.TOKEN");
        backupId = getIntent().getStringExtra("com.armport.backup.ID");
        if (token == null || !token.matches("[0-9a-f]{64}") || backupId == null ||
            !backupId.matches("backup-[A-Za-z0-9_-]{1,64}")) { finish(); return; }
        display = new TextView(this);
        display.setPadding(24, 24, 24, 24);
        display.setText("Saving game data directly to the ARMport host. Keep this screen open. Do not clear or uninstall the game yet.");
        setContentView(display);
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        try {
            pipe = new PipedInputStream(512 * 1024);
            cursor = new BackupStreamCursor(pipe);
            producerOutput = new PipedOutputStream(pipe);
            server = new ServerSocket();
            server.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 49323));
            new Thread(this::serve, "game-data-control").start();
            if (checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED)
                new Thread(() -> produce(producerOutput), "game-data-archive").start();
            else {
                reason = "STORAGE_PERMISSION_REQUIRED";
                requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE}, 1);
            }
        } catch (IOException failure) { fail("BACKUP_ENDPOINT_UNAVAILABLE"); }
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request != 1) return;
        if (results.length == 1 && results[0] == PackageManager.PERMISSION_GRANTED) {
            reason = "";
            new Thread(() -> produce(producerOutput), "game-data-archive").start();
        } else fail("STORAGE_PERMISSION_REQUIRED");
    }

    private void fail(String code) {
        reason = code;
        state = "failed";
        runOnUiThread(() -> display.setText("Backup failed: " + code + ". No game data was cleared."));
    }

    private void stopWriters() throws Exception {
        ActivityManager manager = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
        for (ActivityManager.AppTask task : manager.getAppTasks()) {
            if (task.getTaskInfo().id != getTaskId()) task.finishAndRemoveTask();
        }
        List<Integer> pids = new ArrayList<>();
        List<ActivityManager.RunningAppProcessInfo> processes = manager.getRunningAppProcesses();
        if (processes == null) throw new IOException("PROCESS_ENUMERATION_FAILED");
        for (ActivityManager.RunningAppProcessInfo process : processes) {
            if (process.uid == android.os.Process.myUid() && process.pid != android.os.Process.myPid() &&
                (process.processName.equals(getPackageName()) || process.processName.startsWith(getPackageName() + ":"))) {
                pids.add(process.pid);
                android.os.Process.killProcess(process.pid);
            }
        }
        long deadline = SystemClock.elapsedRealtime() + 30_000;
        for (int pid : pids) {
            while (true) {
                try { Os.kill(pid, 0); }
                catch (ErrnoException failure) {
                    if (failure.errno == OsConstants.ESRCH) break;
                    throw failure;
                }
                if (SystemClock.elapsedRealtime() >= deadline) throw new IOException("GAME_EXIT_PENDING");
                Thread.sleep(50);
            }
        }
    }

    private List<GameDataArchive.Root> roots() throws Exception {
        List<GameDataArchive.Root> roots = new ArrayList<>();
        String[] privateExclusions = {"cache", "code_cache", "lib"};
        roots.add(new GameDataArchive.Root("private", getDataDir(), privateExclusions));
        roots.add(new GameDataArchive.Root("device_private", createDeviceProtectedStorageContext().getDataDir(), privateExclusions));
        Set<String> seen = new HashSet<>();
        for (File file : getExternalFilesDirs(null)) {
            if (file != null && seen.add(file.getParentFile().getCanonicalPath()))
                roots.add(new GameDataArchive.Root("external_" + seen.size(), file.getParentFile(), "cache"));
        }
        for (File file : getObbDirs()) {
            if (file != null && seen.add(file.getCanonicalPath()))
                roots.add(new GameDataArchive.Root("obb_" + seen.size(), file));
        }
        String configured = getPackageManager().getActivityInfo(getComponentName(), PackageManager.GET_META_DATA)
            .metaData.getString("com.armport.backup.SHARED_ROOTS", "");
        int ordinal = 0;
        for (String relative : configured.split(",")) {
            if (relative.isEmpty()) continue;
            if (!relative.matches("[A-Za-z0-9_-]+")) throw new IOException("SHARED_ROOT_INVALID");
            roots.add(new GameDataArchive.Root("shared_" + (++ordinal), new File(Environment.getExternalStorageDirectory(), relative)));
        }
        return roots;
    }

    private void produce(PipedOutputStream output) {
        try (OutputStream owned = output) {
            if (checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED)
                throw new IOException("STORAGE_PERMISSION_REQUIRED");
            stopWriters();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            OutputStream counted = new FilterOutputStream(new DigestOutputStream(owned, digest)) {
                @Override public void write(int value) throws IOException { out.write(value); archiveBytes++; }
                @Override public void write(byte[] bytes, int start, int count) throws IOException {
                    out.write(bytes, start, count); archiveBytes = Math.addExact(archiveBytes, count);
                }
            };
            state = "streaming";
            GameDataArchive.write(roots(), counted);
            StringBuilder hex = new StringBuilder();
            for (byte value : digest.digest()) hex.append(String.format(Locale.ROOT, "%02x", value & 255));
            archiveDigest = hex.toString();
            state = "complete";
            runOnUiThread(() -> display.setText("Archive sent. Waiting for the host to verify the saved copy. Do not clear game data yet."));
        } catch (Exception failure) {
            fail(failure instanceof IOException && failure.getMessage() != null && failure.getMessage().matches("[A-Z_]+")
                ? failure.getMessage() : "BACKUP_FAILED");
        }
    }

    private static String line(InputStream input) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (int i = 0; i < 256; i++) {
            int next = input.read();
            if (next < 0) throw new EOFException();
            if (next == '\n') return bytes.toString("US-ASCII");
            bytes.write(next);
        }
        throw new IOException("REQUEST_OVERSIZED");
    }

    private void serve() {
        while (!server.isClosed()) {
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(5_000);
                String[] request = line(socket.getInputStream()).split(" ");
                OutputStream output = new BufferedOutputStream(socket.getOutputStream());
                if (request.length < 2 || !MessageDigest.isEqual(token.getBytes("US-ASCII"), request[0].getBytes("US-ASCII"))) {
                    output.write("ERR AUTH\n".getBytes("US-ASCII"));
                } else if (request.length == 2 && request[1].equals("STATUS")) {
                    // The worker requires exact canonical ASCII JSON; JSONObject iteration order is unspecified.
                    String status = "{\"archive_bytes\":" + archiveBytes + ",\"archive_sha256\":" + JSONObject.quote(archiveDigest)
                        + ",\"backup_id\":" + JSONObject.quote(backupId) + ",\"reason_code\":" + JSONObject.quote(reason)
                        + ",\"state\":" + JSONObject.quote(state) + "}";
                    output.write((status + "\n").getBytes("US-ASCII"));
                } else if (request.length == 4 && request[1].equals("READ")) {
                    long offset = Long.parseLong(request[2]);
                    int length = Integer.parseInt(request[3]);
                    if (state.equals("failed")) throw new IOException("BACKUP_FAILED");
                    byte[] bytes = cursor.read(offset, length);
                    if (bytes.length == 0) {
                        // Pipe EOF can precede publication of the final digest by a few instructions.
                        while (state.equals("streaming")) Thread.sleep(1);
                        if (!state.equals("complete")) throw new IOException("BACKUP_FAILED");
                    }
                    output.write(("OK " + bytes.length + "\n").getBytes("US-ASCII"));
                    output.write(bytes);
                } else if (request.length == 2 && request[1].equals("CLOSE") && state.equals("complete")) {
                    output.write("OK\n".getBytes("US-ASCII")); output.flush();
                    server.close();
                    runOnUiThread(this::finishAndRemoveTask);
                    continue;
                } else output.write("ERR COMMAND\n".getBytes("US-ASCII"));
                output.flush();
            } catch (Exception failure) {
                // A dropped response leaves the last bounded chunk available for retry.
            }
        }
    }

    @Override public void onBackPressed() {
        if (state.equals("complete") || state.equals("failed")) super.onBackPressed();
    }
    @Override public void onDestroy() {
        try { if (server != null) server.close(); if (pipe != null) pipe.close(); } catch (IOException ignored) { }
        super.onDestroy();
    }
}
