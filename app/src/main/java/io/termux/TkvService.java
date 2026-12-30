package io.termux;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

import java.io.File;
import java.io.InputStream;

/** 前台服务：维持独立 tkvd 守护进程与能力桥存活 */
public class TkvService extends Service {

    static final String CHANNEL = "tkv";
    private static Process sProc;

    static void ensureChannel(Context c) {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null && nm.getNotificationChannel(CHANNEL) == null) {
                NotificationChannel ch = new NotificationChannel(CHANNEL, "TKV", NotificationManager.IMPORTANCE_LOW);
                nm.createNotificationChannel(ch);
            }
        }
    }

    /** 启动独立守护进程 `$HOME/bin/tkv tkvd serve`（已在运行时可能因 bind 失败自行退出，无害）。 */
    public static synchronized void spawnTkvd(Context c) {
        try {
            File home = c.getFilesDir();
            File bin = new File(new File(home, "bin"), "tkv");
            if (!bin.exists() || !bin.canExecute()) {
                try {
                    bin.setExecutable(true, false);
                } catch (Throwable ignored) {
                }
                if (!bin.exists()) return;
            }
            Process p = sProc;
            if (p != null) {
                try {
                    p.exitValue();
                    sProc = null;
                } catch (IllegalThreadStateException running) {
                    return;
                }
            }
            File sock = new File(new File(home, "run"), "tkvd.sock");
            File runDir = sock.getParentFile();
            if (runDir != null && !runDir.exists()) runDir.mkdirs();

            ProcessBuilder pb = new ProcessBuilder(bin.getAbsolutePath(), "tkvd", "serve");
            pb.directory(home);
            pb.redirectErrorStream(true);
            pb.environment().put("HOME", home.getAbsolutePath());
            pb.environment().put("TKV_DAEMON_SOCK", sock.getAbsolutePath());
            File tmp = c.getCacheDir();
            if (tmp != null) pb.environment().put("TMPDIR", tmp.getAbsolutePath());
            final Process proc = pb.start();
            sProc = proc;
            Thread drain = new Thread(new Runnable() {
                @Override
                public void run() {
                    byte[] buf = new byte[2048];
                    try {
                        InputStream in = proc.getInputStream();
                        while (in.read(buf) > 0) {
                            // 丢弃日志，避免管道阻塞
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }, "tkvd-log-drain");
            drain.setDaemon(true);
            drain.start();
        } catch (Throwable ignored) {
        }
    }

    public static synchronized void stopTkvd() {
        Process p = sProc;
        sProc = null;
        if (p != null) {
            try {
                p.destroy();
            } catch (Throwable ignored) {
            }
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        ensureChannel(this);
        TkvBridge.start(this);
        spawnTkvd(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        spawnTkvd(this);
        try {
            Notification.Builder b;
            if (Build.VERSION.SDK_INT >= 26) {
                b = new Notification.Builder(this, CHANNEL);
            } else {
                b = new Notification.Builder(this);
            }
            b.setSmallIcon(android.R.drawable.ic_menu_manage)
                    .setContentTitle("termux · TKV")
                    .setContentText("TKV 会话守护中");
            if (Build.VERSION.SDK_INT >= 29) {
                startForeground(1, b.build(), android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            } else {
                startForeground(1, b.build());
            }
        } catch (Throwable t) {
            // ignore
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        stopTkvd();
        TkvBridge.stop();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    public static String notify(Context c, String text) {
        try {
            NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return "ERR no nm";
            ensureChannel(c);
            Notification.Builder b;
            if (Build.VERSION.SDK_INT >= 26) b = new Notification.Builder(c, CHANNEL);
            else b = new Notification.Builder(c);
            b.setSmallIcon(android.R.drawable.ic_menu_manage)
                    .setContentTitle("tkv")
                    .setContentText(text)
                    .setAutoCancel(true);
            nm.notify((int) (System.currentTimeMillis() & 0xFFFF), b.build());
            return "OK";
        } catch (Throwable t) {
            return "ERR " + t.getMessage();
        }
    }
}
