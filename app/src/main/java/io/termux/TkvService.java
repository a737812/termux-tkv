package io.termux;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

/** 前台服务：维持 TKV 会话守护（tkvd）与能力桥存活 */
public class TkvService extends Service {

    static final String CHANNEL = "tkv";

    static void ensureChannel(Context c) {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null && nm.getNotificationChannel(CHANNEL) == null) {
                NotificationChannel ch = new NotificationChannel(CHANNEL, "TKV", NotificationManager.IMPORTANCE_LOW);
                nm.createNotificationChannel(ch);
            }
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        ensureChannel(this);
        TkvBridge.start(this);
        TkvDaemon.get(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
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
