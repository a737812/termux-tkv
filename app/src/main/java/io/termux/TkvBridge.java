package io.termux;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.util.Base64;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;

/**
 * Android 能力桥：本地回环 TCP，端口 + 一次性 token 写 $HOME/.tkv-bridge（0600）。
 * 协议（每行一条）：
 *   第一行必须 "auth <token>"（token 来自 .tkv-bridge 第二个字段），回 "OK"
 *   然后一行请求：ping | clip get | clip set <b64> | notify <b64> | bootstrap <url|path> [sha256:..]
 * 每个连接独立线程处理（最多 4 并发），限单请求 64KB、10s 超时。
 */
public final class TkvBridge {

    private static ServerSocket server;
    private static Context app;
    private static String token = "";
    private static final int MAX_LINE = 65536;
    private static final int MAX_CONCURRENT = 4;
    private static ExecutorService pool;
    private static int active = 0;

    public static synchronized void start(Context ctx) {
        if (server != null) return;
        app = ctx.getApplicationContext();
        try {
            // 128-bit 一次性 token（每次进程启动重新生成）
            byte[] tb = new byte[16];
            new SecureRandom().nextBytes(tb);
            StringBuilder sb = new StringBuilder();
            for (byte b : tb) sb.append(String.format("%02x", b));
            token = sb.toString();

            ServerSocket ss = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"));
            server = ss;
            int port = ss.getLocalPort();
            File f = new File(app.getFilesDir(), ".tkv-bridge");
            FileOutputStream fos = new FileOutputStream(f);
            fos.write((port + " " + token + "\n").getBytes("UTF-8"));
            fos.close();
            try {
                android.system.Os.chmod(f.getAbsolutePath(), 0600);
            } catch (Throwable ignored) {
            }
            pool = Executors.newFixedThreadPool(MAX_CONCURRENT, new ThreadFactory() {
                @Override
                public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "tkv-bridge-worker");
                    t.setDaemon(true);
                    return t;
                }
            });
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    loop();
                }
            }, "tkv-bridge");
            t.setDaemon(true);
            t.start();
        } catch (Exception e) {
            server = null;
        }
    }

    private static boolean tokenEquals(String a, String b) {
        if (a == null || b == null) return false;
        if (a.length() != b.length()) return false;
        int d = 0;
        for (int i = 0; i < a.length(); i++) d |= a.charAt(i) ^ b.charAt(i);
        return d == 0;
    }

    private static void loop() {
        while (server != null && !server.isClosed()) {
            try {
                final Socket s = server.accept();
                pool.execute(new Runnable() {
                    @Override
                    public void run() {
                        serve(s);
                    }
                });
            } catch (Exception e) {
                // ignore
            }
        }
    }

    private static String readLine(BufferedReader r) throws Exception {
        StringBuilder sb = new StringBuilder();
        while (true) {
            int c = r.read();
            if (c < 0) return sb.length() == 0 ? null : sb.toString();
            if (c == '\n') break;
            if (sb.length() >= MAX_LINE) return null;
            sb.append((char) c);
        }
        if (sb.length() > 0 && sb.charAt(sb.length() - 1) == '\r') sb.setLength(sb.length() - 1);
        return sb.toString();
    }

    private static void serve(Socket s) {
        try {
            s.setSoTimeout(10000);
            BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), "UTF-8"));
            OutputStreamWriter w = new OutputStreamWriter(s.getOutputStream(), "UTF-8");
            String first = readLine(r);
            if (first == null) return;
            if (!first.startsWith("auth ") || !tokenEquals(first.substring(5).trim(), token)) {
                w.write("ERR auth\n");
                w.flush();
                return;
            }
            w.write("OK\n");
            w.flush();
            String line = readLine(r);
            if (line == null) return;
            String resp = handle(line);
            w.write(resp == null ? "ERR" : resp);
            w.write("\n");
            w.flush();
        } catch (Exception e) {
            // ignore
        } finally {
            try {
                s.close();
            } catch (Exception ignored) {
            }
        }
    }

    /** 剪贴板/通知等最好在主线程调用：post 到主线程并等待结果（最多 5s） */
    private static String onMain(final java.util.concurrent.Callable<String> task) {
        final Object lock = new Object();
        final String[] out = new String[1];
        final Throwable[] err = new Throwable[1];
        android.os.Handler h = new android.os.Handler(android.os.Looper.getMainLooper());
        h.post(new Runnable() {
            @Override
            public void run() {
                try {
                    out[0] = task.call();
                } catch (Throwable t) {
                    err[0] = t;
                }
                synchronized (lock) {
                    lock.notifyAll();
                }
            }
        });
        synchronized (lock) {
            long deadline = System.currentTimeMillis() + 5000;
            while (out[0] == null && err[0] == null) {
                long left = deadline - System.currentTimeMillis();
                if (left <= 0) break;
                try {
                    lock.wait(left);
                } catch (InterruptedException e) {
                    break;
                }
            }
        }
        if (err[0] != null) return "ERR " + err[0].getMessage();
        return out[0] == null ? "ERR timeout" : out[0];
    }

    private static String handle(String line) throws Exception {
        if (line.equals("ping")) return "OK pong";

        if (line.equals("clip get")) {
            return onMain(new java.util.concurrent.Callable<String>() {
                @Override
                public String call() {
                    ClipboardManager cm = (ClipboardManager) app.getSystemService(Context.CLIPBOARD_SERVICE);
                    String t = "";
                    if (cm != null && cm.getPrimaryClip() != null && cm.getPrimaryClip().getItemCount() > 0) {
                        CharSequence cs = cm.getPrimaryClip().getItemAt(0).coerceToText(app);
                        if (cs != null) t = cs.toString();
                    }
                    return "OK " + Base64.encodeToString(t.getBytes(), Base64.NO_WRAP);
                }
            });
        }

        if (line.startsWith("clip set ")) {
            final String text = new String(Base64.decode(line.substring(9), Base64.DEFAULT), "UTF-8");
            return onMain(new java.util.concurrent.Callable<String>() {
                @Override
                public String call() {
                    ClipboardManager cm = (ClipboardManager) app.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("tkv", text));
                    return "OK";
                }
            });
        }

        if (line.startsWith("notify ")) {
            final String text = new String(Base64.decode(line.substring(7), Base64.DEFAULT), "UTF-8");
            return onMain(new java.util.concurrent.Callable<String>() {
                @Override
                public String call() {
                    return TkvService.notify(app, text);
                }
            });
        }

        if (line.startsWith("bootstrap ")) {
            return TkvBootstrap.run(app, line.substring(10).trim());
        }

        return "ERR unknown";
    }
}
