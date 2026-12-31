package io.termux;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.res.AssetFileDescriptor;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.ParcelFileDescriptor;
import android.util.Base64;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;

/**
 * Android 能力桥（双通道）：
 *  1) 本地回环 TCP：端口 + 一次性 token 写 $HOME/.tkv-bridge（0600）
 *  2) Unix socket（服务端 socket 激活同款 SCM_RIGHTS 能力桥）：
 *     抽象命名空间 socket "@tkv-bridge-io.termux"，token 写 $HOME/.tkv-bridge.unix
 *     协议（每行一条，首行必须 "auth <token>" → "OK"）：
 *       ping | clip get | clip set <b64> | notify <b64> | bootstrap <url|path> [sha256:..|sha512:..]
 *       fd clip            → 回复 "OK <len>\n"（随回复携带 SCM_RIGHTS fd，内容为剪贴板 UTF-8 字节）
 *       fd content <uri>   → 回复 "OK\n"（随回复携带 SCM_RIGHTS fd，内容为 URI 指向内容）
 * 每个连接独立线程处理（最多 4 并发），限单请求 64KB、10s 超时。
 */
public final class TkvBridge {

    /** 抽象 socket 名（不含 '@'；文件里写 '@'+UNIX_NAME） */
    static final String UNIX_NAME = "tkv-bridge-io.termux";

    private static ServerSocket server;
    private static LocalServerSocket unixServer;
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

            pool = Executors.newFixedThreadPool(MAX_CONCURRENT, new ThreadFactory() {
                @Override
                public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "tkv-bridge-worker");
                    t.setDaemon(true);
                    return t;
                }
            });

            // 通道 1：TCP
            ServerSocket ss = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"));
            server = ss;
            int port = ss.getLocalPort();
            File f = new File(app.getFilesDir(), ".tkv-bridge");
            writeSecret(f, port + " " + token + "\n");
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    loop();
                }
            }, "tkv-bridge");
            t.setDaemon(true);
            t.start();

            // 通道 2：Unix 抽象 socket（SCM_RIGHTS 能力桥）
            try {
                final LocalServerSocket us = new LocalServerSocket("@" + UNIX_NAME);
                unixServer = us;
                File uf = new File(app.getFilesDir(), ".tkv-bridge.unix");
                writeSecret(uf, "@" + UNIX_NAME + " " + token + "\n");
                Thread ut = new Thread(new Runnable() {
                    @Override
                    public void run() {
                        unixLoop(us);
                    }
                }, "tkv-bridge-unix");
                ut.setDaemon(true);
                ut.start();
            } catch (Throwable ignored) {
                unixServer = null;
            }
        } catch (Exception e) {
            server = null;
        }
    }

    public static synchronized void stop() {
        try {
            if (server != null) server.close();
        } catch (Exception ignored) {
        }
        server = null;
        try {
            if (unixServer != null) unixServer.close();
        } catch (Exception ignored) {
        }
        unixServer = null;
        if (pool != null) {
            pool.shutdownNow();
            pool = null;
        }
    }

    private static void writeSecret(File f, String content) throws Exception {
        FileOutputStream fos = new FileOutputStream(f);
        try {
            fos.write(content.getBytes("UTF-8"));
        } finally {
            fos.close();
        }
        try {
            android.system.Os.chmod(f.getAbsolutePath(), 0600);
        } catch (Throwable ignored) {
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

    private static void unixLoop(final LocalServerSocket us) {
        while (unixServer == us) {
            final LocalSocket s;
            try {
                s = us.accept();
            } catch (Exception e) {
                if (unixServer != us) return;
                try {
                    Thread.sleep(20);
                } catch (InterruptedException ie) {
                    return;
                }
                continue;
            }
            ExecutorService p = pool;
            if (p == null) {
                try {
                    s.close();
                } catch (Exception ignored) {
                }
                continue;
            }
            try {
                p.execute(new Runnable() {
                    @Override
                    public void run() {
                        serveUnix(s);
                    }
                });
            } catch (Exception e) {
                try {
                    s.close();
                } catch (Exception ignored) {
                }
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

    /** Unix socket 会话：auth 后可多次请求，"fd ..." 请求随回复发送 SCM_RIGHTS 文件描述符。 */
    private static void serveUnix(LocalSocket ls) {
        ParcelFileDescriptor keep = null;
        try {
            ls.setSoTimeout(10000);
            BufferedReader r = new BufferedReader(new InputStreamReader(ls.getInputStream(), "UTF-8"));
            OutputStream out = ls.getOutputStream();
            String first = readLine(r);
            if (first == null) return;
            if (!first.startsWith("auth ") || !tokenEquals(first.substring(5).trim(), token)) {
                out.write("ERR auth\n".getBytes("UTF-8"));
                out.flush();
                return;
            }
            out.write("OK\n".getBytes("UTF-8"));
            out.flush();
            while (true) {
                String line = readLine(r);
                if (line == null) break;
                if (line.equals("fd clip")) {
                    final String[] text = new String[1];
                    String g = onMain(new java.util.concurrent.Callable<String>() {
                        @Override
                        public String call() {
                            ClipboardManager cm = (ClipboardManager) app.getSystemService(Context.CLIPBOARD_SERVICE);
                            String t = "";
                            if (cm != null && cm.getPrimaryClip() != null && cm.getPrimaryClip().getItemCount() > 0) {
                                CharSequence cs = cm.getPrimaryClip().getItemAt(0).coerceToText(app);
                                if (cs != null) t = cs.toString();
                            }
                            text[0] = t;
                            return "OK";
                        }
                    });
                    if (g.startsWith("ERR")) {
                        out.write((g + "\n").getBytes("UTF-8"));
                        out.flush();
                        continue;
                    }
                    byte[] data = text[0].getBytes("UTF-8");
                    File tmp = new File(app.getCacheDir(), "tkv-clip-fd");
                    FileOutputStream fos = new FileOutputStream(tmp);
                    try {
                        fos.write(data);
                    } finally {
                        fos.close();
                    }
                    ParcelFileDescriptor pfd = ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY);
                    keep = pfd;
                    sendFdHeader(ls, out, pfd, "OK " + data.length + "\n");
                    continue;
                }
                if (line.startsWith("fd content ")) {
                    final String uri = line.substring(11).trim();
                    final ParcelFileDescriptor[] holder = new ParcelFileDescriptor[1];
                    final String[] err = new String[1];
                    String g = onMain(new java.util.concurrent.Callable<String>() {
                        @Override
                        public String call() {
                            try {
                                ParcelFileDescriptor p = app.getContentResolver().openFileDescriptor(
                                        android.net.Uri.parse(uri), "r");
                                if (p == null) {
                                    err[0] = "ERR open";
                                    return "OK";
                                }
                                holder[0] = p;
                            } catch (Throwable t) {
                                err[0] = "ERR " + t.getMessage();
                            }
                            return "OK";
                        }
                    });
                    if (holder[0] == null) {
                        String msg = err[0] != null ? err[0] : g;
                        out.write((msg + "\n").getBytes("UTF-8"));
                        out.flush();
                        continue;
                    }
                    keep = holder[0];
                    sendFdHeader(ls, out, holder[0], "OK\n");
                    continue;
                }
                String resp = handle(line);
                out.write(((resp == null ? "ERR" : resp) + "\n").getBytes("UTF-8"));
                out.flush();
            }
        } catch (Exception e) {
            // ignore
        } finally {
            if (keep != null) {
                try {
                    keep.close();
                } catch (Exception ignored) {
                }
            }
            try {
                ls.close();
            } catch (Exception ignored) {
            }
        }
    }

    /** 设置待发送 fd，然后一次 write 把 SCM_RIGHTS 与首行一起发出 */
    private static void sendFdHeader(LocalSocket ls, OutputStream out, ParcelFileDescriptor pfd, String header) throws Exception {
        FileDescriptor fd = pfd.getFileDescriptor();
        ls.setFileDescriptorsForSend(new FileDescriptor[]{fd});
        out.write(header.getBytes("UTF-8"));
        out.flush();
        ls.setFileDescriptorsForSend(null);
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
