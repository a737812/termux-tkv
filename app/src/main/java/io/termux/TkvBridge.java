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

/**
 * Android 能力桥：本地回环 TCP，端口写 $HOME/.tkv-bridge。
 * 协议：每行一条请求，回复一行 "OK ..." 或 "ERR ..."。
 *   ping | clip get | clip set <b64> | notify <b64> | bootstrap <url|path>
 */
public final class TkvBridge {

    private static ServerSocket server;
    private static Context app;

    public static synchronized void start(Context ctx) {
        if (server != null) return;
        app = ctx.getApplicationContext();
        try {
            ServerSocket ss = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"));
            server = ss;
            int port = ss.getLocalPort();
            File f = new File(app.getFilesDir(), ".tkv-bridge");
            FileOutputStream fos = new FileOutputStream(f);
            fos.write(String.valueOf(port).getBytes("UTF-8"));
            fos.close();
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

    private static void loop() {
        while (server != null && !server.isClosed()) {
            Socket s = null;
            try {
                s = server.accept();
                String resp = handle(s);
                OutputStreamWriter w = new OutputStreamWriter(s.getOutputStream(), "UTF-8");
                w.write(resp == null ? "ERR" : resp);
                w.write("\n");
                w.flush();
            } catch (Exception e) {
                // ignore
            } finally {
                if (s != null) {
                    try {
                        s.close();
                    } catch (Exception ignored) {
                    }
                }
            }
        }
    }

    private static String handle(Socket s) throws Exception {
        BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), "UTF-8"));
        String line = r.readLine();
        if (line == null) return "ERR empty";
        if (line.equals("ping")) return "OK pong";

        if (line.equals("clip get")) {
            ClipboardManager cm = (ClipboardManager) app.getSystemService(Context.CLIPBOARD_SERVICE);
            String t = "";
            if (cm != null && cm.getPrimaryClip() != null && cm.getPrimaryClip().getItemCount() > 0) {
                CharSequence cs = cm.getPrimaryClip().getItemAt(0).coerceToText(app);
                if (cs != null) t = cs.toString();
            }
            return "OK " + Base64.encodeToString(t.getBytes("UTF-8"), Base64.NO_WRAP);
        }

        if (line.startsWith("clip set ")) {
            String text = new String(Base64.decode(line.substring(9), Base64.DEFAULT), "UTF-8");
            ClipboardManager cm = (ClipboardManager) app.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("tkv", text));
            return "OK";
        }

        if (line.startsWith("notify ")) {
            String text = new String(Base64.decode(line.substring(7), Base64.DEFAULT), "UTF-8");
            return TkvService.notify(app, text);
        }

        if (line.startsWith("bootstrap ")) {
            return TkvBootstrap.run(app, line.substring(10).trim());
        }

        return "ERR unknown";
    }
}
