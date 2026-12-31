package io.termux;

import android.content.Context;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * TKV 会话守护。
 *
 * 优先模式（daemon）：连接独立进程 `tkv tkvd serve`（Unix socket $HOME/run/tkvd.sock），
 * 支持多会话、进程退出后会话仍存活、重连回放 256KB 环形缓冲快照。
 * 回退模式（local）：tkvd 不可用时在进程内用 TermSession + 自己的环形缓冲提供同样语义。
 */
public final class TkvDaemon {

    public interface Sink {
        void onOutput(byte[] buf, int len);

        void onExit(int code);
    }

    public static final class SessionInfo {
        public int sid;
        public int pid;
        public boolean alive;
        public int rows;
        public int cols;
        public String name;
    }

    private static final int RING = 256 * 1024;

    private static TkvDaemon sInst;
    private final Context app;
    private final File sockFile;

    private TkvdClient client;
    private volatile boolean daemonMode = false;
    private final Map<Integer, Sink> sinks = Collections.synchronizedMap(new HashMap<Integer, Sink>());
    private final Map<Integer, LocalSession> locals = Collections.synchronizedMap(new HashMap<Integer, LocalSession>());
    private int nextLocalSid = 1;

    private TkvDaemon(Context c) {
        app = c.getApplicationContext();
        sockFile = new File(new File(app.getFilesDir(), "run"), "tkvd.sock");
    }

    public static synchronized TkvDaemon get(Context c) {
        if (sInst == null) sInst = new TkvDaemon(c);
        return sInst;
    }

    public boolean isDaemonMode() {
        return daemonMode && client != null && !client.isClosed();
    }

    private final TkvdClient.Listener clientListener = new TkvdClient.Listener() {
        @Override
        public void onSnapshot(int sid, byte[] data) {
            deliver(sid, data);
        }

        @Override
        public void onOutput(int sid, byte[] data) {
            deliver(sid, data);
        }

        @Override
        public void onExit(int sid, int code) {
            Sink s = sinks.get(sid);
            if (s != null) s.onExit(code);
        }

        @Override
        public void onClosed() {
            daemonMode = false;
        }
    };

    private void deliver(int sid, byte[] data) {
        // 写一份进本地镜像环，防止 Activity 重建后重连失败时丢失
        LocalSession L = locals.get(sid);
        if (L != null) L.push(data, data.length);
        Sink s = sinks.get(sid);
        if (s != null && data != null && data.length > 0) s.onOutput(data, data.length);
    }

    /** 尝试连接已运行的 tkvd；失败则启动一个并等待其 socket 出现（最多 ~1s）。 */
    public synchronized boolean ensureDaemon() {
        if (connect()) return true;
        try {
            TkvService.spawnTkvd(app);
        } catch (Throwable ignored) {
        }
        for (int i = 0; i < 50; i++) {
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            if (connect()) return true;
        }
        return false;
    }

    private synchronized boolean connect() {
        if (client != null && !client.isClosed()) {
            daemonMode = true;
            return true;
        }
        client = null;
        daemonMode = false;
        if (!sockFile.exists()) return false;
        try {
            TkvdClient c = new TkvdClient(sockFile.getAbsolutePath());
            c.start(clientListener);
            client = c;
            daemonMode = true;
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /** 新建会话，返回会话号；失败返回 -1。 */
    public int startSession(String[] argv, String[] envp, String cwd, int rows, int cols) {
        if (argv == null || argv.length == 0) return -1;
        if (connect() || ensureDaemon()) {
            try {
                int sid = client.newSession(rows, cols, cwd, argv, envp);
                LocalSession L = new LocalSession(rows, cols, argv[0], false);
                locals.put(sid, L);
                return sid;
            } catch (IOException e) {
                daemonMode = false;
            }
        }
        return startLocal(argv, envp, cwd, rows, cols);
    }

    private int startLocal(String[] argv, String[] envp, String cwd, int rows, int cols) {
        final int sid;
        final LocalSession L;
        synchronized (this) {
            sid = nextLocalSid++;
            L = new LocalSession(rows, cols, argv[0], true);
            locals.put(sid, L);
        }
        TermSession ts = new TermSession();
        L.ts = ts;
        boolean ok = ts.start(argv, envp, cwd, rows, cols, new TermSession.Listener() {
            @Override
            public void onOutput(byte[] b, int n) {
                L.push(b, n);
                Sink s = sinks.get(sid);
                if (s != null) s.onOutput(b, n);
            }

            @Override
            public void onExit(int code) {
                L.alive = false;
                Sink s = sinks.get(sid);
                if (s != null) s.onExit(code);
            }
        });
        if (!ok) {
            locals.remove(sid);
            return -1;
        }
        L.pid = ts.getPid();
        L.alive = true;
        return sid;
    }

    /** 挂接显示回调；daemon 模式会请服务端回放 SNAPSHOT。 */
    public void attachSession(int sid, Sink sink) {
        sinks.put(sid, sink);
        LocalSession L = locals.get(sid);
        if (L != null && L.fromLocal) {
            byte[] snap = L.snapshot();
            if (snap.length > 0) sink.onOutput(snap, snap.length);
            return;
        }
        if (client != null && !client.isClosed()) {
            try {
                client.attach(sid);
                return;
            } catch (IOException e) {
                daemonMode = false;
            }
        }
        if (L != null) {
            byte[] snap = L.snapshot();
            if (snap.length > 0) sink.onOutput(snap, snap.length);
        }
    }

    public void detachSession(int sid) {
        sinks.remove(sid);
        if (client != null && !client.isClosed()) {
            try {
                client.detach(sid);
            } catch (IOException ignored) {
            }
        }
    }

    public void write(int sid, byte[] data) {
        if (data == null || data.length == 0) return;
        LocalSession L = locals.get(sid);
        if (L != null && L.fromLocal) {
            if (L.ts != null) L.ts.writeBytes(data);
            return;
        }
        if (client != null && !client.isClosed()) {
            try {
                client.input(sid, data);
                return;
            } catch (IOException e) {
                daemonMode = false;
            }
        }
        if (L != null && L.ts != null) L.ts.writeBytes(data);
    }

    public void write(int sid, String s) {
        if (s == null) return;
        try {
            write(sid, s.getBytes("UTF-8"));
        } catch (Exception ignored) {
        }
    }

    public void resize(int sid, int rows, int cols) {
        LocalSession L = locals.get(sid);
        if (L != null) {
            L.rows = rows;
            L.cols = cols;
        }
        if (L != null && L.fromLocal) {
            if (L.ts != null) L.ts.resize(rows, cols);
            return;
        }
        if (client != null && !client.isClosed()) {
            try {
                client.resize(sid, rows, cols);
                return;
            } catch (IOException e) {
                daemonMode = false;
            }
        }
        if (L != null && L.ts != null) L.ts.resize(rows, cols);
    }

    public void killSession(int sid) {
        LocalSession L = locals.get(sid);
        sinks.remove(sid);
        if (L != null && L.fromLocal) {
            if (L.ts != null) L.ts.close();
            L.alive = false;
            locals.remove(sid);
            return;
        }
        if (client != null && !client.isClosed()) {
            try {
                client.kill(sid);
            } catch (IOException ignored) {
            }
        }
        if (L != null) {
            L.alive = false;
            if (L.ts != null) L.ts.close();
        }
        locals.remove(sid);
    }

    public List<SessionInfo> listSessions() {
        List<SessionInfo> out = new ArrayList<SessionInfo>();
        if (client != null && !client.isClosed()) {
            try {
                List<TkvFrames.SessionInfo> raw = client.list();
                for (TkvFrames.SessionInfo r : raw) {
                    SessionInfo si = new SessionInfo();
                    si.sid = r.sid;
                    si.pid = r.pid;
                    si.alive = r.alive;
                    si.rows = r.rows;
                    si.cols = r.cols;
                    si.name = r.name;
                    out.add(si);
                }
                return out;
            } catch (IOException e) {
                daemonMode = false;
            }
        }
        synchronized (locals) {
            for (Map.Entry<Integer, LocalSession> e : locals.entrySet()) {
                LocalSession L = e.getValue();
                SessionInfo si = new SessionInfo();
                si.sid = e.getKey();
                si.pid = L.pid;
                si.alive = L.alive;
                si.rows = L.rows;
                si.cols = L.cols;
                si.name = L.name;
                out.add(si);
            }
        }
        return out;
    }

    /** 关闭客户端连接（不杀 tkvd 守护进程，下次 get() 重连） */
    public synchronized void shutdownClient() {
        if (client != null) client.close();
        client = null;
        daemonMode = false;
        sinks.clear();
    }

    private static final class LocalSession {
        final boolean fromLocal;
        TermSession ts;
        final byte[] ring = new byte[RING];
        int rs = 0;
        int rl = 0;
        int rows;
        int cols;
        int pid = 0;
        boolean alive;
        String name;

        LocalSession(int rows, int cols, String name, boolean fromLocal) {
            this.rows = rows;
            this.cols = cols;
            this.name = name;
            this.fromLocal = fromLocal;
        }

        synchronized void push(byte[] b, int n) {
            if (n <= 0) return;
            if (n >= RING) {
                System.arraycopy(b, n - RING, ring, 0, RING);
                rs = 0;
                rl = RING;
                return;
            }
            for (int i = 0; i < n; i++) {
                ring[(rs + rl) % RING] = b[i];
                if (rl < RING) rl++;
                else rs = (rs + 1) % RING;
            }
        }

        synchronized byte[] snapshot() {
            byte[] out = new byte[rl];
            for (int i = 0; i < rl; i++) out[i] = ring[(rs + i) % RING];
            return out;
        }
    }
}
