package io.termux;

import android.content.Context;

/**
 * tkvd 的会话守护：单个 shell 会话 + 输出环形缓冲 + 可重连 Sink。
 * Activity 销毁重建后可以重新 attach 并回放历史输出。
 */
public final class TkvDaemon {

    public interface Sink {
        void onOutput(byte[] buf, int len);
        void onExit(int code);
    }

    private static final int RING = 256 * 1024;

    private static TkvDaemon sInst;
    private final Context app;
    private TermSession session;
    private volatile boolean alive;
    private volatile Sink sink;

    private final byte[] ring = new byte[RING];
    private int ringStart = 0;
    private int ringLen = 0;

    private TkvDaemon(Context c) {
        app = c.getApplicationContext();
    }

    public static synchronized TkvDaemon get(Context c) {
        if (sInst == null) sInst = new TkvDaemon(c);
        return sInst;
    }

    public synchronized boolean isAlive() {
        return alive;
    }

    public void setSink(Sink s) {
        sink = s;
    }

    public synchronized byte[] snapshot() {
        byte[] out = new byte[ringLen];
        for (int i = 0; i < ringLen; i++) out[i] = ring[(ringStart + i) % RING];
        return out;
    }

    private synchronized void pushRing(byte[] b, int n) {
        if (n >= RING) {
            System.arraycopy(b, n - RING, ring, 0, RING);
            ringStart = 0;
            ringLen = RING;
            return;
        }
        for (int i = 0; i < n; i++) {
            ring[(ringStart + ringLen) % RING] = b[i];
            if (ringLen < RING) ringLen++;
            else ringStart = (ringStart + 1) % RING;
        }
    }

    public synchronized boolean start(String[] argv, String[] envp, String cwd, int rows, int cols) {
        if (alive) return true;
        session = new TermSession();
        boolean ok = session.start(argv, envp, cwd, rows, cols, new TermSession.Listener() {
            @Override
            public void onOutput(byte[] b, int n) {
                pushRing(b, n);
                Sink s = sink;
                if (s != null) s.onOutput(b, n);
            }

            @Override
            public void onExit(int code) {
                alive = false;
                Sink s = sink;
                if (s != null) s.onExit(code);
            }
        });
        alive = ok;
        return ok;
    }

    public void write(String s) {
        TermSession ss = session;
        if (ss != null) ss.write(s);
    }

    public void resize(int rows, int cols) {
        TermSession ss = session;
        if (ss != null) ss.resize(rows, cols);
    }

    public synchronized void stop() {
        if (session != null) session.close();
        session = null;
        alive = false;
    }
}
