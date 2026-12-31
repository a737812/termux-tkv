package io.termux;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;

/**
 * tkvd 本地守护进程客户端（Unix 文件系统 socket：$HOME/run/tkvd.sock）。
 * 控制请求（NEW/LIST/RESIZE/KILL/DETACH/PING）是同步的；ATTACH 之后的
 * SNAPSHOT/OUTPUT/EXIT 帧由读线程异步回调 Listener。
 */
public final class TkvdClient {

    public interface Listener {
        void onSnapshot(int sid, byte[] data);

        void onOutput(int sid, byte[] data);

        void onExit(int sid, int code);

        void onClosed();
    }

    private final LocalSocket sock;
    private final InputStream in;
    private final OutputStream out;
    private final Object sendLock = new Object();
    private final Object reqLock = new Object();
    private final Object replyLock = new Object();
    private TkvFrames.Frame reply;
    private volatile boolean closed = false;
    private Thread reader;
    private volatile Listener listener;

    public TkvdClient(String path) throws IOException {
        sock = new LocalSocket();
        sock.connect(new LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM));
        in = sock.getInputStream();
        out = sock.getOutputStream();
    }

    public void start(Listener l) {
        this.listener = l;
        reader = new Thread(new Runnable() {
            @Override
            public void run() {
                loop();
            }
        }, "tkvd-client-reader");
        reader.setDaemon(true);
        reader.start();
    }

    private void loop() {
        try {
            while (!closed) {
                TkvFrames.Frame f = TkvFrames.readFrame(in);
                if (f == null) break;
                Listener li = listener;
                switch (f.type) {
                    case TkvFrames.D_SNAPSHOT:
                    case TkvFrames.D_OUTPUT: {
                        if (f.payload.length >= 8 && li != null) {
                            int sid = TkvFrames.getU32(f.payload, 0);
                            int n = TkvFrames.getU32(f.payload, 4);
                            if (n < 0 || 8 + n > f.payload.length) n = f.payload.length - 8;
                            byte[] data = new byte[n];
                            System.arraycopy(f.payload, 8, data, 0, n);
                            if (f.type == TkvFrames.D_SNAPSHOT) li.onSnapshot(sid, data);
                            else li.onOutput(sid, data);
                        }
                        break;
                    }
                    case TkvFrames.D_EXIT: {
                        if (f.payload.length >= 8 && li != null) {
                            int sid = TkvFrames.getU32(f.payload, 0);
                            int code = TkvFrames.getU32(f.payload, 4);
                            li.onExit(sid, code);
                        }
                        break;
                    }
                    case TkvFrames.D_OK:
                    case TkvFrames.D_ERR:
                    case TkvFrames.D_LIST:
                    case TkvFrames.D_PONG: {
                        synchronized (replyLock) {
                            reply = f;
                            replyLock.notifyAll();
                        }
                        break;
                    }
                    default:
                        break;
                }
            }
        } catch (IOException e) {
            // 连接断开
        }
        closed = true;
        Listener li = listener;
        if (li != null) li.onClosed();
        synchronized (replyLock) {
            replyLock.notifyAll();
        }
    }

    private void send(int type, byte[] payload) throws IOException {
        synchronized (sendLock) {
            TkvFrames.writeFrame(out, type, payload);
        }
    }

    private TkvFrames.Frame waitReply(long timeoutMs) throws IOException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (replyLock) {
            while (reply == null) {
                if (closed) throw new IOException("tkvd connection closed");
                long left = deadline - System.currentTimeMillis();
                if (left <= 0) throw new IOException("tkvd reply timeout");
                try {
                    replyLock.wait(left);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted");
                }
            }
            TkvFrames.Frame f = reply;
            reply = null;
            if (f.type == TkvFrames.D_ERR) {
                String msg;
                try {
                    msg = new String(f.payload, "UTF-8");
                } catch (Exception e) {
                    msg = "error";
                }
                throw new IOException("tkvd: " + msg);
            }
            return f;
        }
    }

    public int newSession(int rows, int cols, String cwd, String[] argv, String[] env) throws IOException {
        synchronized (reqLock) {
            send(TkvFrames.C_NEW, TkvFrames.buildNew(rows, cols, cwd, argv, env));
            TkvFrames.Frame f = waitReply(5000);
            if (f.type != TkvFrames.D_OK || f.payload.length < 4) throw new IOException("tkvd: bad new reply");
            return TkvFrames.getU32(f.payload, 0);
        }
    }

    public List<TkvFrames.SessionInfo> list() throws IOException {
        synchronized (reqLock) {
            send(TkvFrames.C_LIST, null);
            TkvFrames.Frame f = waitReply(3000);
            return TkvFrames.parseList(f.payload);
        }
    }

    public void attach(int sid) throws IOException {
        send(TkvFrames.C_ATTACH, TkvFrames.sidPayload(sid));
    }

    public void detach(int sid) throws IOException {
        synchronized (reqLock) {
            send(TkvFrames.C_DETACH, TkvFrames.sidPayload(sid));
            waitReply(3000);
        }
    }

    public void input(int sid, byte[] data) throws IOException {
        send(TkvFrames.C_INPUT, TkvFrames.inputPayload(sid, data));
    }

    public void resize(int sid, int rows, int cols) throws IOException {
        synchronized (reqLock) {
            send(TkvFrames.C_RESIZE, TkvFrames.resizePayload(sid, rows, cols));
            waitReply(3000);
        }
    }

    public void kill(int sid) throws IOException {
        synchronized (reqLock) {
            send(TkvFrames.C_KILL, TkvFrames.sidPayload(sid));
            waitReply(3000);
        }
    }

    public boolean ping() {
        synchronized (reqLock) {
            try {
                send(TkvFrames.C_PING, null);
                TkvFrames.Frame f = waitReply(2000);
                return f.type == TkvFrames.D_PONG;
            } catch (IOException e) {
                return false;
            }
        }
    }

    public boolean isClosed() {
        return closed;
    }

    public void close() {
        closed = true;
        try {
            sock.close();
        } catch (IOException ignored) {
        }
    }
}
