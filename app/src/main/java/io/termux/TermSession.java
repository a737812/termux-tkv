package io.termux;

import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/** 一个 PTY 会话：持有 master fd、读线程与子进程 pid */
public final class TermSession {

    public interface Listener {
        void onOutput(byte[] buf, int len);
        void onExit(int code);
    }

    private int masterFd = -1;
    private int pid = -1;
    private ParcelFileDescriptor pfd;
    private FileInputStream in;
    private FileOutputStream out;
    private Thread reader;
    private volatile boolean alive;
    private Listener listener;

    public int getPid() {
        return pid;
    }

    public boolean isAlive() {
        return alive;
    }

    public boolean start(String[] argv, String[] envp, String cwd, int rows, int cols, Listener l) {
        this.listener = l;
        int[] r = NativeTerm.spawn(argv[0], argv, envp, cwd, rows, cols);
        if (r == null || r.length < 2 || r[0] < 0) {
            return false;
        }
        masterFd = r[0];
        pid = r[1];
        alive = true;
        pfd = ParcelFileDescriptor.adoptFd(masterFd);
        in = new FileInputStream(pfd.getFileDescriptor());
        out = new FileOutputStream(pfd.getFileDescriptor());

        reader = new Thread(new Runnable() {
            @Override
            public void run() {
                byte[] buf = new byte[8192];
                int code = 0;
                try {
                    while (alive) {
                        int n = in.read(buf);
                        if (n <= 0) break;
                        if (listener != null) listener.onOutput(buf, n);
                    }
                } catch (IOException e) {
                    // 会话关闭
                }
                alive = false;
                if (listener != null) listener.onExit(code);
            }
        }, "tkv-session-reader");
        reader.start();
        return true;
    }

    public void write(String s) {
        if (s == null || s.isEmpty() || !alive || out == null) return;
        try {
            out.write(s.getBytes("UTF-8"));
            out.flush();
        } catch (IOException e) {
            // ignore
        }
    }

    public void writeBytes(byte[] b) {
        if (b == null || b.length == 0 || !alive || out == null) return;
        try {
            out.write(b);
            out.flush();
        } catch (IOException e) {
            // ignore
        }
    }

    public void resize(int rows, int cols) {
        if (masterFd >= 0) {
            NativeTerm.resize(masterFd, rows, cols);
        }
    }

    public void close() {
        alive = false;
        if (pfd != null) {
            try {
                pfd.close();
            } catch (IOException ignored) {
            }
        }
        pfd = null;
        if (pid > 0) {
            try {
                android.os.Process.sendSignal(pid, 1); // SIGHUP
            } catch (Throwable ignored) {
            }
        }
    }
}
