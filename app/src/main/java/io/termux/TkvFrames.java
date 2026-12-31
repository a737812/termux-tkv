package io.termux;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * tkvd 线协议（与 app/src/main/cpp/tkv_daemon.h 一一对应）的纯 Java 编解码。
 * 不依赖 Android API，可做 JVM 单元测试。
 *
 * 帧 = [u8 type][u32 LE len][len 字节 payload]
 */
public final class TkvFrames {

    public static final int C_HELLO = 1;
    public static final int C_NEW = 2;
    public static final int C_ATTACH = 3;
    public static final int C_INPUT = 4;
    public static final int C_RESIZE = 5;
    public static final int C_LIST = 6;
    public static final int C_KILL = 7;
    public static final int C_SERVICE = 8;
    public static final int C_PING = 9;
    public static final int C_DETACH = 10;

    public static final int D_OK = 0x81;
    public static final int D_ERR = 0x82;
    public static final int D_SNAPSHOT = 0x83;
    public static final int D_OUTPUT = 0x84;
    public static final int D_EXIT = 0x85;
    public static final int D_LIST = 0x86;
    public static final int D_PONG = 0x87;

    public static final int MAX_FRAME = 16 * 1024 * 1024;

    private TkvFrames() {
    }

    public static final class Frame {
        public final int type;
        public final byte[] payload;

        public Frame(int type, byte[] payload) {
            this.type = type;
            this.payload = payload == null ? new byte[0] : payload;
        }
    }

    public static final class SessionInfo {
        public int sid;
        public int pid;
        public boolean alive;
        public int rows;
        public int cols;
        public int ringLen;
        public String name = "";
    }

    public static void putU32(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }

    public static int getU32(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }

    private static void writeU32(OutputStream out, int v) throws IOException {
        out.write(v & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 24) & 0xFF);
    }

    public static void writeFrame(OutputStream out, int type, byte[] payload) throws IOException {
        byte[] p = payload == null ? new byte[0] : payload;
        out.write(type & 0xFF);
        writeU32(out, p.length);
        if (p.length > 0) out.write(p);
        out.flush();
    }

    private static boolean readFully(InputStream in, byte[] buf, int off, int len) throws IOException {
        int got = 0;
        while (got < len) {
            int n = in.read(buf, off + got, len - got);
            if (n < 0) return false;
            got += n;
        }
        return true;
    }

    /** 读一帧；流正常结束（一帧都还没读到）返回 null */
    public static Frame readFrame(InputStream in) throws IOException {
        byte[] hdr = new byte[5];
        int first = in.read();
        if (first < 0) return null;
        hdr[0] = (byte) first;
        if (!readFully(in, hdr, 1, 4)) throw new IOException("eof in header");
        int type = hdr[0] & 0xFF;
        int len = getU32(hdr, 1);
        if (len < 0 || len > MAX_FRAME) throw new IOException("bad frame len " + len);
        byte[] payload = new byte[len];
        if (len > 0 && !readFully(in, payload, 0, len)) throw new IOException("eof in payload");
        return new Frame(type, payload);
    }

    private static void appendStr(java.io.ByteArrayOutputStream b, String s) throws IOException {
        b.write(s.getBytes("UTF-8"));
        b.write(0);
    }

    /** NEW 载荷：u32 rows, u32 cols, cwd\0, argv...\0, 空串, env...\0, 空串 */
    public static byte[] buildNew(int rows, int cols, String cwd, String[] argv, String[] env)
            throws IOException {
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream(256);
        byte[] rc = new byte[8];
        putU32(rc, 0, rows);
        putU32(rc, 4, cols);
        b.write(rc);
        appendStr(b, cwd == null ? "" : cwd);
        if (argv != null) for (String a : argv) appendStr(b, a == null ? "" : a);
        b.write(0);
        if (env != null) for (String e : env) appendStr(b, e == null ? "" : e);
        b.write(0);
        return b.toByteArray();
    }

    public static byte[] sidPayload(int sid) {
        byte[] p = new byte[4];
        putU32(p, 0, sid);
        return p;
    }

    public static byte[] resizePayload(int sid, int rows, int cols) {
        byte[] p = new byte[12];
        putU32(p, 0, sid);
        putU32(p, 4, rows);
        putU32(p, 8, cols);
        return p;
    }

    public static byte[] inputPayload(int sid, byte[] data) {
        byte[] p = new byte[8 + data.length];
        putU32(p, 0, sid);
        putU32(p, 4, data.length);
        System.arraycopy(data, 0, p, 8, data.length);
        return p;
    }

    public static List<SessionInfo> parseList(byte[] payload) {
        List<SessionInfo> out = new ArrayList<>();
        if (payload == null || payload.length < 4) return out;
        int cnt = getU32(payload, 0);
        int off = 4;
        for (int i = 0; i < cnt && off + 28 <= payload.length; i++) {
            SessionInfo si = new SessionInfo();
            si.sid = getU32(payload, off);
            si.pid = getU32(payload, off + 4);
            si.alive = getU32(payload, off + 8) != 0;
            si.rows = getU32(payload, off + 12);
            si.cols = getU32(payload, off + 16);
            si.ringLen = getU32(payload, off + 20);
            int nl = getU32(payload, off + 24);
            off += 28;
            if (nl < 0 || off + nl > payload.length) break;
            try {
                si.name = new String(payload, off, nl, "UTF-8");
            } catch (Exception e) {
                si.name = "";
            }
            off += nl;
            out.add(si);
        }
        return out;
    }
}
