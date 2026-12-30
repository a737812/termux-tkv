package io.termux;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

public class TkvFramesTest {

    @Test
    public void u32RoundTrip() {
        byte[] b = new byte[4];
        TkvFrames.putU32(b, 0, 0x89ABCDEF);
        assertEquals(0x89ABCDEF, TkvFrames.getU32(b, 0));
        assertEquals((byte) 0xEF, b[0]);
        assertEquals((byte) 0x89, b[3]);
    }

    @Test
    public void frameRoundTrip() throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] payload = "hello-tkvd".getBytes(StandardCharsets.UTF_8);
        TkvFrames.writeFrame(bos, TkvFrames.C_INPUT, payload);
        ByteArrayInputStream bis = new ByteArrayInputStream(bos.toByteArray());
        TkvFrames.Frame f = TkvFrames.readFrame(bis);
        assertNotNull(f);
        assertEquals(TkvFrames.C_INPUT, f.type);
        assertArrayEquals(payload, f.payload);
        assertNull(TkvFrames.readFrame(bis));
    }

    @Test
    public void emptyFrameRoundTrip() throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        TkvFrames.writeFrame(bos, TkvFrames.C_PING, null);
        TkvFrames.Frame f = TkvFrames.readFrame(new ByteArrayInputStream(bos.toByteArray()));
        assertNotNull(f);
        assertEquals(TkvFrames.C_PING, f.type);
        assertEquals(0, f.payload.length);
    }

    @Test
    public void buildNewLayout() throws Exception {
        byte[] p = TkvFrames.buildNew(24, 80, "/data/home",
                new String[] {"/system/bin/sh", "-i"},
                new String[] {"HOME=/x", "TERM=xterm"});
        assertEquals(24, TkvFrames.getU32(p, 0));
        assertEquals(80, TkvFrames.getU32(p, 4));
        int off = 8;
        int z = indexOfZero(p, off);
        assertEquals("/data/home", new String(p, off, z - off, StandardCharsets.UTF_8));
        off = z + 1;
        z = indexOfZero(p, off);
        assertEquals("/system/bin/sh", new String(p, off, z - off, StandardCharsets.UTF_8));
        off = z + 1;
        z = indexOfZero(p, off);
        assertEquals("-i", new String(p, off, z - off, StandardCharsets.UTF_8));
        off = z + 1;
        assertEquals(0, p[off]); // argv 结束空串
        off++;
        z = indexOfZero(p, off);
        assertEquals("HOME=/x", new String(p, off, z - off, StandardCharsets.UTF_8));
        off = z + 1;
        z = indexOfZero(p, off);
        assertEquals("TERM=xterm", new String(p, off, z - off, StandardCharsets.UTF_8));
        off = z + 1;
        assertEquals(off, p.length - 1);
        assertEquals(0, p[off]);
    }

    @Test
    public void parseListTwoSessions() {
        ByteArrayOutputStream p = new ByteArrayOutputStream();
        byte[] c = new byte[4];
        TkvFrames.putU32(c, 0, 2);
        p.write(c, 0, 4);
        appendSession(p, 1, 1234, 1, 24, 80, 100, "/system/bin/sh");
        appendSession(p, 2, 4321, 0, 30, 100, 0, "bash");
        List<TkvFrames.SessionInfo> list = TkvFrames.parseList(p.toByteArray());
        assertEquals(2, list.size());
        assertEquals(1, list.get(0).sid);
        assertEquals(1234, list.get(0).pid);
        assertTrue(list.get(0).alive);
        assertEquals(24, list.get(0).rows);
        assertEquals(80, list.get(0).cols);
        assertEquals(100, list.get(0).ringLen);
        assertEquals("/system/bin/sh", list.get(0).name);
        assertEquals(2, list.get(1).sid);
        assertFalse(list.get(1).alive);
        assertEquals("bash", list.get(1).name);
    }

    @Test
    public void parseListTruncatedIsSafe() {
        byte[] bad = new byte[] {2, 0, 0, 0, 1, 2};
        List<TkvFrames.SessionInfo> list = TkvFrames.parseList(bad);
        assertEquals(0, list.size());
        assertEquals(0, TkvFrames.parseList(null).size());
    }

    @Test
    public void payloadBuilders() {
        assertEquals(4, TkvFrames.sidPayload(7).length);
        assertEquals(7, TkvFrames.getU32(TkvFrames.sidPayload(7), 0));
        byte[] r = TkvFrames.resizePayload(3, 40, 120);
        assertEquals(12, r.length);
        assertEquals(3, TkvFrames.getU32(r, 0));
        assertEquals(40, TkvFrames.getU32(r, 4));
        assertEquals(120, TkvFrames.getU32(r, 8));
        byte[] in = TkvFrames.inputPayload(5, "abc".getBytes(StandardCharsets.UTF_8));
        assertEquals(11, in.length);
        assertEquals(5, TkvFrames.getU32(in, 0));
        assertEquals(3, TkvFrames.getU32(in, 4));
        assertEquals('a', in[8]);
    }

    private static void appendSession(ByteArrayOutputStream out, int sid, int pid, int alive,
                                      int rows, int cols, int ring, String name) {
        byte[] h = new byte[28];
        TkvFrames.putU32(h, 0, sid);
        TkvFrames.putU32(h, 4, pid);
        TkvFrames.putU32(h, 8, alive);
        TkvFrames.putU32(h, 12, rows);
        TkvFrames.putU32(h, 16, cols);
        TkvFrames.putU32(h, 20, ring);
        byte[] nb = name.getBytes(StandardCharsets.UTF_8);
        TkvFrames.putU32(h, 24, nb.length);
        out.write(h, 0, 28);
        out.write(nb, 0, nb.length);
    }

    private static int indexOfZero(byte[] b, int off) {
        for (int i = off; i < b.length; i++) {
            if (b[i] == 0) return i;
        }
        return -1;
    }
}
