package io.termux;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class TkvScrollbackTest {

    private static TkvScrollback.Line line(String s) {
        TkvScrollback.Line l = new TkvScrollback.Line(s.length());
        for (int i = 0; i < s.length(); i++) l.ch[i] = s.charAt(i);
        return l;
    }

    @Test
    public void pushAndTrim() {
        TkvScrollback sb = new TkvScrollback(3);
        sb.push(line("a"));
        sb.push(line("b"));
        sb.push(line("c"));
        sb.push(line("d"));
        assertEquals(3, sb.size());
        assertEquals('b', sb.get(0).ch[0]);
        assertEquals('d', sb.get(2).ch[0]);
        sb.clear();
        assertEquals(0, sb.size());
    }

    @Test
    public void pushNullIgnored() {
        TkvScrollback sb = new TkvScrollback(2);
        sb.push(null);
        assertEquals(0, sb.size());
    }

    @Test
    public void extractSingleLineAndTrim() {
        int[][] rows = {
                {'h', 'i', ' ', ' ', ' '},
        };
        assertEquals("hi", TkvScrollback.extractSelection(rows, 0, 0, 0, 4));
        assertEquals("i", TkvScrollback.extractSelection(rows, 0, 1, 0, 4));
    }

    @Test
    public void extractMultiLineAndReverse() {
        int[][] rows = {
                {'a', 'b', ' ', ' '},
                {'c', 'd', ' ', ' '},
                {'e', 'f', ' ', ' '},
        };
        assertEquals("b\ncd\nef", TkvScrollback.extractSelection(rows, 0, 1, 2, 1));
        // 反向选择自动归一化
        assertEquals("b\ncd\nef", TkvScrollback.extractSelection(rows, 2, 1, 0, 1));
    }

    @Test
    public void extractSkipsWideContinuation() {
        // "中" 占两格：ch[0]=0x4E2D, ch[1]=0（续格）
        int[][] rows = {
                {0x4E2D, 0, 'x', ' ', ' '},
        };
        assertEquals("中x", TkvScrollback.extractSelection(rows, 0, 0, 0, 4));
        // 只选了续格位置时不应产生乱码，只是 'x' 前面没有多余字符
        assertEquals("x", TkvScrollback.extractSelection(rows, 0, 1, 0, 3));
    }

    @Test
    public void extractControlCharsBecomeSpace() {
        int[][] rows = {{'a', 0x07, 'b'}};
        assertEquals("a b", TkvScrollback.extractSelection(rows, 0, 0, 0, 2));
    }

    @Test
    public void extractOutOfBoundsIsClamped() {
        int[][] rows = {{'a', 'b'}};
        assertEquals("ab", TkvScrollback.extractSelection(rows, -5, -3, 9, 99));
        assertEquals("", TkvScrollback.extractSelection(new int[0][], 0, 0, 0, 0));
    }
}
