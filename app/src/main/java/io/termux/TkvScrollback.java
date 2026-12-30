package io.termux;

import java.util.ArrayList;

/**
 * 终端回滚缓冲（纯 Java，不依赖 Android，可做 JVM 单测）。
 * 每行保存与 TerminalView 屏幕格相同的属性数组；超出上限时丢最旧的行。
 * 同时提供视口选区文本提取（支持宽字符占两格：续格 ch==0 跳过）。
 */
public final class TkvScrollback {

    public static final class Line {
        public final int[] ch;
        public final int[] fg;
        public final int[] bg;
        public final boolean[] bold;
        public final boolean[] under;
        public final boolean[] inv;

        public Line(int cols) {
            ch = new int[cols];
            fg = new int[cols];
            bg = new int[cols];
            bold = new boolean[cols];
            under = new boolean[cols];
            inv = new boolean[cols];
        }
    }

    private final int maxLines;
    private final ArrayList<Line> lines = new ArrayList<>();

    public TkvScrollback(int maxLines) {
        this.maxLines = Math.max(1, maxLines);
    }

    public void push(Line l) {
        if (l == null) return;
        lines.add(l);
        while (lines.size() > maxLines) lines.remove(0);
    }

    public int size() {
        return lines.size();
    }

    public Line get(int i) {
        return lines.get(i);
    }

    public void clear() {
        lines.clear();
    }

    /**
     * 提取选区文本。rowsCh[r] 是当前视口第 r 行（0..rows-1）的字符格；
     * (row0,col0) 为起点、(row1,col1) 为终点（顺序任意，会自动归一化）。
     * 行尾空白会被去掉，行间用 '\n' 连接。
     */
    public static String extractSelection(int[][] rowsCh, int row0, int col0, int row1, int col1) {
        if (rowsCh == null || rowsCh.length == 0) return "";
        if (row0 > row1 || (row0 == row1 && col0 > col1)) {
            int t = row0; row0 = row1; row1 = t;
            t = col0; col0 = col1; col1 = t;
        }
        if (row0 < 0) row0 = 0;
        if (row1 >= rowsCh.length) row1 = rowsCh.length - 1;
        StringBuilder sb = new StringBuilder();
        for (int r = row0; r <= row1; r++) {
            int[] row = rowsCh[r];
            if (row == null) continue;
            int a = (r == row0) ? col0 : 0;
            int b = (r == row1) ? col1 : row.length - 1;
            if (a < 0) a = 0;
            if (b >= row.length) b = row.length - 1;
            StringBuilder line = new StringBuilder();
            for (int c = a; c <= b; c++) {
                int cp = row[c];
                if (cp == 0) continue; /* 宽字符后半格 */
                if (cp < 0x20 || cp == 0x7F) cp = ' ';
                line.appendCodePoint(cp);
            }
            int end = line.length();
            while (end > 0 && (line.charAt(end - 1) == ' ' || line.charAt(end - 1) == '\t')) end--;
            line.setLength(end);
            if (r > row0) sb.append('\n');
            sb.append(line);
        }
        return sb.toString();
    }
}
