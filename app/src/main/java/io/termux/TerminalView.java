package io.termux;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.util.AttributeSet;
import android.util.TypedValue;
import android.view.MotionEvent;
import android.view.View;
import android.widget.Toast;

import java.nio.charset.StandardCharsets;

/**
 * VT100/ANSI 终端视图（纯原生 View + Canvas，无 AndroidX 依赖）
 *
 * 支持：
 *  - SGR：16 色 / 256 色（38;5;n）/ 真彩（38;2;r;g;b）/ 粗体 / 下划线 / 反显
 *  - 宽字符（CJK 占 2 格）、组合字符（0 宽）
 *  - 备用屏幕（?1049 / ?47 / ?1047）、DECSTBM 滚动区域（CSI r）
 *  - IL/DL（L/M）、ICH/DCH（@/P）、ECH（X）、SU/SD（S/T）、CNL/CPL（E/F）
 *  - DECSC/DECRC（ESC 7/8、CSI s/u）、IND/RI/NEL（ESC D/M/E）、RIS（ESC c）
 *  - 鼠标上报（?1000/?1002/?1006，SGR 格式）、括号粘贴（?2004）
 *  - 脏行跟踪：只重绘发生变化的行区间
 */
public class TerminalView extends View {

    public interface ResizeListener {
        void onResize(int rows, int cols);
    }

    /** 向 PTY 发送原始字节的出口（鼠标上报等由视图产生） */
    public interface OutputSink {
        void send(byte[] data, int len);
    }

    private static final int DEFAULT_FG_RGB = 0xFFE5E5E5;
    private static final int DEFAULT_BG_RGB = 0xFF0B0B0B;

    private static final int[] PALETTE16 = {
            0xFF0B0B0B, 0xFFCD3131, 0xFF0DBC79, 0xFFE5E510, 0xFF2472C8, 0xFFBC3FBC, 0xFF11A8CD, 0xFFE5E5E5,
            0xFF666666, 0xFFF14C4C, 0xFF23D18B, 0xFFF5F543, 0xFF3B8EEA, 0xFFD670D6, 0xFF29B8DB, 0xFFFFFFFF
    };
    private static int[] PALETTE256;

    private static final int ST_NORMAL = 0;
    private static final int ST_ESC = 1;
    private static final int ST_CSI = 2;
    private static final int ST_OSC = 3;
    private static final int ST_OSC_ESC = 4;
    private static final int ST_SKIP = 5;

    private int cols = 80;
    private int rows = 24;
    /* 每格：codepoint；0 表示宽字符的后半格。换行/空格用 ' ' */
    private int[][] ch;
    private int[][] fg;
    private int[][] bg;
    private boolean[][] bold;
    private boolean[][] underline;
    private boolean[][] inverse;

    /* 备用屏幕 */
    private boolean altActive = false;
    private int[][] chMain, fgMain, bgMain;
    private boolean[][] boldMain, underMain, invMain;
    private int cxMain, cyMain;

    private int cx = 0;
    private int cy = 0;
    private int curFg = DEFAULT_FG_RGB;
    private int curBg = DEFAULT_BG_RGB;
    private boolean curBold = false;
    private boolean curUnderline = false;
    private boolean curInverse = false;
    private boolean cursorVisible = true;
    private int savedCx = 0, savedCy = 0;

    /* 滚动区域（0-based，含边界） */
    private int scrollTop = 0;
    private int scrollBottom = 23;

    /* DEC 模式 */
    private boolean bracketedPaste = false;
    private int mouseMode = 0; /* 0=off, 1000=press, 1002=press+drag */
    private boolean mouseSgr = false;

    /* 脏行跟踪 */
    private int dirtyTop = Integer.MAX_VALUE;
    private int dirtyBottom = -1;

    private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint bgPaint = new Paint();
    private float charW = 8f;
    private float cellH = 18f;
    private float ascent = 12f;
    private float descent = 3f;
    private final float textSize;
    private final int padX;
    private final int padY;

    private int state = ST_NORMAL;
    private final StringBuilder csi = new StringBuilder();
    private final byte[] pending = new byte[4];
    private int pendingLen = 0;

    private ResizeListener resizeListener;
    private OutputSink outputSink;

    /* 回滚缓冲 + 滚动 + 选区 */
    private final TkvScrollback scrollback = new TkvScrollback(2000);
    private int scrollOffset = 0;
    private boolean selMode = false;
    private int selL0 = -1, selC0 = 0, selL1 = -1, selC1 = 0;
    private boolean lpPending = false, lpFired = false, moved = false;
    private float downX = 0f, downY = 0f, lastY = 0f, scrollAccum = 0f;
    private final Runnable longPressRunnable = new Runnable() {
        @Override
        public void run() {
            if (!lpPending || moved || mouseMode != 0) return;
            lpFired = true;
            int[] cell = new int[2];
            if (!cellFromTouch(downX, downY, cell)) return;
            int li = lineIndexForViewRow(cell[1]);
            int[] cells = lineCells(li);
            int c0 = cell[0], c1 = cell[0];
            if (cells != null) {
                int c = cell[0];
                if (c < cells.length && cells[c] == 0 && c > 0) c--;
                if (c < cells.length) {
                    while (c0 > 0 && isWordCell(cells, c0 - 1)) c0--;
                    while (c1 + 1 < cells.length && isWordCell(cells, c1 + 1)) c1++;
                }
                if (c1 < c) c1 = c;
            }
            selMode = true;
            selL0 = li; selC0 = c0;
            selL1 = li; selC1 = c1;
            invalidate();
        }
    };

    public TerminalView(Context context) {
        this(context, null);
    }

    public TerminalView(Context context, AttributeSet attrs) {
        super(context, attrs);
        float ts = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 12.5f,
                context.getResources().getDisplayMetrics());
        this.textSize = ts;
        this.padX = (int) (context.getResources().getDisplayMetrics().density * 4);
        this.padY = (int) (context.getResources().getDisplayMetrics().density * 4);
        textPaint.setTypeface(Typeface.MONOSPACE);
        textPaint.setTextSize(textSize);
        textPaint.setColor(DEFAULT_FG_RGB);
        ensurePalette256();
        allocGrid(rows, cols);
    }

    private static void ensurePalette256() {
        if (PALETTE256 != null) return;
        int[] p = new int[256];
        System.arraycopy(PALETTE16, 0, p, 0, 16);
        int[] levels = {0, 95, 135, 175, 215, 255};
        for (int i = 0; i < 216; i++) {
            int r = levels[i / 36];
            int g = levels[(i / 6) % 6];
            int b = levels[i % 6];
            p[16 + i] = 0xFF000000 | (r << 16) | (g << 8) | b;
        }
        for (int i = 0; i < 24; i++) {
            int v = 8 + i * 10;
            p[232 + i] = 0xFF000000 | (v << 16) | (v << 8) | v;
        }
        PALETTE256 = p;
    }

    /** 终端输出的回调出口（用于鼠标上报等反向输入） */
    public void setOutputSink(OutputSink s) {
        this.outputSink = s;
    }

    public void setResizeListener(ResizeListener l) {
        this.resizeListener = l;
    }

    public int getRows() {
        return rows;
    }

    public int getCols() {
        return cols;
    }

    public boolean isBracketedPaste() {
        return bracketedPaste;
    }

    public boolean isAltScreen() {
        return altActive;
    }

    public boolean isMouseReporting() {
        return mouseMode != 0;
    }

    private void allocGrid(int r, int c) {
        rows = r;
        cols = c;
        ch = newGridInt(rows, cols, ' ');
        fg = newGridInt(rows, cols, DEFAULT_FG_RGB);
        bg = newGridInt(rows, cols, DEFAULT_BG_RGB);
        bold = new boolean[rows][cols];
        underline = new boolean[rows][cols];
        inverse = new boolean[rows][cols];
        scrollTop = 0;
        scrollBottom = rows - 1;
        clearAll();
        markAllDirty();
    }

    private static int[][] newGridInt(int r, int c, int v) {
        int[][] g = new int[r][c];
        for (int i = 0; i < r; i++) java.util.Arrays.fill(g[i], v);
        return g;
    }

    private void clearAll() {
        for (int r = 0; r < rows; r++) clearRow(r);
        cx = 0;
        cy = 0;
    }

    private void clearRow(int r) {
        if (r < 0 || r >= rows) return;
        java.util.Arrays.fill(ch[r], ' ');
        java.util.Arrays.fill(fg[r], DEFAULT_FG_RGB);
        java.util.Arrays.fill(bg[r], DEFAULT_BG_RGB);
        java.util.Arrays.fill(bold[r], false);
        java.util.Arrays.fill(underline[r], false);
        java.util.Arrays.fill(inverse[r], false);
        markDirtyRow(r);
    }

    /* ---------------- 脏区 ---------------- */

    private void markDirtyRow(int r) {
        if (r < 0 || r >= rows) return;
        if (r < dirtyTop) dirtyTop = r;
        if (r > dirtyBottom) dirtyBottom = r;
    }

    private void markDirtyRows(int r0, int r1) {
        if (r0 < 0) r0 = 0;
        if (r1 >= rows) r1 = rows - 1;
        if (r0 > r1) return;
        if (r0 < dirtyTop) dirtyTop = r0;
        if (r1 > dirtyBottom) dirtyBottom = r1;
    }

    private void markAllDirty() {
        dirtyTop = 0;
        dirtyBottom = rows - 1;
    }

    private void flushDirty() {
        if (dirtyBottom < dirtyTop) return;
        int top = (int) Math.max(0, padY + dirtyTop * cellH);
        int bottom = (int) Math.min(getHeight(), padY + (dirtyBottom + 1) * cellH + 2);
        dirtyTop = Integer.MAX_VALUE;
        dirtyBottom = -1;
        postInvalidate(0, top, getWidth(), bottom);
    }

    /* ---------------- 尺寸变化（保留内容） ---------------- */

    private void resizeGrid(int newRows, int newCols) {
        int[][] nb = newGridInt(newRows, newCols, ' ');
        int[][] nf = newGridInt(newRows, newCols, DEFAULT_FG_RGB);
        int[][] ng = newGridInt(newRows, newCols, DEFAULT_BG_RGB);
        boolean[][] nbo = new boolean[newRows][newCols];
        boolean[][] nu = new boolean[newRows][newCols];
        boolean[][] ni = new boolean[newRows][newCols];
        int copyRows = Math.min(rows, newRows);
        int copyCols = Math.min(cols, newCols);
        boolean shrunk = newRows < rows;
        int srcRow0 = shrunk ? (rows - newRows) : 0;
        for (int r = 0; r < copyRows; r++) {
            System.arraycopy(ch[srcRow0 + r], 0, nb[r], 0, copyCols);
            System.arraycopy(fg[srcRow0 + r], 0, nf[r], 0, copyCols);
            System.arraycopy(bg[srcRow0 + r], 0, ng[r], 0, copyCols);
            System.arraycopy(bold[srcRow0 + r], 0, nbo[r], 0, copyCols);
            System.arraycopy(underline[srcRow0 + r], 0, nu[r], 0, copyCols);
            System.arraycopy(inverse[srcRow0 + r], 0, ni[r], 0, copyCols);
        }
        if (shrunk) cy -= srcRow0;
        rows = newRows;
        cols = newCols;
        ch = nb; fg = nf; bg = ng; bold = nbo; underline = nu; inverse = ni;
        if (altActive) {
            /* 备用屏在 resize 时直接重置（主屏内容已保存在 main 数组） */
            clearAll();
        }
        cx = clamp(cx, 0, cols - 1);
        cy = clamp(cy, 0, rows - 1);
        scrollTop = 0;
        scrollBottom = rows - 1;
        markAllDirty();
    }

    /* ---------------- 输出解析 ---------------- */

    public synchronized void feed(byte[] data, int len) {
        if (data == null || len <= 0) return;
        byte[] all = new byte[pendingLen + len];
        System.arraycopy(pending, 0, all, 0, pendingLen);
        System.arraycopy(data, 0, all, pendingLen, len);
        int usable = completeUtf8(all, all.length);
        int rem = all.length - usable;
        if (rem > 3) rem = 3;
        if (rem > 0) System.arraycopy(all, usable, pending, 0, rem);
        pendingLen = rem;

        String s = new String(all, 0, usable, StandardCharsets.UTF_8);
        for (int i = 0; i < s.length(); i++) {
            handleChar(s.charAt(i));
        }
        flushDirty();
    }

    private static int completeUtf8(byte[] a, int n) {
        int i = 0;
        while (i < n) {
            int b = a[i] & 0xFF;
            int need;
            if (b < 0x80) need = 1;
            else if ((b & 0xE0) == 0xC0) need = 2;
            else if ((b & 0xF0) == 0xE0) need = 3;
            else if ((b & 0xF8) == 0xF0) need = 4;
            else {
                i++;
                continue;
            }
            if (i + need > n) break;
            i += need;
        }
        return i;
    }

    /** wcwidth 简化版：返回 0（组合/零宽）、1 或 2（CJK/emoji 等宽字符） */
    private static int wcwidth(int cp) {
        if (cp == 0) return 0;
        if (cp < 32 || (cp >= 0x7f && cp < 0xa0)) return 0;
        /* 组合字符 */
        if ((cp >= 0x0300 && cp <= 0x036F) || (cp >= 0x1AB0 && cp <= 0x1AFF)
                || (cp >= 0x1DC0 && cp <= 0x1DFF) || (cp >= 0x20D0 && cp <= 0x20FF)
                || (cp >= 0xFE20 && cp <= 0xFE2F) || cp == 0x200B || cp == 0x200C || cp == 0x200D
                || cp == 0xFEFF)
            return 0;
        /* 宽字符：CJK 及全角/假名/韩文/emoji */
        if ((cp >= 0x1100 && cp <= 0x115F) || (cp >= 0x2E80 && cp <= 0x303E)
                || (cp >= 0x3041 && cp <= 0x33FF) || (cp >= 0x3400 && cp <= 0x4DBF)
                || (cp >= 0x4E00 && cp <= 0x9FFF) || (cp >= 0xA000 && cp <= 0xA4CF)
                || (cp >= 0xAC00 && cp <= 0xD7A3) || (cp >= 0xF900 && cp <= 0xFAFF)
                || (cp >= 0xFE30 && cp <= 0xFE4F) || (cp >= 0xFF00 && cp <= 0xFF60)
                || (cp >= 0xFFE0 && cp <= 0xFFE6) || (cp >= 0x1F300 && cp <= 0x1FAFF)
                || (cp >= 0x20000 && cp <= 0x3FFFD))
            return 2;
        return 1;
    }

    private void handleChar(char c) {
        switch (state) {
            case ST_NORMAL:
                if (c == 0x1b) {
                    state = ST_ESC;
                } else if (c == '\r') {
                    cx = 0;
                } else if (c == '\n') {
                    lineFeed(1);
                    markDirtyRow(cy);
                } else if (c == '\b') {
                    if (cx > 0) cx--;
                } else if (c == '\t') {
                    cx = Math.min(cols - 1, (cx / 8 + 1) * 8);
                } else if (c >= 0x20) {
                    put(c);
                }
                return;

            case ST_ESC:
                if (c == '[') {
                    csi.setLength(0);
                    state = ST_CSI;
                } else if (c == ']') {
                    state = ST_OSC;
                } else if (c == '(' || c == ')' || c == '*' || c == '+' || c == '#') {
                    state = ST_SKIP;
                } else if (c == '7') { /* DECSC */
                    savedCx = cx;
                    savedCy = cy;
                    state = ST_NORMAL;
                } else if (c == '8') { /* DECRC */
                    cx = clamp(savedCx, 0, cols - 1);
                    cy = clamp(savedCy, 0, rows - 1);
                    state = ST_NORMAL;
                } else if (c == 'D') { /* IND */
                    lineFeed(1);
                    state = ST_NORMAL;
                } else if (c == 'M') { /* RI */
                    reverseIndex();
                    state = ST_NORMAL;
                } else if (c == 'E') { /* NEL */
                    cx = 0;
                    lineFeed(1);
                    state = ST_NORMAL;
                } else if (c == 'c') { /* RIS */
                    resetTerminal();
                    state = ST_NORMAL;
                } else {
                    state = ST_NORMAL;
                }
                return;

            case ST_SKIP:
                state = ST_NORMAL;
                return;

            case ST_CSI:
                if (c >= 0x40 && c <= 0x7E) {
                    dispatchCsi(csi.toString(), c);
                    state = ST_NORMAL;
                } else if (csi.length() < 128) {
                    csi.append(c);
                }
                return;

            case ST_OSC:
                if (c == 0x07) state = ST_NORMAL;
                else if (c == 0x1b) state = ST_OSC_ESC;
                return;

            case ST_OSC_ESC:
                state = (c == '\\') ? ST_NORMAL : ST_OSC;
                return;

            default:
                state = ST_NORMAL;
        }
    }

    private void resetTerminal() {
        altActive = false;
        curFg = DEFAULT_FG_RGB;
        curBg = DEFAULT_BG_RGB;
        curBold = curUnderline = curInverse = false;
        cursorVisible = true;
        bracketedPaste = false;
        mouseMode = 0;
        mouseSgr = false;
        scrollTop = 0;
        scrollBottom = rows - 1;
        clearAll();
        markAllDirty();
    }

    private void pushScrollLine(int r) {
        if (r < 0 || r >= rows || ch == null) return;
        TkvScrollback.Line l = new TkvScrollback.Line(cols);
        System.arraycopy(ch[r], 0, l.ch, 0, cols);
        System.arraycopy(fg[r], 0, l.fg, 0, cols);
        System.arraycopy(bg[r], 0, l.bg, 0, cols);
        System.arraycopy(bold[r], 0, l.bold, 0, cols);
        System.arraycopy(underline[r], 0, l.under, 0, cols);
        System.arraycopy(inverse[r], 0, l.inv, 0, cols);
        scrollback.push(l);
    }

    /** 重置终端并清空回滚/选区/滚动偏移 */
    public synchronized void resetAll() {
        resetTerminal();
        scrollback.clear();
        scrollOffset = 0;
        selMode = false;
        selL0 = selL1 = -1;
        markAllDirty();
        postInvalidate();
    }

    /** 清空回滚缓冲并回到实时视图 */
    public synchronized void clearScrollback() {
        scrollback.clear();
        scrollOffset = 0;
        selMode = false;
        selL0 = selL1 = -1;
        invalidate();
    }

    public int getScrollbackSize() {
        return scrollback.size();
    }

    public int getScrollOffset() {
        return scrollOffset;
    }

    public void scrollToBottom() {
        if (scrollOffset == 0) return;
        scrollOffset = 0;
        invalidate();
    }

    /** d>0 表示查看更早的历史行（手指上滑） */
    public void scrollByLines(int d) {
        int n = clamp(scrollOffset + d, 0, scrollback.size());
        if (n == scrollOffset) return;
        scrollOffset = n;
        invalidate();
    }

    private int lineIndexForViewRow(int vr) {
        return scrollback.size() - scrollOffset + vr;
    }

    private int[] lineCells(int li) {
        int hist = scrollback.size();
        if (li < 0) return null;
        if (li < hist) {
            TkvScrollback.Line l = scrollback.get(li);
            return l == null ? null : l.ch;
        }
        int r = li - hist;
        if (r < 0 || r >= rows || ch == null) return null;
        return ch[r];
    }

    private static boolean isWordCell(int[] cells, int c) {
        if (c < 0 || c >= cells.length) return false;
        int cp = cells[c];
        if (cp == 0) return true;
        return cp > 0x20 && cp != 0x7F;
    }

    private void drawHistoryLine(Canvas canvas, TkvScrollback.Line l, float baseline) {
        if (l == null) return;
        int n = Math.min(cols, l.ch.length);
        for (int c = 0; c < n; ) {
            int cp = l.ch[c];
            if (cp == 0 || cp == ' ') {
                c++;
                continue;
            }
            int width = (c + 1 < n && l.ch[c + 1] == 0) ? 2 : 1;
            if (cp < 0x20 || cp == 0x7F) cp = ' ';
            int fgc = l.inv[c] ? l.bg[c] : l.fg[c];
            drawRun(canvas, 0, c, new String(Character.toChars(cp)), fgc, l.bold[c], l.under[c], baseline);
            c += width;
        }
    }

    private void drawSelectionRow(Canvas canvas, int lineIdx, float top) {
        if (selL0 < 0 || selL1 < 0) return;
        int a0 = Math.min(selL0, selL1), b0 = Math.max(selL0, selL1);
        if (lineIdx < a0 || lineIdx > b0) return;
        int ca, cb;
        if (selL0 <= selL1) {
            ca = (lineIdx == selL0) ? selC0 : 0;
            cb = (lineIdx == selL1) ? selC1 : cols - 1;
        } else {
            ca = (lineIdx == selL1) ? selC1 : 0;
            cb = (lineIdx == selL0) ? selC0 : cols - 1;
        }
        if (ca < 0) ca = 0;
        if (cb >= cols) cb = cols - 1;
        if (cb < ca) return;
        bgPaint.setColor(0x553DDC84);
        canvas.drawRect(padX + ca * charW, top, padX + (cb + 1) * charW, top + cellH, bgPaint);
    }

    private void copySelection() {
        if (selL0 < 0 || selL1 < 0) return;
        int hist = scrollback.size();
        int a = Math.min(selL0, selL1);
        int b = Math.max(selL0, selL1);
        if (b < 0 || a >= hist + rows) return;
        int[][] rowsCh = new int[b - a + 1][];
        for (int i = a; i <= b; i++) {
            int[] cells = lineCells(i);
            rowsCh[i - a] = cells != null ? cells : new int[cols];
        }
        int r0, c0, r1, c1;
        if (selL0 <= selL1) {
            r0 = selL0 - a; c0 = selC0; r1 = selL1 - a; c1 = selC1;
        } else {
            r0 = selL1 - a; c0 = selC1; r1 = selL0 - a; c1 = selC0;
        }
        String text = TkvScrollback.extractSelection(rowsCh, r0, c0, r1, c1);
        if (text.isEmpty()) return;
        try {
            ClipboardManager cm = (ClipboardManager) getContext().getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("tkv", text));
                Toast.makeText(getContext(), "已复制 " + text.length() + " 字符", Toast.LENGTH_SHORT).show();
            }
        } catch (Throwable ignored) {
        }
    }

    private void put(int cp) {
        int w = wcwidth(cp);
        if (w == 0) return; /* 组合字符/零宽：忽略（简化） */
        if (w == 2 && cx == cols - 1) {
            /* 宽字符放不下最后一行：换到下一行 */
            cx = 0;
            lineFeed(1);
        }
        if (cx >= cols) {
            cx = 0;
            lineFeed(1);
        }
        if (cy < 0) cy = 0;
        if (cy >= rows) cy = rows - 1;
        /* 如果目标格是宽字符的延续格，把前半格清成空格，避免残留 */
        if (ch[cy][cx] == 0 && cx > 0) {
            ch[cy][cx - 1] = ' ';
            markDirtyRow(cy);
        }
        if (w == 2) {
            if (ch[cy][cx] == 0 && cx > 0) ch[cy][cx - 1] = ' ';
            if (cx + 1 < cols && ch[cy][cx + 1] == 0) { /* nothing */ }
            ch[cy][cx] = cp;
            fg[cy][cx] = curFg;
            bg[cy][cx] = curBg;
            bold[cy][cx] = curBold;
            underline[cy][cx] = curUnderline;
            inverse[cy][cx] = curInverse;
            if (cx + 1 < cols) {
                ch[cy][cx + 1] = 0; /* continuation */
                fg[cy][cx + 1] = curFg;
                bg[cy][cx + 1] = curBg;
                bold[cy][cx + 1] = curBold;
                underline[cy][cx + 1] = curUnderline;
                inverse[cy][cx + 1] = curInverse;
            }
            cx += 2;
        } else {
            ch[cy][cx] = cp;
            fg[cy][cx] = curFg;
            bg[cy][cx] = curBg;
            bold[cy][cx] = curBold;
            underline[cy][cx] = curUnderline;
            inverse[cy][cx] = curInverse;
            cx++;
        }
        markDirtyRow(cy);
    }

    private void lineFeed(int n) {
        for (int i = 0; i < n; i++) {
            if (cy == scrollBottom) {
                scrollUpRegion(1);
            } else if (cy < rows - 1) {
                cy++;
            } else {
                scrollUpRegion(1);
            }
        }
        markDirtyRow(cy);
    }

    private void reverseIndex() {
        if (cy == scrollTop) scrollDownRegion(1);
        else if (cy > 0) cy--;
        markDirtyRow(cy);
    }

    /** 在滚动区域内上滚 n 行（丢顶行、底部补空行） */
    private void scrollUpRegion(int n) {
        int top = clamp(scrollTop, 0, rows - 1);
        int bot = clamp(scrollBottom, 0, rows - 1);
        if (bot < top) { top = 0; bot = rows - 1; }
        if (n > bot - top + 1) n = bot - top + 1;
        if (top == 0 && bot == rows - 1 && !altActive) {
            for (int k = 0; k < n; k++) pushScrollLine(k);
            scrollOffset += n;
            if (scrollOffset > scrollback.size()) scrollOffset = scrollback.size();
        }
        for (int r = top; r + n <= bot; r++) {
            System.arraycopy(ch[r + n], 0, ch[r], 0, cols);
            System.arraycopy(fg[r + n], 0, fg[r], 0, cols);
            System.arraycopy(bg[r + n], 0, bg[r], 0, cols);
            System.arraycopy(bold[r + n], 0, bold[r], 0, cols);
            System.arraycopy(underline[r + n], 0, underline[r], 0, cols);
            System.arraycopy(inverse[r + n], 0, inverse[r], 0, cols);
        }
        for (int r = bot - n + 1; r <= bot; r++) clearRow(r);
        markDirtyRows(top, bot);
    }

    private void scrollDownRegion(int n) {
        int top = clamp(scrollTop, 0, rows - 1);
        int bot = clamp(scrollBottom, 0, rows - 1);
        if (bot < top) { top = 0; bot = rows - 1; }
        if (n > bot - top + 1) n = bot - top + 1;
        for (int r = bot; r - n >= top; r--) {
            System.arraycopy(ch[r - n], 0, ch[r], 0, cols);
            System.arraycopy(fg[r - n], 0, fg[r], 0, cols);
            System.arraycopy(bg[r - n], 0, bg[r], 0, cols);
            System.arraycopy(bold[r - n], 0, bold[r], 0, cols);
            System.arraycopy(underline[r - n], 0, underline[r], 0, cols);
            System.arraycopy(inverse[r - n], 0, inverse[r], 0, cols);
        }
        for (int r = top; r < top + n; r++) clearRow(r);
        markDirtyRows(top, bot);
    }

    private void switchAlt(boolean on, boolean saveCursor, boolean clearAlt) {
        if (on == altActive) return;
        if (on) {
            /* 保存主屏 */
            chMain = ch; fgMain = fg; bgMain = bg;
            boldMain = bold; underMain = underline; invMain = inverse;
            cxMain = cx; cyMain = cy;
            ch = newGridInt(rows, cols, ' ');
            fg = newGridInt(rows, cols, DEFAULT_FG_RGB);
            bg = newGridInt(rows, cols, DEFAULT_BG_RGB);
            bold = new boolean[rows][cols];
            underline = new boolean[rows][cols];
            inverse = new boolean[rows][cols];
            altActive = true;
            if (clearAlt) {
                cx = 0;
                cy = 0;
            }
            markAllDirty();
        } else {
            if (chMain != null && chMain.length == rows && chMain[0].length == cols) {
                ch = chMain; fg = fgMain; bg = bgMain;
                bold = boldMain; underline = underMain; inverse = invMain;
                cx = cxMain; cy = cyMain;
            } else {
                clearAll();
            }
            altActive = false;
            scrollTop = 0;
            scrollBottom = rows - 1;
            markAllDirty();
        }
        if (saveCursor) { /* 1049：光标已随主屏保存/恢复 */ }
    }

    private void dispatchCsi(String p, char fin) {
        boolean priv = p.startsWith("?");
        if (priv) p = p.substring(1);
        if (p.startsWith(">") || p.startsWith("=") || p.startsWith("!")) {
            /* 其它私有多参序列：忽略 */
            return;
        }
        if (fin == 'm' && !priv) {
            sgr(p);
            return;
        }
        int a = argAt(p, 0, 1);
        int b = argAt(p, 1, 1);
        switch (fin) {
            case 'H':
            case 'f':
                cx = clamp(b - 1, 0, cols - 1);
                cy = clamp(a - 1, 0, rows - 1);
                break;
            case 'A':
                cy = clamp(cy - Math.max(1, a), scrollTop, rows - 1);
                break;
            case 'B':
                cy = clamp(cy + Math.max(1, a), 0, scrollBottom);
                break;
            case 'C':
                cx = clamp(cx + Math.max(1, a), 0, cols - 1);
                break;
            case 'D':
                cx = clamp(cx - Math.max(1, a), 0, cols - 1);
                break;
            case 'E': /* CNL */
                cy = clamp(cy + Math.max(1, a), 0, scrollBottom);
                cx = 0;
                break;
            case 'F': /* CPL */
                cy = clamp(cy - Math.max(1, a), scrollTop, rows - 1);
                cx = 0;
                break;
            case 'G':
            case '`':
                cx = clamp(a - 1, 0, cols - 1);
                break;
            case 'd':
                cy = clamp(a - 1, 0, rows - 1);
                break;
            case 'J':
                clearScreen(a);
                break;
            case 'K':
                clearLine(a);
                break;
            case 'L': /* IL 插入行 */
                insertLines(a);
                break;
            case 'M': /* DL 删除行 */
                deleteLines(a);
                break;
            case '@': /* ICH */
                insertChars(a);
                break;
            case 'P': /* DCH */
                deleteChars(a);
                break;
            case 'X': /* ECH */
                eraseChars(a);
                break;
            case 'S': /* SU */
                scrollUpRegion(Math.max(1, a));
                break;
            case 'T': /* SD */
                scrollDownRegion(Math.max(1, a));
                break;
            case 'r': /* DECSTBM */
                if (!priv) {
                    int top = clamp(a - 1, 0, rows - 1);
                    int bot = clamp(b - 1, 0, rows - 1);
                    if (p.isEmpty()) { top = 0; bot = rows - 1; }
                    if (top < bot) {
                        scrollTop = top;
                        scrollBottom = bot;
                        cx = 0;
                        cy = 0;
                    } else {
                        scrollTop = 0;
                        scrollBottom = rows - 1;
                    }
                }
                break;
            case 's':
                if (!priv) { savedCx = cx; savedCy = cy; }
                break;
            case 'u':
                if (!priv) { cx = clamp(savedCx, 0, cols - 1); cy = clamp(savedCy, 0, rows - 1); }
                break;
            case 'h':
                setMode(p, priv, true);
                break;
            case 'l':
                setMode(p, priv, false);
                break;
            default:
                break;
        }
    }

    private void setMode(String p, boolean priv, boolean on) {
        if (!priv) return;
        String[] parts = p.split(";");
        for (String part : parts) {
            int v = parseIntSafe(part, 0);
            switch (v) {
                case 25:
                    cursorVisible = on;
                    break;
                case 47:
                    switchAlt(on, false, false);
                    break;
                case 1047:
                    switchAlt(on, false, true);
                    break;
                case 1049:
                    if (on) {
                        savedCx = cx;
                        savedCy = cy;
                        switchAlt(true, true, true);
                    } else {
                        switchAlt(false, true, false);
                        cx = clamp(savedCx, 0, cols - 1);
                        cy = clamp(savedCy, 0, rows - 1);
                    }
                    break;
                case 1000:
                    mouseMode = on ? 1000 : (mouseMode == 1000 ? 0 : mouseMode);
                    break;
                case 1002:
                case 1003:
                    mouseMode = on ? v : (mouseMode == v ? 0 : mouseMode);
                    break;
                case 1006:
                    mouseSgr = on;
                    break;
                case 2004:
                    bracketedPaste = on;
                    break;
                default:
                    break;
            }
        }
    }

    private void clearScreen(int mode) {
        if (mode == 2 || mode == 3) {
            clearAll();
            markAllDirty();
            return;
        }
        if (mode == 0) {
            clearLine(0);
            for (int r = cy + 1; r < rows; r++) clearRow(r);
        } else if (mode == 1) {
            for (int r = 0; r < cy; r++) clearRow(r);
            clearLine(1);
        }
    }

    private void clearLine(int mode) {
        if (cy < 0 || cy >= rows) return;
        int from = 0;
        int to = cols - 1;
        if (mode == 0) {
            from = cx;
        } else if (mode == 1) {
            to = cx;
        }
        from = clamp(from, 0, cols - 1);
        to = clamp(to, 0, cols - 1);
        for (int c = from; c <= to; c++) {
            ch[cy][c] = ' ';
            fg[cy][c] = DEFAULT_FG_RGB;
            bg[cy][c] = DEFAULT_BG_RGB;
            bold[cy][c] = false;
            underline[cy][c] = false;
            inverse[cy][c] = false;
        }
        markDirtyRow(cy);
    }

    private void insertLines(int n) {
        if (cy < scrollTop || cy > scrollBottom) return;
        int bot = scrollBottom;
        int top = cy;
        if (n > bot - top + 1) n = bot - top + 1;
        for (int r = bot; r - n >= top; r--) {
            System.arraycopy(ch[r - n], 0, ch[r], 0, cols);
            System.arraycopy(fg[r - n], 0, fg[r], 0, cols);
            System.arraycopy(bg[r - n], 0, bg[r], 0, cols);
            System.arraycopy(bold[r - n], 0, bold[r], 0, cols);
            System.arraycopy(underline[r - n], 0, underline[r], 0, cols);
            System.arraycopy(inverse[r - n], 0, inverse[r], 0, cols);
        }
        for (int r = top; r < top + n; r++) clearRow(r);
        markDirtyRows(top, bot);
    }

    private void deleteLines(int n) {
        if (cy < scrollTop || cy > scrollBottom) return;
        int bot = scrollBottom;
        int top = cy;
        if (n > bot - top + 1) n = bot - top + 1;
        for (int r = top; r + n <= bot; r++) {
            System.arraycopy(ch[r + n], 0, ch[r], 0, cols);
            System.arraycopy(fg[r + n], 0, fg[r], 0, cols);
            System.arraycopy(bg[r + n], 0, bg[r], 0, cols);
            System.arraycopy(bold[r + n], 0, bold[r], 0, cols);
            System.arraycopy(underline[r + n], 0, underline[r], 0, cols);
            System.arraycopy(inverse[r + n], 0, inverse[r], 0, cols);
        }
        for (int r = bot - n + 1; r <= bot; r++) clearRow(r);
        markDirtyRows(top, bot);
    }

    private void insertChars(int n) {
        if (cy < 0 || cy >= rows) return;
        if (n < 1) n = 1;
        if (n > cols - cx) n = cols - cx;
        for (int c = cols - 1; c >= cx + n; c--) {
            ch[cy][c] = ch[cy][c - n];
            fg[cy][c] = fg[cy][c - n];
            bg[cy][c] = bg[cy][c - n];
            bold[cy][c] = bold[cy][c - n];
            underline[cy][c] = underline[cy][c - n];
            inverse[cy][c] = inverse[cy][c - n];
        }
        for (int c = cx; c < cx + n && c < cols; c++) {
            ch[cy][c] = ' ';
            fg[cy][c] = DEFAULT_FG_RGB;
            bg[cy][c] = DEFAULT_BG_RGB;
            bold[cy][c] = false;
            underline[cy][c] = false;
            inverse[cy][c] = false;
        }
        markDirtyRow(cy);
    }

    private void deleteChars(int n) {
        if (cy < 0 || cy >= rows) return;
        if (n < 1) n = 1;
        if (n > cols - cx) n = cols - cx;
        for (int c = cx; c + n < cols; c++) {
            ch[cy][c] = ch[cy][c + n];
            fg[cy][c] = fg[cy][c + n];
            bg[cy][c] = bg[cy][c + n];
            bold[cy][c] = bold[cy][c + n];
            underline[cy][c] = underline[cy][c + n];
            inverse[cy][c] = inverse[cy][c + n];
        }
        for (int c = cols - n; c < cols; c++) {
            if (c < 0) continue;
            ch[cy][c] = ' ';
            fg[cy][c] = DEFAULT_FG_RGB;
            bg[cy][c] = DEFAULT_BG_RGB;
            bold[cy][c] = false;
            underline[cy][c] = false;
            inverse[cy][c] = false;
        }
        markDirtyRow(cy);
    }

    private void eraseChars(int n) {
        if (cy < 0 || cy >= rows) return;
        if (n < 1) n = 1;
        for (int c = cx; c < cx + n && c < cols; c++) {
            ch[cy][c] = ' ';
            fg[cy][c] = DEFAULT_FG_RGB;
            bg[cy][c] = DEFAULT_BG_RGB;
            bold[cy][c] = false;
            underline[cy][c] = false;
            inverse[cy][c] = false;
        }
        markDirtyRow(cy);
    }

    private void sgr(String p) {
        if (p.isEmpty()) {
            curFg = DEFAULT_FG_RGB;
            curBg = DEFAULT_BG_RGB;
            curBold = curUnderline = curInverse = false;
            return;
        }
        String[] parts = p.split(";");
        int i = 0;
        while (i < parts.length) {
            int v = parseIntSafe(parts[i], 0);
            if (v == 0) {
                curFg = DEFAULT_FG_RGB;
                curBg = DEFAULT_BG_RGB;
                curBold = curUnderline = curInverse = false;
            } else if (v == 1) {
                curBold = true;
            } else if (v == 4) {
                curUnderline = true;
            } else if (v == 7) {
                curInverse = true;
            } else if (v == 22) {
                curBold = false;
            } else if (v == 24) {
                curUnderline = false;
            } else if (v == 27) {
                curInverse = false;
            } else if (v >= 30 && v <= 37) {
                curFg = PALETTE16[v - 30];
            } else if (v == 39) {
                curFg = DEFAULT_FG_RGB;
            } else if (v >= 40 && v <= 47) {
                curBg = PALETTE16[v - 40];
            } else if (v == 49) {
                curBg = DEFAULT_BG_RGB;
            } else if (v >= 90 && v <= 97) {
                curFg = PALETTE16[v - 90 + 8];
            } else if (v >= 100 && v <= 107) {
                curBg = PALETTE16[v - 100 + 8];
            } else if (v == 38 || v == 48) {
                if (i + 1 < parts.length) {
                    int mode = parseIntSafe(parts[i + 1], 0);
                    if (mode == 5) {
                        if (i + 2 < parts.length) {
                            int idx = clamp(parseIntSafe(parts[i + 2], 7), 0, 255);
                            if (v == 38) curFg = PALETTE256[idx]; else curBg = PALETTE256[idx];
                        }
                        i += 2;
                    } else if (mode == 2) {
                        if (i + 4 < parts.length) {
                            int r = clamp(parseIntSafe(parts[i + 2], 255), 0, 255);
                            int g = clamp(parseIntSafe(parts[i + 3], 255), 0, 255);
                            int b = clamp(parseIntSafe(parts[i + 4], 255), 0, 255);
                            int col = 0xFF000000 | (r << 16) | (g << 8) | b;
                            if (v == 38) curFg = col; else curBg = col;
                        }
                        i += 4;
                    }
                }
            }
            i++;
        }
    }

    private static int argAt(String p, int idx, int def) {
        if (p.isEmpty()) return def;
        String[] parts = p.split(";");
        if (idx >= parts.length) return def;
        return parseIntSafe(parts[idx], def);
    }

    private static int parseIntSafe(String s, int def) {
        if (s == null || s.isEmpty()) return def;
        try {
            return Integer.parseInt(s);
        } catch (Exception e) {
            return def;
        }
    }

    private static int clamp(int v, int lo, int hi) {
        if (v < lo) return lo;
        if (v > hi) return hi;
        return v;
    }

    /* ---------------- 布局 ---------------- */

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        if (w <= 0 || h <= 0) return;
        charW = textPaint.measureText("M");
        if (charW < 1f) charW = 1f;
        Paint.FontMetrics fm = textPaint.getFontMetrics();
        ascent = fm.ascent;
        descent = fm.descent;
        cellH = (-ascent) + descent + 4f;

        int nc = (int) ((w - padX * 2) / charW);
        int nr = (int) ((h - padY * 2) / cellH);
        nc = clamp(nc, 20, 400);
        nr = clamp(nr, 5, 200);
        if (nc != cols || nr != rows) {
            resizeGrid(nr, nc); // 保留已有内容，绝不清屏
            if (resizeListener != null) {
                resizeListener.onResize(rows, cols);
            }
        }
    }

    /* ---------------- 鼠标上报 ---------------- */

    private int lastMouseCol = -1;
    private int lastMouseRow = -1;

    private void sendMouse(int btn, int col, int row, boolean release) {
        if (outputSink == null) return;
        String seq;
        if (mouseSgr) {
            seq = "\u001b[<" + btn + ";" + (col + 1) + ";" + (row + 1) + (release ? "m" : "M");
        } else {
            int cb = btn + 32;
            int x = col + 33;
            int y = row + 33;
            seq = "\u001b[M" + (char) cb + (char) x + (char) y;
        }
        byte[] b = seq.getBytes(StandardCharsets.UTF_8);
        outputSink.send(b, b.length);
    }

    private boolean cellFromTouch(float x, float y, int[] out) {
        int col = (int) ((x - padX) / charW);
        int row = (int) ((y - padY) / cellH);
        if (col < 0 || col >= cols || row < 0 || row >= rows) return false;
        out[0] = col;
        out[1] = row;
        return true;
    }

    @Override
    public boolean onTouchEvent(MotionEvent ev) {
        if (mouseMode != 0 && outputSink != null) {
            int[] cell = new int[2];
            if (!cellFromTouch(ev.getX(), ev.getY(), cell)) return true;
            switch (ev.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    sendMouse(0, cell[0], cell[1], false);
                    lastMouseCol = cell[0];
                    lastMouseRow = cell[1];
                    return true;
                case MotionEvent.ACTION_MOVE:
                    if (mouseMode >= 1002 && (cell[0] != lastMouseCol || cell[1] != lastMouseRow)) {
                        sendMouse(32, cell[0], cell[1], false); /* drag */
                        lastMouseCol = cell[0];
                        lastMouseRow = cell[1];
                    }
                    return true;
                case MotionEvent.ACTION_UP:
                    sendMouse(0, cell[0], cell[1], true);
                    return true;
                default:
                    return true;
            }
        }
        final float x = ev.getX(), y = ev.getY();
        int[] cell = new int[2];
        switch (ev.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                downX = x;
                downY = y;
                lastY = y;
                scrollAccum = 0f;
                moved = false;
                lpFired = false;
                lpPending = true;
                postDelayed(longPressRunnable, 420);
                return true;

            case MotionEvent.ACTION_MOVE: {
                float dx = Math.abs(x - downX);
                float dyAbs = Math.abs(y - downY);
                if (!moved && (dx > 12f || dyAbs > 12f)) {
                    moved = true;
                    lpPending = false;
                    removeCallbacks(longPressRunnable);
                }
                if (selMode) {
                    if (cellFromTouch(x, y, cell)) {
                        selL1 = lineIndexForViewRow(cell[1]);
                        selC1 = cell[0];
                        invalidate();
                    }
                    return true;
                }
                if (moved) {
                    scrollAccum += (lastY - y);
                    lastY = y;
                    int steps = (int) (scrollAccum / cellH);
                    if (steps != 0) {
                        scrollAccum -= steps * cellH;
                        scrollByLines(steps);
                    }
                }
                return true;
            }

            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_CANCEL:
                lpPending = false;
                removeCallbacks(longPressRunnable);
                if (selMode) {
                    if (ev.getActionMasked() == MotionEvent.ACTION_UP) copySelection();
                    selMode = false;
                    selL0 = selL1 = -1;
                    invalidate();
                    return true;
                }
                if (!moved && !lpFired && ev.getActionMasked() == MotionEvent.ACTION_UP) {
                    if (scrollOffset > 0) scrollToBottom();
                    else performClick();
                }
                return true;

            default:
                return true;
        }
    }

    /* ---------------- 绘制 ---------------- */

    @Override
    protected synchronized void onDraw(Canvas canvas) {
        canvas.drawColor(DEFAULT_BG_RGB);
        if (ch == null) return;

        int hist = scrollback.size();
        int startLine = hist - scrollOffset;
        if (startLine < 0) startLine = 0;
        for (int vr = 0; vr < rows; vr++) {
            int li = startLine + vr;
            float top = padY + vr * cellH;
            float baseline = top - ascent;
            if (li < hist) {
                drawHistoryLine(canvas, scrollback.get(li), baseline);
                drawSelectionRow(canvas, li, top);
                continue;
            }
            int r = li - hist;
            if (r < 0 || r >= rows) continue;

            /* 背景段（按颜色分段） */
            int c = 0;
            while (c < cols) {
                int col = bg[r][c];
                if (inverse[r][c]) col = fg[r][c];
                int s = c;
                while (c < cols) {
                    int ccol = inverse[r][c] ? fg[r][c] : bg[r][c];
                    if (ccol != col) break;
                    c++;
                }
                if (col != DEFAULT_BG_RGB) {
                    bgPaint.setColor(col);
                    canvas.drawRect(padX + s * charW, top, padX + c * charW, top + cellH, bgPaint);
                }
            }

            /* 前景：连续的窄字符拼成一段绘制，宽字符单独占 2 格 */
            c = 0;
            StringBuilder run = new StringBuilder();
            int runStart = 0;
            int runFg = 0;
            boolean runBold = false, runUnder = false, runInv = false;
            while (c < cols) {
                int cp = ch[r][c];
                if (cp == 0) { c++; continue; } /* continuation：已随宽字符画过 */
                int width = (c + 1 < cols && ch[r][c + 1] == 0) ? 2 : 1;
                int fgc = inverse[r][c] ? bg[r][c] : fg[r][c];
                boolean bd = bold[r][c], ul = underline[r][c], iv = inverse[r][c];
                boolean wide = width == 2 || cp > 0xFFFF;
                if (!wide && cp == ' ') {
                    if (run.length() > 0) {
                        drawRun(canvas, r, runStart, run.toString(), runFg, runBold, runUnder, baseline);
                        run.setLength(0);
                    }
                    c += 1;
                    continue;
                }
                if (wide) {
                    if (run.length() > 0) {
                        drawRun(canvas, r, runStart, run.toString(), runFg, runBold, runUnder, baseline);
                        run.setLength(0);
                    }
                    String s = new String(Character.toChars(cp));
                    textPaint.setColor(fgc);
                    textPaint.setFakeBoldText(bd);
                    textPaint.setUnderlineText(ul);
                    canvas.drawText(s, padX + c * charW, baseline, textPaint);
                    textPaint.setUnderlineText(false);
                    textPaint.setFakeBoldText(false);
                    c += width;
                    continue;
                }
                if (run.length() == 0) {
                    runStart = c;
                    runFg = fgc;
                    runBold = bd;
                    runUnder = ul;
                } else if (fgc != runFg || bd != runBold || ul != runUnder || iv != runInv) {
                    drawRun(canvas, r, runStart, run.toString(), runFg, runBold, runUnder, baseline);
                    run.setLength(0);
                    runStart = c;
                    runFg = fgc;
                    runBold = bd;
                    runUnder = ul;
                }
                runInv = iv;
                run.append((char) cp);
                c++;
            }
            if (run.length() > 0) {
                drawRun(canvas, r, runStart, run.toString(), runFg, runBold, runUnder, baseline);
            }
            drawSelectionRow(canvas, li, top);
        }

        // 光标（滚动查看历史时隐藏）
        if (scrollOffset == 0 && cursorVisible && cy >= 0 && cy < rows && cx >= 0 && cx < cols) {
            bgPaint.setColor(0xFF3DDC84);
            float left = padX + cx * charW;
            float top = padY + cy * cellH;
            canvas.drawRect(left, top, left + charW, top + cellH - 1f, bgPaint);
        }
    }

    private void drawRun(Canvas canvas, int row, int startCol, String s, int fgColor,
                         boolean isBold, boolean isUnderline, float baseline) {
        if (s.isEmpty()) return;
        textPaint.setColor(fgColor);
        textPaint.setFakeBoldText(isBold);
        textPaint.setUnderlineText(isUnderline);
        canvas.drawText(s, padX + startCol * charW, baseline, textPaint);
        textPaint.setUnderlineText(false);
        textPaint.setFakeBoldText(false);
    }
}
