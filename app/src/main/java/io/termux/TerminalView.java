package io.termux;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.util.AttributeSet;
import android.util.TypedValue;
import android.view.View;

import java.nio.charset.StandardCharsets;

/**
 * 极简 VT100/ANSI 终端视图（纯原生 View + Canvas，无 AndroidX 依赖）
 * 支持：SGR 颜色/粗体、光标定位 H/f、清屏 J、清行 K、CUAD、隐藏光标、OSC 忽略、UTF-8
 */
public class TerminalView extends View {

    public interface ResizeListener {
        void onResize(int rows, int cols);
    }

    private static final int DEFAULT_FG = 7;
    private static final int DEFAULT_BG = 0;
    private static final int BACKGROUND = 0xFF0B0B0B;

    private static final int[] PALETTE = {
            0xFF0B0B0B, 0xFFCD3131, 0xFF0DBC79, 0xFFE5E510, 0xFF2472C8, 0xFFBC3FBC, 0xFF11A8CD, 0xFFE5E5E5,
            0xFF666666, 0xFFF14C4C, 0xFF23D18B, 0xFFF5F543, 0xFF3B8EEA, 0xFFD670D6, 0xFF29B8DB, 0xFFFFFFFF
    };

    private static final int ST_NORMAL = 0;
    private static final int ST_ESC = 1;
    private static final int ST_CSI = 2;
    private static final int ST_OSC = 3;
    private static final int ST_OSC_ESC = 4;
    private static final int ST_SKIP = 5;

    private int cols = 80;
    private int rows = 24;
    private char[][] buf;
    private byte[][] fg;
    private byte[][] bg;

    private int cx = 0;
    private int cy = 0;
    private int curFg = DEFAULT_FG;
    private int curBg = DEFAULT_BG;
    private boolean cursorVisible = true;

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
        textPaint.setColor(PALETTE[DEFAULT_FG]);
        allocGrid(rows, cols);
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

    private void allocGrid(int r, int c) {
        rows = r;
        cols = c;
        buf = new char[rows][cols];
        fg = new byte[rows][cols];
        bg = new byte[rows][cols];
        clearAll();
    }

    /** 尺寸变化（键盘弹出/收起、切换输入法）时保留已有内容，不清屏 */
    private void resizeGrid(int newRows, int newCols) {
        char[][] nb = new char[newRows][newCols];
        byte[][] nf = new byte[newRows][newCols];
        byte[][] ng = new byte[newRows][newCols];
        for (int r = 0; r < newRows; r++) {
            java.util.Arrays.fill(nb[r], ' ');
            java.util.Arrays.fill(nf[r], (byte) DEFAULT_FG);
            java.util.Arrays.fill(ng[r], (byte) DEFAULT_BG);
        }
        int copyRows = Math.min(rows, newRows);
        int copyCols = Math.min(cols, newCols);
        boolean shrunk = newRows < rows;
        int srcRow0 = shrunk ? (rows - newRows) : 0; // 变矮时保留底部（提示符所在）
        for (int r = 0; r < copyRows; r++) {
            System.arraycopy(buf[srcRow0 + r], 0, nb[r], 0, copyCols);
            System.arraycopy(fg[srcRow0 + r], 0, nf[r], 0, copyCols);
            System.arraycopy(bg[srcRow0 + r], 0, ng[r], 0, copyCols);
        }
        if (shrunk) cy -= srcRow0;
        rows = newRows;
        cols = newCols;
        buf = nb;
        fg = nf;
        bg = ng;
        cx = clamp(cx, 0, cols - 1);
        cy = clamp(cy, 0, rows - 1);
    }

    private void clearAll() {
        for (int r = 0; r < rows; r++) {
            java.util.Arrays.fill(buf[r], ' ');
            java.util.Arrays.fill(fg[r], (byte) DEFAULT_FG);
            java.util.Arrays.fill(bg[r], (byte) DEFAULT_BG);
        }
        cx = 0;
        cy = 0;
    }

    private void clearRow(int r) {
        if (r < 0 || r >= rows) return;
        java.util.Arrays.fill(buf[r], ' ');
        java.util.Arrays.fill(bg[r], (byte) DEFAULT_BG);
    }

    /* ---------------- 输出输入 ---------------- */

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
        postInvalidate();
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

    private void handleChar(char c) {
        switch (state) {
            case ST_NORMAL:
                if (c == 0x1b) {
                    state = ST_ESC;
                } else if (c == '\r') {
                    cx = 0;
                } else if (c == '\n') {
                    lineFeed();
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

    private void put(char c) {
        if (cx >= cols) {
            cx = 0;
            lineFeed();
        }
        if (cy < 0) cy = 0;
        if (cy >= rows) scrollUp();
        buf[cy][cx] = c;
        fg[cy][cx] = (byte) curFg;
        bg[cy][cx] = (byte) curBg;
        cx++;
    }

    private void lineFeed() {
        cy++;
        if (cy >= rows) {
            scrollUp();
            cy = rows - 1;
        }
    }

    private void scrollUp() {
        for (int r = 1; r < rows; r++) {
            System.arraycopy(buf[r], 0, buf[r - 1], 0, cols);
            System.arraycopy(fg[r], 0, fg[r - 1], 0, cols);
            System.arraycopy(bg[r], 0, bg[r - 1], 0, cols);
        }
        clearRow(rows - 1);
    }

    private void dispatchCsi(String p, char fin) {
        boolean priv = p.startsWith("?");
        if (priv) p = p.substring(1);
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
                cy = clamp(cy - Math.max(1, a), 0, rows - 1);
                break;
            case 'B':
                cy = clamp(cy + Math.max(1, a), 0, rows - 1);
                break;
            case 'C':
                cx = clamp(cx + Math.max(1, a), 0, cols - 1);
                break;
            case 'D':
                cx = clamp(cx - Math.max(1, a), 0, cols - 1);
                break;
            case 'G':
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
            case 'h':
                if (priv && a == 25) cursorVisible = true;
                break;
            case 'l':
                if (priv && a == 25) cursorVisible = false;
                break;
            default:
                break;
        }
    }

    private void clearScreen(int mode) {
        if (mode == 2 || mode == 3) {
            clearAll();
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
            buf[cy][c] = ' ';
            bg[cy][c] = (byte) DEFAULT_BG;
        }
    }

    private void sgr(String p) {
        if (p.isEmpty()) {
            curFg = DEFAULT_FG;
            curBg = DEFAULT_BG;
            return;
        }
        String[] parts = p.split(";");
        int i = 0;
        while (i < parts.length) {
            int v = parseIntSafe(parts[i], 0);
            if (v == 0) {
                curFg = DEFAULT_FG;
                curBg = DEFAULT_BG;
            } else if (v >= 30 && v <= 37) {
                curFg = v - 30;
            } else if (v == 39) {
                curFg = DEFAULT_FG;
            } else if (v >= 40 && v <= 47) {
                curBg = v - 40;
            } else if (v == 49) {
                curBg = DEFAULT_BG;
            } else if (v >= 90 && v <= 97) {
                curFg = v - 90 + 8;
            } else if (v >= 100 && v <= 107) {
                curBg = v - 100 + 8;
            } else if (v == 38 || v == 48) {
                if (i + 1 < parts.length) {
                    int mode = parseIntSafe(parts[i + 1], 0);
                    if (mode == 5) {
                        if (i + 2 < parts.length) {
                            int idx = parseIntSafe(parts[i + 2], 7);
                            int col = idx < 16 ? idx : 7;
                            if (v == 38) curFg = col; else curBg = col;
                        }
                        i += 2;
                    } else if (mode == 2) {
                        if (i + 4 < parts.length) {
                            int r = parseIntSafe(parts[i + 2], 255);
                            int g = parseIntSafe(parts[i + 3], 255);
                            int bl = parseIntSafe(parts[i + 4], 255);
                            int col = approxColor(r, g, bl);
                            if (v == 38) curFg = col; else curBg = col;
                        }
                        i += 4;
                    }
                }
            }
            i++;
        }
    }

    private static int approxColor(int r, int g, int b) {
        int best = 0;
        int bestD = Integer.MAX_VALUE;
        for (int i = 1; i < 16; i++) {
            int c = PALETTE[i];
            int dr = ((c >> 16) & 0xFF) - r;
            int dg = ((c >> 8) & 0xFF) - g;
            int db = (c & 0xFF) - b;
            int d = dr * dr + dg * dg + db * db;
            if (d < bestD) {
                bestD = d;
                best = i;
            }
        }
        return best;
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

    /* ---------------- 布局与绘制 ---------------- */

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        textPaint.setTextSize(textSize);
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

    @Override
    protected synchronized void onDraw(Canvas canvas) {
        canvas.drawColor(BACKGROUND);
        if (buf == null) return;

        for (int r = 0; r < rows; r++) {
            float top = padY + r * cellH;
            float baseline = top - ascent;

            // 背景段
            int c = 0;
            while (c < cols) {
                int sg = bg[r][c] & 15;
                int s = c;
                while (c < cols && (bg[r][c] & 15) == sg) c++;
                if (sg != DEFAULT_BG) {
                    bgPaint.setColor(PALETTE[sg]);
                    canvas.drawRect(padX + s * charW, top, padX + c * charW, top + cellH, bgPaint);
                }
            }

            // 前景段
            c = 0;
            while (c < cols) {
                int sf = fg[r][c] & 15;
                int s = c;
                while (c < cols && (fg[r][c] & 15) == sf) c++;
                String seg = String.valueOf(buf[r], s, c - s);
                boolean blank = true;
                for (int i = 0; i < seg.length(); i++) {
                    if (seg.charAt(i) != ' ') {
                        blank = false;
                        break;
                    }
                }
                if (!blank) {
                    textPaint.setColor(PALETTE[sf]);
                    canvas.drawText(seg, padX + s * charW, baseline, textPaint);
                }
            }
        }

        // 光标
        if (cursorVisible && cy >= 0 && cy < rows && cx >= 0 && cx < cols) {
            bgPaint.setColor(0xFF3DDC84);
            float left = padX + cx * charW;
            float top = padY + cy * cellH;
            canvas.drawRect(left, top, left + charW, top + cellH - 1f, bgPaint);
        }
    }
}
