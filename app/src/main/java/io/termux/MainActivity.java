package io.termux;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.util.TypedValue;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputConnectionWrapper;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;

public class MainActivity extends Activity {

    private static final int MATCH = ViewGroup.LayoutParams.MATCH_PARENT;
    private static final int WRAP = ViewGroup.LayoutParams.WRAP_CONTENT;

    private TerminalView term;
    private TextView statusBar;
    private EditText input;
    private volatile TkvProbe probe;
    private TkvDaemon daemon;
    private HorizontalScrollView hotbar;
    private android.content.SharedPreferences prefs;

    private boolean ctrlPending = false;
    private boolean altPending = false;
    private TextView ctrlKey;
    private TextView altKey;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN
                | WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);

        prefs = getSharedPreferences("tkv", MODE_PRIVATE);
        buildUi();

        // 能力探测要 fork 子进程，不能阻塞主线程
        new Thread(new Runnable() {
            @Override
            public void run() {
                TkvProbe pp = null;
                try {
                    pp = TkvProbe.run();
                } catch (Throwable t) {
                    pp = null;
                }
                final TkvProbe p = pp;
                if (p == null) return;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        probe = p;
                        if (statusBar != null) statusBar.setText(probe.shortLine());
                        writeEnvFiles(); // 探测结果出来后刷新 .tkv-status
                    }
                });
            }
        }, "tkv-probe").start();
        File home = getFilesDir();
        ensureRootfs(home);
        installCli();
        writeEnvFiles();

        TkvBridge.start(this);
        startTkvService();

        daemon = TkvDaemon.get(this);
        byte[] snap = daemon.snapshot();
        if (snap.length > 0) {
            term.feed(snap, snap.length);
        }
        daemon.setSink(new TkvDaemon.Sink() {
            @Override
            public void onOutput(byte[] b, int n) {
                term.feed(b, n);
            }

            @Override
            public void onExit(final int code) {
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        String line = probe != null ? probe.shortLine() : "TKV";
                        statusBar.setText(line + " · session exited(" + code + ")");
                    }
                });
            }
        });
        // 鼠标上报等视图产生的输入也要回到 PTY
        term.setOutputSink(new TerminalView.OutputSink() {
            @Override
            public void send(byte[] data, int len) {
                if (daemon != null) daemon.write(new String(data, 0, len, java.nio.charset.StandardCharsets.UTF_8));
            }
        });
        if (!daemon.isAlive()) {
            daemon.start(new String[] { "/system/bin/sh", "-i" }, shellEnv(),
                    home.getAbsolutePath(), term.getRows(), term.getCols());
        }
        daemon.resize(term.getRows(), term.getCols());
        statusBar.setText("termux · TKV");

        term.postDelayed(new Runnable() {
            @Override
            public void run() {
                showKeyboard();
            }
        }, 400);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0xFF0B0B0B);

        statusBar = new TextView(this);
        statusBar.setTextColor(0xFF3DDC84);
        statusBar.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        statusBar.setTypeface(Typeface.MONOSPACE);
        statusBar.setPadding(dp(10), dp(6), dp(10), dp(2));
        statusBar.setSingleLine(false);
        root.addView(statusBar, new LinearLayout.LayoutParams(MATCH, WRAP));

        term = new TerminalView(this);
        term.setResizeListener(new TerminalView.ResizeListener() {
            @Override
            public void onResize(int rows, int cols) {
                if (daemon != null) daemon.resize(rows, cols);
            }
        });
        root.addView(term, new LinearLayout.LayoutParams(MATCH, 0, 1f));

        HorizontalScrollView hs = new HorizontalScrollView(this);
        hs.setHorizontalScrollBarEnabled(false);
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setPadding(dp(4), 0, dp(4), 0);

        addKey(bar, "ESC", "\u001b", null);
        ctrlKey = addKey(bar, "CTRL", null, new Runnable() {
            @Override
            public void run() {
                ctrlPending = !ctrlPending;
                ctrlKey.setTextColor(ctrlPending ? 0xFF3DDC84 : 0xFFE6E6E6);
            }
        });
        altKey = addKey(bar, "ALT", null, new Runnable() {
            @Override
            public void run() {
                altPending = !altPending;
                altKey.setTextColor(altPending ? 0xFF3DDC84 : 0xFFE6E6E6);
            }
        });
        addKey(bar, "TAB", "\t", null);
        addKey(bar, "-", "-", null);
        addKey(bar, "/", "/", null);
        addKey(bar, "|", "|", null);
        addKey(bar, "~", "~", null);
        addKey(bar, "\u2191", "\u001b[A", null);
        addKey(bar, "\u2193", "\u001b[B", null);
        addKey(bar, "\u2192", "\u001b[C", null);
        addKey(bar, "\u2190", "\u001b[D", null);
        addKey(bar, "\u23ce", "\r", null);
        addKey(bar, "\u232b", "\u007f", null);

        hs.addView(bar);
        hotbar = hs;
        if (prefs != null) {
            final int savedX = prefs.getInt("hotbar_x", 0);
            hs.post(new Runnable() {
                @Override
                public void run() {
                    if (hotbar != null) hotbar.scrollTo(savedX, 0);
                }
            });
        }
        root.addView(hs, new LinearLayout.LayoutParams(MATCH, WRAP));

        input = new EditText(this) {
            @Override
            public InputConnection onCreateInputConnection(EditorInfo outAttrs) {
                InputConnection base = super.onCreateInputConnection(outAttrs);
                outAttrs.inputType = InputType.TYPE_CLASS_TEXT
                        | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                        | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
                outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN
                        | EditorInfo.IME_FLAG_NO_EXTRACT_UI;
                if (base == null) return null;
                // 输入法事件直接转给 PTY：组合中的字符（拼音/预编辑）不发，只发提交后的文字
                return new InputConnectionWrapper(base, true) {
                    @Override
                    public boolean commitText(CharSequence text, int newCursorPosition) {
                        if (text != null) {
                            String t = text.toString();
                            if (term != null && term.isBracketedPaste() && t.length() > 1) {
                                send("\u001b[200~" + t + "\u001b[201~");
                            } else {
                                send(t);
                            }
                        }
                        return true;
                    }

                    @Override
                    public boolean setComposingText(CharSequence text, int newCursorPosition) {
                        return true;
                    }

                    @Override
                    public boolean finishComposingText() {
                        return true;
                    }

                    @Override
                    public boolean deleteSurroundingText(int beforeLength, int afterLength) {
                        int n = beforeLength + afterLength;
                        for (int i = 0; i < n; i++) send("\u007f");
                        return true;
                    }

                    @Override
                    public boolean deleteSurroundingTextInCodePoints(int beforeLength, int afterLength) {
                        int n = beforeLength + afterLength;
                        for (int i = 0; i < n; i++) send("\u007f");
                        return true;
                    }

                    @Override
                    public boolean sendKeyEvent(KeyEvent event) {
                        if (event != null && event.getAction() == KeyEvent.ACTION_DOWN) {
                            int kc = event.getKeyCode();
                            if (kc == KeyEvent.KEYCODE_DEL) {
                                send("\u007f");
                                return true;
                            }
                            if (kc == KeyEvent.KEYCODE_ENTER || kc == KeyEvent.KEYCODE_NUMPAD_ENTER) {
                                send("\r");
                                return true;
                            }
                            if (kc == KeyEvent.KEYCODE_TAB) {
                                send("\t");
                                return true;
                            }
                            int uni = event.getUnicodeChar(event.getMetaState());
                            if (uni >= 0x20) {
                                send(String.valueOf((char) uni));
                                return true;
                            }
                        }
                        return true;
                    }

                    @Override
                    public boolean performEditorAction(int actionCode) {
                        send("\r");
                        return true;
                    }
                };
            }
        };
        input.setBackgroundColor(0x00000000);
        input.setTextColor(0x00000000);
        input.setCursorVisible(false);
        input.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setSingleLine(false);
        input.setLayoutParams(new LinearLayout.LayoutParams(1, 1));
        root.addView(input, new LinearLayout.LayoutParams(1, 1));

        setContentView(root);

        term.setFocusable(true);
        term.setClickable(true);
        term.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showKeyboard();
            }
        });
    }

    private TextView addKey(LinearLayout bar, String label, final String toSend, Runnable action) {
        final TextView v = new TextView(this);
        v.setText(label);
        v.setTextColor(0xFFE6E6E6);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        v.setTypeface(Typeface.MONOSPACE);
        v.setPadding(dp(10), dp(7), dp(10), dp(7));
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(0xFF1E1E1E);
        gd.setCornerRadius(dp(6));
        v.setBackground(gd);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(WRAP, WRAP);
        lp.setMargins(dp(3), dp(4), dp(3), dp(4));
        v.setLayoutParams(lp);
        v.setClickable(true);
        v.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View x) {
                if (action != null) {
                    action.run();
                } else if (toSend != null) {
                    send(toSend);
                }
            }
        });
        bar.addView(v);
        return v;
    }

    private void send(String s) {
        if (daemon == null || s == null || s.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\n') c = '\r';
            if (ctrlPending && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) {
                c = (char) ((c | 0x20) - 'a' + 1);
                ctrlPending = false;
                ctrlKey.setTextColor(0xFFE6E6E6);
            } else if (altPending) {
                sb.append('\u001b');
                altPending = false;
                altKey.setTextColor(0xFFE6E6E6);
            }
            sb.append(c);
        }
        daemon.write(sb.toString());
    }

    private void showKeyboard() {
        input.requestFocus();
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.showSoftInput(input, InputMethodManager.SHOW_IMPLICIT);
        }
    }

    private String[] shellEnv() {
        String homePath = getFilesDir().getAbsolutePath();
        return new String[] {
                "HOME=" + homePath,
                "PREFIX=" + homePath + "/usr",
                "TMPDIR=" + homePath + "/tmp",
                "PATH=/system/bin:/system/xbin:" + homePath + "/bin",
                "TERM=xterm-256color",
                "ENV=" + homePath + "/.tkvenv",
                "TKV_TIER=" + (probe != null ? probe.tierName() : "unknown"),
                "TKV_PRELOAD=" + homePath + "/libtkvexec.so",
                "LANG=C.UTF-8"
        };
    }

    private void ensureRootfs(File home) {
        try {
            File root = new File(home, "rootfs");
            new File(root, "data").mkdirs();
            new File(root, "layers").mkdirs();
            File ll = new File(root, "layers.list");
            if (!ll.exists()) {
                FileOutputStream f = new FileOutputStream(ll);
                f.close();
            }
            new File(home, "distros").mkdirs();
            new File(home, "tmp").mkdirs();
            new File(home, "bin").mkdirs();
        } catch (Exception e) {
            // ignore
        }
    }

    /** 把 APK 里打包的 tkv CLI（libtkv-cli.so）与 LD_PRELOAD 拦截器复制到可执行位置 */
    private void installCli() {
        try {
            File bin = new File(getFilesDir(), "bin");
            bin.mkdirs();
            String libDir = getApplicationInfo().nativeLibraryDir;
            copyExec(new File(libDir, "libtkv-cli.so"), new File(bin, "tkv"));
            copyExec(new File(libDir, "libtkvexec.so"), new File(getFilesDir(), "libtkvexec.so"));
        } catch (Throwable t) {
            // ignore
        }
    }

    private void copyExec(File src, File dst) {
        try {
            if (!src.exists()) return;
            if (dst.exists() && dst.length() == src.length()) {
                dst.setExecutable(true, false);
                return;
            }
            FileInputStream in = new FileInputStream(src);
            FileOutputStream out = new FileOutputStream(dst);
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            in.close();
            out.close();
            dst.setExecutable(true, false);
        } catch (Throwable t) {
            // ignore
        }
    }

    private void startTkvService() {
        try {
            Intent i = new Intent(this, TkvService.class);
            if (Build.VERSION.SDK_INT >= 26) {
                startForegroundService(i);
            } else {
                startService(i);
            }
        } catch (Throwable t) {
            // ignore
        }
    }

    private void writeEnvFiles() {
        try {
            File home = getFilesDir();
            FileOutputStream st = new FileOutputStream(new File(home, ".tkv-status"));
            st.write((probe != null ? probe.statusText() : "TKV probe pending").getBytes("UTF-8"));
            st.close();

            String env = ""
                    + "export PS1='$ '\n"
                    + "export HISTFILE=\"$HOME/.mksh_history\"\n"
                    + "export HISTSIZE=2000\n"
                    + "tkv() {\n"
                    + "  if [ -x \"$HOME/bin/tkv\" ]; then \"$HOME/bin/tkv\" \"$@\";\n"
                    + "  else echo \"tkv: cli missing (libtkv-cli.so not packaged)\"; fi\n"
                    + "}\n";
            FileOutputStream en = new FileOutputStream(new File(home, ".tkvenv"));
            en.write(env.getBytes("UTF-8"));
            en.close();
        } catch (Exception e) {
            // ignore
        }
    }

    @Override
    public void onBackPressed() {
        if (ctrlPending) {
            ctrlPending = false;
            ctrlKey.setTextColor(0xFFE6E6E6);
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (prefs != null && hotbar != null) {
            prefs.edit().putInt("hotbar_x", hotbar.getScrollX()).apply();
        }
    }

    @Override
    protected void onDestroy() {
        if (daemon != null) daemon.setSink(null);
        super.onDestroy();
    }
}
