package io.termux;

import android.app.Activity;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;

public class MainActivity extends Activity {

    private static final int MATCH = ViewGroup.LayoutParams.MATCH_PARENT;
    private static final int WRAP = ViewGroup.LayoutParams.WRAP_CONTENT;

    private TerminalView term;
    private TextView statusBar;
    private EditText input;
    private TermSession session;
    private TkvProbe probe;

    private boolean ctrlPending = false;
    private boolean altPending = false;
    private boolean ignoreInput = false;
    private TextView ctrlKey;
    private TextView altKey;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN
                | WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);

        buildUi();

        probe = TkvProbe.run();
        writeEnvFiles();
        statusBar.setText(probe.shortLine());

        startSession();
        showKeyboard();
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
        TermSessionListenerHolder holder = new TermSessionListenerHolder();
        term.setResizeListener(holder);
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
        root.addView(hs, new LinearLayout.LayoutParams(MATCH, WRAP));

        input = new EditText(this);
        input.setBackgroundColor(0x00000000);
        input.setTextColor(0x00000000);
        input.setCursorVisible(false);
        input.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setSingleLine(false);
        input.setLayoutParams(new LinearLayout.LayoutParams(1, 1));
        input.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                if (ignoreInput) return;
                String str = s.toString();
                if (str.isEmpty()) return;
                send(str);
                ignoreInput = true;
                input.setText("");
                ignoreInput = false;
            }
        });
        input.setOnKeyListener(new View.OnKeyListener() {
            @Override
            public boolean onKey(View v, int keyCode, KeyEvent event) {
                if (event.getAction() == KeyEvent.ACTION_DOWN) {
                    if (keyCode == KeyEvent.KEYCODE_DEL && input.getText().length() == 0) {
                        send("\u007f");
                        return true;
                    }
                    if (keyCode == KeyEvent.KEYCODE_ENTER) {
                        send("\r");
                        return true;
                    }
                }
                return false;
            }
        });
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

    /** 终端尺寸变化 → 通知 PTY */
    private final class TermSessionListenerHolder implements TerminalView.ResizeListener {
        @Override
        public void onResize(int rows, int cols) {
            if (session != null) {
                session.resize(rows, cols);
            }
        }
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
        if (session == null || s == null || s.isEmpty()) return;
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
        session.write(sb.toString());
    }

    private void showKeyboard() {
        input.requestFocus();
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.showSoftInput(input, InputMethodManager.SHOW_IMPLICIT);
        }
    }

    private void startSession() {
        File home = getFilesDir();
        String homePath = home.getAbsolutePath();
        File tmp = new File(home, "tmp");
        if (!tmp.exists()) tmp.mkdirs();

        String[] argv = { "/system/bin/sh", "-i" };
        String[] envp = {
                "HOME=" + homePath,
                "PREFIX=" + homePath + "/usr",
                "TMPDIR=" + homePath + "/tmp",
                "PATH=/system/bin:/system/xbin:" + homePath + "/bin",
                "TERM=xterm-256color",
                "ENV=" + homePath + "/.tkvenv",
                "TKV_TIER=" + probe.tierName(),
                "LANG=C.UTF-8"
        };

        session = new TermSession();
        boolean ok = session.start(argv, envp, homePath, 24, 80, new TermSession.Listener() {
            @Override
            public void onOutput(byte[] b, int n) {
                term.feed(b, n);
            }

            @Override
            public void onExit(final int code) {
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        statusBar.setText(probe.shortLine() + " · session exited(" + code + ")");
                    }
                });
            }
        });
        if (!ok) {
            statusBar.setText("spawn failed: cannot start /system/bin/sh");
        }
    }

    private void writeEnvFiles() {
        try {
            File home = getFilesDir();
            FileOutputStream st = new FileOutputStream(new File(home, ".tkv-status"));
            st.write(probe.statusText().getBytes("UTF-8"));
            st.close();

            String env = ""
                    + "export PS1='$ '\n"
                    + "tkv() {\n"
                    + "  case \"$1\" in\n"
                    + "    status)  cat \"$HOME/.tkv-status\" ;;\n"
                    + "    tier)    echo \"$TKV_TIER\" ;;\n"
                    + "    version) echo \"io.termux 0.1.0 (TKV)\" ;;\n"
                    + "    *)       echo \"tkv: usage: tkv status | tier | version\" ;;\n"
                    + "  esac\n"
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
    protected void onDestroy() {
        if (session != null) {
            session.close();
        }
        super.onDestroy();
    }
}
