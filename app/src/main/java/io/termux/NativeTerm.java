package io.termux;

public final class NativeTerm {
    static {
        System.loadLibrary("tkv");
    }

    /** fork 一个带 PTY 的进程，返回 {masterFd, pid}；失败返回 {-1, -1} */
    public static native int[] spawn(String exe, String[] argv, String[] envp, String cwd, int rows, int cols);

    /** ioctl TIOCSWINSZ */
    public static native int resize(int fd, int rows, int cols);

    /** TKV 三档能力探测，返回 k=v;k=v;... */
    public static native String probe();

    private NativeTerm() {
    }
}
