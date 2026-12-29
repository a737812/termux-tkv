package io.termux;

/**
 * TKV 三档自适应后端的能力探测结果：
 *   L0 NS  : unshare(CLONE_NEWNS / CLONE_NEWUSER) 可用 → 真挂载，零开销
 *   L1 NOF : seccomp USER_NOTIF 可用（无 ptrace 虚拟根）
 *   L2 PT  : 回退 ptrace
 */
public final class TkvProbe {

    public final boolean nof;
    public final boolean filter;
    public final boolean mntns;
    public final boolean userns;
    public final boolean ptrace;
    public final int uid;
    public final String release;
    public final String machine;

    private TkvProbe(boolean nof, boolean filter, boolean mntns, boolean userns,
                     boolean ptrace, int uid, String release, String machine) {
        this.nof = nof;
        this.filter = filter;
        this.mntns = mntns;
        this.userns = userns;
        this.ptrace = ptrace;
        this.uid = uid;
        this.release = release;
        this.machine = machine;
    }

    public static TkvProbe run() {
        String raw = "";
        boolean nof = false, filter = false, mntns = false, userns = false, ptrace = false;
        int uid = -1;
        String release = "unknown", machine = "unknown";
        try {
            raw = NativeTerm.probe();
        } catch (Throwable t) {
            raw = "";
        }
        if (raw != null) {
            for (String kv : raw.split(";")) {
                int eq = kv.indexOf('=');
                if (eq <= 0) continue;
                String k = kv.substring(0, eq);
                String v = kv.substring(eq + 1);
                switch (k) {
                    case "nof": nof = "1".equals(v); break;
                    case "filter": filter = "1".equals(v); break;
                    case "mntns": mntns = "1".equals(v); break;
                    case "userns": userns = "1".equals(v); break;
                    case "ptrace": ptrace = "1".equals(v); break;
                    case "uid": uid = parseInt(v, -1); break;
                    case "release": release = v; break;
                    case "machine": machine = v; break;
                    default: break;
                }
            }
        }
        return new TkvProbe(nof, filter, mntns, userns, ptrace, uid, release, machine);
    }

    public int tier() {
        if (mntns || userns) return 0;
        if (nof) return 1;
        return 2;
    }

    public String tierName() {
        switch (tier()) {
            case 0: return "L0 NS";
            case 1: return "L1 NOF";
            default: return "L2 PT";
        }
    }

    public String tierDesc() {
        switch (tier()) {
            case 0: return "namespace + pivot_root (zero overhead)";
            case 1: return "seccomp USER_NOTIF (no ptrace)";
            default: return "ptrace fallback";
        }
    }

    public String shortLine() {
        return "TKV v1.1.0 · " + tierName() + " · " + tierDesc() + " · kernel " + release;
    }

    public String statusText() {
        StringBuilder sb = new StringBuilder();
        sb.append("TKV 透明内核虚拟化 v1.1.0\n");
        sb.append("tier    : ").append(tierName()).append("  (").append(tierDesc()).append(")\n");
        sb.append("kernel  : ").append(release).append(" ").append(machine).append("\n");
        sb.append("caps    : user_notif=").append(b(nof))
                .append(" seccomp_filter=").append(b(filter))
                .append(" mount_ns=").append(b(mntns))
                .append(" user_ns=").append(b(userns))
                .append(" ptrace=").append(b(ptrace))
                .append(" uid=").append(uid).append("\n");
        sb.append("chain   : L0 namespace -> L1 seccomp USER_NOTIF -> L2 ptrace fallback\n");
        return sb.toString();
    }

    private static String b(boolean v) {
        return v ? "1" : "0";
    }

    private static int parseInt(String s, int d) {
        try {
            return Integer.parseInt(s);
        } catch (Exception e) {
            return d;
        }
    }
}
