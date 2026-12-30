package io.termux;

import android.content.Context;
import android.system.Os;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.zip.GZIPInputStream;

/**
 * tpx bootstrap：下载 / 读取 tar(.gz)，解到 $HOME/rootfs/base
 *
 * 安全约束：
 *  - 仅允许白名单 https 站点（Alpine 官方 CDN + 国内镜像 + GitHub Releases）
 *  - 远端镜像必须有 sha256（命令行给 sha256:<hex> 或自动抓同目录 .sha256 文件），校验不符拒装
 *  - 解包上限：单文件 2GB / 总量 4GB / 文件数 200000；路径必须落在 dest 内部
 *  - 支持 GNU longname（L）/ longlink（K）与 pax（x/g）头；octal 字段做溢出检查
 */
public final class TkvBootstrap {

    private static final long MAX_DOWNLOAD = 1024L * 1024 * 1024;      /* 压缩包 1GB */
    private static final long MAX_TOTAL_UNPACKED = 4L * 1024 * 1024 * 1024; /* 解包总量 4GB */
    private static final long MAX_ENTRY = 2L * 1024 * 1024 * 1024;
    private static final int MAX_FILES = 200000;

    static boolean allowedHost(String host) {
        return TkvUrlPolicy.allowedHost(host);
    }

    static boolean allowedUrl(URL u) {
        return TkvUrlPolicy.allowedUrl(u);
    }

    static String sha256Hex(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        FileInputStream in = new FileInputStream(f);
        byte[] buf = new byte[65536];
        int r;
        while ((r = in.read(buf)) > 0) md.update(buf, 0, r);
        in.close();
        byte[] d = md.digest();
        StringBuilder sb = new StringBuilder();
        for (byte b : d) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    static String sha512Hex(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-512");
        FileInputStream in = new FileInputStream(f);
        byte[] buf = new byte[65536];
        int r;
        while ((r = in.read(buf)) > 0) md.update(buf, 0, r);
        in.close();
        byte[] d = md.digest();
        StringBuilder sb = new StringBuilder();
        for (byte b : d) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    /** 大文件压缩流（.tar.xz / .tar.zst）交给原生 tkv xz2tar / zstd2tar 解码成 tar 文件 */
    private static String nativeUnpack(Context ctx, File in, File out, String kind) {
        File tkv = new File(ctx.getFilesDir(), "bin/tkv");
        if (!tkv.isFile()) return "ERR tkv cli missing (needed for " + kind + ")";
        try {
            ProcessBuilder pb = new ProcessBuilder(tkv.getAbsolutePath(), kind + "2tar",
                    in.getAbsolutePath(), out.getAbsolutePath());
            pb.redirectErrorStream(true);
            Process pr = pb.start();
            InputStream is = pr.getInputStream();
            byte[] buf = new byte[4096];
            StringBuilder log = new StringBuilder();
            int n;
            while ((n = is.read(buf)) > 0 && log.length() < 2048) log.append(new String(buf, 0, n, "UTF-8"));
            is.close();
            int rc = pr.waitFor();
            if (rc != 0) return "ERR " + kind + " unpack failed: " + log.toString().trim();
            if (!out.isFile() || out.length() == 0) return "ERR " + kind + " unpack produced no file";
            return null;
        } catch (Throwable t) {
            return "ERR " + kind + " unpack: " + t.getMessage();
        }
    }

    public static String run(Context ctx, String arg) {
        File home = ctx.getFilesDir();
        File base = new File(home, "rootfs/base");
        File tmp = new File(home, "rootfs/base.tmp");
        try {
            String target = arg;
            String expectSha = null;
            String shaKind = "sha256";
            int sp = arg.indexOf(' ');
            if (sp > 0) {
                target = arg.substring(0, sp).trim();
                String rest = arg.substring(sp + 1).trim();
                if (rest.startsWith("sha256:")) { expectSha = rest.substring(7).trim().toLowerCase(); shaKind = "sha256"; }
                else if (rest.startsWith("sha512:")) { expectSha = rest.substring(7).trim().toLowerCase(); shaKind = "sha512"; }
                else return "ERR unknown option " + rest;
            }
            if (expectSha != null && expectSha.length() != (shaKind.equals("sha512") ? 128 : 64))
                return "ERR bad " + shaKind;

            if (target.equals("default")) {
                String u = resolveDefaultUrl();
                if (u == null) return "ERR cannot resolve default image url (offline?)";
                target = u;
            }

            File dlFile = null;
            if (target.startsWith("http://") || target.startsWith("https://")) {
                URL u = new URL(target);
                if (!allowedUrl(u)) return "ERR url host not allowed: " + u.getHost();
                HttpURLConnection c = (HttpURLConnection) u.openConnection();
                c.setInstanceFollowRedirects(true);
                c.setConnectTimeout(30000);
                c.setReadTimeout(180000);
                c.setRequestProperty("User-Agent", "tkv/1.2 (Android)");
                c.connect();
                int code = c.getResponseCode();
                if (code / 100 != 2) return "ERR http " + code;
                URL finalUrl = c.getURL();
                if (!allowedUrl(finalUrl)) return "ERR redirect to disallowed host: " + finalUrl.getHost();
                dlFile = new File(ctx.getCacheDir(), "tkv-bootstrap.dl");
                FileOutputStream fo = new FileOutputStream(dlFile);
                InputStream din = c.getInputStream();
                byte[] buf = new byte[65536];
                long total = 0;
                int n;
                while ((n = din.read(buf)) > 0) {
                    total += n;
                    if (total > MAX_DOWNLOAD) {
                        din.close();
                        fo.close();
                        return "ERR download too large (>1GB)";
                    }
                    fo.write(buf, 0, n);
                }
                din.close();
                fo.close();

                if (expectSha == null) {
                    String side = fetchText(target + ".sha256");
                    if (side != null) {
                        String t = side.trim();
                        int w = 0;
                        while (w < t.length() && !Character.isWhitespace(t.charAt(w))) w++;
                        if (w >= 64) expectSha = t.substring(0, 64).toLowerCase();
                    }
                }
                if (expectSha == null) return "ERR refusing remote image without sha256 (pass sha256:<hex>)";
                String got = shaKind.equals("sha512") ? sha512Hex(dlFile) : sha256Hex(dlFile);
                if (!got.equals(expectSha)) return "ERR " + shaKind + " mismatch (expected " + expectSha + ", got " + got + ")";
            } else {
                File f = new File(target);
                if (!f.exists()) return "ERR no file " + target;
                if (expectSha != null) {
                    String got = shaKind.equals("sha512") ? sha512Hex(f) : sha256Hex(f);
                    if (!got.equals(expectSha)) return "ERR " + shaKind + " mismatch";
                }
                dlFile = f;
            }

            /* 压缩格式探测：xz / zstd 由原生 tkv 解码成 tar 临时文件；gzip / 纯 tar 直接读 */
            File tarFile = dlFile;
            File unpackedTmp = new File(ctx.getCacheDir(), "tkv-bootstrap.tar");
            if (dlFile != null) {
                byte[] mg = new byte[6];
                FileInputStream pf = new FileInputStream(dlFile);
                int mn = 0;
                while (mn < 6) { int r = pf.read(mg, mn, 6 - mn); if (r <= 0) break; mn += r; }
                pf.close();
                boolean isXz = mn >= 6 && (mg[0] & 0xFF) == 0xFD && mg[1] == '7' && mg[2] == 'z' && mg[3] == 'X' && mg[4] == 'Z';
                boolean isZst = mn >= 4 && (mg[0] & 0xFF) == 0x28 && (mg[1] & 0xFF) == 0xB5 && (mg[2] & 0xFF) == 0x2F && (mg[3] & 0xFF) == 0xFD;
                if (isXz || isZst) {
                    if (unpackedTmp.exists()) unpackedTmp.delete();
                    String er = nativeUnpack(ctx, dlFile, unpackedTmp, isXz ? "xz" : "zstd");
                    if (er != null) return er;
                    tarFile = unpackedTmp;
                }
            }
            InputStream raw = new FileInputStream(tarFile);
            InputStream in = new BufferedInputStream(raw, 65536);
            in.mark(2);
            int b0 = in.read();
            int b1 = in.read();
            in.reset();
            if (b0 == 0x1f && b1 == 0x8b) {
                in = new BufferedInputStream(new GZIPInputStream(in, 65536), 65536);
            }

            deleteTree(tmp);
            if (!tmp.mkdirs()) return "ERR mkdir";
            int files = untar(in, tmp);
            in.close();
            if (unpackedTmp.exists() && tarFile == unpackedTmp) unpackedTmp.delete();
            deleteTree(base);
            if (!tmp.renameTo(base)) return "ERR rename";
            ensureRootfs(home);
            return "OK extracted " + files + " files to rootfs/base"
                    + (expectSha != null ? " (sha256 verified)" : "");
        } catch (Throwable t) {
            return "ERR " + t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }

    /** 默认镜像：Alpine latest-stable minirootfs（按本机 ABI 选 arch，自动挑最新版本） */
    private static String resolveDefaultUrl() {
        String abi = (android.os.Build.SUPPORTED_ABIS != null && android.os.Build.SUPPORTED_ABIS.length > 0)
                ? android.os.Build.SUPPORTED_ABIS[0] : "arm64-v8a";
        String arch;
        if (abi.contains("arm64")) arch = "aarch64";
        else if (abi.contains("x86_64")) arch = "x86_64";
        else if (abi.contains("armeabi")) arch = "armv7";
        else arch = "aarch64";
        String base = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/" + arch + "/";
        String html = fetchText(base);
        String best = null;
        if (html != null) {
            try {
                java.util.regex.Matcher m = java.util.regex.Pattern
                        .compile("alpine-minirootfs-[0-9][0-9A-Za-z._-]*-" + arch + "\\.tar\\.gz")
                        .matcher(html);
                while (m.find()) {
                    String name = m.group(0);
                    if (best == null || name.compareTo(best) > 0) best = name;
                }
            } catch (Throwable ignored) {
            }
        }
        if (best != null) return base + best;
        return "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/" + arch
                + "/alpine-minirootfs-3.20.3-" + arch + ".tar.gz";
    }

    private static String fetchText(String url) {
        try {
            URL u = new URL(url);
            if (!allowedUrl(u)) return null;
            HttpURLConnection c = (HttpURLConnection) u.openConnection();
            c.setConnectTimeout(20000);
            c.setReadTimeout(30000);
            c.setRequestProperty("User-Agent", "tkv/1.2 (Android)");
            c.connect();
            if (c.getResponseCode() / 100 != 2) return null;
            if (!allowedUrl(c.getURL())) return null;
            InputStream in = c.getInputStream();
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            int total = 0;
            while ((n = in.read(buf)) > 0 && total < 262144) {
                bos.write(buf, 0, n);
                total += n;
            }
            in.close();
            return new String(bos.toByteArray(), "UTF-8");
        } catch (Throwable t) {
            return null;
        }
    }

    static void ensureRootfs(File home) {
        File root = new File(home, "rootfs");
        new File(root, "data").mkdirs();
        new File(root, "layers").mkdirs();
        File ll = new File(root, "layers.list");
        if (!ll.exists()) {
            try {
                FileOutputStream fos = new FileOutputStream(ll);
                fos.close();
            } catch (Exception ignored) {
            }
        }
    }

    private static void deleteTree(File f) {
        if (f == null || !f.exists()) return;
        File[] kids = f.listFiles();
        if (kids != null) {
            for (File k : kids) deleteTree(k);
        }
        f.delete();
    }

    private static boolean readFully(InputStream in, byte[] buf, int off, int len) throws Exception {
        int got = 0;
        while (got < len) {
            int n = in.read(buf, off + got, len - got);
            if (n < 0) return false;
            got += n;
        }
        return true;
    }

    private static String cstr(byte[] b, int off, int len) {
        int end = off;
        int max = off + len;
        while (end < max && b[end] != 0) end++;
        try {
            return new String(b, off, end - off, "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    /** 解析 octal 字段；遇到非 octal 非法字符或溢出返回 -1 */
    private static long octal(byte[] b, int off, int len) {
        long v = 0;
        for (int i = off; i < off + len; i++) {
            int c = b[i] & 0xFF;
            if (c == 0 || c == ' ') continue;
            if (c < '0' || c > '7') return -1;
            if (v > (Long.MAX_VALUE >> 3)) return -1;
            v = (v << 3) + (c - '0');
        }
        return v;
    }

    private static void skip(InputStream in, long n) throws Exception {
        long left = n;
        byte[] buf = new byte[8192];
        while (left > 0) {
            int r = in.read(buf, 0, (int) Math.min(buf.length, left));
            if (r < 0) break;
            left -= r;
        }
    }

    private static String sanitize(String name) {
        while (name.startsWith("./")) name = name.substring(2);
        if (name.startsWith("/")) name = name.substring(1);
        if (name.contains("..")) name = name.replace("..", "_");
        return name;
    }

    private static int untar(InputStream in, File dest) throws Exception {
        byte[] hdr = new byte[512];
        int count = 0;
        long total = 0;
        String nextLong = null;
        String nextLink = null;
        String nextPaxPath = null;
        String nextPaxLink = null;
        String destCanon = dest.getCanonicalPath();

        while (true) {
            if (!readFully(in, hdr, 0, 512)) break;
            boolean zero = true;
            for (int i = 0; i < 512; i++) {
                if (hdr[i] != 0) {
                    zero = false;
                    break;
                }
            }
            if (zero) continue;

            String name = cstr(hdr, 0, 100);
            String prefix = cstr(hdr, 345, 155);
            if (prefix.length() > 0) name = prefix + "/" + name;
            long size = octal(hdr, 124, 12);
            if (size < 0 || size > MAX_ENTRY) throw new IOException("bad entry size");
            char type = (char) (hdr[156] & 0xFF);
            String link = cstr(hdr, 157, 100);
            long dataBlocks = ((size + 511L) / 512L) * 512L;

            if (type == 'x' || type == 'g') {
                int dl = (int) Math.min(size, 1 << 20);
                byte[] d = new byte[dl];
                if (!readFully(in, d, 0, dl)) break;
                skip(in, dataBlocks - dl);
                String s = new String(d, "UTF-8");
                for (String kv : s.split("\n")) {
                    if (kv.startsWith("path=")) nextPaxPath = kv.substring(5);
                    else if (kv.startsWith("linkpath=")) nextPaxLink = kv.substring(9);
                }
                continue;
            }
            if (type == 'L') {
                int dl = (int) Math.min(size, 65536);
                byte[] d = new byte[dl];
                if (!readFully(in, d, 0, dl)) break;
                skip(in, dataBlocks - dl);
                int e = 0;
                while (e < d.length && d[e] != 0) e++;
                try {
                    nextLong = new String(d, 0, e, "UTF-8");
                } catch (Exception ignored) {
                }
                continue;
            }
            if (type == 'K') {
                int dl = (int) Math.min(size, 65536);
                byte[] d = new byte[dl];
                if (!readFully(in, d, 0, dl)) break;
                skip(in, dataBlocks - dl);
                int e = 0;
                while (e < d.length && d[e] != 0) e++;
                try {
                    nextLink = new String(d, 0, e, "UTF-8");
                } catch (Exception ignored) {
                }
                continue;
            }

            if (nextPaxPath != null) { name = nextPaxPath; nextPaxPath = null; }
            if (nextPaxLink != null) { link = nextPaxLink; nextPaxLink = null; }
            if (nextLong != null) { name = nextLong; nextLong = null; }
            if (nextLink != null) { link = nextLink; nextLink = null; }

            String clean = sanitize(name);
            if (clean.length() == 0) {
                skip(in, dataBlocks);
                continue;
            }
            File out = new File(dest, clean);
            String canon = out.getCanonicalPath();
            if (!canon.equals(destCanon) && !canon.startsWith(destCanon + File.separator)) {
                skip(in, dataBlocks);
                continue;
            }

            if (type == '5' || clean.endsWith("/")) {
                out.mkdirs();
                skip(in, dataBlocks);
            } else if (type == '2') {
                File parent = out.getParentFile();
                if (parent != null) parent.mkdirs();
                try {
                    if (out.exists()) out.delete();
                    Os.symlink(link, out.getAbsolutePath());
                    count++;
                } catch (Throwable ignored) {
                }
                skip(in, dataBlocks);
            } else if (type == '1') {
                String lc = sanitize(link);
                File target = new File(dest, lc);
                if (!target.exists()) {
                    skip(in, dataBlocks);
                    continue;
                }
                File parent = out.getParentFile();
                if (parent != null) parent.mkdirs();
                count++;
                try {
                    FileInputStream fis = new FileInputStream(target);
                    FileOutputStream fos = new FileOutputStream(out);
                    byte[] buf = new byte[16384];
                    int r;
                    while ((r = fis.read(buf)) > 0) fos.write(buf, 0, r);
                    fis.close();
                    fos.close();
                } catch (Throwable ignored) {
                }
                skip(in, dataBlocks);
            } else if (type == '0' || type == 0) {
                count++;
                total += size;
                if (count > MAX_FILES) throw new IOException("too many files (>" + MAX_FILES + ")");
                if (total > MAX_TOTAL_UNPACKED) throw new IOException("unpacked size exceeds 4GB");
                File parent = out.getParentFile();
                if (parent != null) parent.mkdirs();
                OutputStream fo = new FileOutputStream(out);
                long left = size;
                byte[] buf = new byte[16384];
                while (left > 0) {
                    int want = (int) Math.min(buf.length, left);
                    int r = in.read(buf, 0, want);
                    if (r < 0) break;
                    fo.write(buf, 0, r);
                    left -= r;
                }
                fo.close();
                skip(in, dataBlocks - size);
            } else {
                skip(in, dataBlocks);
            }
        }
        return count;
    }
}
