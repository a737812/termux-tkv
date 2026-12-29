package io.termux;

import android.content.Context;
import android.system.Os;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.zip.GZIPInputStream;

/** tpx bootstrap：下载 / 读取 tar(.gz)，解到 $HOME/rootfs/base */
public final class TkvBootstrap {

    public static String run(Context ctx, String arg) {
        File home = ctx.getFilesDir();
        File base = new File(home, "rootfs/base");
        File tmp = new File(home, "rootfs/base.tmp");
        try {
            if (arg.equals("default")) {
                String u = resolveDefaultUrl();
                if (u == null) return "ERR cannot resolve default image url (offline?)";
                arg = u;
            }
            InputStream raw;
            if (arg.startsWith("http://") || arg.startsWith("https://")) {
                HttpURLConnection c = (HttpURLConnection) new URL(arg).openConnection();
                c.setInstanceFollowRedirects(true);
                c.setConnectTimeout(30000);
                c.setReadTimeout(180000);
                c.setRequestProperty("User-Agent", "tkv/1.0 (Android)");
                c.connect();
                int code = c.getResponseCode();
                if (code / 100 != 2) return "ERR http " + code;
                raw = c.getInputStream();
            } else {
                File f = new File(arg);
                if (!f.exists()) return "ERR no file " + arg;
                raw = new FileInputStream(f);
            }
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
            deleteTree(base);
            if (!tmp.renameTo(base)) return "ERR rename";
            ensureRootfs(home);
            return "OK extracted " + files + " files to rootfs/base";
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
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(20000);
            c.setReadTimeout(30000);
            c.setRequestProperty("User-Agent", "tkv/1.0 (Android)");
            c.connect();
            if (c.getResponseCode() / 100 != 2) return null;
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

    private static long octal(byte[] b, int off, int len) {
        long v = 0;
        for (int i = off; i < off + len; i++) {
            int c = b[i] & 0xFF;
            if (c >= '0' && c <= '7') v = (v << 3) + (c - '0');
            else if (c == 0 || c == ' ') continue;
            else break;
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
        String nextLong = null;
        String nextPax = null;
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
            char type = (char) (hdr[156] & 0xFF);
            String link = cstr(hdr, 157, 100);
            long mode = octal(hdr, 100, 8);
            long dataBlocks = (size + 511) / 512 * 512;

            if (type == 'x' || type == 'g') {
                byte[] d = new byte[(int) Math.min(size, 1 << 20)];
                if (!readFully(in, d, 0, d.length)) break;
                skip(in, dataBlocks - d.length);
                String s = new String(d, "UTF-8");
                for (String kv : s.split("\n")) {
                    if (kv.startsWith("path=")) nextPax = kv.substring(5);
                }
                continue;
            }
            if (type == 'L') {
                byte[] d = new byte[(int) Math.min(size, 4096)];
                if (!readFully(in, d, 0, d.length)) break;
                skip(in, dataBlocks - d.length);
                int e = 0;
                while (e < d.length && d[e] != 0) e++;
                try {
                    nextLong = new String(d, 0, e, "UTF-8");
                } catch (Exception ignored) {
                }
                continue;
            }

            if (nextPax != null) {
                name = nextPax;
                nextPax = null;
            }
            if (nextLong != null) {
                name = nextLong;
                nextLong = null;
            }

            String clean = sanitize(name);
            if (clean.length() == 0) {
                skip(in, dataBlocks);
                continue;
            }
            File out = new File(dest, clean);

            if (type == '5' || clean.endsWith("/")) {
                out.mkdirs();
                skip(in, dataBlocks);
            } else if (type == '2') {
                File parent = out.getParentFile();
                if (parent != null) parent.mkdirs();
                try {
                    Os.symlink(link, out.getAbsolutePath());
                } catch (Throwable ignored) {
                }
                skip(in, dataBlocks);
            } else if (type == '0' || type == 0 || type == '7') {
                File parent = out.getParentFile();
                if (parent != null) parent.mkdirs();
                FileOutputStream fos = new FileOutputStream(out);
                byte[] buf = new byte[32768];
                long left = size;
                while (left > 0) {
                    int r = in.read(buf, 0, (int) Math.min(buf.length, left));
                    if (r < 0) break;
                    fos.write(buf, 0, r);
                    left -= r;
                }
                fos.close();
                skip(in, dataBlocks - size);
                if ((mode & 0111) != 0) out.setExecutable(true, false);
                out.setReadable(true, false);
                count++;
            } else if (type == '1') {
                File parent = out.getParentFile();
                if (parent != null) parent.mkdirs();
                File target = new File(dest, sanitize(link));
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
            } else {
                skip(in, dataBlocks);
            }
        }
        return count;
    }
}
