package io.termux;

import java.net.URL;

/** bootstrap 下载源白名单（纯 Java，可单测） */
public final class TkvUrlPolicy {

    private static final String[] ALLOWED_HOSTS = {
            "dl-cdn.alpinelinux.org",
            "mirrors.tuna.tsinghua.edu.cn",
            "mirrors.ustc.edu.cn",
            "mirrors.aliyun.com",
            "mirrors.cloud.tencent.com",
            "cdimage.ubuntu.com",
            "cdimage.debian.org",
            "os.archlinuxarm.org",
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com"
    };

    private TkvUrlPolicy() {
    }

    public static boolean allowedHost(String host) {
        if (host == null) return false;
        for (String a : ALLOWED_HOSTS) {
            if (host.equalsIgnoreCase(a)) return true;
        }
        return false;
    }

    public static boolean allowedUrl(URL u) {
        if (u == null) return false;
        String proto = u.getProtocol();
        if (!"https".equalsIgnoreCase(proto) && !"http".equalsIgnoreCase(proto)) return false;
        return allowedHost(u.getHost());
    }
}
