package io.termux;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.net.URI;

public class TkvUrlPolicyTest {

    private static java.net.URL url(String s) throws Exception {
        return URI.create(s).toURL();
    }

    @Test
    public void allowsKnownMirrors() throws Exception {
        assertTrue(TkvUrlPolicy.allowedUrl(url("https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/x.tar.gz")));
        assertTrue(TkvUrlPolicy.allowedUrl(url("https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/y.tar.gz")));
        assertTrue(TkvUrlPolicy.allowedUrl(url("https://cdimage.debian.org/images/cloud/bookworm/latest/z.tar.xz")));
        assertTrue(TkvUrlPolicy.allowedUrl(url("https://mirrors.tuna.tsinghua.edu.cn/archlinux/iso/latest/archlinux-bootstrap-x86_64.tar.zst")));
        assertTrue(TkvUrlPolicy.allowedUrl(url("https://os.archlinuxarm.org/os/ArchLinuxARM-aarch64-latest.tar.gz")));
    }

    @Test
    public void rejectsUnknownHostAndScheme() throws Exception {
        assertFalse(TkvUrlPolicy.allowedUrl(url("https://evil.example.com/x")));
        assertFalse(TkvUrlPolicy.allowedUrl(url("http://198.51.100.1/x")));
        assertFalse(TkvUrlPolicy.allowedUrl(url("ftp://dl-cdn.alpinelinux.org/x")));
        assertFalse(TkvUrlPolicy.allowedUrl(null));
        assertFalse(TkvUrlPolicy.allowedHost(null));
    }

    @Test
    public void hostMatchIsCaseInsensitive() {
        assertTrue(TkvUrlPolicy.allowedHost("DL-CDN.AlpineLinux.org"));
        assertFalse(TkvUrlPolicy.allowedHost("dl-cdn.alpinelinux.org.evil.com"));
    }
}
