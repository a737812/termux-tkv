#!/usr/bin/env bash
# TKV C 侧回归测试（CI + 本地均可跑）
set -u
SRC="$(cd "$(dirname "$0")/../app/src/main/cpp" && pwd)"
TMP="$(mktemp -d /tmp/tkvtest.XXXXXX)"
DAEMON_PID=""
trap 'kill ${DAEMON_PID:-} 2>/dev/null; pkill -P ${DAEMON_PID:-0} 2>/dev/null; rm -rf "$TMP"' EXIT
CC=${CC:-gcc}
CFLAGS="-O2 -Wall -Wno-unused-parameter -Wno-format-truncation -Wno-unused-result"

echo "== build (gcc host)"
$CC $CFLAGS -I"$SRC" "$SRC"/tkv_cli.c "$SRC"/tkv_core.c "$SRC"/tkv_ns.c \
    "$SRC"/tkv_ed25519.c "$SRC"/tkv_sqfs.c "$SRC"/tkv_delta.c "$SRC"/tkv_sat.c \
    "$SRC"/tkv_ptrace.c "$SRC"/tkv_lzma.c "$SRC"/tkv_zstd.c "$SRC"/tkv_daemon.c \
    -lz -o "$TMP/tkv" || exit 1
T="$TMP/tkv"
fail=0
ok() { echo "  ok   $1"; }
bad() { echo "  FAIL $1"; fail=1; }

echo "== selftest"
"$T" selftest > "$TMP/selftest.out" 2>&1 || bad "selftest exit"
grep -q "result        : OK" "$TMP/selftest.out" && ok "selftest OK" || { bad "selftest result"; cat "$TMP/selftest.out"; }

echo "== guest program"
cat > "$TMP/guest.c" <<'EOF'
#include <stdio.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>
int main(int argc,char**argv){
    const char *m = argc>1 ? argv[1] : "read";
    if (!strcmp(m,"read")) {
        char b[256]; int fd=open("/etc/tkv-test",O_RDONLY);
        if(fd<0) printf("OPEN_FAIL\n");
        else { int n=read(fd,b,255); b[n>0?n:0]=0; printf("READ:%s", b); close(fd); }
        struct stat st; printf("STAT:%d\n", stat("/etc/tkv-test",&st)==0);
        printf("ABSENT:%d\n", stat("/nonexistent",&st)<0);
    } else if (!strcmp(m,"ls")) {
        DIR *d=opendir(argc>2?argv[2]:"/etc"); struct dirent *e; int n=0;
        if(!d){ printf("OPENDIR_FAIL\n"); return 1; }
        while((e=readdir(d))){ if(e->d_name[0]=='.') continue; n++; }
        closedir(d); printf("COUNT:%d\n", n);
    } else if (!strcmp(m,"write")) {
        int fd=open("/etc/newf",O_WRONLY|O_CREAT|O_TRUNC,0644);
        if(fd<0) return 1; write(fd,"w\n",2); close(fd); printf("WROTE\n");
    } else if (!strcmp(m,"unlink")) {
        printf("UNLINK:%d\n", unlink(argv[2]));
    } else if (!strcmp(m,"rmdir")) {
        printf("RMDIR:%d\n", rmdir(argv[2]));
    } else if (!strcmp(m,"exec")) {
        char *a[8]; int n=0;
        for (int i=2; i<argc && n<7; i++) a[n++]=argv[i];
        a[n]=0;
        if (!n) { printf("EXEC_NOARG\n"); return 1; }
        execv(a[0], a);
        perror("execv");
        return 1;
    } else if (!strcmp(m,"cat")) {
        int fd=open(argv[2],O_RDONLY);
        if(fd<0){ printf("CAT_FAIL\n"); return 1; }
        char b[256]; int n=read(fd,b,255); b[n>0?n:0]=0; printf("CAT:%s", b);
    }
    return 0;
}
EOF
$CC -static -O2 -o "$TMP/guest" "$TMP/guest.c" 2>/dev/null || { bad "static guest build (need libc6-dev)"; exit 1; }

R="$TMP/rootfs"
mkdir -p "$R"/{data,layers,base/bin,base/etc,base/usr/share/doc}
cp "$TMP/guest" "$R/base/bin/guest"
echo from-base > "$R/base/etc/tkv-test"
echo deep > "$R/base/usr/share/doc/x"

echo "== L1 seccomp USER_NOTIF"
out=$("$T" run --root "$R" /bin/guest read 2>&1)
echo "$out" | grep -q "READ:from-base" && ok "L1 read" || bad "L1 read: $out"
echo "$out" | grep -q "ABSENT:1" && ok "L1 isolation" || bad "L1 isolation"
"$T" run --root "$R" /bin/guest ls /etc | grep -q "COUNT:1" && ok "L1 ls" || bad "L1 ls"
"$T" run --root "$R" /bin/guest write >/dev/null && "$T" run --root "$R" /bin/guest ls /etc | grep -q "COUNT:2" && ok "L1 COW write" || bad "L1 COW write"

echo "== getcwd / proc-self-cwd (L1+L2)"
cat > "$TMP/cwdg.c" <<'EOF'
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <string.h>
int main(){ if(chdir("/etc")) return 1; char b[128]={0}; syscall(SYS_getcwd,b,sizeof b); printf("SYSCWD:%s\n",b);
  memset(b,0,sizeof b); ssize_t l=readlink("/proc/self/cwd",b,127); b[l>0?l:0]=0; printf("RLCWD:%s\n",b);
  return 0; }
EOF
$CC -static -O2 -o "$R/base/bin/cwdg" "$TMP/cwdg.c" 2>/dev/null
"$T" run --root "$R" /bin/cwdg 2>/dev/null | grep -q "SYSCWD:/etc" && ok "L1 getcwd virtual" || bad "L1 getcwd"
"$T" run --root "$R" --ptrace /bin/cwdg 2>/dev/null | grep -q "SYSCWD:/etc" && ok "L2 getcwd virtual" || bad "L2 getcwd"
"$T" run --root "$R" --ptrace /bin/cwdg 2>/dev/null | grep -q "RLCWD:/etc" && ok "L2 readlink cwd virtual" || bad "L2 readlink cwd"

echo "== L2 ptrace"
out=$("$T" run --root "$R" --ptrace /bin/guest read 2>&1)
echo "$out" | grep -q "READ:from-base" && ok "L2 read" || bad "L2 read: $out"
"$T" run --root "$R" --ptrace /bin/guest ls /etc | grep -q "COUNT:2" && ok "L2 ls (merge)" || bad "L2 ls"

echo "== whiteout (recursive + in rootfs/.wh, hidden from guest)"
"$T" run --root "$R" /bin/guest rmdir /usr/share | grep -q "RMDIR:0" && ok "rmdir" || bad "rmdir"
"$T" run --root "$R" /bin/guest cat /usr/share/doc/x | grep -q "CAT_FAIL" && ok "recursive whiteout" || bad "recursive whiteout"
[ -f "$R/.wh" ] && ok ".wh outside data" || bad ".wh location"
"$T" run --root "$R" /bin/guest cat /.wh | grep -q "CAT_FAIL" && ok ".wh hidden from guest" || bad ".wh readable"

echo "== tpx: CAS dedupe / sanitize / digest / signature"
export TKV_ROOTFS="$TMP/tpxroot"
mkdir -p "$TKV_ROOTFS"/{data,layers,base}
mkdir -p "$TMP/pkgA/bin" "$TMP/pkgB/bin"
echo 'echo hi' > "$TMP/pkgA/bin/a.sh"
echo 'echo hi' > "$TMP/pkgB/bin/b.sh"
echo 'same'   > "$TMP/pkgB/bin/c.sh"
"$T" tpx keygen >/dev/null
"$T" tpx sign "$TMP/pkgA" "$TKV_ROOTFS/keys/ed25519.seed" >/dev/null
"$T" tpx install pkgA "$TMP/pkgA" >/dev/null || bad "tpx install pkgA"
"$T" tpx verify pkgA >/dev/null && ok "tpx ed25519 verify" || bad "tpx verify"
"$T" tpx install pkgB "$TMP/pkgB" | grep -q "cas_new_blobs=1" && ok "CAS dedupe" || bad "CAS dedupe"
"$T" tpx install ../../evil "$TMP/pkgA" >/dev/null 2>&1 && bad "layer name sanitize" || ok "layer name sanitize"
printf 'TKV-LAYER v1\nname x\ndigest %064d\n' 0 > "$TMP/pkgA/.tpx-manifest"
"$T" tpx install pkgC "$TMP/pkgA" >/dev/null 2>&1 && bad "srcdir digest check" || ok "srcdir digest check"
rm -f "$TMP/pkgA/.tpx-manifest"
echo tamper >> "$TMP/pkgA/bin/a.sh"
"$T" tpx sign "$TMP/pkgA" "$TKV_ROOTFS/keys/ed25519.seed" >/dev/null
echo evil >> "$TMP/pkgA/bin/a.sh"
"$T" tpx install pkgD "$TMP/pkgA" >/dev/null 2>&1 && bad "tampered signature refused" || ok "tampered signature refused"

echo "== tpx SAT solver"
mkdir -p "$TMP/repo"
for spec in "a 2.0 b>=2.0" "a 1.0 b>=1.0" "b 2.0 c>=2.0" "b 1.0 c>=1.0" "c 1.0" "c 2.0" "d 2.0 e=1.0" "d 1.0 e=2.0" "e 1.0" "e 2.0"; do
  set -- $spec
  d="$TMP/repo/$1-$2"
  mkdir -p "$d"
  printf 'name=%s\nversion=%s\n' "$1" "$2" > "$d/.tpx-meta"
  if [ $# -ge 3 ]; then printf 'depends=%s\n' "$3" >> "$d/.tpx-meta"; fi
done
"$T" tpx solve --repo "$TMP/repo" a > /dev/null && ok "SAT solve a" || bad "SAT solve a"
"$T" tpx solve --repo "$TMP/repo" d 'e>=2.0' | grep -q "d 1.0" && ok "SAT backtrack" || bad "SAT backtrack"

echo "== delta"
head -c 200000 /dev/urandom > "$TMP/old.bin"
cp "$TMP/old.bin" "$TMP/new.bin"
printf 'INSERTED' >> "$TMP/new.bin"
"$T" tpx delta "$TMP/old.bin" "$TMP/new.bin" "$TMP/d.delta" > /dev/null || bad "delta create"
"$T" tpx apply-delta "$TMP/old.bin" "$TMP/d.delta" "$TMP/out.bin" > /dev/null || bad "delta apply"
cmp -s "$TMP/new.bin" "$TMP/out.bin" && ok "delta roundtrip" || bad "delta roundtrip"

echo "== squashfs (if mksquashfs)"
if command -v mksquashfs >/dev/null 2>&1; then
  mkdir -p "$TMP/sq/etc"
  echo sq-hello > "$TMP/sq/etc/hello.txt"
  mksquashfs "$TMP/sq" "$TMP/img.sqfs" -comp gzip -noappend -quiet >/dev/null 2>&1
  "$T" sqfs cat "$TMP/img.sqfs" /etc/hello.txt | grep -q sq-hello && ok "sqfs cat" || bad "sqfs cat"
  "$T" tpx install sq1 "$TMP/img.sqfs" >/dev/null && ok "sqfs tpx install" || bad "sqfs tpx install"
  head -c 40000 /dev/urandom > "$TMP/sq/etc/rand.bin"
  if mksquashfs "$TMP/sq" "$TMP/img-lz4.sqfs" -comp lz4 -noappend -quiet >/dev/null 2>&1; then
    "$T" sqfs cat "$TMP/img-lz4.sqfs" /etc/hello.txt | grep -q sq-hello && ok "sqfs lz4 cat" || bad "sqfs lz4 cat"
  fi
  for comp in xz zstd; do
    if mksquashfs "$TMP/sq" "$TMP/img-$comp.sqfs" -comp $comp -noappend -quiet >/dev/null 2>&1; then
      "$T" sqfs cat "$TMP/img-$comp.sqfs" /etc/hello.txt | grep -q sq-hello && ok "sqfs $comp cat" || bad "sqfs $comp cat"
      "$T" sqfs cat "$TMP/img-$comp.sqfs" /etc/rand.bin > "$TMP/rand-$comp.bin"
      cmp -s "$TMP/sq/etc/rand.bin" "$TMP/rand-$comp.bin" && ok "sqfs $comp binary" || bad "sqfs $comp binary"
      "$T" tpx install "sq-$comp" "$TMP/img-$comp.sqfs" >/dev/null && ok "sqfs $comp tpx install" || bad "sqfs $comp tpx install"
    else
      echo "  skip (mksquashfs -comp $comp unsupported)"
    fi
  done
else
  echo "  skip (mksquashfs not installed)"
fi

echo "== L1 execve 虚拟化（静态 ELF / #! 脚本 shim）"
cat > "$TMP/argv.c" <<'EOF'
#include <stdio.h>
int main(int argc,char**argv){ for(int i=0;i<argc;i++) printf("ARGV[%d]=%s\n",i,argv[i]); return 0; }
EOF
$CC -static -O2 -o "$R/base/bin/mini" "$TMP/argv.c" || bad "argv probe build"
export TKV_PASSTHROUGH="/lib:/lib64:/usr/lib:/usr/lib64"
out=$("$T" run --root "$R" /bin/guest exec /bin/mini hello world 2>&1)
echo "$out" | grep -q "ARGV\[0\]=/bin/mini" && ok "exec static argv0 virtual" || bad "exec static argv0: $out"
echo "$out" | grep -q "ARGV\[2\]=world" && ok "exec static args" || bad "exec static args: $out"
printf '#!/bin/mini\necho x\n' > "$R/base/bin/s1.sh"
printf '#!/bin/mini -x\necho x\n' > "$R/base/bin/s2.sh"
chmod +x "$R/base/bin/s1.sh" "$R/base/bin/s2.sh"
out=$("$T" run --root "$R" /bin/guest exec /bin/s1.sh 2>&1)
echo "$out" | grep -q "ARGV\[1\]=/bin/s1.sh" && ok "exec #! script" || bad "exec #! script: $out"
out=$("$T" run --root "$R" /bin/guest exec /bin/s2.sh 2>&1)
echo "$out" | grep -q "ARGV\[1\]=-x" && echo "$out" | grep -q "ARGV\[2\]=/bin/s2.sh" && ok "exec #! script arg" || bad "exec #! script arg: $out"
out=$("$T" run --root "$R" /bin/guest exec /bin/nonexistent 2>&1)
echo "$out" | grep -q "execv" && ok "exec missing passthrough ENOENT" || bad "exec missing: $out"
unset TKV_PASSTHROUGH

echo "== tkvd 守护进程"
mkdir -p "$TMP/run"
export TKV_DAEMON_SOCK="$TMP/run/tkvd.sock"
export HOME="$TMP/run"
"$T" tkvd serve > "$TMP/tkvd.log" 2>&1 &
DAEMON_PID=$!
ponged=0
for i in $(seq 1 60); do
  if "$T" tkvd ping 2>/dev/null | grep -q pong; then ponged=1; break; fi
  sleep 0.1
done
[ "$ponged" = 1 ] && ok "tkvd ping" || { bad "tkvd ping"; cat "$TMP/tkvd.log"; }
SID=$("$T" tkvd new 24 80 "$TMP" -- /bin/sh -i 2>&1 | head -1)
[ -n "$SID" ] && ok "tkvd new sid=$SID" || bad "tkvd new"
"$T" tkvd input "$SID" "$(printf 'echo HELLO-$((1+1))\r')"
sleep 0.3
"$T" tkvd attach "$SID" --snapshot | grep -q "HELLO-2" && ok "tkvd input+snapshot replay" || bad "tkvd snapshot"
"$T" tkvd list | grep -q "alive" && ok "tkvd list" || bad "tkvd list"
"$T" tkvd resize "$SID" 40 120 && ok "tkvd resize" || bad "tkvd resize"
"$T" tkvd service echoer /bin/cat && ok "tkvd service register" || bad "tkvd service register"
python3 - "$TKV_DAEMON_SOCK.svc/echoer.sock" <<'PY_CLIENT' && ok "tkvd socket activation" || bad "tkvd socket activation"
import socket, sys
p = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(p)
s.sendall(b"hi\n")
data = b""
try:
    while b"hi" not in data:
        c = s.recv(64)
        if not c:
            break
        data += c
except Exception:
    pass
s.close()
sys.exit(0 if b"hi" in data else 1)
PY_CLIENT
"$T" tkvd kill "$SID" && ok "tkvd kill" || bad "tkvd kill"
kill "$DAEMON_PID" 2>/dev/null
unset TKV_DAEMON_SOCK

echo "== tkv ctl（SCM_RIGHTS 能力桥，mock）"
if $CC -O2 -o "$TMP/mock_bridge" "$(dirname "$0")/mock_bridge.c" 2>/dev/null; then
  "$TMP/mock_bridge" "$TMP/bridge.sock" tok123 || bad "mock_bridge start"
  sleep 0.2
  export TKV_CTL_SOCK="$TMP/bridge.sock" TKV_CTL_TOKEN=tok123
  "$T" ctl ping | grep -q pong && ok "ctl ping" || bad "ctl ping"
  "$T" ctl clip get | grep -q "MOCKCLIP" && ok "ctl clip get" || bad "ctl clip get"
  "$T" ctl clip set "hello" && ok "ctl clip set" || bad "ctl clip set"
  "$T" ctl notify "hi" && ok "ctl notify" || bad "ctl notify"
  "$T" ctl fd clip | grep -q "CLIP-VIA-FD" && ok "ctl fd clip (SCM_RIGHTS)" || bad "ctl fd clip"
  "$T" ctl fd content "content://mock/x" | grep -q "CONTENT:content://mock/x" && ok "ctl fd content (SCM_RIGHTS)" || bad "ctl fd content"
  unset TKV_CTL_SOCK TKV_CTL_TOKEN
else
  bad "mock_bridge build"
fi

echo "== xz2tar / zstd2tar"
tar -C "$TMP/sq" -cf "$TMP/pack.tar" .
if command -v xz >/dev/null 2>&1; then
  xz -c "$TMP/pack.tar" > "$TMP/pack.tar.xz"
  "$T" xz2tar "$TMP/pack.tar.xz" "$TMP/pack-out.tar" >/dev/null && cmp -s "$TMP/pack.tar" "$TMP/pack-out.tar" && ok "xz2tar roundtrip" || bad "xz2tar roundtrip"
else
  echo "  skip xz (xz not installed)"
fi
if command -v zstd >/dev/null 2>&1; then
  zstd -q -f "$TMP/pack.tar" -o "$TMP/pack.tar.zst"
  "$T" zstd2tar "$TMP/pack.tar.zst" "$TMP/pack-out2.tar" >/dev/null && cmp -s "$TMP/pack.tar" "$TMP/pack-out2.tar" && ok "zstd2tar roundtrip" || bad "zstd2tar roundtrip"
else
  echo "  skip zstd (zstd not installed)"
fi

echo "== distro presets"
"$T" distro presets --arch arm64 | grep -q "alpine-minirootfs" && ok "distro presets arch filter" || bad "distro presets"
"$T" distro presets | grep -q "6bf491907b705caa5fc65773fbbc1d0954530b6c455d4446f670a4c1fdcea489" && ok "distro alpine sha256" || bad "distro alpine sha256"
"$T" distro presets | grep -q "560fcce2ba3eb72fd1d56e28ebcf35975e0069b2cc5ec3d9dc34b35a7364181c326e3ae56fe73a180dd7efa2271c716194f2d36ace71115c95d2937a4e99ea29" && ok "distro debian sha512" || bad "distro debian sha512"

if [ $fail -ne 0 ]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: ALL OK"
