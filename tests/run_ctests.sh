#!/usr/bin/env bash
# TKV C 侧回归测试（CI + 本地均可跑）
set -u
SRC="$(cd "$(dirname "$0")/../app/src/main/cpp" && pwd)"
TMP="$(mktemp -d /tmp/tkvtest.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT
CC=${CC:-gcc}
CFLAGS="-O2 -Wall -Wno-unused-parameter -Wno-format-truncation -Wno-unused-result"

echo "== build (gcc host)"
$CC $CFLAGS -I"$SRC" "$SRC"/tkv_cli.c "$SRC"/tkv_core.c "$SRC"/tkv_ns.c \
    "$SRC"/tkv_ed25519.c "$SRC"/tkv_sqfs.c "$SRC"/tkv_delta.c "$SRC"/tkv_sat.c \
    "$SRC"/tkv_ptrace.c -lz -o "$TMP/tkv" || exit 1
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
  if mksquashfs "$TMP/sq" "$TMP/img-lz4.sqfs" -comp lz4 -noappend -quiet >/dev/null 2>&1; then
    "$T" sqfs cat "$TMP/img-lz4.sqfs" /etc/hello.txt | grep -q sq-hello && ok "sqfs lz4 cat" || bad "sqfs lz4 cat"
  fi
else
  echo "  skip (mksquashfs not installed)"
fi

if [ $fail -ne 0 ]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: ALL OK"
