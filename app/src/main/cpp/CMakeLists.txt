cmake_minimum_required(VERSION 3.22.1)
project(tkv C)

set(CMAKE_C_STANDARD 11)

# JNI 库：PTY/fork + 探测
add_library(tkv SHARED tkv_jni.c)
target_link_libraries(tkv log)
target_link_options(tkv PRIVATE -Wl,-z,max-page-size=16384)

# 核心：Policy 引擎 + L1 NOF 监督 + L0 命名空间
add_library(tkvcore STATIC tkv_core.c tkv_ns.c tkv_ed25519.c tkv_sqfs.c tkv_delta.c tkv_sat.c tkv_ptrace.c tkv_lzma.c tkv_zstd.c tkv_daemon.c)

# tkv CLI（可执行，名字用 lib*.so 让它被 AGP 当作 native lib 打包进 lib/<abi>/）
add_executable(tkvcli tkv_cli.c)
target_link_libraries(tkvcli tkvcore log z)
set_target_properties(tkvcli PROPERTIES
    OUTPUT_NAME "tkv-cli"
    PREFIX "lib"
    SUFFIX ".so")
target_link_options(tkvcli PRIVATE -Wl,-z,max-page-size=16384)

# LD_PRELOAD exec interposer
add_library(tkvexec SHARED tkv_exec.c)
target_link_libraries(tkvexec log)
target_link_options(tkvexec PRIVATE -Wl,-z,max-page-size=16384)
