cmake_minimum_required(VERSION 3.22.1)
project(tkv C)

add_library(tkv SHARED tkv_jni.c)

target_link_libraries(tkv log)
target_link_options(tkv PRIVATE -Wl,-z,max-page-size=16384)
