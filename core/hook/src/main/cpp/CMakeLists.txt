cmake_minimum_required(VERSION 3.28)
project(nextvm-native-hook LANGUAGES C CXX)

# Visibility: only export JNI functions
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)

# v158: LSPlant (vendored under third_party/lsplant, LGPL-3.0) for ART
# Java-method hooks; Dobby (prefab) as its inline hooker; xDL (vendored,
# Apache-2.0) for libart.so symbol resolution.
find_package(dobby REQUIRED CONFIG)
find_package(cxx REQUIRED CONFIG)
add_subdirectory(third_party/lsplant)

# Main hook library — outputs libnextvm-native.so to match System.loadLibrary("nextvm-native")
add_library(nextvm-native SHARED
    native-hook.cpp
    lsplant-glue.cpp
    third_party/xdl/xdl_ext.c
    third_party/xdl/xdl_iterate.c
    third_party/xdl/xdl_linker.c
    third_party/xdl/xdl_lzma.c
    third_party/xdl/xdl_util.c
)

target_include_directories(nextvm-native PRIVATE
    third_party/lsplant/include
    third_party/xdl/include
)

# Link against Android log + dynamic linker
target_link_libraries(nextvm-native
    log     # __android_log_print
    dl      # dlsym, dlopen
    dobby::dobby
    lsplant_static
    cxx::cxx
    # ANDROID_STL=none: prefab libcxx.a does not bundle libc++abi
    # and lacks a few RTTI typeinfos; take both from the NDK sysroot
    # (same libc++ version as the prefab). Overlaps are resolved by
    # --allow-multiple-definition below, prefab first.
    c++abi
    c++_static
)

target_link_options(nextvm-native PRIVATE
    -Wl,--allow-multiple-definition
)

# native-hook.cpp stays C++17/no-exceptions as before; the LSPlant glue
# needs C++23 + exceptions (std::function in InitInfo).
set_source_files_properties(native-hook.cpp PROPERTIES
    COMPILE_OPTIONS "-std=c++17;-fno-exceptions;-fno-rtti;-Wall;-Wextra;-Werror=return-type;-O2")
set_source_files_properties(lsplant-glue.cpp PROPERTIES
    COMPILE_OPTIONS "-std=c++23;-Wall;-Wextra;-O2")

# 16KB page alignment for Android 15+ (CRITICAL)
target_link_options(nextvm-native PRIVATE
    -Wl,-z,max-page-size=16384
)
