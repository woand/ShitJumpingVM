// v158: LSPlant glue — ART Java-method hooks to capture the live
// retCode/busCode values that method traces cannot see (traces record
// method names only, no values).
//
// Init runs in JNI_OnLoad (LSPlant needs an unrestricted JNIEnv).
// Hook installation is driven from Kotlin (NativeHookBridge) after the
// CM guest binds; only the bean getters named there are hooked, and
// their callbacks record the return value and return it unchanged.
//
// Inline hooker: Dobby (prefab). libart symbol resolver: xDL
// (vendored), same wiring as LSPlant's own test app.

#include <jni.h>
#include <android/log.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <string_view>

#include "dobby.h"
#include "lsplant.hpp"
#include "xdl.h"

// Provided by third_party/xdl/xdl_ext.c (from LSPlant's test app).
extern "C" void* xdl_dsym_prefix(void* handle, const char* symbol, size_t* symbol_size);

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "NextVmLSPlant", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "NextVmLSPlant", __VA_ARGS__)

namespace {

bool g_init_result = false;
void* g_art_handle = nullptr;

void* InlineHooker(void* target, void* hooker) {
    // Make the target page RWX first (LSPlant test app does the same;
    // Dobby alone cannot always patch ART text pages).
    const auto page = static_cast<uintptr_t>(sysconf(_SC_PAGESIZE));
    const auto addr = reinterpret_cast<uintptr_t>(target) & ~(page - 1);
    mprotect(reinterpret_cast<void*>(addr), page * 2,
             PROT_READ | PROT_WRITE | PROT_EXEC);
    void* origin = nullptr;
    if (DobbyHook(target, hooker, &origin) == RS_SUCCESS) {
        return origin;
    }
    return nullptr;
}

bool InlineUnhooker(void* func) { return DobbyDestroy(func) == RT_SUCCESS; }

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* /*reserved*/) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        LOGE("GetEnv failed");
        return JNI_VERSION_1_6;
    }
    g_art_handle = xdl_open("libart.so", XDL_DEFAULT);
    if (g_art_handle == nullptr) {
        LOGE("xdl_open(libart.so) failed");
        return JNI_VERSION_1_6;
    }
    lsplant::InitInfo info{
        .inline_hooker = InlineHooker,
        .inline_unhooker = InlineUnhooker,
        .art_symbol_resolver =
            [](std::string_view symbol) {
                void* addr = xdl_sym(g_art_handle, symbol.data(), nullptr);
                if (addr == nullptr) {
                    addr = xdl_dsym(g_art_handle, symbol.data(), nullptr);
                }
                return addr;
            },
        .art_symbol_prefix_resolver =
            [](std::string_view symbol) {
                void* addr = xdl_sym(g_art_handle, symbol.data(), nullptr);
                if (addr == nullptr) {
                    addr = xdl_dsym_prefix(g_art_handle, symbol.data(), nullptr);
                }
                return addr;
            },
    };
    g_init_result = lsplant::Init(env, info);
    LOGI("lsplant Init result=%d", g_init_result ? 1 : 0);
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeLsplantInitResult(JNIEnv*, jclass) {
    return g_init_result ? JNI_TRUE : JNI_FALSE;
}

// Returns the backup Method (invoke it to call the original), or null.
extern "C" JNIEXPORT jobject JNICALL
Java_com_nextvm_core_hook_NativeHookBridge_nativeLsplantHook(JNIEnv* env, jclass,
                                                             jobject target,
                                                             jobject hooker,
                                                             jobject callback) {
    if (!g_init_result) {
        LOGE("nativeLsplantHook called but Init failed");
        return nullptr;
    }
    jobject backup = lsplant::Hook(env, target, hooker, callback);
    LOGI("lsplant Hook backup=%p", reinterpret_cast<void*>(backup));
    return backup;
}
