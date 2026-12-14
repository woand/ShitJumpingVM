package com.nextvm.core.virtualization.lifecycle

import android.app.Application
import android.app.Instrumentation
import android.content.ContentProvider
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.ProviderInfo
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import com.nextvm.core.common.AndroidCompat
import com.nextvm.core.common.findField
import com.nextvm.core.common.findMethod
import com.nextvm.core.common.runSafe
import com.nextvm.core.binder.proxy.ActivityManagerProxy
import com.nextvm.core.hook.NativeHookBridge
import timber.log.Timber
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import javax.inject.Singleton

/**
 * VirtualApplicationManager — Manages guest app Application lifecycle.
 *
 * This is the MOST critical missing piece. It handles:
 * - Instantiating guest app's custom Application subclass via DexClassLoader
 * - Calling Application.attachBaseContext(virtualContext)
 * - Calling Application.onCreate()
 * - Managing Application lifecycle per guest app instance
 * - ContentProvider auto-init (AndroidX Startup, WorkManager, Firebase via ContentProvider.onCreate())
 * - AppComponentFactory support (Android 9+)
 * - handleBindApplication() mirror — simulating what real Android does when binding an app
 *
 * Mirrors the flow from:
 *   ActivityThread.handleBindApplication() in frameworks/base/core/java/android/app/ActivityThread.java
 *
 * Flow:
 *   1. Create LoadedApk equivalent (set up ClassLoader, Resources)
 *   2. Create AppComponentFactory (Android 9+)
 *   3. Instantiate Application class
 *   4. Install ContentProviders (BEFORE Application.onCreate)
 *   5. Call Application.attachBaseContext()
 *   6. Call Application.onCreate()
 */
@Singleton
/**
 * v148: drain the native failed-connect / failed-DNS ring and append
 * new events to v148-connect-probe.log in the guest files dir.
 * File-private top-level so both the VAM timer and the nested
 * V134ClickWrapper can call it. Runs outside any native hook body,
 * so file I/O here is safe. No-op when there are no new events.
 */
private fun dumpV148ConnectProbe() {
    try {
        val ev = NativeHookBridge.dumpConnectProbe()
        if (ev.isNullOrEmpty()) return
        val dir = try {
            GuestBreadcrumb.filesDir()
        } catch (_: Throwable) {
            null
        } ?: return
        java.io.File(dir, "v148-connect-probe.log").appendText(ev)
    } catch (_: Throwable) {
    }
}

/**
 * v155: init-time trace, started once per process at bind entry.
 * v153 tried Debug.startMethodTracingSampling(path, 64MB, 1000us)
 * with a 90s window — and FROZE the guest in all three test
 * sessions (2026-11-06: main thread stuck 7-9s in File.exists /
 * Gson.toJson / ConstraintLayout, 5 system ANRs, 0-byte trace
 * files; the 1ms sampler suspends every thread 1000x/sec to walk
 * stacks). Reverted to v151's proven config: full tracing,
 * Debug.startMethodTracing(path, 64MB), 20s window. The 64MB
 * buffer fills during the init burst (as in v151/v152), so the
 * effective window is the init burst — the 90s ambition is
 * dropped; a 256MB buffer stays a deferred fallback. After stop,
 * a background filter pass extracts only device-identity method
 * entries (risk SDK, Telephony, Settings, Wifi/Location,
 * DeviceInfoUtils/key-info, package info, plus the bridge
 * failure chain) into v155-init-filtered.log; the same pass runs
 * on the v134 click trace (v155-click-filtered.log). Trace
 * format (ART SLOW v3, same as the v134 files): text header with
 * a *methods section of "hexId<TAB>class<TAB>method" lines up to
 * "*end", then "SLOW" + 14-byte records <u16 tid, u32 mid,
 * u32 t1, u32 t2>; low bit of mid is the exit flag, base id is
 * mid & ~3. Names are class + "." + method. Full traces keep
 * ENTER records only.
 */
@Volatile
private var v155InitTraceStarted = false

@Volatile
private var v155InitTraceStoppedByClick = false

// v157: login-page load trace (triggered from onCreate, covers the ~1.4s onCreate gap) (LoginActivity first resume,
// once per process). The init trace only covers the
// Application burst — 9626's init table has 1,693 methods
// and no LoginActivity at all — so the load window was
// never method-traced. 256MB buffer (the deferred fallback
// from v151/v154), 20s window, same filter pass.
@Volatile
private var v157LoadTraceStarted = false

@Volatile
private var v157LoadTraceStoppedByClick = false

@Volatile
private var v157LoadTraceFiltered = false

/**
 * v155: stop-before-start for the click traces (kept from v153,
 * which never fired in the frozen sessions — exonerated). If a
 * trace is active (the init trace's 20s timer has not fired
 * yet), stop it first — a second startMethodTracing while
 * tracing is active is a silent no-op on this device (v152's
 * click trace came back 0 bytes), so the click trace must clear
 * the way. On a successful stop, set the flag (the init 20s
 * stop then skips itself) and run the init filter on the
 * finalized init trace file. On failure (nothing was tracing)
 * just log it — that tells us whether a trace was active at
 * click time.
 */
private fun v155StopBeforeStart(dir: java.io.File, tag: String) {
    try {
        android.os.Debug.stopMethodTracing()
        GuestBreadcrumb.log("$tag stop-before-start")
        v155InitTraceStoppedByClick = true
        // v156: if the load trace was the active one, the
        // click stopped it too — its delayed stop must skip
        // itself and its filter must run here, or the load
        // trace file is never filtered.
        if (v157LoadTraceStarted) {
            v157LoadTraceStoppedByClick = true
        }
        val initFile = java.io.File(
            dir, "v155-trace-" + android.os.Process.myPid() + "-1.trace"
        )
        Thread({
            filterV154Trace(initFile, dir)
        }, "v155-trace-filter").start()
        if (v157LoadTraceStarted && !v157LoadTraceFiltered) {
            v157LoadTraceFiltered = true
            val loadFile = java.io.File(
                dir,
                "v157-load-trace-" + android.os.Process.myPid() +
                    "-1.trace"
            )
            Thread({
                filterV154Trace(
                    loadFile, dir,
                    "v157-load-filtered.log", "v157-load"
                )
            }, "v157-load-filter").start()
        }
    } catch (e: Throwable) {
        GuestBreadcrumb.log(
            "$tag stop-before-start none " +
                "${e.javaClass.simpleName}: " + e.message
        )
    }
}

private fun startV154InitTrace() {
    if (v155InitTraceStarted) return
    try {
        val dir = GuestBreadcrumb.filesDir() ?: return
        v155InitTraceStarted = true
        val traceFile = java.io.File(
            dir, "v155-trace-" + android.os.Process.myPid() + "-1.trace"
        )
        android.os.Debug.startMethodTracing(
            traceFile.absolutePath, 64 * 1024 * 1024
        )
        GuestBreadcrumb.log("v155-trace start file=" + traceFile.name)
        android.os.Handler(
            android.os.Looper.getMainLooper()
        ).postDelayed({
            if (v155InitTraceStoppedByClick) {
                GuestBreadcrumb.log(
                    "v155-trace stop skipped already stopped by click"
                )
            } else {
                try {
                    android.os.Debug.stopMethodTracing()
                    GuestBreadcrumb.log(
                        "v155-trace stop delayed file=" + traceFile.name
                    )
                } catch (e: Throwable) {
                    GuestBreadcrumb.log(
                        "v155-trace stop failed " +
                            "${e.javaClass.simpleName}: " + e.message
                    )
                }
                Thread({
                    filterV154Trace(traceFile, dir)
                }, "v155-trace-filter").start()
            }
        }, 20000L)
    } catch (e: Throwable) {
        GuestBreadcrumb.log(
            "v155-trace start failed " +
                "${e.javaClass.simpleName}: " + e.message
        )
    }
}

private fun startV157LoadTrace() {
    if (v157LoadTraceStarted) return
    try {
        val dir = GuestBreadcrumb.filesDir() ?: return
        // Stop the init trace first (its 20s timer has not
        // fired yet at first LoginActivity resume); a second
        // start while tracing is a silent no-op (v152). The
        // started flag is set AFTER this call so the
        // stop-before-start does not mark the load trace
        // itself as stopped-by-click before it starts.
        v155StopBeforeStart(dir, "v157-load")
        v157LoadTraceStarted = true
        val traceFile = java.io.File(
            dir,
            "v157-load-trace-" + android.os.Process.myPid() + "-1.trace"
        )
        android.os.Debug.startMethodTracing(
            traceFile.absolutePath, 256 * 1024 * 1024
        )
        GuestBreadcrumb.log("v157-load-trace start file=" + traceFile.name)
        android.os.Handler(
            android.os.Looper.getMainLooper()
        ).postDelayed({
            if (v157LoadTraceStoppedByClick) {
                GuestBreadcrumb.log(
                    "v157-load-trace stop skipped already stopped by click"
                )
            } else {
                try {
                    android.os.Debug.stopMethodTracing()
                    GuestBreadcrumb.log(
                        "v157-load-trace stop delayed file=" + traceFile.name
                    )
                } catch (e: Throwable) {
                    GuestBreadcrumb.log(
                        "v157-load-trace stop failed " +
                            "${e.javaClass.simpleName}: " + e.message
                    )
                }
                if (!v157LoadTraceFiltered) {
                    v157LoadTraceFiltered = true
                    Thread({
                        filterV154Trace(
                            traceFile, dir,
                            "v157-load-filtered.log", "v157-load"
                        )
                    }, "v157-load-filter").start()
                }
            }
        }, 20000L)
    } catch (e: Throwable) {
        GuestBreadcrumb.log(
            "v157-load-trace start failed " +
                "${e.javaClass.simpleName}: " + e.message
        )
    }
}

private fun filterV154Trace(
    traceFile: java.io.File, dir: java.io.File,
    outName: String = "v155-init-filtered.log",
    tag: String = "v155",
    sampled: Boolean = false
) {
    try {
        val data = traceFile.readBytes()
        // Find "*end\n" terminating the text header.
        var textEnd = -1
        var i = 0
        while (i + 4 < data.size) {
            if (data[i] == '*'.code.toByte() &&
                data[i + 1] == 'e'.code.toByte() &&
                data[i + 2] == 'n'.code.toByte() &&
                data[i + 3] == 'd'.code.toByte() &&
                data[i + 4] == '\n'.code.toByte()
            ) {
                textEnd = i
                break
            }
            i++
        }
        if (textEnd < 0) {
            GuestBreadcrumb.log("$tag-filter failed no *end")
            return
        }
        val methods = HashMap<Int, String>()
        var inMethods = false
        val text = String(data, 0, textEnd, Charsets.UTF_8)
        for (line in text.split("\n")) {
            if (line == "*methods") {
                inMethods = true
                continue
            }
            if (line.startsWith("*")) {
                inMethods = false
                continue
            }
            if (inMethods) {
                val parts = line.split("\t")
                if (parts.size >= 3) {
                    val id = try {
                        parts[0].removePrefix("0x").toLong(16).toInt()
                    } catch (_: Throwable) {
                        continue
                    }
                    methods[id] = parts[1] + "." + parts[2]
                }
            }
        }
        val blobOff = textEnd + 5
        if (blobOff + 32 > data.size ||
            data[blobOff] != 'S'.code.toByte() ||
            data[blobOff + 1] != 'L'.code.toByte() ||
            data[blobOff + 2] != 'O'.code.toByte() ||
            data[blobOff + 3] != 'W'.code.toByte()
        ) {
            GuestBreadcrumb.log("$tag-filter failed no SLOW")
            return
        }
        fun u32(off: Int): Int {
            return (data[off].toInt() and 0xFF) or
                ((data[off + 1].toInt() and 0xFF) shl 8) or
                ((data[off + 2].toInt() and 0xFF) shl 16) or
                ((data[off + 3].toInt() and 0xFF) shl 24)
        }
        val recSize = u32(blobOff + 16)
        if (recSize < 14) {
            GuestBreadcrumb.log("$tag-filter failed recSize=$recSize")
            return
        }
        val keys = arrayOf(
            "zw/mobile/risk", "TelephonyManager",
            "Settings\$Secure", "WifiManager", "LocationManager",
            "DeviceInfoUtils", "RequestForBridge",
            "getPackageInfo", "getPackageManager", "android.os.Build",
            "ResponseProcess", "ErrorForBridge", "callBackError",
            "onHttpFailure", "onHttpSuccess"
        )
        val out = java.io.File(dir, outName)
        var total = 0
        var matched = 0
        out.bufferedWriter().use { w ->
            var off = blobOff + 32
            while (off + recSize <= data.size) {
                total++
                val tid = (data[off].toInt() and 0xFF) or
                    ((data[off + 1].toInt() and 0xFF) shl 8)
                val mid = u32(off + 2)
                val t2 = u32(off + 10)
                off += recSize
                if (!sampled && mid and 1 != 0) continue
                val name = methods[mid and -4] ?: continue
                var hit = false
                for (k in keys) {
                    if (name.contains(k)) {
                        hit = true
                        break
                    }
                }
                if (!hit) continue
                matched++
                w.write("t2=$t2 tid=$tid $name\n")
            }
        }
        GuestBreadcrumb.log(
            "$tag-filter done matched=$matched total=$total " +
                "file=" + out.name + " traceBytes=" + data.size
        )
    } catch (e: Throwable) {
        GuestBreadcrumb.log(
            "$tag-filter failed " +
                "${e.javaClass.simpleName}: " + e.message
        )
    }
}

class VirtualApplicationManager @Inject constructor(
    private val resourceManager: VirtualResourceManager
) {

    companion object {
        private const val TAG = "VAppLifecycle"
    }

    private var initialized = false
    private lateinit var appContext: android.content.Context

    fun initialize(context: android.content.Context) {
        if (initialized) return
        appContext = context.applicationContext
        initialized = true
        Timber.tag(TAG).i("VirtualApplicationManager initialized — Application lifecycle ready")
    }

    /**
     * Holds state for a living guest Application.
     */
    data class ApplicationRecord(
        val instanceId: String,
        val packageName: String,
        val application: Application,
        val classLoader: ClassLoader,
        val applicationClassName: String?,
        val contentProviders: MutableList<ContentProvider> = mutableListOf(),
        val startTime: Long = System.currentTimeMillis(),
        var state: ApplicationState = ApplicationState.CREATED
    )

    enum class ApplicationState {
        CREATED,
        ATTACHED,
        PROVIDERS_INSTALLED,
        RUNNING,
        TERMINATED
    }

    // instanceId -> ApplicationRecord
    private val applications = ConcurrentHashMap<String, ApplicationRecord>()

    /**
     * Full bind-application flow — mirrors ActivityThread.handleBindApplication().
     *
     * Order (from real Android source):
     *   1. Set up ApplicationInfo
     *   2. Create ClassLoader (already done by VirtualEngine)
     *   3. Set up Resources (handled by VirtualResourceManager)
     *   4. Create Instrumentation
     *   5. Create Application instance via AppComponentFactory or reflection
     *   6. Install ContentProviders (BEFORE onCreate!)
     *   7. Call Instrumentation.callApplicationOnCreate()
     *
     * @param instanceId Unique instance identifier
     * @param packageName Guest app package name
     * @param applicationClassName Fully qualified Application class (null = android.app.Application)
     * @param apkPath Path to the guest APK
     * @param classLoader DexClassLoader for the guest app
     * @param virtualContext Sandboxed context wrapping the guest identity
     * @param providerNames List of ContentProvider class names to initialize
     * @param providerAuthorities Map of provider class name -> authority string
     * @return The created Application or null on failure
     */
    fun bindApplication(
        instanceId: String,
        packageName: String,
        applicationClassName: String?,
        apkPath: String,
        classLoader: ClassLoader,
        virtualContext: Context,
        providerNames: List<String> = emptyList(),
        providerAuthorities: Map<String, String> = emptyMap(),
        providerMetaData: Map<String, Bundle> = emptyMap(),
        frameworkLoadedApk: Any? = null
    ): Application? {
        // Check if already bound
        val existing = applications[instanceId]
        if (existing != null && existing.state != ApplicationState.TERMINATED) {
            Timber.tag(TAG).d("Application already bound for $instanceId, returning existing")
            return existing.application
        }

        Timber.tag(TAG).i("bindApplication: $packageName ($instanceId)")
        Timber.tag(TAG).d("  applicationClass: ${applicationClassName ?: "android.app.Application"}")
        Timber.tag(TAG).d("  providers: ${providerNames.size}")
        GuestBreadcrumb.begin(packageName)
        GuestBreadcrumb.log("bind start instance=$instanceId appClass=" +
            (applicationClassName ?: "android.app.Application") +
            " providers=" + providerNames.size +
            " frameworkLoadedApk=" + (frameworkLoadedApk != null))
        // v47: start the WebView witness HERE, at bind entry — v46
        // started it at bind complete and missed the guest startup
        // band where the early WebView touch lives (fork+1.3s).
        // virtualContext.filesDir is the guest files dir. The
        // bind-complete schedule() calls below become no-ops.
        WebViewWatch.schedule(packageName, virtualContext.filesDir)

        // v155: init-time method trace, CM-gated, once per process.
        // Starts at bind entry (before the framework bind creates
        // the Application), so Application.onCreate + provider init
        // + SDK inits are inside the window. Full tracing (v153's
        // 1ms sampling froze the guest — reverted), 64MB buffer,
        // 20s delayed stop. After
        // stop, a background filter pass extracts only
        // device-identity reads into v155-init-filtered.log, so
        // the small file — not the 64MB trace — is what gets
        // pulled. The full trace stays on-device as backup. A
        // failed start/stop/filter never touches the bind.
        if (packageName == "com.greenpoint.android.mc10086.activity") {
            startV154InitTrace()
        }

        var legacyPrevInstr: Instrumentation? = null
        try {
            // B2: framework-native bind — when a framework LoadedApk is
            // available for this guest, the Application is created and
            // attached by the framework itself instead of being
            // hand-assembled onto the host's (patched) LoadedApk.
            if (frameworkLoadedApk != null) {
                val fwApp = bindViaFrameworkLoadedApk(
                    instanceId = instanceId,
                    packageName = packageName,
                    loadedApk = frameworkLoadedApk,
                    virtualContext = virtualContext,
                    providerNames = providerNames,
                    providerAuthorities = providerAuthorities,
                    providerMetaData = providerMetaData
                )
                if (fwApp != null) {
                    GuestBreadcrumb.attachFile(fwApp.filesDir)
                    registerBreadcrumbCallbacks(fwApp)
                    GuestBreadcrumb.log("bind complete (framework path)")
                    scheduleGuestStackDumps(packageName)
                    scheduleHijackTrace(packageName)
                    DexMemDump.schedule(packageName, fwApp.filesDir)
                    StateProbe.schedule(packageName, fwApp.filesDir)
                    WebViewWatch.schedule(packageName, fwApp.filesDir)
                    WebViewWarmup.schedule(packageName, fwApp.filesDir)
                    // v158-v160: LSPlant retCode hooks, CM-gated.
                    // Install on a background thread (guest class
                    // loading may trigger shell decryption) with
                    // retries; status lands in the breadcrumb +
                    // v163-retcode.log. Late attempts at
                    // LoginActivity/AuthenticationActivity
                    // created/resume (see
                    // registerBreadcrumbCallbacks). v160 resolves
                    // through several classloaders: in the
                    // login-restarted process the hooks never
                    // fired despite stable class identity via
                    // guestCl (session 5698), so the app likely
                    // calls a copy defined by another loader.
                    if (packageName == "com.greenpoint.android.mc10086.activity") {
                        val loaders = listOf(
                            "guest" to classLoader,
                            "app" to fwApp.javaClass.classLoader,
                            "ctx" to Thread.currentThread()
                                .contextClassLoader
                        )
                        val logFile = java.io.File(fwApp.filesDir, "v163-retcode.log")
                        Thread({
                            var attempt = 0
                            while (attempt < 10) {
                                attempt++
                                val status = try {
                                    NativeHookBridge.installRetCodeHooks(loaders, logFile)
                                } catch (t: Throwable) {
                                    "v163-lsplant install-threw ${t.javaClass.simpleName}"
                                }
                                GuestBreadcrumb.log("$status attempt=$attempt where=bind")
                                if (status.contains("retCode=ok") &&
                                    status.contains("busCode=ok") &&
                                    status.contains("statusCode=ok")
                                ) {
                                    break
                                }
                                try {
                                    Thread.sleep(3000)
                                } catch (_: InterruptedException) {
                                    break
                                }
                            }
                        }, "v163-lsplant-install").apply { isDaemon = true }.start()
                    }
                    return fwApp
                }
                GuestBreadcrumb.log("framework path returned null, falling back to legacy bind")
                // fall through to the legacy bind path
            }

            // Step 1: Prepare ApplicationInfo on the virtual context
            val appInfo = buildApplicationInfo(packageName, apkPath, virtualContext)

            // Step 2: Create Application instance
            val application = createApplication(
                instanceId = instanceId,
                packageName = packageName,
                applicationClassName = applicationClassName,
                classLoader = classLoader,
                virtualContext = virtualContext,
                appInfo = appInfo
            ) ?: return null

            // Step 3: Create ApplicationRecord
            val record = ApplicationRecord(
                instanceId = instanceId,
                packageName = packageName,
                application = application,
                classLoader = classLoader,
                applicationClassName = applicationClassName
            )
            applications[instanceId] = record

            // Step 3.5: Set the guest Application on VirtualContext so that
            // getApplicationContext() returns the real Application instance.
            // This is CRITICAL for AndroidX libraries (ProcessLifecycleInitializer,
            // WorkManager, Firebase) which cast getApplicationContext() to Application.
            if (virtualContext is com.nextvm.core.sandbox.VirtualContext) {
                virtualContext.setGuestApplication(application)
            }

            // Step 4: Attach base context
            // v35: same stock-init cover as the framework path —
            // hijack's initailise runs inside this attach.
            legacyPrevInstr = swapInStockInstrumentation(packageName)
            GuestBreadcrumb.log("legacy attachBaseContext enter")
            attachBaseContext(application, virtualContext)
            GuestBreadcrumb.log("legacy attachBaseContext exit")
            record.state = ApplicationState.ATTACHED
            Timber.tag(TAG).d("Application.attachBaseContext() complete")

            // Step 4.5: Patch LoadedApk.mApplication to the guest Application.
            // ContextImpl.getApplicationContext() returns LoadedApk.getApplication()
            // which normally returns the HOST Application. By patching mApplication,
            // even code that bypasses our ContextWrapper chain (e.g., framework-internal
            // calls to ContextImpl directly) will get the guest Application.
            patchLoadedApkApplication(virtualContext, application)

            // Step 5: Install ContentProviders BEFORE Application.onCreate()
            // This is critical — AndroidX Startup, WorkManager, Firebase all use
            // ContentProviders that must be initialized before the Application.
            if (providerNames.isNotEmpty()) {
                initContentProviders(
                    instanceId = instanceId,
                    providers = providerNames,
                    authorities = providerAuthorities,
                    classLoader = classLoader,
                    virtualContext = virtualContext,
                    application = application,
                    providerMetaData = providerMetaData
                )
                record.state = ApplicationState.PROVIDERS_INSTALLED
                Timber.tag(TAG).d("ContentProviders installed: ${providerNames.size}")
            }

            // Step 6: Call Application.onCreate()
            callApplicationOnCreate(application)
            probePluginLoaderState(application, record)
            record.state = ApplicationState.RUNNING
            Timber.tag(TAG).i("Application.onCreate() complete for $packageName")
            restoreInstrumentation(legacyPrevInstr)

            GuestBreadcrumb.attachFile(application.filesDir)
            registerBreadcrumbCallbacks(application)
            GuestBreadcrumb.log("bind complete (legacy path)")
            scheduleGuestStackDumps(packageName)
            scheduleHijackTrace(packageName)
            DexMemDump.schedule(packageName, application.filesDir)
            StateProbe.schedule(packageName, application.filesDir)
            WebViewWatch.schedule(packageName, application.filesDir)
            WebViewWarmup.schedule(packageName, application.filesDir)
            return application

        } catch (e: Exception) {
            restoreInstrumentation(legacyPrevInstr)
            GuestBreadcrumb.logThrowable("bind FAILED (legacy/framework outer catch)", e)
            Timber.tag(TAG).e(e, "Failed to bind application for $packageName ($instanceId)")
            applications.remove(instanceId)
            return null
        }
    }

    /**
     * v36 step 3: engine-side ActivityLifecycleCallbacks on the guest
     * Application — an activity breadcrumb independent of the
     * instrumentation chain (created/started/resumed/... per activity).
     */
    /**
     * v129-autofill: disable Autofill for a guest activity's window.
     * launch156 proved taps on login/auth views park main in
     * AutofillManager.notifyViewEntered -> SyncResultReceiver wait
     * (the autofill service never answers promptly inside the
     * sandbox) -> 5s input dispatch ANR. Setting
     * NO_EXCLUDE_DESCENDANTS on the decor view makes the whole
     * window report AUTOFILL_TYPE_NONE, so Views never call
     * notifyViewEntered and no session is started. Only guest
     * activities reach this callback (registered on the guest
     * Application); host activities are untouched. Best-effort:
     * a missing decor view (no content yet) just skips; the
     * resumed callback covers it once content exists.
     */
    private fun disableAutofillForGuestActivity(a: android.app.Activity) {
        try {
            val decor = a.window?.decorView ?: return
            decor.importantForAutofill =
                android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            GuestBreadcrumb.log("v129-autofill disabled " + a.javaClass.name)
        } catch (_: Throwable) {
            // never break activity lifecycle over autofill
        }
    }

    /**
     * v131-autofill: per-view Autofill disable + type report.
     * launch158 proved the v129 decor-only flag does not stop
     * sessions: they still start on focus/click. Either the
     * guest's input fields explicitly override the inherited
     * mode, or this framework build does not check view type
     * before startSession. Walk the hierarchy on resume (and
     * on the v124 timer, for late-inflated views), set EVERY
     * view to NO_EXCLUDE_DESCENDANTS, and report the pre-change
     * modes (so the next verdict can see whether fields were
     * explicitly YES) plus any views carrying autofillHints.
     * If stalls stop, per-view override was the cause; if they
     * persist, sessions start regardless of type and
     * service-level interception is required.
     */
    private fun disableAutofillPerView(a: android.app.Activity) {
        try {
            val decor = try {
                a.window?.decorView
            } catch (_: Throwable) {
                null
            } ?: return
            var total = 0
            var changed = 0
            val modes = mutableMapOf<Int, Int>()
            val explicit = mutableListOf<String>()
            val stack = ArrayDeque<android.view.View>()
            stack.add(decor)
            while (stack.isNotEmpty()) {
                val v = stack.removeLast()
                total++
                try {
                    val mode = v.importantForAutofill
                    modes[mode] = (modes[mode] ?: 0) + 1
                    val hints = try {
                        v.autofillHints
                    } catch (_: Throwable) {
                        null
                    }
                    if (mode == android.view.View.IMPORTANT_FOR_AUTOFILL_YES ||
                        mode == android.view.View.IMPORTANT_FOR_AUTOFILL_YES_EXCLUDE_DESCENDANTS ||
                        (hints != null && hints.isNotEmpty())
                    ) {
                        if (explicit.size < 10) {
                            explicit.add(
                                v.javaClass.name + " mode=" + mode +
                                    " hints=" +
                                    (hints?.joinToString(",") ?: "-")
                            )
                        }
                    }
                    if (mode != android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS) {
                        v.importantForAutofill =
                            android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
                        changed++
                    }
                } catch (_: Throwable) {
                }
                if (v is android.view.ViewGroup) {
                    for (i in 0 until v.childCount) {
                        try {
                            v.getChildAt(i)?.let { stack.add(it) }
                        } catch (_: Throwable) {
                        }
                    }
                }
            }
            GuestBreadcrumb.log(
                "v131-autofill per-view " + a.javaClass.name +
                    " total=" + total + " changed=" + changed +
                    " modes=" + modes.entries.joinToString(",") {
                        it.key.toString() + ":" + it.value
                    } +
                    " explicit=" + explicit.joinToString(";")
            )
        } catch (_: Throwable) {
            // never break lifecycle over autofill
        }
    }

    // v159/v160: late LSPlant retCode hook attempt at
    // LoginActivity / AuthenticationActivity created/resume,
    // when the app has surely loaded its bridge classes itself.
    // v160 passes the activity's own classloader too: the copy
    // the app calls may be defined by the loader that defined
    // the activity, not by guestCl/app cl. Dedup is by
    // Class-object identity inside installRetCodeHooks, so each
    // distinct copy gets hooked. CM-gated by the activity class
    // names at the call sites.
    private fun installRetCodeHooksLate(
        app: Application,
        activity: android.app.Activity,
        where: String
    ) {
        val loaders = listOf(
            "app" to app.javaClass.classLoader,
            "act" to activity.javaClass.classLoader,
            "ctx" to Thread.currentThread().contextClassLoader
        )
        val logFile = java.io.File(app.filesDir, "v163-retcode.log")
        val activityClass = activity.javaClass
        Thread({
            val status = try {
                NativeHookBridge.installRetCodeHooks(
                    loaders, logFile, activityClass
                )
            } catch (t: Throwable) {
                "v163-lsplant install-threw ${t.javaClass.simpleName}"
            }
            GuestBreadcrumb.log("$status where=$where")
        }, "v163-lsplant-late").apply { isDaemon = true }.start()
    }

    private fun registerBreadcrumbCallbacks(app: Application) {
        startWatchdog()
        try {
            app.registerActivityLifecycleCallbacks(
                object : Application.ActivityLifecycleCallbacks {
                    // v118: first Activity only, once per process.
                    private var firstActivityProbed = false
                    override fun onActivityCreated(
                        a: android.app.Activity, b: android.os.Bundle?
                    ) {
                        GuestBreadcrumb.log("cb onActivityCreated " + a.javaClass.name)
                        disableAutofillForGuestActivity(a)
                        // v157: trigger load trace from onCreate
                        // so LoginActivity.onCreate is inside the
                        // window (covers the ~1.4s init gap).
                        // startV157LoadTrace is once-per-process.
                        if (a.javaClass.name ==
                            "com.cmccit.loginmodule.ac.LoginActivity"
                        ) {
                            startV157LoadTrace()
                            // v159: late retCode hook attempt.
                            installRetCodeHooksLate(app, a, "login-created")
                        }
                        if (a.javaClass.name ==
                            "com.mc10086.cmcc.authentication.common.AuthenticationActivity"
                        ) {
                            // v159: late retCode hook attempt.
                            installRetCodeHooksLate(app, a, "auth-created")
                        }
                        if (!firstActivityProbed) {
                            firstActivityProbed = true
                            val rec = applications.values.firstOrNull {
                                it.application === app
                            }
                            probePluginStatePhase(app, rec, "firstActivity")
                        }
                    }

                    override fun onActivityStarted(a: android.app.Activity) =
                        GuestBreadcrumb.log("cb onActivityStarted " + a.javaClass.name)

                    override fun onActivityResumed(a: android.app.Activity) {
                        GuestBreadcrumb.log("cb onActivityResumed " + a.javaClass.name)
                        // v156: trace the login page's load window.
                        // First resume of LoginActivity, once per
                        // process. The init trace never covers this
                        // window (9626's init table has no
                        // LoginActivity at all — buffer filled in
                        // the Application burst).
                        if (a.javaClass.name ==
                            "com.cmccit.loginmodule.ac.LoginActivity"
                        ) {
                            startV157LoadTrace()
                            // v159: late retCode hook attempt.
                            installRetCodeHooksLate(app, a, "login-resume")
                        }
                        if (a.javaClass.name ==
                            "com.mc10086.cmcc.authentication.common.AuthenticationActivity"
                        ) {
                            // v159: late retCode hook attempt.
                            installRetCodeHooksLate(app, a, "auth-resume")
                        }
                        // v124: every resume re-checks the login button
                        // (fragment tab switches do not resume a new
                        // Activity, so the timer below covers those).
                        loginProbeLastActivity = a
                        probeLoginButtonState(a, "resumed")
                        disableAutofillForGuestActivity(a)
                        disableAutofillPerView(a)
                        wrapFaceVerifyButton(a)
                        probeAuthIntentPhone(a)
                        probeAuthIntentPhone145(a)
                    }

                    override fun onActivityPaused(a: android.app.Activity) =
                        GuestBreadcrumb.log("cb onActivityPaused " + a.javaClass.name)

                    override fun onActivityStopped(a: android.app.Activity) =
                        GuestBreadcrumb.log("cb onActivityStopped " + a.javaClass.name)

                    override fun onActivitySaveInstanceState(
                        a: android.app.Activity, b: android.os.Bundle
                    ) = GuestBreadcrumb.log("cb onActivitySaveInstanceState " + a.javaClass.name)

                    override fun onActivityDestroyed(a: android.app.Activity) =
                        GuestBreadcrumb.log("cb onActivityDestroyed " + a.javaClass.name)
                })
            GuestBreadcrumb.log("engine breadcrumb callbacks registered on " + app.javaClass.name)
            // v124: repeating login-button check on the main looper.
            // Tab switches inside one Activity never resume a new
            // Activity, so resume alone cannot see the 我的 tab's
            // button appearing later. v155: the 20s timer missed
            // the user's few-seconds visit to the 我的 tab, so the
            // timer is 5s for 10 minutes now (120 runs) — a full
            // hierarchy walk is milliseconds, and the breadcrumb
            // only logs on signature change, so the finer tick
            // costs no log spam. Read-only hierarchy walk, main
            // thread only.
            if (!loginProbeTimerStarted) {
                loginProbeTimerStarted = true
                val handler = android.os.Handler(
                    android.os.Looper.getMainLooper()
                )
                var runs = 0
                val r = object : Runnable {
                    override fun run() {
                        try {
                            loginProbeLastActivity?.let {
                                probeLoginButtonState(it, "timer")
                                disableAutofillPerView(it)
                                wrapFaceVerifyButton(it)
                                probeAuthIntentPhone(it)
                                probeAuthIntentPhone145(it)
                                dumpV148ConnectProbe()
                            }
                        } catch (_: Throwable) {
                        }
                        runs++
                        if (runs < 120) handler.postDelayed(this, 5_000L)
                    }
                }
                handler.postDelayed(r, 5_000L)
            }
        } catch (e: Throwable) {
            GuestBreadcrumb.logThrowable("register breadcrumb callbacks FAILED", e)
        }
    }

    // ==================== Guest stack diagnostics ====================
    // One-shot per process: after a guest Application binds, dump all
    // thread stacks (+ the main Looper's pending messages) at
    // +0.3/+0.7/+1.2/+2/+3/+8/+20s into a stackdump-<pid>.log under the
    // Application's filesDir (for a framework-bound guest that resolves
    // to the guest sandbox files dir; readable via run-as).
    // Exists to answer "the guest UI is up but never advances — what
    // is it waiting on?" with the actual Java frames instead of
    // black-box guessing.

    @Volatile private var stackDumpsScheduled = false

    // v68: which guest the scheduled dumps belong to (drives the
    // late-marks extension inside the dumper thread).
    @Volatile private var stackDumpPackageName: String? = null

    private fun scheduleGuestStackDumps(packageName: String) {
        if (stackDumpsScheduled) return
        stackDumpsScheduled = true
        stackDumpPackageName = packageName
        Thread {
            try {
                val hostApp = Class.forName("android.app.ActivityThread")
                    .getMethod("currentApplication").invoke(null)
                    as? android.app.Application ?: return@Thread
                val out = java.io.File(
                    hostApp.filesDir, "stackdump-${android.os.Process.myPid()}.log"
                )
                // Cadence (v29): logcat comparison against a real
                // device localized the guest's init-pipeline stall to
                // the first ~1.5s after process start (bind lands at
                // ~+0.45s), so sample densely across bind+0.3..+3s
                // to catch threads mid-flight at the stall moment;
                // +8s/+20s remain as steady-state anchors.
                val baseMarks = listOf(
                    300L to "t+0.3s",
                    700L to "t+0.7s",
                    1_200L to "t+1.2s",
                    2_000L to "t+2s",
                    3_000L to "t+3s",
                    8_000L to "t+8s",
                    20_000L to "t+20s"
                )
                // v68: China Mobile's post-Agree stall sits INSIDE
                // ZWRisk.setup's native enumeration (launch90: main
                // RUNNABLE in Feinnhap.v at both t+8s and t+20s,
                // hundreds of supervisor-served readlinkat/fstatat
                // calls). Late marks answer the one open question —
                // guest-slow-but-finite vs never-returns — and show
                // what main does if setup ever completes.
                val marks = if (stackDumpPackageName ==
                    "com.greenpoint.android.mc10086.activity") {
                    baseMarks + listOf(
                        40_000L to "t+40s",
                        80_000L to "t+80s",
                        160_000L to "t+160s"
                    )
                } else {
                    baseMarks
                }
                var elapsed = 0L
                for ((at, label) in marks) {
                    val wait = at - elapsed
                    if (wait > 0) Thread.sleep(wait)
                    elapsed = at
                    dumpGuestStacks(out, label)
                }
            } catch (_: Throwable) {
                // diagnostics must never disturb the guest
            }
        }.apply { isDaemon = true; name = "nv-stackdump" }.start()
    }

    private fun dumpGuestStacks(out: java.io.File, label: String) {
        val sb = StringBuilder()
        sb.append("==== ").append(label).append(" ====\n")
        // Main Looper pending messages first: a scheduled-but-never-
        // fired navigation message (or an empty queue) is the fastest
        // discriminator for splash stalls.
        try {
            val queue = android.os.Looper.getMainLooper().queue
            val mf = queue.javaClass.getDeclaredField("mMessages")
            mf.isAccessible = true
            var msg = mf.get(queue)
            var n = 0
            sb.append("main looper queue:\n")
            while (msg != null && n < 20) {
                val cls = msg.javaClass
                val whenF = cls.getDeclaredField("when").apply { isAccessible = true }
                val cbF = cls.getDeclaredField("callback").apply { isAccessible = true }
                val tgtF = cls.getDeclaredField("target").apply { isAccessible = true }
                val whatF = cls.getDeclaredField("what").apply { isAccessible = true }
                val nextF = cls.getDeclaredField("next").apply { isAccessible = true }
                sb.append("  when=+").append(
                    (whenF.getLong(msg) - android.os.SystemClock.uptimeMillis()) / 1000.0
                ).append("s what=").append(whatF.getInt(msg))
                    .append(" callback=").append(cbF.get(msg)?.javaClass?.name)
                    .append(" target=").append(tgtF.get(msg)?.javaClass?.name)
                    .append('\n')
                msg = nextF.get(msg)
                n++
            }
            if (n == 0) sb.append("  (empty)\n")
        } catch (e: Throwable) {
            sb.append("main looper queue: <").append(e.javaClass.simpleName).append(">\n")
        }
        // v42: serialize the suspension on DiagSuspendGate.
        // getAllStackTraces() suspends every thread; in launch58
        // this dump (+8s) and StateProbe's census (+7s) suspended
        // concurrently and ART's suspend watchdog aborted the guest
        // (SuspendThreadByPeer timeout). StateProbe no longer
        // suspends at all; this gate keeps any future diagnostic
        // suspender from overlapping this one.
        val traces = synchronized(DiagSuspendGate.lock) {
            Thread.getAllStackTraces()
        }
        // Main thread first, then the rest (Rx/pool/player threads are
        // the interesting waiters).
        val ordered = traces.keys.sortedWith(
            compareBy({ if (it.name == "main") 0 else 1 }, { it.name })
        )
        for (t in ordered) {
            sb.append("--- \"").append(t.name).append("\" ").append(t.state).append('\n')
            val frames = traces[t] ?: continue
            for ((i, f) in frames.withIndex()) {
                if (i >= 30) break
                sb.append("    at ").append(f.toString()).append('\n')
            }
        }
        try {
            out.appendText(sb.toString())
        } catch (_: Throwable) {
        }
    }

    // ==================== Hijack SDK completion trace (v33) ====================
    // v34 adds the discriminating experiment: after each sample, if
    // ActivityThread.mInstrumentation is hijack's ProxyInstrumentation,
    // swap it (and every existing Activity's mInstrumentation) back to
    // the proxy's oriInstrumentation (the engine's NextVmInstrumentation).
    // v33 proved the proxy sits in its "hijack suspected" state
    // permanently in the sandbox (oriClassType=0); if the splash then
    // advances to MainActivity, the proxy's extracted callbacks were
    // the gate. If nothing changes, the hijack line is closed.
    // One-shot per process, unicom only. Static analysis showed the
    // guest's App.attachBaseContext() calls
    // com.sdk.hijack.api.HijackSDK.initailise(Application) first thing,
    // which (a) sets hidden-API exemptions via reflection, (b) wraps
    // ActivityThread.mInstrumentation in its ProxyInstrumentation,
    // (c) registers ActivityLifecycleCallbacks, then sets its own
    // isRegisterActivityLifecycleCallbacks flag as the last step.
    // Whether all of that actually completes inside the sandbox is
    // invisible from outside (registerContext swallows failures), so
    // at +1/+4/+12s after bind we reflectively read back the end
    // state: the flag, ProxyInstrumentation.instance, the live
    // ActivityThread/Application instrumentation objects, the
    // registered lifecycle callbacks, and each running Activity's
    // mInstrumentation. Log tag "HijackTrace" + a
    // hijacktrace-<pid>.log next to the stackdumps.

    @Volatile private var hijackTraceScheduled = false

    // ==================== v35: stock-init experiment ====================
    // v34 only removed the hijack proxy AFTER bind; it never changed
    // what the proxy wrapped. On a real device ActivityThread's
    // instrumentation is a stock android.app.Instrumentation, so
    // hijack's ProxyInstrumentation classifies its ori as type 1
    // ("not hijacked"). In the sandbox it wraps the engine's
    // NextVmInstrumentation (type 0) and any verdict latched at
    // ProxyInstrumentation.<init> / register time — during
    // App.attachBaseContext, long before any post-bind unwrap — is
    // already fixed. v35 therefore swaps a stock Instrumentation into
    // ActivityThread.mInstrumentation for the whole guest early-init
    // window (attachBaseContext -> ContentProviders ->
    // Application.onCreate) and restores the previous instance
    // afterwards: NextVmInstrumentation is load-bearing for activity
    // creation (newActivity classloader resolution, pre-create
    // injection), so it cannot stay replaced — but the classification
    // moment and everything guest init reads from ActivityThread see
    // the faithful real-device configuration. Validity check built
    // in: at restore time AT is expected to hold hijack's
    // ProxyInstrumentation (registerContext wrapped the stock
    // instance); the sampler then reads oriInstrumentation /
    // oriClassType from ProxyInstrumentation.instance — expect
    // android.app.Instrumentation / 1 (v33/v34 read
    // NextVmInstrumentation / 0). Unicom only.

    @Volatile private var stockInitExperiment = false
    @Volatile private var stockInitNote = "not-run"

    // v36: both discriminating mutations are concluded experiments
    // (v34 unwrap: falsified launch50; v35 stock-init: falsified
    // launch52). v36 is observe-only — a clean baseline plus the
    // breadcrumb — so both default OFF. Flip the const to re-run one.
    private val STOCK_INIT_ENABLED = false
    private val UNWRAP_ENABLED = false

    private fun swapInStockInstrumentation(packageName: String): Instrumentation? {
        if (!STOCK_INIT_ENABLED) {
            stockInitNote = "disabled (v36 observe-only baseline)"
            return null
        }
        if (packageName != "com.sinovatech.unicom.ui") return null
        return try {
            val atCls = Class.forName("android.app.ActivityThread")
            val at = atCls.getMethod("currentActivityThread").invoke(null)
                ?: return null
            val f = fieldOf(atCls, "mInstrumentation")
            val prev = f.get(at) as? Instrumentation
            f.set(at, Instrumentation())
            stockInitExperiment = true
            stockInitNote = "swapped prev=" + (prev?.javaClass?.name ?: "null") +
                " -> android.app.Instrumentation (stock)"
            Timber.tag("HijackTrace").i("v35 stock-init: %s", stockInitNote)
            prev
        } catch (e: Throwable) {
            stockInitNote = "swap FAILED <" + e.javaClass.simpleName + "> " + e.message
            Timber.tag("HijackTrace").w("v35 stock-init: %s", stockInitNote)
            null
        }
    }

    private fun restoreInstrumentation(prev: Instrumentation?) {
        if (prev == null) return
        try {
            val atCls = Class.forName("android.app.ActivityThread")
            val at = atCls.getMethod("currentActivityThread").invoke(null)
                ?: return
            val f = fieldOf(atCls, "mInstrumentation")
            val during = f.get(at)
            f.set(at, prev)
            stockInitNote += "; at restore AT was " +
                (during?.javaClass?.name ?: "null") + ", prev restored"
            Timber.tag("HijackTrace").i(
                "v35 stock-init restore: AT during init=%s",
                during?.javaClass?.name)
        } catch (e: Throwable) {
            stockInitNote += "; restore FAILED <" + e.javaClass.simpleName + ">"
        }
    }

    private fun scheduleHijackTrace(packageName: String) {
        if (packageName != "com.sinovatech.unicom.ui") return
        if (hijackTraceScheduled) return
        hijackTraceScheduled = true
        Thread {
            try {
                val hostApp = Class.forName("android.app.ActivityThread")
                    .getMethod("currentApplication").invoke(null)
                    as? android.app.Application ?: return@Thread
                val out = java.io.File(
                    hostApp.filesDir, "hijacktrace-${android.os.Process.myPid()}.log"
                )
                val marks = listOf(
                    1_000L to "t+1s", 4_000L to "t+4s",
                    12_000L to "t+12s", 25_000L to "t+25s"
                )
                var elapsed = 0L
                for ((at, label) in marks) {
                    val wait = at - elapsed
                    if (wait > 0) Thread.sleep(wait)
                    elapsed = at
                    sampleHijackState(out, label)
                    unwrapHijackProxy(out, label)
                }
            } catch (_: Throwable) {
                // diagnostics must never disturb the guest
            }
        }.apply { isDaemon = true; name = "nv-hijacktrace" }.start()
    }

    private fun fieldOf(cls: Class<*>, name: String): java.lang.reflect.Field {
        var c: Class<*>? = cls
        while (c != null) {
            try {
                return c.getDeclaredField(name).apply { isAccessible = true }
            } catch (_: NoSuchFieldException) {
                c = c.superclass
            }
        }
        throw NoSuchFieldException(name + " on " + cls.name)
    }

    private fun sampleHijackState(out: java.io.File, label: String) {
        val sb = StringBuilder()
        sb.append("==== ").append(label).append(" ====\n")
        fun line(s: String) {
            sb.append(s).append('\n')
            Timber.tag("HijackTrace").i("%s %s", label, s)
        }
        try {
            val atCls = Class.forName("android.app.ActivityThread")
            val at = atCls.getMethod("currentActivityThread").invoke(null)
            if (at == null) {
                line("ActivityThread: null")
                out.appendText(sb.toString())
                return
            }
            // (b) live ActivityThread instrumentation
            val atInstr = fieldOf(atCls, "mInstrumentation").get(at)
            line("ActivityThread.mInstrumentation = " + (atInstr?.javaClass?.name ?: "null"))
            line("v35 stock-init: " + stockInitNote)
            // guest Application + its classloader (loads the SDK classes)
            val app = atCls.getMethod("getApplication").invoke(at)
                as? android.app.Application
            line("Application = " + (app?.javaClass?.name ?: "null"))
            val guestCl = app?.javaClass?.classLoader
            // (c) registered lifecycle callbacks on the Application
            if (app != null) {
                try {
                    val cbs = fieldOf(Class.forName("android.app.Application"),
                        "mActivityLifecycleCallbacks").get(app) as? java.util.ArrayList<*>
                    if (cbs == null) {
                        line("lifecycleCallbacks = null")
                    } else {
                        line("lifecycleCallbacks.size = " + cbs.size)
                        for (cb in cbs) line("  cb: " + (cb?.javaClass?.name ?: "null"))
                    }
                } catch (e: Throwable) {
                    line("lifecycleCallbacks: <" + e.javaClass.simpleName + ">")
                }
            }
            // SDK end-state statics, read through the guest classloader
            if (guestCl != null) {
                try {
                    val sdk = Class.forName("com.sdk.hijack.api.HijackSDK", false, guestCl)
                    val done = fieldOf(sdk, "isRegisterActivityLifecycleCallbacks")
                        .getBoolean(null)
                    line("HijackSDK.isRegisterActivityLifecycleCallbacks = " + done)
                } catch (e: Throwable) {
                    line("HijackSDK flag: <" + e.javaClass.simpleName + ">")
                }
                try {
                    val pi = Class.forName(
                        "com.sdk.hijack.base.ProxyInstrumentation", false, guestCl)
                    val inst = fieldOf(pi, "instance").get(null)
                    line("ProxyInstrumentation.instance = " +
                        (if (inst == null) "null" else "set(sameAsAT=" + (inst === atInstr) + ")"))
                    if (inst != null) {
                        try {
                            val ori = fieldOf(pi, "oriInstrumentation").get(inst)
                            val typ = fieldOf(pi, "oriClassType").getInt(inst)
                            line("  oriInstrumentation = " +
                                (ori?.javaClass?.name ?: "null") + " oriClassType = " + typ)
                        } catch (e: Throwable) {
                            line("  ori: <" + e.javaClass.simpleName + ">")
                        }
                    }
                } catch (e: Throwable) {
                    line("ProxyInstrumentation.instance: <" + e.javaClass.simpleName + ">")
                }
            }
            // per-Activity instrumentation (registerActivity's target)
            try {
                val actsAny = fieldOf(atCls, "mActivities").get(at)
                if (actsAny == null) {
                    line("mActivities = null")
                } else {
                    val entries = actsAny.javaClass.getMethod("entrySet")
                        .invoke(actsAny) as java.util.Set<*>
                    line("mActivities.size = " + entries.size)
                    for (entry in entries) {
                        if (entry == null) continue
                        val rec = entry.javaClass.getMethod("getValue")
                            .invoke(entry) ?: continue
                        val act = fieldOf(rec.javaClass, "activity").get(rec) ?: continue
                        val ai = try {
                            fieldOf(Class.forName("android.app.Activity"),
                                "mInstrumentation").get(act)
                        } catch (e: Throwable) {
                            null
                        }
                        line("  activity " + act.javaClass.name +
                            " mInstrumentation = " + (ai?.javaClass?.name ?: "null"))
                    }
                }
            } catch (e: Throwable) {
                line("mActivities: <" + e.javaClass.simpleName + ">")
            }
            // v36 anchor A: framework provider map — did the framework
            // install any providers itself (the engine installs the
            // guest's manually; anything here came via the framework)?
            try {
                val pmAny = fieldOf(atCls, "mProviderMap").get(at)
                if (pmAny == null) {
                    line("mProviderMap = null")
                } else {
                    val entries = pmAny.javaClass.getMethod("entrySet")
                        .invoke(pmAny) as java.util.Set<*>
                    line("mProviderMap.size = " + entries.size)
                    for (entry in entries) {
                        if (entry == null) continue
                        val rec = entry.javaClass.getMethod("getValue")
                            .invoke(entry) ?: continue
                        val local = try {
                            fieldOf(rec.javaClass, "mLocalProvider").get(rec)
                        } catch (e: Throwable) {
                            null
                        }
                        line("  provider local=" +
                            (local?.javaClass?.name ?: "null"))
                    }
                }
            } catch (e: Throwable) {
                line("mProviderMap: <" + e.javaClass.simpleName + ">")
            }
            // v36 anchor B: is the FPSDK native lib even loaded in
            // this process? fetchDeviceId cannot have run otherwise.
            // (libDexHelper as a positive control — it always loads.)
            try {
                val maps = java.io.File("/proc/self/maps").readText()
                line("maps libUnicomFPSDK.so loaded = " +
                    maps.contains("libUnicomFPSDK"))
                line("maps libDexHelper.so loaded = " +
                    maps.contains("libDexHelper"))
            } catch (e: Throwable) {
                line("maps: <" + e.javaClass.simpleName + ">")
            }
        } catch (e: Throwable) {
            line("sample failed: <" + e.javaClass.simpleName + "> " + e.message)
        }
        try {
            out.appendText(sb.toString())
        } catch (_: Throwable) {
        }
    }

    private fun unwrapHijackProxy(out: java.io.File, label: String) {
        val sb = StringBuilder()
        fun line(s: String) {
            sb.append(s).append('\n')
            Timber.tag("HijackTrace").i("%s unwrap: %s", label, s)
        }
        if (stockInitExperiment) {
            line("skipped, v35 stock-init experiment active")
            try { out.appendText(sb.toString()) } catch (_: Throwable) { }
            return
        }
        if (!UNWRAP_ENABLED) {
            line("unwrap disabled (v36 observe-only baseline)")
            try { out.appendText(sb.toString()) } catch (_: Throwable) { }
            return
        }
        try {
            val atCls = Class.forName("android.app.ActivityThread")
            val at = atCls.getMethod("currentActivityThread").invoke(null)
            if (at == null) {
                line("skip, ActivityThread null")
                out.appendText(sb.toString())
                return
            }
            val instrF = fieldOf(atCls, "mInstrumentation")
            val cur = instrF.get(at)
            if (cur == null ||
                cur.javaClass.name != "com.sdk.hijack.base.ProxyInstrumentation"
            ) {
                line("skip, AT.mInstrumentation = " + (cur?.javaClass?.name ?: "null"))
                out.appendText(sb.toString())
                return
            }
            val ori = fieldOf(cur.javaClass, "oriInstrumentation").get(cur)
            if (ori == null) {
                line("abort, oriInstrumentation is null")
                out.appendText(sb.toString())
                return
            }
            instrF.set(at, ori)
            line("AT.mInstrumentation ProxyInstrumentation -> " + ori.javaClass.name)
            try {
                val actsAny = fieldOf(atCls, "mActivities").get(at)
                val entries = actsAny.javaClass.getMethod("entrySet")
                    .invoke(actsAny) as java.util.Set<*>
                val aiF = fieldOf(Class.forName("android.app.Activity"),
                    "mInstrumentation")
                for (entry in entries) {
                    if (entry == null) continue
                    val rec = entry.javaClass.getMethod("getValue")
                        .invoke(entry) ?: continue
                    val act = fieldOf(rec.javaClass, "activity").get(rec) ?: continue
                    val ai = aiF.get(act)
                    if (ai != null && ai.javaClass.name ==
                        "com.sdk.hijack.base.ProxyInstrumentation"
                    ) {
                        aiF.set(act, ori)
                        line("activity " + act.javaClass.name +
                            " mInstrumentation -> ori")
                    }
                }
            } catch (e: Throwable) {
                line("activities swap: <" + e.javaClass.simpleName + ">")
            }
        } catch (e: Throwable) {
            line("unwrap failed: <" + e.javaClass.simpleName + "> " + e.message)
        }
        try {
            out.appendText(sb.toString())
        } catch (_: Throwable) {
        }
    }

    /**
     * Framework-native bind (B2): build the guest's app ContextImpl
     * from its framework LoadedApk and let LoadedApk.makeApplication()
     * create + attach the Application — the same construction a real
     * app goes through in ActivityThread.handleBindApplication().
     *
     * The legacy path instead instantiates the Application by
     * reflection and attaches it to a VirtualContext whose underlying
     * LoadedApk is the HOST's (with guest paths patched into it). Any
     * code inspecting the Application's LoadedApk/ContextImpl object
     * graph (packers do) sees the seam. Here mLoadedApk, the resources,
     * the data dirs and the class loader are all genuinely the guest's
     * own framework objects.
     *
     * Providers and onCreate keep the same ordering as the legacy path.
     * Returns null if the framework construction fails; the caller
     * then falls back to the legacy bind.
     */
    private fun bindViaFrameworkLoadedApk(
        instanceId: String,
        packageName: String,
        loadedApk: Any,
        virtualContext: Context,
        providerNames: List<String>,
        providerAuthorities: Map<String, String>,
        providerMetaData: Map<String, Bundle> = emptyMap()
    ): Application? {
        var prevInstr: Instrumentation? = null
        return try {
            val atClass = Class.forName("android.app.ActivityThread")
            val activityThread = atClass.getMethod("currentActivityThread").invoke(null)
                ?: return null
            val loadedApkClass = Class.forName("android.app.LoadedApk")

            // Identity toward the real system must be the HOST's.
            // The framework LoadedApk carries the guest package in
            // mPackageName, and every ContextImpl created from it
            // derives mOpPackageName + mAttributionSource from that
            // field — so the guest's first Settings/DeviceConfig
            // provider call reaches the system with the guest package
            // as calling identity and dies on
            // AppOpsManager.checkPackage (guest pkg does not belong
            // to the host uid) with a SecurityException. Mirror the
            // LoadedApk-clone path's defense (see ActivityThreadHook):
            // patch mPackageName to the host package BEFORE any
            // ContextImpl is created from this LoadedApk. The
            // LoadedApk stays registered under the guest name in
            // ActivityThread.mPackages, and guest code keeps seeing
            // the guest package through the VirtualContext wrapper.
            val hostPkg = (virtualContext as? android.content.ContextWrapper)
                ?.baseContext?.packageName
                ?: runCatching {
                    atClass.getMethod("currentApplication").invoke(null)
                        as? android.app.Application
                }.getOrNull()?.packageName
            if (hostPkg != null && hostPkg != packageName) {
                runCatching {
                    val pkgField = loadedApkClass.getDeclaredField("mPackageName")
                    pkgField.isAccessible = true
                    pkgField.set(loadedApk, hostPkg)
                    Timber.tag(TAG).i(
                        "Patched framework LoadedApk mPackageName " +
                            "$packageName -> $hostPkg (system-facing identity)"
                    )
                }.onFailure {
                    Timber.tag(TAG).w(it, "Failed to patch LoadedApk mPackageName")
                }
            }

            val contextImplClass = Class.forName("android.app.ContextImpl")
            val createAppContext = contextImplClass.getDeclaredMethod(
                "createAppContext", atClass, loadedApkClass
            )
            createAppContext.isAccessible = true
            val appContext = createAppContext.invoke(null, activityThread, loadedApk) as Context
            val guestResources = (virtualContext as? com.nextvm.core.sandbox.VirtualContext)
                ?.resources
            if (guestResources != null) {
                val before = appContext.resources
                if (guestResources !== before) {
                    resourceManager.injectResourcesIntoContext(appContext, guestResources)
                }
                // Keep the framework registry pointing at the same guest resource
                // object. This covers ContextImpls created after Application attach.
                resourceManager.injectResourcesIntoActivityThread(packageName, guestResources)
            }

            val guestClassLoader = loadedApkClass.getMethod("getClassLoader")
                .invoke(loadedApk) as? ClassLoader ?: return null

            // Same CheckJNI guard as the legacy attach path.
            disableCheckJniForGuest()

            // v35: cover the guest early-init window with a stock
            // Instrumentation (see swapInStockInstrumentation). The
            // window runs from here (makeApplication triggers
            // App.attachBaseContext, where hijack's initailise reads
            // AT.mInstrumentation) through initContentProviders and
            // callApplicationOnCreate below; restored after that.
            prevInstr = swapInStockInstrumentation(packageName)

            GuestBreadcrumb.log("framework makeApplication enter")
            GuestBreadcrumb.log("framework bind identity " + loadedApkWitness(loadedApk))
            secNeoLoadProbe(packageName, loadedApk, guestClassLoader)
            val application = try {
                loadedApkClass.getMethod(
                    "makeApplication",
                    Boolean::class.javaPrimitiveType,
                    Instrumentation::class.java
                ).invoke(loadedApk, false, null) as? Application
            } catch (e: NoSuchMethodException) {
                loadedApkClass.getMethod(
                    "makeApplicationInner",
                    Boolean::class.javaPrimitiveType,
                    Instrumentation::class.java,
                    Boolean::class.javaPrimitiveType
                ).invoke(loadedApk, false, null, false) as? Application
            }
            if (application == null) {
                GuestBreadcrumb.log("framework makeApplication returned null")
                restoreInstrumentation(prevInstr)
                return null
            }
            GuestBreadcrumb.log("framework makeApplication exit app=" +
                application.javaClass.name)

            // LoadedApk.makeApplication() creates and attaches the guest Application.
            // Rebind its actual base Context as well; otherwise Application code can
            // retain a framework-created ContextImpl with host resources.
            if (guestResources != null) {
                application.baseContext?.let { base ->
                    resourceManager.injectResourcesIntoContext(base, guestResources)
                }
            }

            val record = ApplicationRecord(
                instanceId = instanceId,
                packageName = packageName,
                application = application,
                classLoader = guestClassLoader,
                applicationClassName = application.javaClass.name
            )
            applications[instanceId] = record

            if (virtualContext is com.nextvm.core.sandbox.VirtualContext) {
                virtualContext.setGuestApplication(application)
            }
            record.state = ApplicationState.ATTACHED

            if (providerNames.isNotEmpty()) {
                initContentProviders(
                    instanceId = instanceId,
                    providers = providerNames,
                    authorities = providerAuthorities,
                    classLoader = guestClassLoader,
                    virtualContext = appContext,
                    application = application,
                    providerMetaData = providerMetaData
                )
                record.state = ApplicationState.PROVIDERS_INSTALLED
            }

            callApplicationOnCreate(application)
            probePluginLoaderState(application, record)
            record.state = ApplicationState.RUNNING
            Timber.tag(TAG).i(
                "Framework LoadedApk bind complete for $packageName " +
                    "(app=${application.javaClass.name}, base=${application.baseContext?.javaClass?.simpleName})"
            )
            restoreInstrumentation(prevInstr)
            application
        } catch (e: Exception) {
            restoreInstrumentation(prevInstr)
            GuestBreadcrumb.logThrowable("framework bind FAILED", e)
            Timber.tag(TAG).w(e, "Framework LoadedApk bind failed for $packageName, falling back to legacy bind")
            applications.remove(instanceId)
            null
        }
    }

    /**
     * Create an Application instance using the guest app's ClassLoader.
     *
     * Mirrors the logic in:
     *   ActivityThread.java → LoadedApk.makeApplicationInner()
     *   AppComponentFactory.instantiateApplication() (Android 9+)
     */
    fun createApplication(
        instanceId: String,
        packageName: String,
        applicationClassName: String?,
        classLoader: ClassLoader,
        virtualContext: Context,
        appInfo: ApplicationInfo? = null
    ): Application? {
        val className = applicationClassName ?: "android.app.Application"

        Timber.tag(TAG).d("Creating Application: $className for $packageName")

        return try {
            // Try AppComponentFactory on Android 9+
            if (AndroidCompat.isAtLeastP) {
                val factoryApp = createViaAppComponentFactory(className, classLoader)
                if (factoryApp != null) {
                    Timber.tag(TAG).d("Application created via AppComponentFactory")
                    return factoryApp
                }
            }

            // Standard reflection path
            val appClass = if (className == "android.app.Application") {
                Application::class.java
            } else {
                classLoader.loadClass(className)
            }

            val app = appClass.getDeclaredConstructor().let { ctor ->
                ctor.isAccessible = true
                ctor.newInstance()
            } as Application

            Timber.tag(TAG).d("Application created via reflection: $className")
            app

        } catch (e: ClassNotFoundException) {
            Timber.tag(TAG).w("Application class not found: $className, falling back to base Application")
            try {
                Application::class.java.getDeclaredConstructor().newInstance()
            } catch (e2: Exception) {
                Timber.tag(TAG).e(e2, "Failed to create fallback Application")
                null
            }
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Failed to create Application: $className")
            null
        }
    }

    /**
     * Try to create Application via AppComponentFactory (Android 9+).
     *
     * Real Android uses AppComponentFactory to allow apps to customize
     * instantiation of Application, Activity, Service, etc.
     */
    private fun createViaAppComponentFactory(
        className: String,
        classLoader: ClassLoader
    ): Application? {
        return runSafe(TAG) {
            val factoryClass = Class.forName("android.app.AppComponentFactory")
            val factory = factoryClass.getDeclaredConstructor().newInstance()

            val instantiateMethod = findMethod(
                factoryClass,
                "instantiateApplication",
                arrayOf(ClassLoader::class.java, String::class.java)
            )
            instantiateMethod?.isAccessible = true
            instantiateMethod?.invoke(factory, classLoader, className) as? Application
        }
    }

    /**
     * Attach base context to Application.
     *
     * This calls Application.attach(context), which internally calls:
     *   - ContextWrapper.attachBaseContext(context)
     *   - Application.attachBaseContext(context) [overridable by app]
     *
     * We use the hidden Application.attach() method rather than just
     * attachBaseContext() because attach() also sets up internal fields
     * like mLoadedApk.
     */
    private fun attachBaseContext(application: Application, virtualContext: Context) {
        // CRITICAL: Before Application.attach(), inject guest app paths into the
        // LoadedApk that the ContextImpl holds. Application.attach() does:
        //   mLoadedApk = ContextImpl.getImpl(context).mPackageInfo
        // If we don't patch this, the LoadedApk has HOST paths (nativeLibraryDir etc.),
        // and when the guest app's attachBaseContext() calls System.load(), the runtime
        // looks up nativeLibraryDir from the LoadedApk's ApplicationInfo and fails.
        injectGuestPathsIntoLoadedApk(virtualContext)

        // FIX 1: Disable CheckJNI before guest Application.attach().
        // Jiagu/360-protected apps use reflection to call Runtime.load0(Class, String)
        // directly. In the virtual environment, the 'Class caller' argument becomes null
        // because the call originates from code loaded via custom ClassLoader/reflection.
        // CheckJNI catches the null caller's protection domains array (jarray == NULL)
        // in GetObjectArrayElement and triggers SIGABRT. Disabling CheckJNI prevents
        // this hard-abort — the null caller is harmless for actual library loading.
        disableCheckJniForGuest()

        // FIX 2: Patch Jiagu/packer stub Application fields before attach.
        // Packers like Jiagu store native lib extraction paths in static/instance String
        // fields. In the virtual environment these may be null, causing load failures.
        patchJiaguStubBeforeAttach(application, virtualContext)

        // FIX 3: Install Runtime.load0 caller fix to handle null caller class.
        installRuntimeLoadCallerFix(application, virtualContext)

        try {
            // Try the full attach() method first (mirrors real Android flow)
            val attachMethod = findMethod(
                Application::class.java,
                "attach",
                arrayOf(Context::class.java)
            )
            if (attachMethod != null) {
                attachMethod.isAccessible = true
                attachMethod.invoke(application, virtualContext)
                Timber.tag(TAG).d("Used Application.attach(context)")
                return
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "Application.attach() failed, using attachBaseContext fallback")
        }

        // Fallback: directly call attachBaseContext via reflection
        try {
            val attachBaseMethod = findMethod(
                android.content.ContextWrapper::class.java,
                "attachBaseContext",
                arrayOf(Context::class.java)
            )
            attachBaseMethod?.isAccessible = true
            attachBaseMethod?.invoke(application, virtualContext)
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "attachBaseContext fallback also failed")
            // Last resort: set mBase field directly
            try {
                val mBaseField = findField(android.content.ContextWrapper::class.java, "mBase")
                mBaseField?.isAccessible = true
                mBaseField?.set(application, virtualContext)
                Timber.tag(TAG).d("Set mBase field directly as last resort")
            } catch (e2: Exception) {
                Timber.tag(TAG).e(e2, "All attach methods failed")
                throw RuntimeException("Cannot attach context to Application", e2)
            }
        }
    }

    /**
     * FIX 1: Disable CheckJNI in the current (guest) process.
     *
     * NOTE: VMRuntime.setCheckJni(boolean) does NOT exist on Android API 35+.
     * This method is kept as a best-effort attempt for older API levels.
     * The real fix for null-caller SIGABRT is the native Runtime.nativeLoad hook
     * installed by NativeHookBridge.hookRuntimeNativeLoad().
     */
    private fun disableCheckJniForGuest() {
        if (Build.VERSION.SDK_INT >= 35) {
            Timber.tag(TAG).d("Skipping disableCheckJniForGuest — VMRuntime.setCheckJni not available on API 35+")
            return
        }
        try {
            val vmRuntimeClass = Class.forName("dalvik.system.VMRuntime")
            val getRuntimeMethod = vmRuntimeClass.getDeclaredMethod("getRuntime")
            getRuntimeMethod.isAccessible = true
            val vmRuntime = getRuntimeMethod.invoke(null)

            val setCheckJniMethod = vmRuntimeClass.getDeclaredMethod(
                "setCheckJni", Boolean::class.javaPrimitiveType
            )
            setCheckJniMethod.isAccessible = true
            setCheckJniMethod.invoke(vmRuntime, false)
            Timber.tag(TAG).i("CheckJNI disabled for guest process")
        } catch (e: Exception) {
            Timber.tag(TAG).w("Failed to disable CheckJNI: ${e.message} (non-fatal — native hook handles this)")
        }
    }

    /**
     * FIX 2: Patch Jiagu/packer stub Application fields before attach.
     *
     * Packers like Jiagu (com.stub.StubApp) store native library extraction paths
     * and data directory paths in static/instance String fields. In the virtual
     * environment, these fields may be null because the packer's initialization
     * code hasn't run yet, or the paths it computed are wrong. This causes the
     * packer's attachBaseContext() to pass null/invalid paths to System.load().
     *
     * We scan the stub Application class for null String fields and set them to
     * the guest app's nativeLibraryDir, which is the most commonly needed path.
     */
    private fun patchJiaguStubBeforeAttach(application: Application, virtualContext: Context) {
        try {
            val appClass = application.javaClass
            val className = appClass.name

            // Only patch if it looks like a packer stub class
            if (!className.contains("stub", ignoreCase = true) &&
                !className.contains("jiagu", ignoreCase = true) &&
                !className.contains("wrapper", ignoreCase = true) &&
                !className.contains("Shell", ignoreCase = true) &&
                !className.contains("Qihoo", ignoreCase = true)
            ) {
                return
            }

            Timber.tag(TAG).d("Detected packer stub class: $className — patching fields")

            val nativeLibDir = virtualContext.applicationInfo?.nativeLibraryDir ?: return
            val dataDir = virtualContext.applicationInfo?.dataDir ?: return
            val sourceDir = virtualContext.applicationInfo?.sourceDir ?: return

            // Patch instance fields
            for (field in appClass.declaredFields) {
                try {
                    field.isAccessible = true
                    if (field.type == String::class.java) {
                        val value = field.get(application) as? String
                        if (value == null) {
                            // Null String field — likely a path that needs to be set
                            field.set(application, nativeLibDir)
                            Timber.tag(TAG).d("  Patched null field: ${field.name} → $nativeLibDir")
                        } else if (value.contains("/data/data/") &&
                            !value.contains("com.nextvm.app")
                        ) {
                            // Contains a real package data path — redirect to virtual sandbox
                            val redirected = value.replace(
                                Regex("/data/(data|user/0)/[^/]+"),
                                dataDir
                            )
                            if (redirected != value) {
                                field.set(application, redirected)
                                Timber.tag(TAG).d("  Redirected field: ${field.name} → $redirected")
                            }
                        }
                    }
                } catch (e: Exception) {
                    // Skip inaccessible fields
                }
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "patchJiaguStubBeforeAttach failed (non-fatal)")
        }
    }

    /**
     * FIX 3: Install a caller-class fix for Runtime.load0 / Runtime.nativeLoad.
     *
     * When Jiagu calls Runtime.load0(Class<?> callerClass, String filename) via
     * reflection, callerClass can be null in the virtual environment. The ART runtime's
     * nativeLoad implementation uses the caller's ClassLoader to determine the linker
     * namespace, and a null caller causes CheckJNI to abort when accessing the caller's
     * protection domains array.
     *
     * This method:
     * 1. Sets Thread contextClassLoader to the guest's ClassLoader
     * 2. Ensures the guest Application class has a valid ProtectionDomain with
     *    CodeSource pointing to the guest APK path
     * 3. The actual JNI-level fix is in NativeHookBridge.hookRuntimeNativeLoad()
     */
    private fun installRuntimeLoadCallerFix(application: Application, virtualContext: Context) {
        try {
            // Ensure the current thread's contextClassLoader is the guest's ClassLoader.
            val guestClassLoader = application.javaClass.classLoader
            if (guestClassLoader != null) {
                Thread.currentThread().contextClassLoader = guestClassLoader
                Timber.tag(TAG).d("Set thread contextClassLoader to guest ClassLoader: ${guestClassLoader.javaClass.name}")
            }

            // Ensure the guest's Application class has a valid ProtectionDomain
            // with a CodeSource pointing to the guest APK. This prevents NPE/SIGABRT
            // when ART/CheckJNI tries to access the caller's ProtectionDomain array.
            try {
                val pd = application.javaClass.protectionDomain
                if (pd == null || pd.codeSource == null) {
                    // Inject a valid ProtectionDomain with CodeSource pointing to APK
                    val apkPath = virtualContext.applicationInfo?.sourceDir
                    if (apkPath != null) {
                        val codeSource = java.security.CodeSource(
                            java.io.File(apkPath).toURI().toURL(),
                            arrayOfNulls<java.security.cert.Certificate>(0)
                        )
                        val newPd = java.security.ProtectionDomain(codeSource, null)
                        // Set via reflection on the Class object
                        val pdField = findField(Class::class.java, "protectionDomain")
                            ?: findField(Class::class.java, "pd")
                        if (pdField != null) {
                            pdField.isAccessible = true
                            pdField.set(application.javaClass, newPd)
                            Timber.tag(TAG).d("Injected ProtectionDomain with CodeSource: $apkPath")
                        }
                    }
                } else {
                    Timber.tag(TAG).d("Guest Application ProtectionDomain already valid: $pd")
                }
            } catch (e: Exception) {
                Timber.tag(TAG).d("ProtectionDomain fix: ${e.message} (non-fatal)")
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "installRuntimeLoadCallerFix failed (non-fatal)")
        }
    }

    /**
     * Inject guest app paths into the LoadedApk's ApplicationInfo.
     *
     * When Application.attach(context) is called, it sets:
     *   mLoadedApk = ContextImpl.getImpl(context).mPackageInfo
     *
     * Since VirtualContext wraps the HOST ContextImpl, mPackageInfo is the HOST's
     * LoadedApk with HOST paths. We patch its mApplicationInfo to have guest paths
     * so that Runtime.nativeLoad() and other framework code finds the right
     * nativeLibraryDir, sourceDir, and dataDir.
     */
    private fun injectGuestPathsIntoLoadedApk(virtualContext: Context) {
        try {
            // Walk the ContextWrapper chain to find the underlying ContextImpl
            var ctx: Context = virtualContext
            while (ctx is android.content.ContextWrapper) {
                val base = ctx.baseContext ?: break
                ctx = base
            }

            // Get mPackageInfo (LoadedApk) from ContextImpl
            val mPackageInfoField = findField(ctx::class.java, "mPackageInfo")
            mPackageInfoField?.isAccessible = true
            val loadedApk = mPackageInfoField?.get(ctx) ?: run {
                Timber.tag(TAG).w("Could not find mPackageInfo on ContextImpl")
                return
            }

            // Get mApplicationInfo from LoadedApk
            val appInfoField = findField(loadedApk::class.java, "mApplicationInfo")
            appInfoField?.isAccessible = true
            val loadedApkAppInfo = appInfoField?.get(loadedApk) as? ApplicationInfo ?: run {
                Timber.tag(TAG).w("Could not find mApplicationInfo on LoadedApk")
                return
            }

            // Read guest paths from VirtualContext.getApplicationInfo()
            val guestAppInfo = virtualContext.applicationInfo

            // Patch the LoadedApk's ApplicationInfo with guest paths
            loadedApkAppInfo.nativeLibraryDir = guestAppInfo.nativeLibraryDir
            loadedApkAppInfo.sourceDir = guestAppInfo.sourceDir
            loadedApkAppInfo.publicSourceDir = guestAppInfo.sourceDir
            loadedApkAppInfo.dataDir = guestAppInfo.dataDir

            // CRITICAL: Also patch LoadedApk.mLibDir which is used by
            // Runtime.nativeLoad() to construct the library search path.
            // Without this, the linker namespace has wrong paths and .so loading fails.
            val mLibDirField = findField(loadedApk::class.java, "mLibDir")
            if (mLibDirField != null) {
                mLibDirField.isAccessible = true
                mLibDirField.set(loadedApk, guestAppInfo.nativeLibraryDir)
                Timber.tag(TAG).d("Injected mLibDir into LoadedApk: ${guestAppInfo.nativeLibraryDir}")
            }

            Timber.tag(TAG).d(
                "Injected guest paths into LoadedApk: nativeLibDir=${loadedApkAppInfo.nativeLibraryDir}"
            )
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "Failed to inject guest paths into LoadedApk (non-fatal)")
        }
    }

    /**
     * Patch LoadedApk.mApplication to point to the guest Application.
     *
     * Without this, ContextImpl.getApplicationContext() returns the HOST Application
     * (set when the process started). Framework code that calls getApplicationContext()
     * directly on ContextImpl (bypassing our ContextWrapper) would get NextVmApplication
     * instead of the guest Application — causing Hilt/Dagger cast failures and GMS
     * identity mismatches.
     */
    private fun patchLoadedApkApplication(virtualContext: Context, guestApplication: Application) {
        try {
            // Walk the ContextWrapper chain to find the underlying ContextImpl
            var ctx: Context = virtualContext
            while (ctx is android.content.ContextWrapper) {
                val base = ctx.baseContext ?: break
                ctx = base
            }

            // Get mPackageInfo (LoadedApk) from ContextImpl
            val mPackageInfoField = findField(ctx::class.java, "mPackageInfo")
            mPackageInfoField?.isAccessible = true
            val loadedApk = mPackageInfoField?.get(ctx) ?: run {
                Timber.tag(TAG).w("Could not find mPackageInfo for mApplication patch")
                return
            }

            // Patch LoadedApk.mApplication
            val mApplicationField = findField(loadedApk::class.java, "mApplication")
            if (mApplicationField != null) {
                mApplicationField.isAccessible = true
                mApplicationField.set(loadedApk, guestApplication)
                Timber.tag(TAG).d("Patched LoadedApk.mApplication to guest Application")
            } else {
                Timber.tag(TAG).w("Could not find mApplication field on LoadedApk")
            }
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "Failed to patch LoadedApk.mApplication (non-fatal)")
        }
    }

    /**
     * Initialize ContentProviders before Application.onCreate().
     *
     * This mirrors ActivityThread.installContentProviders() which is called
     * BEFORE Instrumentation.callApplicationOnCreate().
     *
     * Critical providers that depend on this ordering:
     * - androidx.startup.InitializationProvider (AndroidX Startup)
     * - androidx.work.impl.WorkManagerInitializer (WorkManager)
     * - com.google.firebase.provider.FirebaseInitProvider (Firebase)
     * - androidx.lifecycle.ProcessLifecycleOwnerInitializer (Lifecycle)
     */
    fun initContentProviders(
        instanceId: String,
        providers: List<String>,
        authorities: Map<String, String>,
        classLoader: ClassLoader,
        virtualContext: Context,
        application: Application,
        providerMetaData: Map<String, Bundle> = emptyMap()
    ) {
        Timber.tag(TAG).d("Installing ${providers.size} ContentProviders for $instanceId")
        GuestBreadcrumb.log("providers begin n=" + providers.size +
            " list=" + providers.joinToString(","))

        val record = applications[instanceId]

        for (providerClassName in providers) {
            // Skip ShizukuProvider — requires INTERACT_ACROSS_USERS_FULL which
            // is not available in the virtual environment. Attempting to install
            // it causes SecurityException in ContentResolver.call().
            val providerAuthority = authorities[providerClassName] ?: ""
            if (providerClassName.contains("shizuku", ignoreCase = true) ||
                providerClassName.contains("rikka.shizuku", ignoreCase = true) ||
                providerAuthority.contains("shizuku", ignoreCase = true)
            ) {
                Timber.tag(TAG).d("Skipping ShizukuProvider: $providerClassName — cross-user permission unavailable")
                continue
            }

            GuestBreadcrumb.log("provider attachInfo enter $providerClassName")
            try {
                val providerClass = classLoader.loadClass(providerClassName)
                val provider = providerClass.getDeclaredConstructor().let { ctor ->
                    ctor.isAccessible = true
                    ctor.newInstance()
                } as ContentProvider

                // Build ProviderInfo for attachInfo()
                val providerInfo = ProviderInfo().apply {
                    name = providerClassName
                    authority = providerAuthority.ifEmpty {
                        "${virtualContext.packageName}.${providerClassName.substringAfterLast(".")}"
                    }
                    applicationInfo = virtualContext.applicationInfo
                    exported = false
                    enabled = true
                    grantUriPermissions = true
                    // v39: manifest meta-data parsed from the guest APK.
                    // Providers reading their meta-data in attachInfo /
                    // onCreate must find it here, as on a real install.
                    metaData = providerMetaData[providerClassName]
                }

                // Call ContentProvider.attachInfo(context, info)
                // This calls both attachInfo internally and then onCreate()
                // v39: pass the guest Application, as AOSP's
                // installContentProviders does — NOT a bare ContextImpl.
                // Providers that cast getContext() to Application (e.g.
                // SoulPermission's InitProvider, which registers the
                // activity-lifecycle tracker behind getTopActivity())
                // died on the cast, silently disabling themselves.
                provider.attachInfo(application, providerInfo)

                record?.contentProviders?.add(provider)
                ActivityManagerProxy.activeInstance?.registerVirtualProvider(
                    providerInfo.authority,
                    provider
                )
                Timber.tag(TAG).d("  Provider installed: $providerClassName")
                GuestBreadcrumb.log(
                    "provider ok $providerClassName authority=${providerInfo.authority}"
                )

            } catch (e: ClassNotFoundException) {
                GuestBreadcrumb.logThrowable(
                    "provider NOT FOUND, skipped: $providerClassName", e)
                Timber.tag(TAG).w("ContentProvider class not found: $providerClassName (skipping)")
            } catch (e: SecurityException) {
                GuestBreadcrumb.logThrowable(
                    "provider SecurityException SWALLOWED, skipped: $providerClassName", e)
                Timber.tag(TAG).w("SecurityException skipping provider $providerClassName: ${e.message}")
            } catch (e: IllegalStateException) {
                GuestBreadcrumb.logThrowable(
                    "provider IllegalStateException SWALLOWED, skipped: $providerClassName", e)
                Timber.tag(TAG).w("IllegalStateException skipping provider $providerClassName: ${e.message}")
            } catch (e: Exception) {
                GuestBreadcrumb.logThrowable(
                    "provider FAILED (bind continues): $providerClassName", e)
                Timber.tag(TAG).e(e, "Failed to install ContentProvider: $providerClassName")
                // Don't fail the whole app — some providers are optional
            }
        }
    }

    /**
     * Call Application.onCreate() using Instrumentation pattern.
     *
     * Mirrors:
     *   Instrumentation.callApplicationOnCreate(app) in ActivityThread.handleBindApplication()
     */
    /**
     * v116 probe (read-only, never initializes anything itself):
     * after Application.onCreate, check whether the guest plugin
     * framework (com.mc10086.plugin.core.PluginLoader) is
     * initialized, and whether PluginManagerProvider survived
     * provider installation. Decides between "never initialized",
     * "initialized late but provider unregistered", and
     * "initialized, login must die elsewhere".
     *
     * Deliberately does NOT call initLoader: invoking it would
     * change the state being measured. getApplication() is a
     * pure getter (returns the app or throws the same
     * IllegalStateException the provider hit). All reflection
     * is wrapped so a probe failure can never disturb bind.
     */
    private fun probePluginLoaderState(
        application: Application,
        record: ApplicationRecord
    ) {
        try {
            val providerRegistered = record.contentProviders.any {
                it.javaClass.name.contains("PluginManagerProvider")
            }
            GuestBreadcrumb.log(
                "v116-plugin-probe PluginManagerProvider registered=" +
                    "$providerRegistered (contentProviders=${record.contentProviders.size})"
            )
            val loaderCls = try {
                Class.forName(
                    "com.mc10086.plugin.core.PluginLoader",
                    false,
                    application.classLoader
                )
            } catch (e: Throwable) {
                GuestBreadcrumb.log(
                    "v116-plugin-probe PluginLoader class not found: " +
                        "${e.javaClass.simpleName}"
                )
                return
            }
            val hasInitLoader = loaderCls.methods.any { it.name == "initLoader" } ||
                loaderCls.declaredMethods.any { it.name == "initLoader" }
            // v117 probe (read-only, still never calls initLoader):
            // record the full signatures so the next step can judge
            // whether the engine could call it at the right point
            // with the right arguments. Signatures only, no invocation.
            val initLoaderSigs = (loaderCls.methods + loaderCls.declaredMethods)
                .filter { it.name == "initLoader" }
                .distinctBy { it.toString() }
                .joinToString(" | ") { m ->
                    java.lang.reflect.Modifier.toString(m.modifiers) +
                        " " + m.returnType.name + "(" +
                        m.parameterTypes.joinToString(",") { it.name } + ")"
                }
                .ifEmpty { "none" }
            GuestBreadcrumb.log(
                "v117-plugin-probe initLoader signatures=$initLoaderSigs"
            )
            val getApp = try {
                loaderCls.getMethod("getApplication")
            } catch (_: Throwable) {
                loaderCls.declaredMethods.firstOrNull { it.name == "getApplication" }
            }
            if (getApp == null) {
                GuestBreadcrumb.log(
                    "v116-plugin-probe initLoader present=$hasInitLoader, " +
                        "getApplication method not found"
                )
                return
            }
            getApp.isAccessible = true
            val state = try {
                val app = if (java.lang.reflect.Modifier.isStatic(getApp.modifiers)) {
                    getApp.invoke(null)
                } else {
                    "getApplication is not static, skipped"
                }
                if (app is Application) {
                    "INITIALIZED (application=${app.javaClass.name})"
                } else {
                    "NOT_INITIALIZED (returned=$app)"
                }
            } catch (e: Throwable) {
                val cause = (e as? java.lang.reflect.InvocationTargetException)?.cause ?: e
                "NOT_INITIALIZED (${cause.javaClass.simpleName}: ${cause.message})"
            }
            GuestBreadcrumb.log(
                "v116-plugin-probe initLoader present=$hasInitLoader, " +
                    "getApplication state=$state"
            )
            // v123 probe (read-only): list PluginLoader's static
            // fields (names + values) at onCreate end. getApplication
            // throwing only says the flag is unset; the fields say
            // WHY: all-initial values = initLoader was never called;
            // a stored Application reference with an unset flag (or
            // any half-set state) = it was called but failed midway.
            // Values are rendered by type only (class name for
            // objects, never toString) so reading them cannot run
            // guest code. The class is already initialized (its
            // methods ran above), so field reads initialize nothing
            // new.
            try {
                val seen = HashSet<String>()
                val parts = ArrayList<String>()
                var c: Class<*>? = loaderCls
                while (c != null && c != Any::class.java) {
                    for (f in c.declaredFields) {
                        if (!java.lang.reflect.Modifier.isStatic(
                                f.modifiers
                            )
                        ) continue
                        if (!seen.add(f.name)) continue
                        val v = try {
                            f.isAccessible = true
                            f.get(null)
                        } catch (e: Throwable) {
                            "read-failed:${e.javaClass.simpleName}"
                        }
                        val rendered = when (v) {
                            null -> "null"
                            is Application -> "Application(${v.javaClass.name})"
                            is Boolean, is Number, is String -> v.toString()
                            is Array<*> -> "Array(len=${v.size})"
                            else -> "obj(${(v as Any).javaClass.name})"
                        }
                        parts.add("${f.name}=$rendered")
                    }
                    c = c.superclass
                }
                GuestBreadcrumb.log(
                    "v123-plugin-probe PluginLoader static fields: " +
                        parts.joinToString(", ").ifEmpty { "none" }
                )
            } catch (_: Throwable) {
                GuestBreadcrumb.log(
                    "v123-plugin-probe static fields read failed"
                )
            }
            // v118 probe (read-only): App Startup discovery check.
            // InitializationProvider installed ok BEFORE
            // PluginManagerProvider, so if the plugin init were an
            // App Startup initializer, its entry would be an
            // application meta-data key with value "androidx.startup".
            // Listing those keys decides "not an App Startup path"
            // vs "discovery lost the entry in the guest" — no dex
            // needed. metaData null itself is a finding (discovery
            // would find nothing).
            try {
                val md = application.applicationInfo?.metaData
                if (md == null) {
                    GuestBreadcrumb.log("v118-plugin-probe app metaData=null")
                } else {
                    val startups = ArrayList<String>()
                    val pluginKeys = ArrayList<String>()
                    for (k in md.keySet()) {
                        val v = try {
                            md.get(k)?.toString()
                        } catch (_: Throwable) {
                            null
                        }
                        if (v == "androidx.startup") startups.add(k)
                        if (k.contains("plugin", ignoreCase = true)) pluginKeys.add(k)
                    }
                    GuestBreadcrumb.log(
                        "v118-plugin-probe startup initializers=" +
                            startups.joinToString(",").ifEmpty { "none" }
                    )
                    GuestBreadcrumb.log(
                        "v118-plugin-probe plugin meta keys=" +
                            pluginKeys.joinToString(",").ifEmpty { "none" } +
                            " (metaData keys=${md.size()})"
                    )
                }
            } catch (_: Throwable) {
                GuestBreadcrumb.log("v118-plugin-probe app metaData read failed")
            }
            // v119 probe (read-only): replicate EXACTLY what
            // AppInitializer.discoverAndInitialize sees. It does
            // NOT read application-level meta-data; it calls
            // getProviderInfo(InitializationProvider, GET_META_DATA)
            // and reads that ProviderInfo's nested <meta-data>.
            // Logging what the guest's own PackageManager returns
            // for that lookup decides whether App Startup discovery
            // in the guest finds any initializers at all, and
            // whether the break is in the PM path or in the
            // provider meta-data fill. Also compare the PM-route
            // ApplicationInfo meta-data against the bound one
            // (v118: bound is null) to locate where app-level
            // meta-data is lost on the framework path.
            try {
                val cn = android.content.ComponentName(
                    application.packageName,
                    "androidx.startup.InitializationProvider"
                )
                val pi = application.packageManager.getProviderInfo(
                    cn,
                    android.content.pm.PackageManager.GET_META_DATA
                )
                val pmd = pi?.metaData
                if (pmd == null) {
                    GuestBreadcrumb.log(
                        "v119-plugin-probe startup providerInfo metaData=null " +
                            "(providerInfo found, authority=${pi?.authority})"
                    )
                } else {
                    val keys = ArrayList<String>()
                    for (k in pmd.keySet()) {
                        val v = try {
                            pmd.get(k)?.toString()
                        } catch (_: Throwable) {
                            "?"
                        }
                        keys.add("$k=$v")
                    }
                    GuestBreadcrumb.log(
                        "v119-plugin-probe startup provider metaData keys=" +
                            keys.joinToString(",").ifEmpty { "none" } +
                            " (n=${pmd.size()})"
                    )
                }
            } catch (e: Throwable) {
                GuestBreadcrumb.log(
                    "v119-plugin-probe startup getProviderInfo FAILED: " +
                        "${e.javaClass.simpleName}: ${e.message}"
                )
            }
            // v120 probe (read-only): timed re-checks for lazy init.
            // Covers the H2/lazy-init branch left open by v118/v119:
            // if the framework initializes on first use (e.g. a login
            // tap), a later check flips to INITIALIZED and the generic
            // provider retry regains meaning; if all three stay
            // NOT_INITIALIZED, lazy init does not exist in this window
            // either. Main-looper delayed posts only, reusing the
            // v118 phase probe; if the process dies first, the checks
            // simply never run. Scheduled once per bind, at onCreate
            // end, so t30s/t60s/t120s are ~30/60/120s after onCreate.
            try {
                val handler = android.os.Handler(
                    android.os.Looper.getMainLooper()
                )
                val delays = listOf(
                    30_000L to "t30s",
                    60_000L to "t60s",
                    120_000L to "t120s"
                )
                for ((delay, phase) in delays) {
                    handler.postDelayed({
                        try {
                            probePluginStatePhase(application, record, phase)
                        } catch (_: Throwable) {
                        }
                    }, delay)
                }
                GuestBreadcrumb.log(
                    "v120-plugin-probe timed re-checks scheduled t30s/t60s/t120s"
                )
            } catch (_: Throwable) {
                GuestBreadcrumb.log("v120-plugin-probe schedule failed")
            }
            // v121 probe (read-only): AW delegate state + in-memory
            // dex dump. The on-disk dex holds only the SecNeo shell
            // (7 classes, no initLoader); the real dex lives only in
            // ART anonymous memory, so the caller search needs the
            // bytes from this process itself. Runs only for the
            // SecNeo shell Application (AW); other guests skip it.
            // The dex scan runs on a background thread so it can
            // never stall bind; the AW state check is synchronous
            // and cheap. Nothing here calls initLoader or changes
            // any guest state.
            // v122 correction: v121 read static field "a", which is
            // the shell's own self-reference (attachBaseContext does
            // sput this -> AW.a), NOT the delegate. The delegate is
            // static field "realApplication". v122 reads BOTH so a
            // future misread is visible in the same line: "a" must
            // come back as AW itself, "realApplication" is the actual
            // question (null = delegate never created in guest).
            try {
                if (application.javaClass.name ==
                    "com.secneo.apkwrapper.AW"
                ) {
                    val readStaticApp = { name: String ->
                        try {
                            val f = findField(application.javaClass, name)
                            f?.isAccessible = true
                            f?.get(null)
                        } catch (_: Throwable) {
                            "field-read-failed"
                        }
                    }
                    val aApp = readStaticApp("a")
                    val aDesc = when (aApp) {
                        null -> "null"
                        is Application -> aApp.javaClass.name
                        else -> "unexpected=$aApp"
                    }
                    val realApp = readStaticApp("realApplication")
                    val realDesc = when (realApp) {
                        null -> "null (delegate never created)"
                        is Application -> {
                            val base = try {
                                realApp.baseContext
                            } catch (_: Throwable) {
                                null
                            }
                            "class=${realApp.javaClass.name} " +
                                "baseContext=" + if (base == null) {
                                    "null (attachBaseContext never ran)"
                                } else {
                                    "attached (${base.javaClass.name})"
                                }
                        }
                        else -> "unexpected=$realApp"
                    }
                    GuestBreadcrumb.log(
                        "v122-plugin-probe AW a=$aDesc " +
                            "realApplication: $realDesc"
                    )
                    Thread({
                        try {
                            dumpMemoryDex(application)
                        } catch (_: Throwable) {
                            GuestBreadcrumb.log(
                                "v121-plugin-probe memdex dump failed"
                            )
                        }
                    }, "v121-memdex-dump").start()
                } else {
                    GuestBreadcrumb.log(
                        "v121-plugin-probe not AW " +
                            "(${application.javaClass.name}), skipped"
                    )
                }
            } catch (_: Throwable) {
                GuestBreadcrumb.log("v121-plugin-probe AW state failed")
            }
            try {
                val pmAi = application.packageManager.getApplicationInfo(
                    application.packageName,
                    android.content.pm.PackageManager.GET_META_DATA
                )
                val pmMd = pmAi?.metaData
                GuestBreadcrumb.log(
                    "v119-plugin-probe PM ApplicationInfo metaData=" +
                        if (pmMd == null) {
                            "null"
                        } else {
                            "keys=${pmMd.size()}"
                        }
                )
            } catch (e: Throwable) {
                GuestBreadcrumb.log(
                    "v119-plugin-probe PM getApplicationInfo FAILED: " +
                        "${e.javaClass.simpleName}: ${e.message}"
                )
            }
        } catch (_: Throwable) {
            // Probe must never disturb guest bind.
        }
    }

    /**
     * v118 probe (read-only, first Activity only): re-check the
     * plugin framework state after the first Activity is created.
     * This is the measurement v116/v117 never made — it decides
     * whether a generic delayed provider retry could ever work
     * (retry only helps if the framework initializes between
     * provider install and here). Runs once per process; the
     * onCreate probe above stays the authoritative onCreate-end
     * measurement and is left untouched.
     */
    private fun probePluginStatePhase(
        application: Application,
        record: ApplicationRecord?,
        phase: String
    ) {
        try {
            val registered = record?.contentProviders?.any {
                it.javaClass.name.contains("PluginManagerProvider")
            }
            GuestBreadcrumb.log(
                "v118-plugin-probe phase=$phase " +
                    "PluginManagerProvider registered=$registered " +
                    "(contentProviders=${record?.contentProviders?.size})"
            )
            val loaderCls = try {
                Class.forName(
                    "com.mc10086.plugin.core.PluginLoader",
                    false,
                    application.classLoader
                )
            } catch (e: Throwable) {
                GuestBreadcrumb.log(
                    "v118-plugin-probe phase=$phase " +
                        "PluginLoader class not found: ${e.javaClass.simpleName}"
                )
                return
            }
            val getApp = try {
                loaderCls.getMethod("getApplication")
            } catch (_: Throwable) {
                loaderCls.declaredMethods.firstOrNull { it.name == "getApplication" }
            }
            if (getApp == null) {
                GuestBreadcrumb.log(
                    "v118-plugin-probe phase=$phase getApplication method not found"
                )
                return
            }
            getApp.isAccessible = true
            val state = try {
                val app = if (java.lang.reflect.Modifier.isStatic(getApp.modifiers)) {
                    getApp.invoke(null)
                } else {
                    "getApplication is not static, skipped"
                }
                if (app is Application) {
                    "INITIALIZED (application=${app.javaClass.name})"
                } else {
                    "NOT_INITIALIZED (returned=$app)"
                }
            } catch (e: Throwable) {
                val cause = (e as? java.lang.reflect.InvocationTargetException)?.cause ?: e
                "NOT_INITIALIZED (${cause.javaClass.simpleName}: ${cause.message})"
            }
            GuestBreadcrumb.log(
                "v118-plugin-probe phase=$phase getApplication state=$state"
            )
        } catch (_: Throwable) {
            // Probe must never disturb the guest.
        }
    }

    /**
     * v121 probe (read-only, background thread): dump every dex
     * blob reachable in this process's own address space so the
     * initLoader caller search can run offline with dexdump.
     * Scans only anonymous readable mappings (the shell's decrypted
     * dex is anonymous; file-backed host/framework dex is skipped),
     * skips JIT code caches, and validates each candidate header
     * (magic, header_size 0x70, endian 0x12345678, file_size in
     * range and inside its mapping) before writing it. Caps: 32
     * blobs, 512MB total. A magic split across a 1MB chunk boundary
     * would be missed (accepted: real mmapped dex is page-aligned).
     * VMP caveat: if the caller method itself is VM-protected, its
     * body is VM bytecode, not dex bytecode, and no dump will show
     * the call — that outcome is itself a finding.
     * v150: also scan /memfd: mappings — the shell's MAIN decrypted
     * dex is likely memfd-backed (InMemoryDexClassLoader), which the
     * anonymous-only filter skipped (hence only small dexes were
     * ever dumped). Blob cap raised to 64 so small dexes found
     * first cannot crowd out the main dex; 512MB total cap kept.
     */
    private fun dumpMemoryDex(application: Application) {
        val pid = android.os.Process.myPid()
        GuestBreadcrumb.log("v150-memdex scan started pid=$pid memfd=on")
        val dumpedRanges = ArrayList<Pair<Long, Long>>()
        val dumpedKeys = HashSet<String>()
        var count = 0
        var totalBytes = 0L
        val maxBlobs = 64
        val maxTotal = 512L * 1024L * 1024L
        try {
            val maps = java.io.File("/proc/self/maps").readLines()
            val mem = java.io.RandomAccessFile("/proc/self/mem", "r")
            try {
                val chunk = ByteArray(1024 * 1024)
                for (line in maps) {
                    if (count >= maxBlobs || totalBytes >= maxTotal) break
                    val m = Regex(
                        "^([0-9a-f]+)-([0-9a-f]+)\\s+(\\S+)\\s+\\S+\\s+" +
                            "\\S+\\s+\\S+\\s*(.*)$"
                    ).find(line) ?: continue
                    val start = m.groupValues[1].toLong(16)
                    val end = m.groupValues[2].toLong(16)
                    val perms = m.groupValues[3]
                    val path = m.groupValues[4].trim()
                    if (!perms.startsWith("r")) continue
                    if (path.isNotEmpty() && !path.startsWith("[") &&
                        !path.startsWith("/memfd:")
                    ) continue
                    if (path.contains("jit-cache")) continue
                    var pos = start
                    while (pos < end &&
                        count < maxBlobs && totalBytes < maxTotal
                    ) {
                        val want = minOf(
                            chunk.size.toLong(), end - pos
                        ).toInt()
                        val got = try {
                            mem.seek(pos)
                            var off = 0
                            while (off < want) {
                                val r = mem.read(chunk, off, want - off)
                                if (r < 0) break
                                off += r
                            }
                            off
                        } catch (_: Throwable) {
                            0
                        }
                        if (got > 8) {
                            var i = 0
                            while (i + 8 <= got) {
                                if (chunk[i] == 'd'.code.toByte() &&
                                    chunk[i + 1] == 'e'.code.toByte() &&
                                    chunk[i + 2] == 'x'.code.toByte() &&
                                    chunk[i + 3] == '\n'.code.toByte() &&
                                    chunk[i + 4] == '0'.code.toByte() &&
                                    chunk[i + 5] == '3'.code.toByte() &&
                                    (chunk[i + 6] == '5'.code.toByte() ||
                                        chunk[i + 6] == '7'.code.toByte() ||
                                        chunk[i + 6] == '8'.code.toByte() ||
                                        chunk[i + 6] == '9'.code.toByte()) &&
                                    chunk[i + 7] == 0.toByte()
                                ) {
                                    val off = pos + i
                                    val inside = dumpedRanges.any {
                                        off >= it.first && off < it.second
                                    }
                                    if (!inside) {
                                        val hdr = ByteArray(112)
                                        val hgot = try {
                                            mem.seek(off)
                                            var ho = 0
                                            while (ho < 112) {
                                                val r = mem.read(
                                                    hdr, ho, 112 - ho
                                                )
                                                if (r < 0) break
                                                ho += r
                                            }
                                            ho
                                        } catch (_: Throwable) {
                                            0
                                        }
                                        if (hgot == 112) {
                                            val fileSize = le32(hdr, 32)
                                            val headerSize = le32(hdr, 36)
                                            val endian = le32(hdr, 40)
                                            val mapOff = le32(hdr, 52)
                                            val checksum = le32(hdr, 8)
                                            val key =
                                                "$fileSize:$checksum"
                                            if (headerSize == 0x70 &&
                                                endian == 0x12345678 &&
                                                fileSize >= 0x70 &&
                                                fileSize <= 256 * 1024 * 1024 &&
                                                off + fileSize <= end &&
                                                mapOff > 0 &&
                                                mapOff < fileSize &&
                                                !dumpedKeys.contains(key)
                                            ) {
                                                val out = java.io.File(
                                                    application.filesDir,
                                                    "memdex-$pid-$count.dex"
                                                )
                                                var written = 0L
                                                try {
                                                    java.io.FileOutputStream(
                                                        out
                                                    ).use { fos ->
                                                        mem.seek(off)
                                                        var left =
                                                            fileSize.toLong()
                                                        val buf =
                                                            ByteArray(65536)
                                                        while (left > 0) {
                                                            val w = minOf(
                                                                buf.size.toLong(),
                                                                left
                                                            ).toInt()
                                                            var bo = 0
                                                            while (bo < w) {
                                                                val r = mem.read(
                                                                    buf, bo, w - bo
                                                                )
                                                                if (r < 0) break
                                                                bo += r
                                                            }
                                                            if (bo == 0) break
                                                            fos.write(
                                                                buf, 0, bo
                                                            )
                                                            written += bo
                                                            left -= bo
                                                        }
                                                    }
                                                } catch (_: Throwable) {
                                                    out.delete()
                                                    written = 0
                                                }
                                                if (written ==
                                                    fileSize.toLong()
                                                ) {
                                                    dumpedRanges.add(
                                                        off to off + fileSize
                                                    )
                                                    dumpedKeys.add(key)
                                                    count++
                                                    totalBytes += written
                                                    GuestBreadcrumb.log(
                                                        "v121-plugin-probe " +
                                                            "memdex dumped " +
                                                            "idx=${count - 1} " +
                                                            "size=$fileSize " +
                                                            "checksum=" +
                                                            checksum.toString(16) +
                                                            " file=" + out.name
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                                i++
                            }
                        }
                        pos += want
                    }
                }
            } finally {
                try {
                    mem.close()
                } catch (_: Throwable) {
                }
            }
        } catch (e: Throwable) {
            GuestBreadcrumb.log(
                "v121-plugin-probe memdex scan aborted: " +
                    "${e.javaClass.simpleName}"
            )
        }
        GuestBreadcrumb.log(
            "v121-plugin-probe memdex scan done " +
                "count=$count totalBytes=$totalBytes"
        )
    }

    private fun le32(b: ByteArray, off: Int): Int {
        return (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)
    }

    @Volatile private var loginProbeLastActivity: android.app.Activity? = null
    @Volatile private var loginProbeTimerStarted = false
    @Volatile private var loginProbeLastSig: String? = null

    // v130-watchdog: main-looper stall sampler state.
    private var watchdogStarted = false
    @Volatile private var watchdogLastBeat = 0L
    @Volatile private var watchdogStallReported = false
    private var watchdogStallCount = 0
    private var watchdogStallStart = 0L

    /**
     * v130-watchdog: sample the main thread's stack whenever the
     * main looper stops responding. A heartbeat runnable on the
     * main looper refreshes watchdogLastBeat every 1s; a daemon
     * thread checks it every 1s and, when main has not beaten for
     * >3s, dumps main's stack into the breadcrumb file (once per
     * stall, plus a RECOVERED line when main resumes). Read-only
     * w.r.t. the guest: no behaviour change, bounded output (max
     * 20 stalls per process). Started once per guest process.
     * Motivation: launch157 ANRs persist on v129 but the ANR-time
     * stack is unobtainable through system channels on this device
     * (DropBox returns no new entries, /data/anr unreadable), so
     * the engine must capture the stall itself, in its own file.
     */
    private fun startWatchdog() {
        if (watchdogStarted) return
        watchdogStarted = true
        try {
            val mainLooper = android.os.Looper.getMainLooper() ?: return
            val mainHandler = android.os.Handler(mainLooper)
            watchdogLastBeat = android.os.SystemClock.uptimeMillis()
            val beat = object : Runnable {
                override fun run() {
                    watchdogLastBeat =
                        android.os.SystemClock.uptimeMillis()
                    try {
                        mainHandler.postDelayed(this, 1000L)
                    } catch (_: Throwable) {
                    }
                }
            }
            mainHandler.post(beat)
            val t = Thread({
                while (true) {
                    try {
                        Thread.sleep(1000L)
                    } catch (_: Throwable) {
                    }
                    try {
                        val now =
                            android.os.SystemClock.uptimeMillis()
                        val stuckFor = now - watchdogLastBeat
                        if (stuckFor > 3000L) {
                            if (!watchdogStallReported) {
                                watchdogStallReported = true
                                watchdogStallStart = now - stuckFor
                                if (watchdogStallCount < 20) {
                                    watchdogStallCount++
                                    val frames = try {
                                        mainLooper.thread?.stackTrace
                                    } catch (_: Throwable) {
                                        null
                                    }
                                    val top = frames?.take(25)
                                        ?.joinToString(" | ") {
                                            it.className + "." +
                                                it.methodName
                                        } ?: "<no stack>"
                                    GuestBreadcrumb.log(
                                        "v130-watchdog STUCK " +
                                            stuckFor + "ms main=" + top
                                    )
                                }
                            }
                        } else {
                            if (watchdogStallReported) {
                                watchdogStallReported = false
                                GuestBreadcrumb.log(
                                    "v130-watchdog RECOVERED after " +
                                        (now - watchdogStallStart) + "ms"
                                )
                            }
                        }
                    } catch (_: Throwable) {
                        // watchdog never dies on its own errors
                    }
                }
            }, "v130-watchdog")
            t.isDaemon = true
            t.start()
            GuestBreadcrumb.log("v130-watchdog started")
        } catch (_: Throwable) {
            // probe only; never break bind
        }
    }

    /**
     * v125: logging delegating wrapper for the login button's
     * OnClickListener. Logs entry, normal return, and any thrown
     * exception (rethrowing it, so behavior is exactly preserved).
     * Without it, a tap whose body is silent or whose exception is
     * swallowed upstream is indistinguishable from a tap that never
     * arrived; with it, CLICKED = the body ran, no CLICKED = input
     * never reached the view.
     */
    private class V125ClickWrapper(
        private val original: android.view.View.OnClickListener
    ) : android.view.View.OnClickListener {
        companion object {
            @Volatile var traceCount = 0
        }

        override fun onClick(v: android.view.View) {
            GuestBreadcrumb.log("v125-login-probe CLICKED")
            // v127: trace the first click only, and do NOT stop when
            // the body returns: v126 proved the router posts its
            // continuation to the main looper, which runs after the
            // body returns — stopping in finally missed it. Stop via
            // a delayed message on the same looper: FIFO guarantees
            // the stop runs after the navigation continuation, so
            // the continuation (interceptors -> terminal ->
            // startActivity or silent drop) is inside the trace.
            // 32MB buffer, 1.5s window. A failed start/stop never
            // touches the original listener's behavior.
            if (traceCount == 0) {
                try {
                    val dir = GuestBreadcrumb.filesDir()
                    if (dir != null) {
                        traceCount++
                        val traceFile = java.io.File(
                            dir,
                            "v127-trace-" +
                                android.os.Process.myPid() +
                                "-1.trace"
                        )
                        // v155: same stop-before-start as the face
                        // click trace — a login tap inside the init
                        // window otherwise starts nothing.
                        v155StopBeforeStart(dir, "v155-login")
                        android.os.Debug.startMethodTracing(
                            traceFile.absolutePath, 32 * 1024 * 1024
                        )
                        GuestBreadcrumb.log(
                            "v127-trace start file=" + traceFile.name
                        )
                        android.os.Handler(
                            android.os.Looper.getMainLooper()
                        ).postDelayed({
                            try {
                                android.os.Debug.stopMethodTracing()
                                GuestBreadcrumb.log(
                                    "v127-trace stop delayed file=" +
                                        traceFile.name
                                )
                            } catch (e: Throwable) {
                                GuestBreadcrumb.log(
                                    "v127-trace stop failed " +
                                        "${e.javaClass.simpleName}: " +
                                        e.message
                                )
                            }
                        }, 1500L)
                    }
                } catch (e: Throwable) {
                    GuestBreadcrumb.log(
                        "v127-trace start failed " +
                            "${e.javaClass.simpleName}: ${e.message}"
                    )
                }
            }
            try {
                original.onClick(v)
                GuestBreadcrumb.log("v125-login-probe CLICKED returned")
            } catch (e: Throwable) {
                GuestBreadcrumb.log(
                    "v125-login-probe CLICKED threw " +
                        "${e.javaClass.simpleName}: ${e.message}"
                )
                throw e
            }
        }
    }

    /**
     * v134: same technique as v125/v127, retargeted at the face
     * verification page's button. launch161 proved the failure
     * is fully silent inside guest code (no logcat, no
     * breadcrumb event, no watchdog stall; the error reaches
     * only the guest's generic dialog), so a wrapper alone may
     * show "returned" while the dialog still appears — the
     * method trace is the real instrument. First click only:
     * 64MB buffer, 8s window (the face flow may await a network
     * round-trip before the dialog; main is idle while waiting,
     * so the buffer covers the bursts that matter: handler
     * entry, the failing call, and the dialog show). A failed
     * start/stop never touches the original listener's behavior.
     * v134 corrects v133's matcher: the real label (dumped
     * 2026-11-01 after dismissing the error dialog) is
     * "面部识别身份认证", on a TextView inside a clickable
     * ViewGroup (id confirm); "开始验证" was the user's
     * shorthand, not the label. The old exact match therefore
     * never fired.
     */
    private class V134ClickWrapper(
        private val original: android.view.View.OnClickListener
    ) : android.view.View.OnClickListener {
        companion object {
            @Volatile var traceCount = 0
        }

        override fun onClick(v: android.view.View) {
            GuestBreadcrumb.log("v134-face-probe CLICKED")
            if (traceCount == 0) {
                try {
                    val dir = GuestBreadcrumb.filesDir()
                    if (dir != null) {
                        traceCount++
                        val traceFile = java.io.File(
                            dir,
                            "v134-trace-" +
                                android.os.Process.myPid() +
                                "-1.trace"
                        )
                        // v155: stop any active trace first (the
                        // init trace's 20s timer may not have
                        // fired); a second start while tracing is
                        // a silent no-op (v152's click trace came
                        // back 0 bytes).
                        v155StopBeforeStart(dir, "v155-click")
                        android.os.Debug.startMethodTracing(
                            traceFile.absolutePath, 64 * 1024 * 1024
                        )
                        GuestBreadcrumb.log(
                            "v134-trace start file=" + traceFile.name
                        )
                        android.os.Handler(
                            android.os.Looper.getMainLooper()
                        ).postDelayed({
                            try {
                                android.os.Debug.stopMethodTracing()
                                GuestBreadcrumb.log(
                                    "v134-trace stop delayed file=" +
                                        traceFile.name
                                )
                            } catch (e: Throwable) {
                                GuestBreadcrumb.log(
                                    "v134-trace stop failed " +
                                        "${e.javaClass.simpleName}: " +
                                        e.message
                                )
                            }
                            // v155: same filter pass on the click
                            // trace, so a Secure-setting read's
                            // thread/time is captured in
                            // v155-click-filtered.log.
                            Thread({
                                filterV154Trace(
                                    traceFile, dir,
                                    "v155-click-filtered.log", "v155-click"
                                )
                            }, "v155-click-filter").start()
                        }, 8000L)
                    }
                } catch (e: Throwable) {
                    GuestBreadcrumb.log(
                        "v134-trace start failed " +
                            "${e.javaClass.simpleName}: ${e.message}"
                    )
                }
            }
            // v148: the identityCheck failure lands ~0.5-1.5s after
            // the click returns, so dump the native connect/DNS ring
            // 15s later. Posted before invoking the original so it
            // fires even if the original throws.
            android.os.Handler(
                android.os.Looper.getMainLooper()
            ).postDelayed({
                dumpV148ConnectProbe()
            }, 15000L)
            try {
                original.onClick(v)
                GuestBreadcrumb.log("v134-face-probe CLICKED returned")
            } catch (e: Throwable) {
                GuestBreadcrumb.log(
                    "v134-face-probe CLICKED threw " +
                        "${e.javaClass.simpleName}: ${e.message}"
                )
                throw e
            }
        }
    }

    // Activities for which v134 already logged a
    // button-not-found / found-no-listener line (identity hash).
    // Prevents the 20s timer from spamming the breadcrumb while
    // the face page is still building; a successful wrap is
    // still logged when the button appears later.
    private val v134ReportedActivities = mutableSetOf<Int>()

    /**
     * v134: find the face page's button and wrap its click
     * listener with V134ClickWrapper (same reflection mechanism
     * as v125). Only AuthenticationActivity, only once per
     * listener instance (class-name check, as v125). The label
     * is "面部识别身份认证" (v133's "开始验证" never matched);
     * the clickable view is the TextView's ViewGroup ancestor,
     * so walk up from the text match to the nearest view with
     * a listener. Runs on resume and on the v124 timer, so
     * late-inflated buttons get wrapped too. When no match is
     * found, log the clickable views' labels (first 10, input
     * fields excluded so no user-entered text ever lands in a
     * log) so a future mismatch is visible instead of blind.
     */
    /**
     * v144 phone-pass probe, receive side (PII-safe by design: intent key
     * names, data scheme/host and a phone-field empty boolean only — the
     * EditText text itself is user-entered data and is never logged).
     * Appends to the same v144-intent-probe.log the rewrite side writes,
     * so send-in / send-out / recv for one navigation sit together.
     */
    private fun probeAuthIntentPhone(a: android.app.Activity) {
        try {
            if (a.javaClass.name !=
                "com.mc10086.cmcc.authentication.common.AuthenticationActivity"
            ) {
                return
            }
            val intent = try {
                a.intent
            } catch (_: Throwable) {
                null
            }
            val data = try {
                intent?.data
            } catch (_: Throwable) {
                null
            }
            val keys = try {
                intent?.extras?.keySet()?.toList() ?: emptyList()
            } catch (_: Throwable) {
                listOf("UNREADABLE")
            }
            var phoneFound = false
            var phoneEmpty: Boolean? = null
            try {
                val decor = a.window?.decorView
                val stack = ArrayDeque<android.view.View>()
                if (decor != null) stack.add(decor)
                while (stack.isNotEmpty() && !phoneFound) {
                    val v = stack.removeLast()
                    if (v is android.widget.EditText) {
                        try {
                            val name = try {
                                a.resources.getResourceEntryName(v.id)
                            } catch (_: Throwable) {
                                null
                            }
                            if (name == "phone") {
                                phoneFound = true
                                phoneEmpty = try {
                                    v.text.isNullOrEmpty()
                                } catch (_: Throwable) {
                                    null
                                }
                            }
                        } catch (_: Throwable) {
                        }
                    }
                    if (v is android.view.ViewGroup) {
                        for (i in 0 until v.childCount) {
                            try {
                                stack.add(v.getChildAt(i))
                            } catch (_: Throwable) {
                            }
                        }
                    }
                }
            } catch (_: Throwable) {
            }
            val dir = try {
                GuestBreadcrumb.filesDir()
            } catch (_: Throwable) {
                null
            } ?: return
            java.io.File(dir, "v144-intent-probe.log").appendText(
                "v144 recv dataPresent=${data != null} " +
                    "scheme=${data?.scheme} host=${data?.host} " +
                    "extraKeys=${keys.joinToString(",")} " +
                    "phoneFound=$phoneFound phoneEmpty=$phoneEmpty\n"
            )
        } catch (_: Throwable) {
        }
    }

    /**
     * v145 receive side: nested key names only (same contract as
     * logV145Intent in ActivityManagerProxy — names, never values).
     */
    private fun probeAuthIntentPhone145(a: android.app.Activity) {
        try {
            if (a.javaClass.name !=
                "com.mc10086.cmcc.authentication.common.AuthenticationActivity"
            ) {
                return
            }
            val intent = try {
                a.intent
            } catch (_: Throwable) {
                null
            } ?: return
            fun nestedKeys(key: String): String {
                return try {
                    if (!intent.hasExtra(key)) {
                        "ABSENT"
                    } else {
                        val b = intent.getBundleExtra(key)
                        if (b == null) {
                            "NULL"
                        } else {
                            try {
                                b.keySet().toList().joinToString(",")
                            } catch (_: Throwable) {
                                "UNREADABLE"
                            }
                        }
                    }
                } catch (_: Throwable) {
                    "UNREADABLE"
                }
            }
            val routerParams = try {
                if (!intent.hasExtra("_componentRouterUri")) {
                    "ABSENT"
                } else {
                    @Suppress("DEPRECATION")
                    val uri = intent.getParcelableExtra(
                        "_componentRouterUri"
                    ) as? android.net.Uri
                    if (uri == null) {
                        "NOT_A_URI"
                    } else {
                        try {
                            uri.queryParameterNames.toList()
                                .joinToString(",")
                        } catch (_: Throwable) {
                            "UNREADABLE"
                        }
                    }
                }
            } catch (_: Throwable) {
                "UNREADABLE"
            }
            val dir = try {
                GuestBreadcrumb.filesDir()
            } catch (_: Throwable) {
                null
            } ?: return
            java.io.File(dir, "v145-intent-probe.log").appendText(
                "v145 recv bundleKeys=${nestedKeys("bundle")} " +
                    "queryBundleKeys=" +
                    nestedKeys("_componentQueryBundle") + " " +
                    "routerQueryParams=$routerParams\n"
            )
        } catch (_: Throwable) {
        }
    }

    private fun wrapFaceVerifyButton(a: android.app.Activity) {
        try {
            if (a.javaClass.name !=
                "com.mc10086.cmcc.authentication.common.AuthenticationActivity"
            ) {
                return
            }
            val decor = try {
                a.window?.decorView
            } catch (_: Throwable) {
                null
            } ?: return
            var textView: android.view.View? = null
            // Diagnostic for the not-found branch: labels of
            // clickable views, input fields excluded (their text
            // is user-entered data and must never land in a log).
            val clickableLabels = mutableListOf<String>()
            val stack = ArrayDeque<android.view.View>()
            stack.add(decor)
            while (stack.isNotEmpty() && textView == null) {
                val v = stack.removeLast()
                if (v is android.widget.TextView) {
                    try {
                        val t = v.text?.toString() ?: ""
                        if (t == "面部识别身份认证" ||
                            t == "开始验证"
                        ) {
                            textView = v
                        } else if (clickableLabels.size < 10 &&
                            v !is android.widget.EditText
                        ) {
                            try {
                                if (v.isClickable && t.isNotEmpty()) {
                                    clickableLabels.add(
                                        v.javaClass.name
                                            .substringAfterLast('.') +
                                            " text=" + t
                                    )
                                }
                            } catch (_: Throwable) {
                            }
                        }
                    } catch (_: Throwable) {
                    }
                }
                if (v is android.view.ViewGroup) {
                    for (i in 0 until v.childCount) {
                        try {
                            v.getChildAt(i)?.let { stack.add(it) }
                        } catch (_: Throwable) {
                        }
                    }
                }
            }
            val actId = System.identityHashCode(a)
            if (textView == null) {
                if (v134ReportedActivities.add(actId)) {
                    GuestBreadcrumb.log(
                        "v134-face-probe button-not-found " +
                            "activity=${a.javaClass.name} " +
                            "clickable=" +
                            clickableLabels.joinToString(";")
                    )
                }
                return
            }
            var candidate: android.view.View? = textView
            while (candidate != null) {
                try {
                    if (candidate.hasOnClickListeners()) break
                } catch (_: Throwable) {
                }
                candidate = try {
                    candidate.parent as? android.view.View
                } catch (_: Throwable) {
                    null
                }
            }
            if (candidate == null) {
                if (v134ReportedActivities.add(actId)) {
                    GuestBreadcrumb.log(
                        "v134-face-probe found-no-listener " +
                            "view=${textView.javaClass.name}"
                    )
                }
                return
            }
            try {
                val infoField =
                    findField(candidate.javaClass, "mListenerInfo")
                infoField?.isAccessible = true
                val info = infoField?.get(candidate)
                if (info == null) return
                val lField =
                    findField(info.javaClass, "mOnClickListener")
                lField?.isAccessible = true
                val cur =
                    lField?.get(info) as?
                        android.view.View.OnClickListener
                if (cur != null &&
                    !cur.javaClass.name.contains("V134ClickWrapper")
                ) {
                    lField.set(info, V134ClickWrapper(cur))
                    GuestBreadcrumb.log(
                        "v134-face-probe listener wrapped " +
                            "view=${candidate.javaClass.name} " +
                            "listener=${cur.javaClass.name}"
                    )
                }
            } catch (_: Throwable) {
                GuestBreadcrumb.log("v134-face-probe wrap failed")
            }
        } catch (_: Throwable) {
            // probe only; never break lifecycle
        }
    }

    /**
     * v124 probe (read-only, main thread only): is the 我的 tab
     * login button's click listener actually registered in the
     * guest? Walks the resumed Activity's view hierarchy once
     * per call and reports: the mine_login_btn view itself
     * (found by resource id, falling back to a Button with text
     * "登录"), its clickable/enabled/shown state, whether it has
     * an OnClickListener (public hasOnClickListeners() plus, best
     * effort, the listener's class via mListenerInfo reflection),
     * its parent chain, and a control count (clickable views with
     * vs without listeners in the same hierarchy). The control
     * count is the point: if NO view has a listener, listener
     * registration is globally broken; if others have listeners
     * but this button does not, the gap is specific to this
     * button's binding. Logs only when the signature changes, so
     * the 20s timer does not spam the breadcrumb.
     */
    private fun probeLoginButtonState(
        a: android.app.Activity,
        source: String
    ) {
        try {
            val decor = try {
                a.window?.decorView
            } catch (_: Throwable) {
                null
            }
            if (decor == null) {
                GuestBreadcrumb.log(
                    "v124-login-probe source=$source " +
                        "activity=${a.javaClass.name} decor=null"
                )
                return
            }
            // v155: two id rules (mine_login_btn on the 我的 page,
            // identity_login_tip = 人脸识别登录 on the login page)
            // and two text rules ("登录", "人脸识别登录").
            // Candidates are collected, not first-won: the old code
            // stopped at the first "登录" TextView, which on the
            // login page is the non-clickable one_key_login_tv
            // label, and never wrapped the real button.
            val idInts = listOf(
                "mine_login_btn", "identity_login_tip"
            ).map {
                try {
                    a.resources.getIdentifier(it, "id", a.packageName)
                } catch (_: Throwable) {
                    0
                }
            }.filter { it != 0 }
            var total = 0
            var clickableTotal = 0
            var clickableWithListener = 0
            val idMatches = ArrayList<android.view.View>()
            val textMatches = ArrayList<android.view.View>()
            val stack = ArrayDeque<android.view.View>()
            stack.add(decor)
            while (stack.isNotEmpty()) {
                val v = stack.removeLast()
                total++
                try {
                    if (v.isClickable) {
                        clickableTotal++
                        if (v.hasOnClickListeners()) {
                            clickableWithListener++
                        }
                    }
                } catch (_: Throwable) {
                }
                if (idInts.contains(v.id)) {
                    idMatches.add(v)
                }
                if (v is android.widget.TextView) {
                    try {
                        val t = v.text?.toString()
                        if (t == "登录" || t == "人脸识别登录") {
                            textMatches.add(v)
                        }
                    } catch (_: Throwable) {
                    }
                }
                if (v is android.view.ViewGroup) {
                    for (i in 0 until v.childCount) {
                        try {
                            v.getChildAt(i)?.let { stack.add(it) }
                        } catch (_: Throwable) {
                        }
                    }
                }
            }
            // Prefer a candidate that is clickable AND has a
            // listener (the wrappable button); fall back to any id
            // match, then any text match. A non-clickable label
            // must never win over a real button elsewhere in the
            // tree.
            fun wrapCandidate(v: android.view.View): Boolean {
                return try {
                    v.isClickable && v.hasOnClickListeners()
                } catch (_: Throwable) {
                    false
                }
            }
            val idTarget = idMatches.firstOrNull(::wrapCandidate)
                ?: idMatches.firstOrNull()
            val textTarget = textMatches.firstOrNull(::wrapCandidate)
                ?: textMatches.firstOrNull()
            val target = idTarget ?: textTarget
            val via = when {
                idTarget != null -> "id"
                textTarget != null -> "text"
                else -> "-"
            }
            var detail = "found=${target != null} via=$via"
            var listenerCls = "-"
            var parents = "-"
            var v125Info: Any? = null
            var v125Field: java.lang.reflect.Field? = null
            var v125Listener: android.view.View.OnClickListener? = null
            if (target != null) {
                val hasListener = try {
                    target.hasOnClickListeners()
                } catch (_: Throwable) {
                    null
                }
                listenerCls = try {
                    val infoField =
                        findField(target.javaClass, "mListenerInfo")
                    infoField?.isAccessible = true
                    val info = infoField?.get(target)
                    if (info == null) {
                        "none"
                    } else {
                        val lField =
                            findField(info.javaClass, "mOnClickListener")
                        lField?.isAccessible = true
                        val l = lField?.get(info)
                        v125Info = info
                        v125Field = lField
                        v125Listener =
                            l as? android.view.View.OnClickListener
                        l?.javaClass?.name ?: "none"
                    }
                } catch (_: Throwable) {
                    "reflection-unavailable"
                }
                val chain = ArrayList<String>()
                var p: android.view.ViewParent? = target.parent
                while (p != null && chain.size < 4) {
                    chain.add(
                        p.javaClass.name.substringAfterLast('.')
                    )
                    p = try {
                        (p as? android.view.View)?.parent
                    } catch (_: Throwable) {
                        null
                    }
                }
                parents = chain.joinToString("<").ifEmpty { "-" }
                detail += " view=${target.javaClass.name} " +
                    "clickable=${target.isClickable} " +
                    "enabled=${target.isEnabled} " +
                    "shown=${target.isShown} " +
                    "hasListener=$hasListener " +
                    "listener=$listenerCls parents=$parents"
            }
            detail += " control=clickableWithListener" +
                "=$clickableWithListener/$clickableTotal total=$total"
            val sig = "${a.javaClass.name}|$detail"
            if (sig != loginProbeLastSig) {
                loginProbeLastSig = sig
                GuestBreadcrumb.log(
                    "v124-login-probe source=$source " +
                        "activity=${a.javaClass.name} $detail"
                )
            }
            // v125: wrap the login button's listener with a logging
            // delegator, so a tap is observable even when the
            // original body is silent or its exception is swallowed
            // upstream. Only this button (id match preferred), only
            // once per listener instance (re-created views get
            // re-wrapped on a later probe run). The wrapper logs
            // entry, normal return, and thrown exceptions (rethrowing
            // to preserve behavior exactly); a failed set leaves the
            // original listener untouched.
            val cur = v125Listener
            if (target != null && cur != null &&
                !cur.javaClass.name.contains("V125ClickWrapper")
            ) {
                try {
                    v125Field?.set(v125Info, V125ClickWrapper(cur))
                    GuestBreadcrumb.log(
                        "v125-login-probe listener wrapped " +
                            "view=${target.javaClass.name}"
                    )
                } catch (_: Throwable) {
                    GuestBreadcrumb.log("v125-login-probe wrap failed")
                }
            }
        } catch (_: Throwable) {
            GuestBreadcrumb.log(
                "v124-login-probe FAILED source=$source"
            )
        }
    }

    private fun callApplicationOnCreate(application: Application) {
        GuestBreadcrumb.log("Application.onCreate enter " + application.javaClass.name)
        try {
            // Use Instrumentation if available (more accurate mirroring)
            val instrumentation = Instrumentation()
            instrumentation.callApplicationOnCreate(application)
            Timber.tag(TAG).d("Application.onCreate() called via Instrumentation")
            GuestBreadcrumb.log("Application.onCreate exit ok")
        } catch (e: RuntimeException) {
            // Check if this is a ShizukuProvider SecurityException — swallow it.
            // ZArchiver calls ShizukuProvider.a() in onCreate() which triggers
            // ContentResolver.call() to rikka.shizuku.ShizukuProvider. The system
            // throws SecurityException because INTERACT_ACROSS_USERS_FULL is missing.
            // ZArchiver can run without Shizuku root access.
            val cause = e.cause?.cause ?: e.cause ?: e
            if (cause is SecurityException &&
                (cause.message?.contains("ShizukuProvider", ignoreCase = true) == true ||
                 cause.message?.contains("INTERACT_ACROSS_USERS", ignoreCase = true) == true ||
                 cause.message?.contains("shizuku", ignoreCase = true) == true)
            ) {
                GuestBreadcrumb.logThrowable(
                    "Application.onCreate SecurityException SWALLOWED (shizuku rule)", e)
                Timber.tag(TAG).w("Shizuku SecurityException in onCreate swallowed — continuing without Shizuku")
                return
            }
            // Not Shizuku-related — try direct call fallback
            Timber.tag(TAG).w(e, "Instrumentation.callApplicationOnCreate() failed, trying direct")
            try {
                application.onCreate()
            } catch (e2: RuntimeException) {
                val cause2 = e2.cause?.cause ?: e2.cause ?: e2
                if (cause2 is SecurityException &&
                    (cause2.message?.contains("ShizukuProvider", ignoreCase = true) == true ||
                     cause2.message?.contains("INTERACT_ACROSS_USERS", ignoreCase = true) == true ||
                     cause2.message?.contains("shizuku", ignoreCase = true) == true)
                ) {
                    GuestBreadcrumb.logThrowable(
                        "Application.onCreate (direct) SecurityException SWALLOWED (shizuku rule)", e2)
                    Timber.tag(TAG).w("Shizuku SecurityException in direct onCreate swallowed")
                    return
                }
                Timber.tag(TAG).e(e2, "Application.onCreate() direct call also failed")
                throw e2
            } catch (e2: Exception) {
                Timber.tag(TAG).e(e2, "Application.onCreate() direct call also failed")
                throw e2
            }
        } catch (e: Exception) {
            GuestBreadcrumb.logThrowable(
                "Application.onCreate via Instrumentation FAILED, calling directly", e)
            Timber.tag(TAG).w(e, "Instrumentation.callApplicationOnCreate() failed, calling directly")
            try {
                application.onCreate()
                GuestBreadcrumb.log("Application.onCreate exit ok (direct)")
            } catch (e2: Exception) {
                GuestBreadcrumb.logThrowable("Application.onCreate direct call FAILED", e2)
                Timber.tag(TAG).e(e2, "Application.onCreate() direct call also failed")
                throw e2
            }
        }
    }

    /**
     * Build an ApplicationInfo suitable for the guest app.
     */
    private fun buildApplicationInfo(
        packageName: String,
        apkPath: String,
        virtualContext: Context
    ): ApplicationInfo {
        return ApplicationInfo().apply {
            this.packageName = packageName
            this.sourceDir = apkPath
            this.publicSourceDir = apkPath
            this.dataDir = virtualContext.dataDir.absolutePath
            this.nativeLibraryDir = virtualContext.applicationInfo.nativeLibraryDir
            this.processName = packageName
            this.enabled = true
            this.flags = ApplicationInfo.FLAG_HAS_CODE or ApplicationInfo.FLAG_ALLOW_CLEAR_USER_DATA
            // longVersionCode defaults to 0 on new ApplicationInfo

            // Populate metaData from the guest APK so SDKs (AppLovin, Firebase,
            // Facebook, CronetProvider, etc.) can read their <meta-data> tags.
            // Also inject essential GMS meta-data if not already present.
            try {
                val pm = virtualContext.packageManager
                val pkgInfo = pm.getPackageArchiveInfo(
                    apkPath,
                    android.content.pm.PackageManager.GET_META_DATA
                )
                pkgInfo?.applicationInfo?.let { it2 ->
                    it2.sourceDir = apkPath
                    it2.publicSourceDir = apkPath
                }
                val bundle = pkgInfo?.applicationInfo?.metaData ?: android.os.Bundle()

                // Inject GMS version meta-data if the guest APK doesn't already have it.
                // Many SDKs (AppLovin, Firebase Analytics, CronetProvider) crash without this.
                if (!bundle.containsKey("com.google.android.gms.version")) {
                    bundle.putInt("com.google.android.gms.version", 243431006)
                }

                this.metaData = bundle
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "Failed to parse metaData from APK: $apkPath")
                // At minimum provide GMS version to avoid common SDK crashes
                this.metaData = android.os.Bundle().apply {
                    putInt("com.google.android.gms.version", 243431006)
                }
            }

            // v135 path fidelity (CM-gated experiment): report
            // stock-install paths. I/O on these is redirected by
            // v135-pathfidelity rules registered at guest bind.
            if (com.nextvm.core.model.VirtualConstants.isPathFidelityGuest(packageName)) {
                this.dataDir = com.nextvm.core.model.VirtualConstants.syntheticDataDir(packageName)
                this.nativeLibraryDir = com.nextvm.core.model.VirtualConstants.syntheticLibDir(packageName)
                val synthApk = com.nextvm.core.model.VirtualConstants.syntheticApkPath(packageName)
                this.sourceDir = synthApk
                this.publicSourceDir = synthApk
            }
        }
    }

    /**
     * Terminate a guest app's Application instance.
     * Calls Application.onTerminate() and cleans up all ContentProviders.
     */
    fun terminateApplication(instanceId: String) {
        val record = applications[instanceId] ?: run {
            Timber.tag(TAG).w("No Application record found for $instanceId")
            return
        }

        Timber.tag(TAG).i("Terminating application for ${record.packageName} ($instanceId)")

        try {
            // Shut down ContentProviders first
            for (provider in record.contentProviders) {
                try {
                    provider.shutdown()
                } catch (e: Exception) {
                    Timber.tag(TAG).w(e, "Error shutting down provider: ${provider.javaClass.name}")
                }
            }
            record.contentProviders.clear()

            // Call Application.onTerminate()
            try {
                record.application.onTerminate()
            } catch (e: Exception) {
                Timber.tag(TAG).w(e, "Application.onTerminate() threw exception")
            }

            record.state = ApplicationState.TERMINATED
            Timber.tag(TAG).i("Application terminated for ${record.packageName}")

        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error terminating application for $instanceId")
        } finally {
            applications.remove(instanceId)
        }
    }

    /**
     * Propagate configuration change to a running Application.
     */
    fun onConfigurationChanged(instanceId: String, newConfig: Configuration) {
        val record = applications[instanceId] ?: return
        if (record.state != ApplicationState.RUNNING) return

        try {
            record.application.onConfigurationChanged(newConfig)
            Timber.tag(TAG).d("Configuration changed for ${record.packageName}")
        } catch (e: Exception) {
            Timber.tag(TAG).e(e, "Error dispatching config change to ${record.packageName}")
        }
    }

    /**
     * Propagate low memory signal to a running Application.
     */
    fun onLowMemory(instanceId: String) {
        val record = applications[instanceId] ?: return
        if (record.state != ApplicationState.RUNNING) return

        try {
            record.application.onLowMemory()
            Timber.tag(TAG).d("onLowMemory dispatched to ${record.packageName}")
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "Error dispatching onLowMemory")
        }
    }

    /**
     * Propagate trim memory signal to a running Application.
     */
    fun onTrimMemory(instanceId: String, level: Int) {
        val record = applications[instanceId] ?: return
        if (record.state != ApplicationState.RUNNING) return

        try {
            record.application.onTrimMemory(level)
            Timber.tag(TAG).d("onTrimMemory($level) dispatched to ${record.packageName}")
        } catch (e: Exception) {
            Timber.tag(TAG).w(e, "Error dispatching onTrimMemory")
        }
    }

    // ---------- Query Methods ----------

    /** Get the Application instance for a guest app */
    fun getApplication(instanceId: String): Application? =
        applications[instanceId]?.application

    /** Get the ApplicationRecord for a guest app */
    fun getApplicationRecord(instanceId: String): ApplicationRecord? =
        applications[instanceId]

    /** Check if an application is bound and running */
    fun isApplicationRunning(instanceId: String): Boolean {
        val record = applications[instanceId] ?: return false
        return record.state == ApplicationState.RUNNING
    }

    /** Get all running application instance IDs */
    fun getRunningInstanceIds(): Set<String> {
        return applications.entries
            .filter { it.value.state == ApplicationState.RUNNING }
            .map { it.key }
            .toSet()
    }

    /** Get the number of running applications */
    fun getRunningCount(): Int =
        applications.values.count { it.state == ApplicationState.RUNNING }

    /** Terminate all running applications */
    fun terminateAll() {
        Timber.tag(TAG).i("Terminating all ${applications.size} applications")
        val instanceIds = applications.keys.toList()
        for (id in instanceIds) {
            terminateApplication(id)
        }
    }
}

/**
 * v52 diagnostic: compact identity summary of a framework LoadedApk
 * (identity hash + package fields + whether an Application is
 * already attached). Never throws. The LoadedApk fields read here
 * are all declared on android.app.LoadedApk itself.
 */
private fun loadedApkWitness(loadedApk: Any): String {
    fun field(name: String): Any? = try {
        val f = loadedApk.javaClass.getDeclaredField(name)
        f.isAccessible = true
        f.get(loadedApk)
    } catch (e: Exception) {
        null
    }
    val ai = field("mApplicationInfo") as? android.content.pm.ApplicationInfo
    val app = field("mApplication")
    val appDesc = if (app == null) {
        "null"
    } else {
        app.javaClass.name + "#" + System.identityHashCode(app)
    }
    return "loadedApk=#" + System.identityHashCode(loadedApk) +
        " mPackageName=" + field("mPackageName") +
        " ai.packageName=" + ai?.packageName +
        " ai.sourceDir=" + ai?.sourceDir +
        " mApplication=" + appDesc
}

/**
 * v53 diagnostic probe: a SecNeo guest's AW.attachBaseContext calls
 * System.loadLibrary("DexHelper") inside H.a(ApplicationInfo), which
 * swallows any Throwable — the failure only surfaces later as an
 * UnsatisfiedLinkError from H.is(). This probe runs just before the
 * framework LoadedApk.makeApplication() and records what the packer
 * hides: the guest class loader's full DexPathList (incl. native
 * library directories), whether that loader can resolve libDexHelper
 * at all, and — for the China Mobile guest only this round — the
 * verbatim result of preloading the library against the guest class
 * loader via Runtime.loadLibrary0. Never throws.
 */
private fun secNeoLoadProbe(
    packageName: String,
    loadedApk: Any,
    guestClassLoader: ClassLoader
) {
    try {
        GuestBreadcrumb.log("v53 probe cl=" + guestClassLoader.toString())
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v53 probe cl toString failed", t)
    }
    try {
        val bdl = guestClassLoader as? dalvik.system.BaseDexClassLoader
        val found = bdl?.findLibrary("DexHelper")
        GuestBreadcrumb.log("v53 probe findLibrary(DexHelper)=" + (found ?: "null"))
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v53 probe findLibrary failed", t)
    }
    if (packageName != "com.greenpoint.android.mc10086.activity") return
    val anchor = try {
        Class.forName("com.secneo.apkwrapper.H", false, guestClassLoader)
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v55 probe anchor load failed", t)
        return
    }
    GuestBreadcrumb.log(
        "v55 probe anchor clId=" +
            System.identityHashCode(anchor.classLoader) +
            " guestClId=" + System.identityHashCode(guestClassLoader) +
            " sameCl=" + (anchor.classLoader === guestClassLoader)
    )
    fun testIs(tag: String) {
        try {
            val m = anchor.getDeclaredMethod(
                "is", Int::class.javaPrimitiveType
            )
            m.isAccessible = true
            val r = m.invoke(null, 0)
            GuestBreadcrumb.log("v55 probe H.is(0) $tag -> $r")
        } catch (t: Throwable) {
            val cause = (t as? java.lang.reflect.InvocationTargetException)
                ?.cause ?: t
            GuestBreadcrumb.logThrowable("v55 probe H.is(0) $tag FAILED", cause)
        }
    }
    // v56: discriminator. Snapshot /proc/self/maps, then run H.a with
    // the thread context classloader pointed at the guest CL, so the
    // stub->payload chain sees a guest-flavoured context when it goes
    // looking for a classloader. Maps snapshots before/after tell us
    // whether the ~1.2MB payload image ever lands in memory.
    fun mapsSnap(): Triple<Int, Int, Set<String>> {
        val ws = Regex("\\s+")
        val lines = java.io.File("/proc/self/maps").readLines()
        var anonExec = 0
        val paths = HashSet<String>()
        for (ln in lines) {
            val parts = ln.trim().split(ws, 6)
            if (parts.size < 2) continue
            val path = if (parts.size >= 6) parts[5].trim() else ""
            if (path.isNotEmpty()) {
                paths.add(path)
            } else if (parts[1].contains('x')) {
                anonExec++
            }
        }
        return Triple(lines.size, anonExec, paths)
    }
    fun bigAnonExec(): List<String> {
        val ws = Regex("\\s+")
        val out = ArrayList<String>()
        for (ln in java.io.File("/proc/self/maps").readLines()) {
            val parts = ln.trim().split(ws, 6)
            if (parts.size < 2 || !parts[1].contains('x')) continue
            if (parts.size >= 6 && parts[5].trim().isNotEmpty()) continue
            val se = parts[0].split("-")
            if (se.size != 2) continue
            val start = se[0].toLongOrNull(16) ?: continue
            val end = se[1].toLongOrNull(16) ?: continue
            val sz = end - start
            if (sz in 0x80000L..0x180000L) {
                out.add("0x" + sz.toString(16) + "/" + parts[1])
            }
        }
        return out
    }
    // v59: REAL maps via the raw-syscall native channel
    // (NativeHookBridge.readRealMaps). The v56 snapshots above go
    // through java.io and are served by the engine's own Java-layer
    // /proc fake (proven in launch77: identical readings while the
    // native spoof was suspended), so they cannot say whether the
    // SecNeo payload was ever really mapped. This channel can: it
    // reads the kernel's own view, below both fake layers.
    class RealSnap(
        val lines: Int,
        val execRanges: Set<String>,
        val anonExecBytes: Long,
        val bigAnon: List<String>,
        val dexHelper: List<String>,
        val memfd: List<String>,
        val text: String
    )
    fun realSnap(): RealSnap? {
        val text = NativeHookBridge.readRealMaps() ?: return null
        val ws = Regex("\\s+")
        var anonBytes = 0L
        val exec = HashSet<String>()
        val big = ArrayList<String>()
        val dex = ArrayList<String>()
        val memfd = ArrayList<String>()
        val lines = text.split('\n').filter { it.isNotBlank() }
        for (ln in lines) {
            val parts = ln.trim().split(ws, 6)
            if (parts.size < 2) continue
            val range = parts[0]
            val perms = parts[1]
            val path = if (parts.size >= 6) parts[5].trim() else ""
            if (ln.contains("DexHelper")) dex.add(ln.trim())
            if (path.contains("memfd")) memfd.add(ln.trim())
            if (!perms.contains('x')) continue
            exec.add(range)
            if (path.isNotEmpty()) continue
            val se = range.split("-")
            if (se.size != 2) continue
            val start = se[0].toLongOrNull(16) ?: continue
            val end = se[1].toLongOrNull(16) ?: continue
            val sz = end - start
            anonBytes += sz
            if (sz in 0x80000L..0x200000L) {
                big.add("0x" + sz.toString(16) + "/" + perms + "@" + range)
            }
        }
        return RealSnap(lines.size, exec, anonBytes, big, dex, memfd, text)
    }
    fun logRealSnap(tag: String, snap: RealSnap?, prev: RealSnap?) {
        if (snap == null) {
            GuestBreadcrumb.log("v59 realmaps $tag UNAVAILABLE")
            return
        }
        val newBig = if (prev != null) {
            snap.bigAnon.filter { b ->
                prev.bigAnon.none {
                    it.substringAfter('@') == b.substringAfter('@')
                }
            }
        } else {
            snap.bigAnon
        }
        val newExec = if (prev != null) {
            (snap.execRanges - prev.execRanges).size
        } else {
            snap.execRanges.size
        }
        GuestBreadcrumb.log(
            "v59 realmaps " + tag + " lines=" + snap.lines +
                " anonExecBytes=0x" + snap.anonExecBytes.toString(16) +
                " newExecRanges=" + newExec +
                " bigAnon=" + snap.bigAnon +
                " newBigAnon=" + newBig +
                " dexHelper=" + snap.dexHelper +
                " memfd=" + snap.memfd
        )
    }
    var realBefore: RealSnap? = null
    var realAfter: RealSnap? = null
    var v59DataDir: String? = null
    fun dumpRealMaps(tag: String, snap: RealSnap?) {
        val dir = v59DataDir ?: return
        val s = snap ?: return
        try {
            val f = java.io.File(
                java.io.File(dir, "files"),
                "realmaps-" + android.os.Process.myPid() + "-" + tag + ".txt"
            )
            f.writeText(s.text)
            GuestBreadcrumb.log(
                "v59 realmaps dump " + tag + " -> " + f.name +
                    " bytes=" + s.text.length
            )
        } catch (t: Throwable) {
            GuestBreadcrumb.logThrowable("v59 realmaps dump $tag failed", t)
        }
    }
    var mapsBefore: Triple<Int, Int, Set<String>>? = null
    try {
        mapsBefore = mapsSnap()
        GuestBreadcrumb.log(
            "v56 probe maps before lines=" + mapsBefore.first +
                " anonExec=" + mapsBefore.second +
                " paths=" + mapsBefore.third.size
        )
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v56 probe maps before failed", t)
    }
    try {
        realBefore = realSnap()
        logRealSnap("before", realBefore, null)
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v59 realmaps before failed", t)
    }
    val probeThread = Thread.currentThread()
    val oldCtxCl = probeThread.contextClassLoader
    GuestBreadcrumb.log(
        "v56 probe ctxCl was=" + oldCtxCl + " setting to guestCl"
    )
    probeThread.contextClassLoader = guestClassLoader
    // v58 plant state (see the plant block inside the try below):
    // declared here so the restore after the maps-after snapshot can
    // still see them.
    var v58AtObj: Any? = null
    var v58InitAppField: java.lang.reflect.Field? = null
    var v58OldInitApp: Any? = null
    var v58BoundData: Any? = null
    var v58BoundAiField: java.lang.reflect.Field? = null
    var v58OldBoundAi: Any? = null
    var v58Planted = false
    var v60StubBase = 0L
    try {
        fun apkField(name: String): Any? {
            var cls: Class<*>? = loadedApk.javaClass
            while (cls != null) {
                try {
                    val f = cls.getDeclaredField(name)
                    f.isAccessible = true
                    return f.get(loadedApk)
                } catch (e: NoSuchFieldException) {
                    cls = cls.superclass
                }
            }
            return null
        }
        val ai = apkField("mApplicationInfo")
            as? android.content.pm.ApplicationInfo
        GuestBreadcrumb.log(
            "v55 probe ai packageName=" + ai?.packageName +
                " dataDir=" + ai?.dataDir +
                " nativeLibraryDir=" + ai?.nativeLibraryDir +
                " sourceDir=" + ai?.sourceDir
        )
        v59DataDir = ai?.dataDir
        // v60 note: the early discriminant block that used to sit
        // here read the BEFORE snapshot, but the stub is only
        // loaded during this probe's own H.a — the before maps
        // never contain it (launch81: dexHelper=[] before,
        // 5 segments after). All v60 checks moved to the single
        // post-load block after the after-snapshot (below).
        // v58 plant: the payload's registration must locate H
        // through an ambient application identity. The thread ctxCl
        // is already the guest CL (v56), so the remaining anchor is
        // ActivityThread.mInitialApplication — in a stub process
        // that is the HOST Application, whose CL has no H. Plant a
        // pre-created guest AW instance (loaded by the guest CL)
        // there, plus the guest ai into mBoundApplication.appInfo,
        // for the H.a window; restored after the maps-after
        // snapshot (see below) to also cover a short async tail.
        try {
            fun fieldOf(obj: Any, name: String):
                java.lang.reflect.Field? {
                var cls: Class<*>? = obj.javaClass
                while (cls != null) {
                    try {
                        val f = cls.getDeclaredField(name)
                        f.isAccessible = true
                        return f
                    } catch (e: NoSuchFieldException) {
                        cls = cls.superclass
                    }
                }
                return null
            }
            val atCls = Class.forName("android.app.ActivityThread")
            val cur = atCls.getDeclaredMethod("currentActivityThread")
            cur.isAccessible = true
            v58AtObj = cur.invoke(null)
            val at = v58AtObj
            if (at != null) {
                v58InitAppField = fieldOf(at, "mInitialApplication")
                v58OldInitApp = v58InitAppField?.get(at)
                val oldCl = (v58OldInitApp as? android.app.Application)
                    ?.javaClass?.classLoader
                GuestBreadcrumb.log(
                    "v58 plant before mInitialApplication=" +
                        v58OldInitApp?.javaClass?.name +
                        " clId=" + System.identityHashCode(oldCl)
                )
                val bdField = fieldOf(at, "mBoundApplication")
                v58BoundData = bdField?.get(at)
                val bd = v58BoundData
                if (bd != null) {
                    v58BoundAiField = fieldOf(bd, "appInfo")
                    v58OldBoundAi = v58BoundAiField?.get(bd)
                    GuestBreadcrumb.log(
                        "v58 plant before bound appInfo pkg=" +
                            (v58OldBoundAi as?
                                android.content.pm.ApplicationInfo)
                                ?.packageName
                    )
                }
                val awCls = guestClassLoader.loadClass(
                    "com.secneo.apkwrapper.AW"
                )
                val awCtor = awCls.getDeclaredConstructor()
                awCtor.isAccessible = true
                val plant = awCtor.newInstance()
                GuestBreadcrumb.log(
                    "v58 plant AW created clId=" +
                        System.identityHashCode(
                            plant.javaClass.classLoader
                        ) +
                        " guestClId=" +
                        System.identityHashCode(guestClassLoader)
                )
                v58InitAppField?.set(at, plant)
                if (bd != null && ai != null) {
                    v58BoundAiField?.set(bd, ai)
                }
                v58Planted = v58InitAppField != null
                GuestBreadcrumb.log("v58 plant planted=" + v58Planted)
            }
        } catch (t: Throwable) {
            GuestBreadcrumb.logThrowable("v58 plant FAILED", t)
        }
        // v63: the probe must NOT trigger the DexHelper load itself.
        // launch83 verdict: with F3 (v62) the load now completes and
        // the payload's JNI_OnLoad runs — and it reads H.sApp /
        // H.sAppInfo, which AW.attachBaseContext only populates
        // immediately before calling H.a in the shell's own
        // sequence. Invoking H.a here, before makeApplication, made
        // JNI_OnLoad read null statics and die on
        // GetObjectClass(NULL) under CheckJNI, aborting the whole
        // guest before the real bind ever ran. Let the natural
        // sequence (attachBaseContext sets the statics, then H.a)
        // perform the load during makeApplication instead.
        GuestBreadcrumb.log(
            "v63 probe: early H.a trigger removed " +
                "(v58plant=" + v58Planted + ")"
        )
    } catch (t: Throwable) {
        val cause = (t as? java.lang.reflect.InvocationTargetException)
            ?.cause ?: t
        GuestBreadcrumb.logThrowable("v55 probe H.a(ai) FAILED", cause)
    }
    try {
        val after = mapsSnap()
        val newPaths = mapsBefore?.let { after.third - it.third }
            ?: after.third
        GuestBreadcrumb.log(
            "v56 probe maps after lines=" + after.first +
                " anonExec=" + after.second +
                " newPaths=" + newPaths.take(12) +
                " bigAnonExec=" + bigAnonExec()
        )
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v56 probe maps after failed", t)
    }
    try {
        realAfter = realSnap()
        logRealSnap("after", realAfter, realBefore)
        dumpRealMaps("before", realBefore)
        dumpRealMaps("after", realAfter)
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v59 realmaps after failed", t)
    }
    // v61 post-load discriminant (single block; v60's split
    // blocks read the pre-load snapshot and found no stub).
    // From the AFTER maps: compute the stub base, replicate
    // S1's extraction (range containing the base, field 7
    // verbatim) and S2's open of that path (control: the
    // guest's real lib path), then read the stub's bss slots
    // through /proc/self/mem. C0 stored the self base at
    // +0x15048, C1 the sscanf pointer at +0x15038, C2 config
    // (payload offset 0x8000 at +0x15040, tail offset
    // 0x12c23d at +0x1507c); S3 would have copied the 16-byte
    // RC4 key to +0x15068 and the XOR dword to +0x15080. An
    // all-zero key buffer means S3 never landed (bad fd):
    // the failure is at the S2/S3 boundary.
    try {
        val afterText = realAfter?.text ?: realSnap()?.text
        if (afterText != null) {
            val dexLines = afterText.lines()
                .filter { it.contains("libDexHelper.so") }
            var foundBase = 0L
            for (ln in dexLines) {
                val st = ln.substringBefore('-').trim()
                    .toLongOrNull(16) ?: continue
                if (foundBase == 0L || st < foundBase) {
                    foundBase = st
                }
            }
            v60StubBase = foundBase
            GuestBreadcrumb.log(
                "v61 stub base=0x" + foundBase.toString(16) +
                    " dexLines=" + dexLines.size
            )
            if (foundBase != 0L) {
                var hitPath: String? = null
                for (ln in afterText.lines()) {
                    val rng = ln.substringBefore(' ')
                    val st = rng.substringBefore('-')
                        .toLongOrNull(16) ?: continue
                    val en = rng.substringAfter('-')
                        .toLongOrNull(16) ?: continue
                    if (st <= foundBase && foundBase < en) {
                        val f = ln.trim().split(Regex("\\s+"))
                        hitPath = f.getOrNull(6)
                        GuestBreadcrumb.log(
                            "v61 s1 replica hit line=" + ln
                        )
                        break
                    }
                }
                GuestBreadcrumb.log(
                    "v61 s1 replica extractedPath=" + hitPath
                )
                fun replicaOpen(tag: String, p: String?) {
                    if (p == null) {
                        GuestBreadcrumb.log(
                            "v61 open $tag skipped (null path)"
                        )
                        return
                    }
                    try {
                        val fd = android.system.Os.open(
                            p,
                            android.system.OsConstants.O_RDONLY,
                            0
                        )
                        GuestBreadcrumb.log(
                            "v61 open $tag OK path=" + p
                        )
                        android.system.Os.close(fd)
                    } catch (e: android.system.ErrnoException) {
                        GuestBreadcrumb.log(
                            "v61 open $tag FAIL errno=" + e.errno +
                                " msg=" + e.message +
                                " path=" + p
                        )
                    } catch (t: Throwable) {
                        GuestBreadcrumb.logThrowable(
                            "v61 open $tag threw", t
                        )
                    }
                }
                replicaOpen("s1path", hitPath)
                replicaOpen(
                    "control",
                    (v59DataDir ?: "?") + "/lib/libDexHelper.so"
                )
            }
        } else {
            GuestBreadcrumb.log("v61 no after maps text")
        }
        val base = v60StubBase
        if (base != 0L) {
            val memFd = android.system.Os.open(
                "/proc/self/mem",
                android.system.OsConstants.O_RDONLY, 0
            )
            fun readAt(addr: Long, n: Int): ByteArray {
                val buf = java.nio.ByteBuffer.allocate(n)
                val got = android.system.Os.pread(memFd, buf, addr)
                if (got < n) {
                    throw IllegalStateException(
                        "short pread got=" + got
                    )
                }
                return buf.array()
            }
            fun hexOf(b: ByteArray): String {
                val sb = StringBuilder()
                for (x in b) {
                    sb.append("%02x".format(x.toInt() and 0xff))
                }
                return sb.toString()
            }
            fun longAt(off: Long): Long {
                val bb = java.nio.ByteBuffer.wrap(
                    readAt(base + off, 8)
                )
                bb.order(java.nio.ByteOrder.LITTLE_ENDIAN)
                return bb.getLong(0)
            }
            GuestBreadcrumb.log(
                "v61 bss sscanfPtr=0x" +
                    longAt(0x15038).toString(16) +
                    " payloadOffCfg=0x" +
                    longAt(0x15040).toString(16) +
                    " selfBaseSlot=0x" +
                    longAt(0x15048).toString(16) +
                    " (base=0x" + base.toString(16) + ")" +
                    " tailOffCfg=0x" +
                    longAt(0x1507c).toString(16) +
                    " rc4key=" +
                    hexOf(readAt(base + 0x15068, 16)) +
                    " xorKey=" + hexOf(readAt(base + 0x15080, 4))
            )
            android.system.Os.close(memFd)
        } else {
            GuestBreadcrumb.log("v61 bss skipped: stub base unknown")
        }
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v61 discriminant failed", t)
    }
    // v58 plant restore (window covered H.a + the maps-after
    // snapshot, in case the payload registers on a short async tail)
    if (v58Planted) {
        try {
            v58InitAppField?.set(v58AtObj, v58OldInitApp)
            val bd = v58BoundData
            if (bd != null) {
                v58BoundAiField?.set(bd, v58OldBoundAi)
            }
            GuestBreadcrumb.log("v58 plant restored")
        } catch (t: Throwable) {
            GuestBreadcrumb.logThrowable("v58 plant restore FAILED", t)
        }
    }
    probeThread.contextClassLoader = oldCtxCl
    GuestBreadcrumb.log("v56 probe ctxCl restored")
    // v63: the v54 loadLibrary0 preload block is removed for the
    // same reason as the H.a trigger above — it loads DexHelper
    // (stub ctor -> payload JNI_OnLoad) at probe time, before
    // AW.attachBaseContext has populated H.sApp / H.sAppInfo.
    GuestBreadcrumb.log("v63 probe: loadLibrary0 preload removed")
    try {
        val fin = mapsSnap()
        val newPaths = mapsBefore?.let { fin.third - it.third }
            ?: fin.third
        GuestBreadcrumb.log(
            "v56 probe maps final lines=" + fin.first +
                " anonExec=" + fin.second +
                " newPaths=" + newPaths.take(12) +
                " bigAnonExec=" + bigAnonExec()
        )
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v56 probe maps final failed", t)
    }
    try {
        val realFin = realSnap()
        logRealSnap("final", realFin, realAfter ?: realBefore)
        dumpRealMaps("final", realFin)
    } catch (t: Throwable) {
        GuestBreadcrumb.logThrowable("v59 realmaps final failed", t)
    }
}
