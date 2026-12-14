plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.ksp)
    alias(libs.plugins.hilt)
}

android {
    namespace = "com.nextvm.core.hook"
    compileSdk = 35
    // v158: LSPlant master + libcxx 30 prefab need the matching
    // NDK r30 toolchain (headers and prebuilt bitcode); this module
    // builds with it, other modules stay on 27.1.12297006.
    ndkVersion = "30.0.16248370"

    defaultConfig {
        minSdk = 26

        // v158: only arm64-v8a — prefab libcxx.a for the other ABIs
        // references __tls_get_addr/___tls_get_addr (emutls), which
        // nothing in the NDK r30 sysroot provides at minSdk 26.
        // Guest target is arm64.
        ndk {
            abiFilters += listOf("arm64-v8a")
        }

        externalNativeBuild {
            cmake {
                arguments(
                    // v158: LSPlant standalone provides its own libc++
                    // via the prefab cxx package; ANDROID_STL must be
                    // none so NDK libc++ headers/libs don't collide
                    // with it (same wiring as LSPlant's standalone
                    // variant).
                    "-DANDROID_STL=none",
                    "-DLSPLANT_STANDALONE=ON",
                    "-DLSPLANT_BUILD_SHARED=OFF"
                )
            }
        }
    }

    buildFeatures {
        prefab = true
    }

    externalNativeBuild {
        cmake {
            path("src/main/cpp/CMakeLists.txt")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation(project(":core:model"))
    implementation(project(":core:common"))

    // v158: LSPlant inline hooker + libc++ module provider (prefab).
    // libcxx 30 prefab is required: LSPlant master does `import std;`
    // and only the 30.x prefab provides the std module. Its headers
    // need a newer clang than NDK 27.1's, so this module builds with
    // NDK r30 (see ndkVersion above); other modules stay on 27.1.
    implementation("io.github.vvb2060.ndk:dobby:1.2")
    implementation("org.lsposed.libcxx:libcxx:30.0.16248370")

    implementation(libs.core.ktx)
    implementation(libs.timber)
    implementation(libs.hilt.android)
    ksp(libs.hilt.compiler)
    implementation(libs.coroutines.core)
    implementation(libs.coroutines.android)
}
