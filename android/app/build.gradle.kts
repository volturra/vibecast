import io.gitlab.arturbosch.detekt.Detekt
import org.gradle.api.tasks.Exec

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.ktlint)
    alias(libs.plugins.detekt)
}

// ---------------------------------------------------------------------------
// Rust integration: cargo-ndk builds the vibecast-ffi cdylib per ABI, and
// uniffi-bindgen generates the Kotlin bindings from the compiled library.
// Both run from the Cargo workspace root (the repo, one level above android/).
// ---------------------------------------------------------------------------
val workspaceDir: File = rootProject.projectDir.parentFile
val cargoHome = System.getenv("CARGO_HOME") ?: "${System.getProperty("user.home")}/.cargo"
val cargoBinDir = File(cargoHome, "bin")

// The rustup location, as an IDE may start Gradle without it on PATH; else PATH.
val cargo: String = File(cargoBinDir, "cargo").takeIf { it.exists() }?.absolutePath ?: "cargo"

// For the native library; it runs on any level from here on, so also on minSdk.
val androidApiLevel = 24
val rustAbis = listOf("arm64-v8a", "x86_64")

// Single source of truth for the app version; release-please bumps the literal
// below on release (see release-please-config.json extra-files).
val appVersionName = "0.4.2" // x-release-please-version

// Derive a monotonic versionCode from the semver name
// (MAJOR*10000 + MINOR*100 + PATCH), ignoring any prerelease or build suffix.
// Floored at 1, the lowest valid code. From 100 on, a minor or patch number would
// repeat the code of another version.
fun versionCodeFrom(name: String): Int {
    val (major, minor, patch) =
        name
            .substringBefore('-')
            .substringBefore('+')
            .split('.')
            .map { it.toIntOrNull() ?: 0 }
            .let { Triple(it.getOrElse(0) { 0 }, it.getOrElse(1) { 0 }, it.getOrElse(2) { 0 }) }
    require(minor < 100 && patch < 100) { "version $name does not fit the versionCode scheme" }
    return maxOf(1, major * 10000 + minor * 100 + patch)
}

val rustJniLibsDir = layout.buildDirectory.dir("rustJniLibs")
val uniffiGenDir = layout.buildDirectory.dir("generated/uniffi")

/** NDK path from env, else the newest NDK under the SDK. Resolved at exec time. */
fun resolveNdkHome(): String =
    System.getenv("ANDROID_NDK_HOME")
        ?: File(
            androidComponents.sdkComponents.sdkDirectory
                .get()
                .asFile,
            "ndk",
        ).listFiles()
            ?.filter { it.isDirectory }
            ?.maxWithOrNull(
                Comparator { a, b ->
                    val pa = a.name.split('.').map { it.toIntOrNull() }
                    val pb = b.name.split('.').map { it.toIntOrNull() }
                    for (i in 0 until maxOf(pa.size, pb.size)) {
                        val cmp =
                            when {
                                i >= pa.size -> -1
                                i >= pb.size -> 1
                                pa[i] != null && pb[i] != null -> pa[i]!!.compareTo(pb[i]!!)
                                else -> a.name.split('.')[i].compareTo(b.name.split('.')[i])
                            }
                        if (cmp != 0) return@Comparator cmp
                    }
                    0
                },
            )
            ?.absolutePath
        ?: throw GradleException("NDK not found: set ANDROID_NDK_HOME or install one via sdkmanager")

fun Exec.applyCargoEnvironment() {
    // Do not expose the signing key env vars to crate build scripts.
    setEnvironment(environment.filterKeys { !it.startsWith("ANDROID_KEY") })
    environment("ANDROID_NDK_HOME", resolveNdkHome())
    environment(
        "ANDROID_HOME",
        androidComponents.sdkComponents.sdkDirectory
            .get()
            .asFile.absolutePath,
    )
    environment("PATH", "${cargoBinDir.absolutePath}${File.pathSeparator}${System.getenv("PATH")}")
}

// CI and release builds must use the committed Cargo.lock.
val cargoLockArgs = if (System.getenv("CI") != null) listOf("--locked") else emptyList()

val cargoBuildAndroid =
    tasks.register<Exec>("cargoBuildAndroid") {
        group = "rust"
        description = "Cross-compile vibecast-ffi (release) for ${rustAbis.joinToString()} via cargo-ndk"
        workingDir = workspaceDir
        val self = this
        doFirst { self.applyCargoEnvironment() }
        val cmd = mutableListOf(cargo, "ndk")
        rustAbis.forEach { cmd += listOf("-t", it) }
        cmd +=
            listOf(
                "-P",
                androidApiLevel.toString(),
                "-o",
                rustJniLibsDir.get().asFile.absolutePath,
                "build",
                "--release",
                "-p",
                "vibecast-ffi",
            )
        commandLine(cmd + cargoLockArgs)
    }

// Build an *unstripped host* library for binding generation: the shipped
// Android .so is stripped (release profile), which drops the UniFFI metadata
// that `uniffi-bindgen --library` reads. Bindings are target-agnostic, so the
// host library is equivalent and always has the metadata.
val cargoBuildHostFfi =
    tasks.register<Exec>("cargoBuildHostFfi") {
        group = "rust"
        description = "Build vibecast-ffi for the host (unstripped) for uniffi-bindgen"
        workingDir = workspaceDir
        val self = this
        doFirst { self.applyCargoEnvironment() }
        commandLine(listOf(cargo, "build", "-p", "vibecast-ffi") + cargoLockArgs)
    }

val generateUniffiKotlin =
    tasks.register<Exec>("generateUniffiKotlin") {
        group = "rust"
        description = "Generate Kotlin bindings from the host vibecast-ffi library"
        dependsOn(cargoBuildHostFfi)
        workingDir = workspaceDir
        val self = this
        // The library path/extension is host-dependent, so resolve it at exec time.
        commandLine("true")
        doFirst {
            self.applyCargoEnvironment()
            uniffiGenDir.get().asFile.mkdirs()
            val targetDir = System.getenv("CARGO_TARGET_DIR") ?: "target"
            val debugDir = workspaceDir.resolve(targetDir).resolve("debug")
            val lib =
                listOf("libvibecast_ffi.dylib", "libvibecast_ffi.so", "vibecast_ffi.dll")
                    .map { File(debugDir, it) }
                    .firstOrNull { it.exists() }
                    ?: throw GradleException("host vibecast-ffi library not found in $debugDir")
            self.commandLine(
                cargo,
                "run",
                "-q",
                *cargoLockArgs.toTypedArray(),
                "-p",
                "uniffi-bindgen",
                "--",
                "generate",
                "--library",
                lib.absolutePath,
                "--language",
                "kotlin",
                "--out-dir",
                uniffiGenDir.get().asFile.absolutePath,
                "--no-format",
            )
        }
    }

android {
    namespace = "com.vibecast.receiver"
    compileSdk = 37
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "com.vibecast.receiver"
        minSdk = 26
        targetSdk = 37
        versionCode = versionCodeFrom(appVersionName)
        versionName = appVersionName
        ndk { abiFilters += rustAbis }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // Kotlin compilation is provided by AGP's built-in Kotlin support (AGP 9+);
    // its JVM target follows compileOptions above.

    // Release signing is wired only when the keystore env vars are present (CI
    // release builds inject them from secrets). Local/dev release builds fall
    // back to no signing config → an unsigned APK, which cannot be installed.
    val keystoreFile: String? = System.getenv("ANDROID_KEYSTORE_FILE")
    signingConfigs {
        if (keystoreFile != null) {
            create("release") {
                storeFile = file(keystoreFile)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
        }
    }

    // 16 KB page compatibility: never legacy-package (extract) .so files.
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }

    sourceSets["main"].jniLibs.directories.add(rustJniLibsDir.get().asFile.absolutePath)
    sourceSets["main"].kotlin.directories.add(uniffiGenDir.get().asFile.absolutePath)

    lint {
        warningsAsErrors = true
        abortOnError = true
        // Advisory/environmental checks — dependency + tooling freshness, ChromeOS
        // ABI hints — are noise for a native LAN server
        // and would break CI on every upstream release. Real code-quality checks
        // stay on; NewApi for the generated UniFFI cleaner is scoped in lint.xml.
        //
        // OldTargetApi: this check compares against the highest platform
        // *installed*, so it stays quiet locally but fires on CI runners
        // that ship a newer platform than targetSdk.
        disable +=
            setOf(
                "GradleDependency",
                "AndroidGradlePluginVersion",
                "UseTomlInstead",
                "VectorRaster",
                "ChromeOsAbiSupport",
                "OldTargetApi",
            )
    }
}

// Native libs (jniLibs) + generated bindings must exist before compile/merge.
tasks.named("preBuild") { dependsOn(cargoBuildAndroid, generateUniffiKotlin) }

ktlint {
    version.set(libs.versions.ktlintEngine)
    android.set(true)
    // Never lint the generated UniFFI bindings.
    filter {
        exclude { element -> element.file.path.contains("generated/uniffi") }
    }
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom(rootProject.file("config/detekt/detekt.yml"))
    // Detekt only inspects our sources, not the generated bindings.
    source.setFrom(files("src/main/kotlin"))
}

tasks.withType<Detekt>().configureEach {
    // detekt 1.23 supports jvm-target up to 22; pin to the app's JVM target so
    // builds under newer JDKs don't break.
    jvmTarget = "17"
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    // JNA (the AAR bundles the native dispatch libs per ABI) — required by the
    // UniFFI-generated Kotlin bindings.
    implementation(variantOf(libs.jna) { artifactType("aar") })
}
