import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import javax.inject.Inject

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
    `maven-publish`
}

// The Rust workspace sits one level above this Gradle build. The Kotlin
// bindings are committed there (and CI checks them against the Rust surface),
// so this module compiles them in place instead of keeping a second copy.
val rustWorkspace: File = rootDir.parentFile
val ffiCrate: File = rustWorkspace.resolve("crates/pq-mobile-ffi")

// arm64-v8a and armeabi-v7a cover real phones; x86_64 covers emulators.
val androidAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")

group = providers.gradleProperty("pqmobile.group").get()
version = providers.gradleProperty("pqmobile.version").get()

android {
    namespace = "io.github.armaxlab.pqmobile"
    compileSdk = 35
    // r26b, the NDK the Rust cross-compile is documented and tested against.
    ndkVersion = "26.1.10909125"

    defaultConfig {
        minSdk = 21
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
        ndk { abiFilters += androidAbis }
    }

    sourceSets {
        getByName("main") {
            kotlin.srcDir(ffiCrate.resolve("bindings/android/uniffi"))
        }
        // The same NIST ACVP vectors the Rust KAT harness uses, replayed
        // through the JNI boundary by the instrumented tests.
        getByName("androidTest") {
            assets.srcDir(rustWorkspace.resolve("crates/pq-mobile-core/tests/vectors/acvp"))
        }
    }

    // A library has no targetSdk of its own; without these the test APK
    // inherits minSdk 21 as its target, and Android 14+ refuses to install it
    // (INSTALL_FAILED_DEPRECATED_SDK_VERSION), which Gradle reports as 0 tests.
    testOptions { targetSdk = 35 }
    lint { targetSdk = 35 }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    // `api`: the generated bindings expose JNA types (RustBuffer extends
    // com.sun.jna.Structure), so consumers need JNA on their compile path too.
    api("${libs.jna.get().module}:${libs.versions.jna.get()}@aar")

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
}

/**
 * Cross-compiles `pq-mobile-ffi` for every Android ABI with cargo-ndk, so the
 * AAR always carries native code built from the sources in this checkout,
 * never a stale prebuilt `.so`.
 */
abstract class CargoNdkTask @Inject constructor(
    private val execOps: ExecOperations,
) : DefaultTask() {
    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val rustSources: ConfigurableFileCollection

    @get:Input
    abstract val abis: ListProperty<String>

    @get:Internal
    abstract val workspaceDir: DirectoryProperty

    @get:Internal
    abstract val ndkDir: DirectoryProperty

    @TaskAction
    fun build() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        out.mkdirs()
        val args = mutableListOf("cargo", "ndk")
        abis.get().forEach { args += listOf("-t", it) }
        args += listOf("-o", out.absolutePath, "build", "-p", "pq-mobile-ffi", "--release")
        execOps.exec {
            workingDir = workspaceDir.get().asFile
            environment("ANDROID_NDK_HOME", ndkDir.get().asFile.absolutePath)
            commandLine(args)
        }
    }
}

androidComponents {
    onVariants { variant ->
        val taskName = "cargoNdk" + variant.name.replaceFirstChar { it.uppercase() }
        val cargoNdk = tasks.register<CargoNdkTask>(taskName) {
            description = "Builds libpq_mobile_ffi.so for ${androidAbis.joinToString()}."
            workspaceDir.set(rustWorkspace)
            ndkDir.set(androidComponents.sdkComponents.ndkDirectory)
            abis.set(androidAbis)
            rustSources.from(
                rustWorkspace.resolve("Cargo.toml"),
                rustWorkspace.resolve("Cargo.lock"),
                fileTree(rustWorkspace.resolve("crates")) {
                    include("**/*.rs", "**/Cargo.toml")
                },
            )
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargoNdk, CargoNdkTask::outputDir)
    }
}

publishing {
    // `publishReleasePublicationToBuildRepository` writes a Maven layout
    // (AAR + POM + sources) under build/repo, ready to attach to a release.
    repositories {
        maven {
            name = "build"
            url = uri(layout.buildDirectory.dir("repo"))
        }
    }
    publications {
        register<MavenPublication>("release") {
            artifactId = "pq-mobile-android"
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("pq-mobile-android")
                description.set(
                    "Android bindings for pq-mobile: ML-DSA-65 (FIPS 204) and ML-KEM-768 (FIPS 203). " +
                        "Pre-release, not audited.",
                )
                url.set("https://github.com/armaxlab/pq-mobile")
                licenses {
                    license {
                        name.set("MIT")
                        url.set("https://opensource.org/license/mit")
                    }
                    license {
                        name.set("Apache-2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0")
                    }
                }
                scm {
                    url.set("https://github.com/armaxlab/pq-mobile")
                }
            }
        }
    }
}
