import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

// Kotlin bindings and native code of crates/pq-mobile-solana-ffi. Separate from
// :pq-mobile, and not published, while SIMD-0759 is experimental.
val rustWorkspace: File = rootDir.parentFile
val androidAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")

android {
    namespace = "io.github.armaxlab.pqmobile.solana"
    compileSdk = 35
    ndkVersion = "26.1.10909125"

    defaultConfig {
        minSdk = 21
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
        ndk { abiFilters += androidAbis }
    }

    sourceSets {
        getByName("main") {
            kotlin.srcDir(rustWorkspace.resolve("crates/pq-mobile-solana-ffi/bindings/android/uniffi"))
        }
        // The @solana/kit vectors the Rust tests use, replayed through JNI.
        getByName("androidTest") {
            assets.srcDir(rustWorkspace.resolve("crates/pq-mobile-solana/tests/vectors"))
        }
    }

    testOptions { targetSdk = 35 }
    lint { targetSdk = 35 }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    // `api` for the same reason as in :pq-mobile.
    api("${libs.jna.get().module}:${libs.versions.jna.get()}@aar")

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
}

androidComponents {
    onVariants { variant ->
        val taskName = "cargoNdk" + variant.name.replaceFirstChar { it.uppercase() }
        val cargoNdk = tasks.register<CargoNdkTask>(taskName) {
            description = "Builds libpq_mobile_solana_ffi.so for ${androidAbis.joinToString()}."
            workspaceDir.set(rustWorkspace)
            ndkDir.set(androidComponents.sdkComponents.ndkDirectory)
            crate.set("pq-mobile-solana-ffi")
            abis.set(androidAbis)
            rustSources.from(
                rustWorkspace.resolve("Cargo.toml"),
                rustWorkspace.resolve("Cargo.lock"),
                fileTree(rustWorkspace.resolve("crates")) {
                    include("**/*.rs", "**/Cargo.toml")
                },
            )
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargoNdk, CargoNdkTask::getOutputDir)
    }
}
