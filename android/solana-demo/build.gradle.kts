import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

// Holds a test-network Solana account controlled by an ML-DSA-44 key. It builds
// crates/pq-mobile-solana-ffi itself instead of using the AAR, which does not
// carry that experimental surface.
val rustWorkspace: File = rootDir.parentFile
val androidAbis = listOf("arm64-v8a", "armeabi-v7a", "x86_64")

android {
    namespace = "io.github.armaxlab.pqmobile.solanademo"
    compileSdk = 35
    ndkVersion = "26.1.10909125"

    defaultConfig {
        applicationId = "io.github.armaxlab.pqmobile.solanademo"
        // The Android Keystore holds AES keys from API 23.
        minSdk = 23
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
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

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Demo only: signed with the debug key so it installs locally.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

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
    implementation("${libs.jna.get().module}:${libs.versions.jna.get()}@aar")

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
