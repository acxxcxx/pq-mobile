import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

// Holds a test-network Solana account controlled by an ML-DSA-44 key, and serves
// it to other apps through Mobile Wallet Adapter.
android {
    namespace = "io.github.armaxlab.pqmobile.solanademo"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.github.armaxlab.pqmobile.solanademo"
        // The Android Keystore holds AES keys from API 23.
        minSdk = 23
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    sourceSets {
        getByName("main") { kotlin.srcDir("src/shared/kotlin") }
        getByName("androidTest") {
            assets.srcDir(rootDir.parentFile.resolve("crates/pq-mobile-solana/tests/vectors"))
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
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
    implementation(project(":pq-mobile-solana"))
    implementation(libs.mwa.walletlib)

    androidTestImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
}
