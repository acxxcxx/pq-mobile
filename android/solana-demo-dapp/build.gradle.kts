import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

// An app with no keys, which asks a wallet such as :solana-demo for a transfer
// through Mobile Wallet Adapter.
android {
    namespace = "io.github.armaxlab.pqmobile.solanadapp"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.github.armaxlab.pqmobile.solanadapp"
        // Mobile Wallet Adapter supports API 23 and up.
        minSdk = 23
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
    }

    sourceSets {
        getByName("main") { kotlin.srcDir("../solana-demo/src/shared/kotlin") }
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
    implementation(libs.mwa.clientlib)
}
