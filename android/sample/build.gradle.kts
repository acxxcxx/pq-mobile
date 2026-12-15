import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

// A minimal consumer of the AAR. Its release build is minified with R8, so
// running it proves the library's consumer ProGuard rules keep JNA and the
// generated bindings intact, which the library's own tests cannot show.
android {
    namespace = "io.github.armaxlab.pqmobile.sample"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.github.armaxlab.pqmobile.sample"
        minSdk = 21
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            // Sample only: signed with the debug key so it installs locally.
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
    implementation(project(":pq-mobile"))
}
