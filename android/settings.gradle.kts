pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "pq-mobile-android"

include(":pq-mobile", ":sample", ":pq-mobile-solana", ":solana-demo", ":solana-demo-dapp")
