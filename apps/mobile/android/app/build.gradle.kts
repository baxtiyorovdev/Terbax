plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "dev.terbax.mobile"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.terbax.mobile"
        minSdk = 26
        targetSdk = 35
        // The release workflow sets both from the release tag.
        versionCode = System.getenv("TERBAX_ANDROID_VERSION_CODE")?.toIntOrNull() ?: 1
        versionName = System.getenv("TERBAX_ANDROID_VERSION_NAME")?.ifBlank { null } ?: "0.1.0"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs")
            // Ship project and third-party license texts inside the APK (assets/licenses/).
            assets.srcDirs("src/main/assets", "build/generated/licenseAssets")
        }
    }

    signingConfigs {
        val keystorePath = System.getenv("TERBAX_ANDROID_KEYSTORE_PATH")
        if (!keystorePath.isNullOrBlank()) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = System.getenv("TERBAX_ANDROID_KEYSTORE_PASSWORD") ?: ""
                keyAlias = System.getenv("TERBAX_ANDROID_KEY_ALIAS") ?: "terbax"
                keyPassword = System.getenv("TERBAX_ANDROID_KEY_PASSWORD") ?: ""
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        getByName("debug") {
            isMinifyEnabled = false
            applicationIdSuffix = ".debug"
        }
        getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Android refuses to install unsigned APKs. Use the release keystore when
            // TERBAX_ANDROID_KEYSTORE_PATH is set, otherwise fall back to the local
            // debug key so `assembleRelease` always produces an installable APK.
            signingConfig = signingConfigs.findByName("release")
                ?: signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

val copyLicenseAssets by tasks.registering(Copy::class) {
    val repoRoot = rootProject.projectDir.resolve("../../..")
    from(repoRoot.resolve("LICENSE-MIT"))
    from(repoRoot.resolve("LICENSE-APACHE"))
    from(repoRoot.resolve("apps/desktop/ui/fonts")) { include("*LICENSE*.txt") }
    from(repoRoot.resolve("THIRD-PARTY-NOTICES.md"))
    into(layout.buildDirectory.dir("generated/licenseAssets/licenses"))
}

tasks.named("preBuild") { dependsOn(copyLicenseAssets) }

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
}
