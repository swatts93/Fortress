plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release signing comes only from the environment (CI secrets or a local shell), never from
// files in the repository. Without these variables, `bundleRelease` produces an unsigned bundle.
val uploadKeystore: String? = System.getenv("FORTRESS_UPLOAD_KEYSTORE")

android {
    namespace = "com.fortresscrypt.app"
    // Compose 1.13 requires compiling against API 37.2 (minor SDK release).
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        applicationId = "com.fortresscrypt.app"
        minSdk = 28
        targetSdk = 36
        // CI passes -Pfortress.versionCode=<run number> so every upload is higher than the last.
        versionCode = (findProperty("fortress.versionCode") as String?)?.toInt() ?: 1
        versionName = "2.1.0"
    }

    signingConfigs {
        if (uploadKeystore != null) {
            create("upload") {
                storeFile = file(uploadKeystore)
                storePassword = System.getenv("FORTRESS_UPLOAD_STORE_PASSWORD")
                keyAlias = System.getenv("FORTRESS_UPLOAD_KEY_ALIAS")
                keyPassword = System.getenv("FORTRESS_UPLOAD_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (uploadKeystore != null) signingConfig = signingConfigs.getByName("upload")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            // Bouncy Castle ships multi-release/OSGi metadata that Android doesn't use.
            excludes += setOf(
                "META-INF/versions/**",
                "META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA",
                "META-INF/LICENSE*", "META-INF/NOTICE*",
            )
        }
    }

    // No vendor dependency-info block in the bundle: the app has no network access and
    // nothing to report, and it keeps the artifact reproducible.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
}

dependencies {
    implementation(project(":core"))

    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui-tooling-preview")
    debugImplementation("androidx.compose.ui:ui-tooling")

    implementation("androidx.core:core-ktx:1.19.1")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.fragment:fragment-ktx:1.9.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
    implementation("androidx.lifecycle:lifecycle-process:2.11.1")
    implementation("androidx.biometric:biometric:1.4.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")

    // Native libargon2 (reference implementation); 16 KB page-aligned as Play requires.
    implementation("com.lambdapioneer.argon2kt:argon2kt:1.6.0")
}
