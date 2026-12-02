plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "org.velochat.velochat"
    // flutter_local_notifications 23 and androidx.core 1.19 need API 37 to
    // compile against (runtime behaviour follows targetSdk, not this).
    compileSdk = maxOf(37, flutter.compileSdkVersion)
    ndkVersion = flutter.ndkVersion

    compileOptions {
        // flutter_local_notifications needs Java 8+ APIs on older Android.
        isCoreLibraryDesugaringEnabled = true
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "org.velochat.velochat"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        // Credential Manager passkeys need API 28+.
        minSdk = maxOf(28, flutter.minSdkVersion)
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    signingConfigs {
        // Stable TEST key, given by CI from an encrypted secret on main-branch
        // builds only. With it, a new APK installs over the old one (keeping
        // the account) and Android passkeys can be bound to the app. Without
        // it (pull requests, local builds) the debug key is used. A store
        // release needs a separate key kept offline.
        val ks = System.getenv("VELOCHAT_KEYSTORE_FILE")
        if (!ks.isNullOrEmpty()) {
            create("preview") {
                storeFile = file(ks)
                storePassword = System.getenv("VELOCHAT_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("VELOCHAT_KEY_ALIAS")
                keyPassword = System.getenv("VELOCHAT_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("preview")
                ?: signingConfigs.getByName("debug")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.4")
    implementation("androidx.credentials:credentials:1.5.0")
    // Passkeys on Android 13 and older come from Google Play services.
    implementation("androidx.credentials:credentials-play-services-auth:1.5.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
}
