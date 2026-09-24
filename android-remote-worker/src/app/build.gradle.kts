plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.armport.remote.worker"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.armport.remote.worker"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
        ndk {
            abiFilters += "armeabi-v7a"
        }
        // Ship only the single locale we care about.
        @Suppress("DEPRECATION")
        resourceConfigurations += listOf("en")
    }

    signingConfigs {
        // Uses the auto-generated debug keystore so the release APK is installable
        // out of the box. Replace for production builds.
        create("release") {
            val home = System.getProperty("user.home")
            storeFile = file("$home/.android/debug.keystore")
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
            // minSdk 24 supports v2 signatures; legacy JAR signatures are unnecessary.
            isV1SigningEnabled = false
            isV2SigningEnabled = true
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    buildFeatures {
        buildConfig = false
        resValues = false
    }

    sourceSets["main"].jniLibs.srcDirs("src/main/jniLibs")

    dependenciesInfo {
        // SDK dependency metadata in the signature block is not needed at runtime.
        includeInApk = false
    }

    packaging {
        jniLibs.useLegacyPackaging = true
        // The native worker's generated fixture identity covers the exact
        // installed bytes; AGP must not rewrite the prebuilt native artifacts.
        jniLibs.keepDebugSymbols += "**/*.so"
        resources.excludes += setOf(
            "META-INF/*.kotlin_module",
            "kotlin/**",
            "**/*.kotlin_metadata",
            "**/*.kotlin_builtins",
            "DebugProbesKt.bin",
        )
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }

    sourceSets["main"].java.srcDirs("src/main/kotlin")
}

tasks.register<JavaExec>("fixtureContractTest") {
    group = "verification"
    description = "Runs dependency-free CD0 fixture admission vectors."
    dependsOn("compileDebugUnitTestKotlin")
    classpath(
        layout.buildDirectory.dir("tmp/kotlin-classes/debug"),
        layout.buildDirectory.dir("tmp/kotlin-classes/debugUnitTest"),
        configurations.getByName("debugUnitTestRuntimeClasspath"),
    )
    mainClass.set("com.armport.remote.worker.FixtureContractCheckKt")
}
