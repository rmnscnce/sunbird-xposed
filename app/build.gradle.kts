import groovy.json.JsonSlurper
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.time.Duration
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.zip.CRC32

plugins {
    alias(libs.plugins.android.application)
}

val wrapperCode = providers.gradleProperty("wrapper.code").get().toInt()
val wrapperVersion = providers.gradleProperty("wrapper.version").get()
val sunbirdLoader = providers.gradleProperty("sunbird.loader").orNull
val sunbirdChannel = providers.gradleProperty("sunbird.channel").orElse("stable").get()

fun versionCodeFor(loader: String, code: Int): Int {
    require(code in 0..99) { "wrapper.code must be 0..99, got $code" }
    val ts = LocalDateTime.parse(loader.substringBefore('-'), DateTimeFormatter.ofPattern("yyyy.MM.dd.HHmm"))
        .toInstant(ZoneOffset.UTC)
    val minutes = Duration.between(LocalDateTime.of(2026, 1, 1, 0, 0).toInstant(ZoneOffset.UTC), ts).toMinutes()
    val result = minutes * 100 + code
    require(result in 1..Int.MAX_VALUE) { "versionCode $result out of range for $loader" }
    return result.toInt()
}

android {
    namespace = "id.my.pjm.toys.ageha"
    enableKotlin = false
    compileSdk = 37

    defaultConfig {
        applicationId = namespace
        minSdk = 28
        targetSdk = 37
        versionCode = sunbirdLoader?.let { versionCodeFor(it, wrapperCode) } ?: wrapperCode
        versionName = sunbirdLoader?.let { "$wrapperVersion+$it" } ?: wrapperVersion
    }

    buildFeatures {
        buildConfig = false
        resValues = false
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    signingConfigs {
        val storePath = providers.gradleProperty("RELEASE_STORE_FILE").orNull
        if (storePath != null) {
            create("release") {
                storeFile = file(storePath)
                storePassword = providers.gradleProperty("RELEASE_STORE_PASSWORD").orNull
                keyAlias = providers.gradleProperty("RELEASE_KEY_ALIAS").orNull
                keyPassword = providers.gradleProperty("RELEASE_KEY_PASSWORD").orNull
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            vcsInfo { include = false }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }

    packaging {
        jniLibs.useLegacyPackaging = false
        resources {
            merges += "META-INF/xposed/*"
            excludes += setOf(
                "META-INF/versions/**",
                "META-INF/*.version",
            )
        }
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = false
    }
}

val fetchSunbird = tasks.register("fetchSunbird") {
    val jniDir = layout.projectDirectory.dir("src/main/jniLibs").asFile
    val channel = sunbirdChannel
    val expectedLoader = sunbirdLoader
    doLast {
        val baseUrl = when (channel) {
            "stable" -> "https://assets.sunbird.tools"
            "prerelease" -> "https://assets.sunbird.tools/prerelease"
            else -> error("unknown sunbird.channel: $channel")
        }
        val client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build()
        fun get(url: String): ByteArray {
            val res = client.send(HttpRequest.newBuilder(URI.create(url)).build(), HttpResponse.BodyHandlers.ofByteArray())
            check(res.statusCode() == 200) { "GET $url -> HTTP ${res.statusCode()}" }
            return res.body()
        }

        @Suppress("UNCHECKED_CAST")
        val manifest = JsonSlurper().parse(get("$baseUrl/version.json")) as Map<String, Any>
        val loader = manifest["loader"] as String
        if (expectedLoader != null) {
            check(loader == expectedLoader) { "upstream moved during build: $expectedLoader -> $loader" }
        }
        @Suppress("UNCHECKED_CAST")
        val crcs = manifest["loader_crcs"] as Map<String, Number>

        val artifacts = listOf(
            Triple("libphoenix-android-arm64.so", "arm64-v8a/libphoenix.so", true),
            Triple("libphoenix-android-armv7.so", "armeabi-v7a/libphoenix.so", true),
            Triple("libshadowhook_nothing-arm64.so", "arm64-v8a/libshadowhook_nothing.so", false),
            Triple("libshadowhook_nothing-armv7.so", "armeabi-v7a/libshadowhook_nothing.so", false),
        )
        for ((remote, rel, checkCrc) in artifacts) {
            val bytes = get("$baseUrl/plugins/$remote")
            check(bytes.size > 64 && bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte() && bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte()) {
                "$remote: not an ELF binary"
            }
            if (checkCrc) {
                val crc = CRC32().apply { update(bytes) }.value
                val expected = crcs.getValue(remote).toLong()
                check(crc == expected) { "$remote: crc32 $crc != $expected" }
            }
            val dest = jniDir.resolve(rel)
            dest.parentFile.mkdirs()
            Files.write(dest.toPath(), bytes)
        }
        logger.lifecycle("fetched Sunbird $loader ($channel)")
    }
}

tasks.named("preBuild") {
    mustRunAfter(fetchSunbird)
}

tasks.withType<Test>().configureEach {
    listOf("sunbird.test.apk", "sunbird.test.expectedMethod", "sunbird.test.expectedWrapper")
        .forEach { key -> System.getProperty(key)?.let { systemProperty(key, it) } }
}

dependencies {
    compileOnly(libs.libxposed.api)
    testImplementation(libs.libxposed.api)
    testImplementation(libs.junit)
}
