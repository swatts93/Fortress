// Pure-Kotlin Fortress core: file format, KDF chain, 6-layer cascade, ML-KEM.
// No Android dependencies, so the whole crypto path is unit-tested on the JVM
// (including byte-for-byte interop against the Python reference).
plugins {
    id("org.jetbrains.kotlin.jvm")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    // Camellia, ChaCha20-Poly1305, SHA-3, HKDF, PBKDF2, Argon2 (JVM tests), ML-KEM-1024
    api("org.bouncycastle:bcprov-jdk18on:1.87")

    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.13.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
    maxHeapSize = "3g"
    jvmArgs("-XX:MaxDirectMemorySize=3g")
    // Optional: path to a Python interpreter with the reference `fortress`
    // package installed. When unset, the cross-implementation tests are skipped.
    System.getenv("FORTRESS_PYTHON")?.let { systemProperty("fortress.python", it) }
    testLogging {
        events("passed", "skipped", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
