// Fortress Crypt — Android build
//
// AGP 9 compiles Kotlin itself ("built-in Kotlin"); the Kotlin Gradle plugin
// declared here only pins the compiler version used by both modules.
plugins {
    id("com.android.application") version "9.5.3" apply false
    id("org.jetbrains.kotlin.jvm") version "2.5.0" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0" apply false
}
