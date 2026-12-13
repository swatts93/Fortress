# argon2kt calls into its Kotlin classes from JNI; keep them intact.
-keep class com.lambdapioneer.argon2kt.** { *; }

# Bouncy Castle references JDK classes that don't exist on Android (LDAP, JNDI, etc.).
# Fortress only uses its lightweight primitives, which don't touch those paths.
-dontwarn javax.naming.**
-dontwarn org.bouncycastle.jsse.**
-dontwarn org.bouncycastle.jcajce.provider.**
-dontwarn org.bouncycastle.x509.**

# Keep line numbers for readable crash reports in Play Console (deobfuscation map is uploaded with the bundle).
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
