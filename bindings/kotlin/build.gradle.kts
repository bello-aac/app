// Compiles the generated UniFFI Kotlin bindings and runs a smoke test
// against the Rust core. Generate the bindings first with
// scripts/test-kotlin-bindings.sh.

import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.5.0"
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("net.java.dev.jna:jna:5.19.1")
    testImplementation(kotlin("test"))
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
    sourceSets["main"].kotlin.srcDir("../../target/bindings/kotlin")
}

tasks.test {
    useJUnitPlatform()
    systemProperty("jna.library.path", rootDir.resolve("../../target/debug").canonicalPath)
    testLogging {
        events("passed", "failed")
        showStandardStreams = true
    }
}
