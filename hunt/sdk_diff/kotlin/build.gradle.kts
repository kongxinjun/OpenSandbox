// Kotlin side of the SDK differential (hunt/sdk_diff.py). Uses the SDK built from
// this checkout: (cd sdks/sandbox/kotlin && ./gradlew :sandbox:publishToMavenLocal)
plugins {
    kotlin("jvm") version "2.2.21"
    application
}
repositories { mavenLocal(); mavenCentral() }
dependencies { implementation("com.alibaba.opensandbox:sandbox:1.3.0") }
kotlin { jvmToolchain(21) }
application { mainClass.set("RunKt") }
