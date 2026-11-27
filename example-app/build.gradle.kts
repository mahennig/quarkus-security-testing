plugins {
    java
    id("io.quarkus")
}

val quarkusPlatformGroupId = providers.gradleProperty("quarkusPlatformGroupId").get()
val quarkusPlatformArtifactId = providers.gradleProperty("quarkusPlatformArtifactId").get()
val quarkusPlatformVersion = providers.gradleProperty("quarkusPlatformVersion").get()

dependencies {
    implementation(enforcedPlatform("$quarkusPlatformGroupId:$quarkusPlatformArtifactId:$quarkusPlatformVersion"))
    implementation("io.quarkus:quarkus-arc")
    implementation("io.quarkus:quarkus-rest-jackson")
    implementation("io.quarkus:quarkus-oidc")
    implementation("io.quarkus:quarkus-smallrye-openapi")

    testImplementation(project(":security-tests-lib"))
    testImplementation("io.quarkus:quarkus-junit")
    testImplementation("io.rest-assured:rest-assured")
    testImplementation("io.quarkus:quarkus-test-keycloak-server")
    testImplementation("io.smallrye:smallrye-jwt-build")
    testImplementation("org.testcontainers:testcontainers")
}

tasks.withType<Test>().configureEach {
    systemProperty("java.util.logging.manager", "org.jboss.logmanager.LogManager")
}

// ---------------------------------------------------------------------------
// Negative examples: run the same security suite against the deliberately
// insecure "insecure-demo" profile and verify that it fails. This proves the
// tests do not pass vacuously.
// ---------------------------------------------------------------------------
val insecureDemoResults = layout.buildDirectory.dir("test-results/insecureDemoTest")

val insecureDemoTest = tasks.register<Test>("insecureDemoTest") {
    description = "Runs the security tests against the insecure-demo profile (failures are expected)."
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform()
    systemProperty("quarkus.test.profile", "insecure-demo")
    ignoreFailures = true
    shouldRunAfter(tasks.test)
}

val verifyInsecureDemoFails = tasks.register("verifyInsecureDemoFails") {
    description = "Fails unless every security test class failed against the insecure-demo profile."
    group = "verification"
    dependsOn(insecureDemoTest)
    val resultsDir = insecureDemoResults
    doLast {
        val expectedToFail = listOf(
            "AuthorizationMatrixTest",  // admin endpoint without role check
            "BolaTest",                 // ownership check disabled
            "TokenValidationTest",      // expired tokens / any issuer accepted
            "SecurityHeadersTest",      // CSP missing, Server banner present
        )
        val failures = resultsDir.get().asFile.listFiles { f -> f.name.endsWith(".xml") }.orEmpty()
            .associate { file ->
                val suite = Regex("""<testsuite name="[^"]*\.([^".]+)"[^>]*failures="(\d+)"""")
                    .find(file.readText()) ?: error("Unexpected report format: ${file.name}")
                suite.groupValues[1] to suite.groupValues[2].toInt()
            }
        failures.toSortedMap().forEach { (test, count) -> logger.lifecycle("insecure-demo: $test -> $count failed") }
        val stillGreen = expectedToFail.filter { (failures[it] ?: 0) == 0 }
        if (stillGreen.isNotEmpty()) {
            throw GradleException("These security tests did not detect the insecure-demo setup: $stillGreen")
        }
    }
}

tasks.named("check") {
    dependsOn(verifyInsecureDemoFails)
}

// ---------------------------------------------------------------------------
// OWASP ZAP scan (tag "zap"): slow and needs Docker images, so it is not part
// of the regular test run. ./gradlew zapScan [-Pzap.failOnRisk=MEDIUM]
// ---------------------------------------------------------------------------
tasks.named<Test>("test") {
    useJUnitPlatform { excludeTags("zap") }
}
insecureDemoTest.configure {
    useJUnitPlatform { excludeTags("zap") }
}

tasks.register<Test>("zapScan") {
    description = "Runs the OWASP ZAP scan against the application (reports in build/reports/zap)."
    group = "verification"
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("zap") }
    systemProperty("zap.failOnRisk", providers.gradleProperty("zap.failOnRisk").getOrElse("LOW"))
    systemProperty("zap.allowlist", layout.projectDirectory.file("zap/allowlist.txt").asFile.absolutePath)
    systemProperty("zap.reportDir", layout.buildDirectory.dir("reports/zap").get().asFile.absolutePath)
    inputs.file("zap/allowlist.txt")
    outputs.upToDateWhen { false }
    testLogging { showStandardStreams = true }
}
