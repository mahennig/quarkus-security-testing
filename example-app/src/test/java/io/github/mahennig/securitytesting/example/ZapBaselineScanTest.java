package io.github.mahennig.securitytesting.example;

import static io.github.mahennig.securitytesting.example.support.TestUsers.ALICE;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.testcontainers.Testcontainers;
import org.testcontainers.containers.BindMode;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.startupcheck.OneShotStartupCheckStrategy;
import org.testcontainers.utility.DockerImageName;

import io.github.mahennig.securitytesting.example.support.TestUsers;
import io.github.mahennig.securitytesting.example.support.ZapReport;
import io.github.mahennig.securitytesting.example.support.ZapReport.Risk;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.RestAssured;

/**
 * OWASP ZAP scan of the running application, driven by its OpenAPI description.
 * <p>
 * Runs {@code zap-api-scan.py} with {@code -S} (safe mode: passive baseline scan, no active
 * attacks) in the official ZAP image. Requests carry alice's access token via ZAP's
 * {@code ZAP_AUTH_HEADER_*} environment variables, so the protected endpoints are scanned too.
 * The test fails if an alert at or above {@code zap.failOnRisk} is not on the allowlist.
 * <p>
 * Tagged {@code zap}; run it with {@code ./gradlew zapScan}.
 */
@QuarkusTest
@Tag("zap")
class ZapBaselineScanTest {

    /** Official stable image, pinned (https://www.zaproxy.org/docs/docker/about/). */
    private static final DockerImageName ZAP_IMAGE = DockerImageName.parse("zaproxy/zap-stable:2.17.0");
    private static final String HOST_FROM_CONTAINER = "host.testcontainers.internal";

    @Test
    void zapFindsNoUnacceptedAlerts() throws IOException {
        Risk failOn = Risk.parse(System.getProperty("zap.failOnRisk", "LOW"));
        Path allowlistFile = Path.of(System.getProperty("zap.allowlist", "zap/allowlist.txt"));
        Path reportDir = Files.createDirectories(Path.of(System.getProperty("zap.reportDir", "build/reports/zap")));
        Path workDir = createWorldWritableDirectory(Path.of("build/zap-work"));
        Map<String, String> allowlist = ZapReport.readAllowlist(allowlistFile);

        int appPort = RestAssured.port;
        Testcontainers.exposeHostPorts(appPort);
        String openApi = "http://%s:%d/q/openapi".formatted(HOST_FROM_CONTAINER, appPort);

        try (GenericContainer<?> zap = new GenericContainer<>(ZAP_IMAGE)
                .withAccessToHost(true)
                .withFileSystemBind(workDir.toAbsolutePath().toString(), "/zap/wrk", BindMode.READ_WRITE)
                .withEnv("ZAP_AUTH_HEADER_VALUE", "Bearer " + TestUsers.accessToken(ALICE))
                .withEnv("ZAP_AUTH_HEADER_SITE", HOST_FROM_CONTAINER)
                .withCommand("zap-api-scan.py",
                        "-t", openApi,
                        "-f", "openapi",
                        "-S", // safe mode: baseline (passive) scan only
                        "-I", // exit code 0 on warnings; the threshold is applied below
                        "-r", "zap-report.html",
                        "-J", "zap-report.json")
                .withLogConsumer(frame -> System.out.print("[zap] " + frame.getUtf8String()))
                .withStartupCheckStrategy(new OneShotStartupCheckStrategy().withTimeout(Duration.ofMinutes(10)))) {
            zap.start();
        }

        for (String report : new String[] { "zap-report.html", "zap-report.json" }) {
            Path source = workDir.resolve(report);
            assertTrue(Files.isRegularFile(source), "ZAP did not write " + report);
            Files.copy(source, reportDir.resolve(report), StandardCopyOption.REPLACE_EXISTING);
        }

        ZapReport.Evaluation evaluation = ZapReport.read(reportDir.resolve("zap-report.json"))
                .evaluate(failOn, allowlist);
        evaluation.allowed().forEach(alert -> System.out.println("ZAP allowlisted: " + alert
                + " -- " + allowlist.get(alert.pluginId())));
        evaluation.unusedAllowlistEntries().forEach(id -> System.out.println(
                "ZAP allowlist entry " + id + " matched no alert; consider removing it"));
        if (!evaluation.passed()) {
            fail("ZAP alerts at or above " + failOn + " that are not allowlisted in " + allowlistFile + ":\n"
                    + evaluation.violations().stream().map(alert -> "  " + alert).collect(Collectors.joining("\n"))
                    + "\nSee " + reportDir.resolve("zap-report.html").toAbsolutePath());
        }
    }

    /** The ZAP container runs as user "zap", which must be able to write its reports into the bind mount. */
    private static Path createWorldWritableDirectory(Path dir) throws IOException {
        Files.createDirectories(dir);
        try {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxrwxrwx"));
        } catch (UnsupportedOperationException e) {
            // Not a POSIX file system (Windows); Docker Desktop bind mounts are writable.
        }
        return dir;
    }
}
