package io.github.mahennig.securitytesting.example;

import static io.github.mahennig.securitytesting.example.support.TestUsers.ALICE;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.testcontainers.utility.DockerImageName;

import io.github.mahennig.securitytesting.example.support.TestUsers;
import io.github.mahennig.securitytesting.lib.zap.ZapApiScan;
import io.github.mahennig.securitytesting.lib.zap.ZapReport;
import io.github.mahennig.securitytesting.lib.zap.ZapReport.Risk;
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

    @Test
    void zapFindsNoUnacceptedAlerts() throws IOException {
        Risk failOn = Risk.parse(System.getProperty("zap.failOnRisk", "LOW"));
        Path allowlistFile = Path.of(System.getProperty("zap.allowlist", "zap/allowlist.txt"));
        Path reportDir = Files.createDirectories(Path.of(System.getProperty("zap.reportDir", "build/reports/zap")));
        Map<String, String> allowlist = ZapReport.readAllowlist(allowlistFile);

        Path workDir = ZapApiScan.withImage(ZAP_IMAGE)
                .targetPort(RestAssured.port)
                .authorization("Bearer " + TestUsers.accessToken(ALICE))
                .log(line -> System.out.print("[zap] " + line))
                .run(Path.of("build/zap-work"));

        for (String report : new String[] { ZapApiScan.HTML_REPORT, ZapApiScan.JSON_REPORT }) {
            Files.copy(workDir.resolve(report), reportDir.resolve(report), StandardCopyOption.REPLACE_EXISTING);
        }

        ZapReport.Evaluation evaluation = ZapReport.read(reportDir.resolve(ZapApiScan.JSON_REPORT))
                .evaluate(failOn, allowlist);
        evaluation.allowed().forEach(alert -> System.out.println("ZAP allowlisted: " + alert
                + " -- " + allowlist.get(alert.pluginId())));
        evaluation.unusedAllowlistEntries().forEach(id -> System.out.println(
                "ZAP allowlist entry " + id + " matched no alert; consider removing it"));
        if (!evaluation.passed()) {
            fail("ZAP alerts at or above " + failOn + " that are not allowlisted in " + allowlistFile + ":\n"
                    + evaluation.violations().stream().map(alert -> "  " + alert).collect(Collectors.joining("\n"))
                    + "\nSee " + reportDir.resolve(ZapApiScan.HTML_REPORT).toAbsolutePath());
        }
    }
}
