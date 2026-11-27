package io.github.mahennig.securitytesting.example;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.mahennig.securitytesting.example.support.ZapReport;
import io.github.mahennig.securitytesting.example.support.ZapReport.Risk;

/**
 * Plain unit test (no Docker) for the evaluation of ZAP reports used by the ZAP scan.
 */
class ZapReportTest {

    private static final String REPORT = """
            {"site": [{"@name": "http://host.testcontainers.internal:8081", "alerts": [
              {"pluginid": "10021", "name": "X-Content-Type-Options Header Missing", "riskcode": "1",
               "instances": [{"uri": "a"}, {"uri": "b"}]},
              {"pluginid": "10049", "name": "Storable and Cacheable Content", "riskcode": "0",
               "instances": [{"uri": "a"}]},
              {"pluginid": "40012", "name": "Cross Site Scripting (Reflected)", "riskcode": "3",
               "instances": [{"uri": "c"}]}
            ]}]}
            """;

    @Test
    void parsesAlertsWithRiskAndInstanceCount() throws IOException {
        ZapReport report = ZapReport.parse(REPORT);

        assertEquals(3, report.alerts().size());
        assertEquals(new ZapReport.Alert("10021", "X-Content-Type-Options Header Missing", Risk.LOW, 2),
                report.alerts().get(0));
    }

    @Test
    void alertsAtOrAboveTheThresholdFail() throws IOException {
        ZapReport.Evaluation evaluation = ZapReport.parse(REPORT).evaluate(Risk.LOW, Map.of());

        assertFalse(evaluation.passed());
        assertEquals(List.of("10021", "40012"),
                evaluation.violations().stream().map(ZapReport.Alert::pluginId).toList());
    }

    @Test
    void alertsBelowTheThresholdPass() throws IOException {
        ZapReport.Evaluation evaluation = ZapReport.parse(REPORT).evaluate(Risk.HIGH, Map.of("40012", "reason"));

        assertTrue(evaluation.passed());
        assertEquals(1, evaluation.allowed().size());
    }

    @Test
    void allowlistedAlertsDoNotFailButUnusedEntriesAreReported() throws IOException {
        Map<String, String> allowlist = Map.of("10021", "reason", "40012", "reason", "99999", "stale entry");

        ZapReport.Evaluation evaluation = ZapReport.parse(REPORT).evaluate(Risk.LOW, allowlist);

        assertTrue(evaluation.passed());
        assertEquals(List.of("99999"), evaluation.unusedAllowlistEntries());
    }

    @Test
    void allowlistRequiresAReason(@TempDir Path dir) throws IOException {
        Path file = Files.writeString(dir.resolve("allowlist.txt"), "# comment\n10021 | documented\n10049\n");

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> ZapReport.readAllowlist(file));
        assertTrue(error.getMessage().contains(":3:"), error.getMessage());
    }
}
