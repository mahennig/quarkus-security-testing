package io.github.mahennig.securitytesting.example.support;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Evaluates a ZAP JSON report ({@code -J}) against a risk threshold and an allowlist.
 */
public final class ZapReport {

    /** ZAP risk levels, ordered by their {@code riskcode}. */
    public enum Risk {
        INFORMATIONAL, LOW, MEDIUM, HIGH;

        public static Risk parse(String value) {
            return valueOf(value.strip().toUpperCase(Locale.ROOT));
        }
    }

    /** One alert type (ZAP plugin) with the number of affected URLs. */
    public record Alert(String pluginId, String name, Risk risk, int instances) {

        @Override
        public String toString() {
            return "%s [%s] %s (%d instance(s))".formatted(pluginId, risk, name, instances);
        }
    }

    /** Result of {@link #evaluate}: alerts that break the build and allowlist entries that matched nothing. */
    public record Evaluation(List<Alert> violations, List<Alert> allowed, List<String> unusedAllowlistEntries) {

        public boolean passed() {
            return violations.isEmpty();
        }
    }

    private final List<Alert> alerts;

    private ZapReport(List<Alert> alerts) {
        this.alerts = List.copyOf(alerts);
    }

    public static ZapReport read(Path jsonReport) throws IOException {
        return parse(Files.readString(jsonReport, StandardCharsets.UTF_8));
    }

    public static ZapReport parse(String json) throws IOException {
        JsonNode root = new ObjectMapper().readTree(json);
        List<Alert> alerts = new ArrayList<>();
        for (JsonNode site : root.path("site")) {
            for (JsonNode alert : site.path("alerts")) {
                alerts.add(new Alert(
                        alert.path("pluginid").asText(),
                        alert.path("name").asText(alert.path("alert").asText()),
                        Risk.values()[Integer.parseInt(alert.path("riskcode").asText("0"))],
                        alert.path("instances").size()));
            }
        }
        return new ZapReport(alerts);
    }

    public List<Alert> alerts() {
        return alerts;
    }

    /**
     * Every alert at or above {@code failOn} is a violation unless its plugin ID is allowlisted.
     */
    public Evaluation evaluate(Risk failOn, Map<String, String> allowlist) {
        List<Alert> violations = new ArrayList<>();
        List<Alert> allowed = new ArrayList<>();
        for (Alert alert : alerts) {
            if (alert.risk().compareTo(failOn) < 0) {
                continue;
            }
            if (allowlist.containsKey(alert.pluginId())) {
                allowed.add(alert);
            } else {
                violations.add(alert);
            }
        }
        List<String> unused = allowlist.keySet().stream()
                .filter(id -> alerts.stream().noneMatch(alert -> alert.pluginId().equals(id)))
                .toList();
        return new Evaluation(violations, allowed, unused);
    }

    /**
     * Reads an allowlist file: one {@code <pluginId> | <reason>} per line, {@code #} starts a comment.
     * A reason is mandatory, so that every exception stays documented.
     */
    public static Map<String, String> readAllowlist(Path file) throws IOException {
        Map<String, String> allowlist = new LinkedHashMap<>();
        int lineNumber = 0;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            lineNumber++;
            String content = line.strip();
            if (content.isEmpty() || content.startsWith("#")) {
                continue;
            }
            String[] parts = content.split("\\|", 2);
            if (parts.length != 2 || parts[0].isBlank() || parts[1].isBlank()) {
                throw new IllegalArgumentException(
                        "%s:%d: expected '<pluginId> | <reason>' but got '%s'".formatted(file, lineNumber, line));
            }
            allowlist.put(parts[0].strip(), parts[1].strip());
        }
        return allowlist;
    }
}
