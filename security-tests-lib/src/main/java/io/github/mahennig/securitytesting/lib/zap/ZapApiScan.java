package io.github.mahennig.securitytesting.lib.zap;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

import org.testcontainers.Testcontainers;
import org.testcontainers.containers.BindMode;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.startupcheck.OneShotStartupCheckStrategy;
import org.testcontainers.utility.DockerImageName;

/**
 * Runs ZAP's {@code zap-api-scan.py} in the official Docker image against an application that
 * listens on the host, using its OpenAPI description.
 * <p>
 * The container reaches the host via {@code host.testcontainers.internal}
 * ({@link Testcontainers#exposeHostPorts}). By default the scan runs in safe mode ({@code -S}):
 * a passive baseline scan without active attacks.
 * <p>
 * Documentation: https://www.zaproxy.org/docs/docker/api-scan/
 */
public final class ZapApiScan {

    /** Host name under which the container reaches ports exposed with {@link Testcontainers#exposeHostPorts}. */
    public static final String HOST_FROM_CONTAINER = "host.testcontainers.internal";

    public static final String HTML_REPORT = "zap-report.html";
    public static final String JSON_REPORT = "zap-report.json";

    private final DockerImageName image;
    private int hostPort;
    private String openApiPath = "/q/openapi";
    private String authHeaderValue;
    private boolean safeMode = true;
    private Duration timeout = Duration.ofMinutes(10);
    private Consumer<String> log = line -> { };

    private ZapApiScan(DockerImageName image) {
        this.image = Objects.requireNonNull(image);
    }

    /** Use a pinned tag of the official image, e.g. {@code zaproxy/zap-stable:2.17.0}. */
    public static ZapApiScan withImage(DockerImageName image) {
        return new ZapApiScan(image);
    }

    /** Port of the application on the host. */
    public ZapApiScan targetPort(int port) {
        this.hostPort = port;
        return this;
    }

    /** Path of the OpenAPI document; default {@code /q/openapi} (Quarkus SmallRye OpenAPI). */
    public ZapApiScan openApiPath(String path) {
        this.openApiPath = path;
        return this;
    }

    /**
     * Adds this {@code Authorization} header value (e.g. {@code Bearer ...}) to every request to the
     * target, using ZAP's {@code ZAP_AUTH_HEADER_VALUE} and {@code ZAP_AUTH_HEADER_SITE} variables.
     */
    public ZapApiScan authorization(String headerValue) {
        this.authHeaderValue = headerValue;
        return this;
    }

    /** {@code false} drops {@code -S}, so ZAP also runs its active scan rules. */
    public ZapApiScan safeMode(boolean safeMode) {
        this.safeMode = safeMode;
        return this;
    }

    public ZapApiScan timeout(Duration timeout) {
        this.timeout = timeout;
        return this;
    }

    /** Receives ZAP's console output. */
    public ZapApiScan log(Consumer<String> log) {
        this.log = log;
        return this;
    }

    /**
     * Runs the scan and returns the directory with {@link #HTML_REPORT} and {@link #JSON_REPORT}.
     * Exit code 0 is required; warnings do not change it ({@code -I}), evaluate them with {@link ZapReport}.
     */
    public Path run(Path workDir) throws IOException {
        if (hostPort <= 0) {
            throw new IllegalStateException("targetPort is required");
        }
        Path dir = createWorldWritableDirectory(workDir).toAbsolutePath();
        Testcontainers.exposeHostPorts(hostPort);

        List<String> command = new ArrayList<>(List.of("zap-api-scan.py",
                "-t", "http://" + HOST_FROM_CONTAINER + ":" + hostPort + openApiPath,
                "-f", "openapi",
                "-I",
                "-r", HTML_REPORT,
                "-J", JSON_REPORT));
        if (safeMode) {
            command.add("-S");
        }

        try (GenericContainer<?> zap = new GenericContainer<>(image)) {
            zap.withAccessToHost(true)
                    .withFileSystemBind(dir.toString(), "/zap/wrk", BindMode.READ_WRITE)
                    .withCommand(command.toArray(String[]::new))
                    .withLogConsumer(frame -> log.accept(frame.getUtf8String()))
                    .withStartupCheckStrategy(new OneShotStartupCheckStrategy().withTimeout(timeout));
            if (authHeaderValue != null) {
                zap.withEnv("ZAP_AUTH_HEADER_VALUE", authHeaderValue)
                        .withEnv("ZAP_AUTH_HEADER_SITE", HOST_FROM_CONTAINER);
            }
            zap.start();
        }

        for (String report : List.of(HTML_REPORT, JSON_REPORT)) {
            if (!Files.isRegularFile(dir.resolve(report))) {
                throw new IllegalStateException("ZAP did not write " + dir.resolve(report));
            }
        }
        return dir;
    }

    /** The container runs as user "zap", which must be able to write into the bind mount. */
    private static Path createWorldWritableDirectory(Path dir) throws IOException {
        Files.createDirectories(dir);
        try {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxrwxrwx"));
        } catch (UnsupportedOperationException e) {
            // Not a POSIX file system (Windows): Docker Desktop bind mounts are writable.
        }
        return dir;
    }
}
