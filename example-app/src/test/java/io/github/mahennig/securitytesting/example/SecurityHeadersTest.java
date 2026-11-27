package io.github.mahennig.securitytesting.example;

import static io.github.mahennig.securitytesting.example.support.TestUsers.ALICE;
import static io.github.mahennig.securitytesting.example.support.TestUsers.CAROL;
import static io.restassured.RestAssured.given;

import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.mahennig.securitytesting.example.support.TestUsers;
import io.github.mahennig.securitytesting.lib.headers.SecurityHeaderAssertions;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.specification.RequestSpecification;

/**
 * Security headers (OWASP API8:2023, Security Misconfiguration). The headers must also be present
 * on error responses, which are just as easy to sniff, frame or cache.
 * <p>
 * HSTS is not tested: the application only serves plain HTTP in this setup, and browsers ignore
 * {@code Strict-Transport-Security} on non-HTTPS responses (RFC 6797, section 8.1). HSTS belongs to
 * the component that terminates TLS and should be tested there.
 */
@QuarkusTest
class SecurityHeadersTest {

    private static final Map<String, String> API_HEADERS = Map.of(
            "X-Content-Type-Options", "nosniff",
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'",
            "Referrer-Policy", "no-referrer",
            "Cross-Origin-Resource-Policy", "same-origin",
            "Cache-Control", "no-store");

    static Stream<Arguments> apiResponses() {
        return Stream.of(
                Arguments.of("GET /api/public/info (200, anonymous)", null, "/api/public/info", 200),
                Arguments.of("GET /api/notes (200, alice)", ALICE, "/api/notes", 200),
                Arguments.of("GET /api/me (401, anonymous)", null, "/api/me", 401),
                Arguments.of("GET /api/admin/stats (403, alice)", ALICE, "/api/admin/stats", 403),
                Arguments.of("GET /api/notes/0 (404, alice)", ALICE, "/api/notes/0", 404),
                Arguments.of("GET /api/admin/stats (200, carol)", CAROL, "/api/admin/stats", 200));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("apiResponses")
    void apiResponsesCarrySecurityHeaders(String description, String user, String path, int status) {
        request(user).when().get(path).then().statusCode(status)
                .spec(SecurityHeaderAssertions.requiredHeaders(API_HEADERS));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("apiResponses")
    void responsesDoNotRevealServerSoftware(String description, String user, String path, int status) {
        request(user).when().get(path).then().statusCode(status)
                .spec(SecurityHeaderAssertions.noServerBanner());
    }

    private static RequestSpecification request(String user) {
        RequestSpecification request = given();
        if (user != null) {
            request.auth().oauth2(TestUsers.accessToken(user));
        }
        return request;
    }
}
