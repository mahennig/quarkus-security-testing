package io.github.mahennig.securitytesting.lib.headers;

import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;

import java.util.List;
import java.util.Map;

import io.restassured.builder.ResponseSpecBuilder;
import io.restassured.specification.ResponseSpecification;

/**
 * REST Assured response specifications for security headers, for use with
 * {@code then().spec(...)}.
 */
public final class SecurityHeaderAssertions {

    /** Headers that only advertise server software and versions. */
    public static final List<String> BANNER_HEADERS = List.of("Server", "X-Powered-By");

    private SecurityHeaderAssertions() {
    }

    /** Every header must be present with exactly the given value. */
    public static ResponseSpecification requiredHeaders(Map<String, String> expected) {
        ResponseSpecBuilder builder = new ResponseSpecBuilder();
        expected.forEach((name, value) -> builder.expectHeader(name, equalTo(value)));
        return builder.build();
    }

    /** None of the given headers may be present. */
    public static ResponseSpecification absentHeaders(List<String> names) {
        ResponseSpecBuilder builder = new ResponseSpecBuilder();
        names.forEach(name -> builder.expectHeader(name, nullValue(String.class)));
        return builder.build();
    }

    /** No {@code Server} or {@code X-Powered-By} header. */
    public static ResponseSpecification noServerBanner() {
        return absentHeaders(BANNER_HEADERS);
    }
}
