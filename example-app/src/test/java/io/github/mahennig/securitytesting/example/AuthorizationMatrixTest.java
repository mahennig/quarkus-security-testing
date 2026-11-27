package io.github.mahennig.securitytesting.example;

import static io.github.mahennig.securitytesting.example.support.TestUsers.ALICE;
import static io.github.mahennig.securitytesting.example.support.TestUsers.CAROL;
import static io.restassured.RestAssured.given;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.mahennig.securitytesting.example.support.TestUsers;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.specification.RequestSpecification;

/**
 * Function-level authorization (OWASP API5:2023): every endpoint is called by every identity and
 * must answer with exactly the expected status.
 * <p>
 * {@code {note}} is replaced by the ID of a fresh note owned by alice, so the USER column tests
 * access to an own note; access to foreign notes is covered by BolaTest.
 */
@QuarkusTest
class AuthorizationMatrixTest {

    private static final String MATRIX = """
            | Method | Path              | ANONYMOUS | USER (alice) | ADMIN (carol) |
            |--------|-------------------|-----------|--------------|---------------|
            | GET    | /api/public/info  | 200       | 200          | 200           |
            | GET    | /api/me           | 401       | 200          | 200           |
            | GET    | /api/admin/stats  | 401       | 403          | 200           |
            | GET    | /api/notes        | 401       | 200          | 403           |
            | POST   | /api/notes        | 401       | 201          | 403           |
            | GET    | /api/notes/{note} | 401       | 200          | 403           |
            | PUT    | /api/notes/{note} | 401       | 200          | 403           |
            | DELETE | /api/notes/{note} | 401       | 204          | 403           |
            """;

    /** Identity per expectation column, in table order; {@code null} means no token. */
    private static final List<String> IDENTITIES = Arrays.asList(null, ALICE, CAROL);

    private static final Pattern CELL_SEPARATOR = Pattern.compile(Pattern.quote("|"));

    private static final String NOTE_JSON = "{\"title\":\"matrix\",\"content\":\"test\"}";

    @ParameterizedTest(name = "{0} {1} as {2} -> {4}")
    @MethodSource("matrix")
    void endpointAnswersWithExpectedStatus(String method, String path, String identityLabel, String user,
            int expectedStatus) {
        RequestSpecification request = given().contentType(ContentType.JSON);
        if (user != null) {
            request.auth().oauth2(TestUsers.accessToken(user));
        }
        if (method.equals("POST") || method.equals("PUT")) {
            request.body(NOTE_JSON);
        }
        String resolvedPath = path.contains("{note}")
                ? path.replace("{note}", String.valueOf(createNoteOfAlice()))
                : path;

        request.when().request(method, resolvedPath)
                .then().statusCode(expectedStatus);
    }

    static Stream<Arguments> matrix() {
        List<String> lines = MATRIX.lines().map(String::strip).filter(line -> line.startsWith("|")).toList();
        List<String> header = cells(lines.get(0));
        List<Arguments> cases = new ArrayList<>();
        for (String line : lines.subList(2, lines.size())) {
            List<String> row = cells(line);
            for (int column = 2; column < row.size(); column++) {
                cases.add(Arguments.of(row.get(0), row.get(1), header.get(column), IDENTITIES.get(column - 2),
                        Integer.parseInt(row.get(column))));
            }
        }
        return cases.stream();
    }

    private static List<String> cells(String line) {
        return Arrays.stream(CELL_SEPARATOR.split(line.substring(1, line.length() - 1))).map(String::strip).toList();
    }

    private static long createNoteOfAlice() {
        return given().auth().oauth2(TestUsers.accessToken(ALICE))
                .contentType(ContentType.JSON).body(NOTE_JSON)
                .when().post("/api/notes")
                .then().statusCode(201)
                .extract().jsonPath().getLong("id");
    }
}
