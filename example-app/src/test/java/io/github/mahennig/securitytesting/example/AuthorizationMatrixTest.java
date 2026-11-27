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
import io.github.mahennig.securitytesting.lib.authz.AuthzMatrix;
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

    /** Test user per identity column; ANONYMOUS sends no token. */
    private static final Map<String, String> USERS = Map.of("USER (alice)", ALICE, "ADMIN (carol)", CAROL);

    private static final String NOTE_JSON = "{\"title\":\"matrix\",\"content\":\"test\"}";

    static Stream<Arguments> matrix() {
        return AuthzMatrix.arguments(MATRIX);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("matrix")
    void endpointAnswersWithExpectedStatus(AuthzMatrix.Case testCase) {
        RequestSpecification request = given().contentType(ContentType.JSON).body(NOTE_JSON);
        String user = USERS.get(testCase.identity());
        if (user != null) {
            request.auth().oauth2(TestUsers.accessToken(user));
        }

        testCase.verify(request, path -> path.contains("{note}")
                ? path.replace("{note}", String.valueOf(createNoteOfAlice()))
                : path);
    }

    private static long createNoteOfAlice() {
        return given().auth().oauth2(TestUsers.accessToken(ALICE))
                .contentType(ContentType.JSON).body(NOTE_JSON)
                .when().post("/api/notes")
                .then().statusCode(201)
                .extract().jsonPath().getLong("id");
    }
}
