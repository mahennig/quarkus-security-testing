package io.github.mahennig.securitytesting.example;

import static io.github.mahennig.securitytesting.example.support.TestUsers.ALICE;
import static io.github.mahennig.securitytesting.example.support.TestUsers.BOB;
import static io.github.mahennig.securitytesting.example.support.TestUsers.CAROL;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.equalTo;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

import io.github.mahennig.securitytesting.example.support.ForgedTokens;
import io.github.mahennig.securitytesting.example.support.TestUsers;
import io.quarkus.test.junit.QuarkusTest;

/**
 * Positive controls for the token helpers. If these fail, the negative tests that build on the
 * helpers would pass for the wrong reason.
 */
@QuarkusTest
class TokenHelpersTest {

    @ParameterizedTest(name = "{0} has role {1}")
    @CsvSource({
            ALICE + ", user",
            BOB + ",   user",
            CAROL + ", admin",
    })
    void keycloakTokensCarryTheRealmRoles(String user, String role) {
        given().auth().oauth2(TestUsers.accessToken(user))
                .when().get("/api/me")
                .then().statusCode(200)
                .body("username", equalTo(user))
                .body("roles", contains(role));
    }

    @Test
    void tokenSignedWithTheTestRealmKeyIsAccepted() {
        String token = ForgedTokens.sign(ForgedTokens.valid(ALICE, "user"));

        given().auth().oauth2(token)
                .when().get("/api/me")
                .then().statusCode(200)
                .body("username", equalTo(ALICE))
                .body("roles", contains("user"));
    }
}
