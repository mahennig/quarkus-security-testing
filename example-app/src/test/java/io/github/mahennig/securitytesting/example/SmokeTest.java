package io.github.mahennig.securitytesting.example;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;

import org.junit.jupiter.api.Test;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.keycloak.client.KeycloakTestClient;

/**
 * Smoke test against a real Keycloak started by Dev Services.
 */
@QuarkusTest
class SmokeTest {

    private final KeycloakTestClient keycloak = new KeycloakTestClient();

    @Test
    void publicEndpointIsReachableWithoutToken() {
        given().when().get("/api/public/info")
                .then().statusCode(200).body("status", equalTo("ok"));
    }

    @Test
    void meRequiresAToken() {
        given().when().get("/api/me").then().statusCode(401);
    }

    @Test
    void meReturnsTheCallerFromTheKeycloakToken() {
        given().auth().oauth2(keycloak.getAccessToken("alice"))
                .when().get("/api/me")
                .then().statusCode(200)
                .body("username", equalTo("alice"))
                .body("roles", hasItem("user"));
    }
}
