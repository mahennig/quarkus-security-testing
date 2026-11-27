package io.github.mahennig.securitytesting.example.support;

import io.quarkus.test.keycloak.client.KeycloakTestClient;

/**
 * Real access tokens from the Keycloak test realm (password grant via {@link KeycloakTestClient}).
 * Users and passwords are defined in {@code src/test/resources/keycloak/notes-realm.json}.
 */
public final class TestUsers {

    /** Role {@code user}. */
    public static final String ALICE = "alice";
    /** Role {@code user}. */
    public static final String BOB = "bob";
    /** Role {@code admin}. */
    public static final String CAROL = "carol";

    private static final KeycloakTestClient KEYCLOAK = new KeycloakTestClient();

    private TestUsers() {
    }

    /** Fresh access token for the given test user (the password equals the user name). */
    public static String accessToken(String username) {
        return KEYCLOAK.getAccessToken(username);
    }

    /** Realm URL of the Keycloak started by Dev Services; this is also the expected {@code iss}. */
    public static String issuer() {
        return KEYCLOAK.getAuthServerUrl();
    }
}
