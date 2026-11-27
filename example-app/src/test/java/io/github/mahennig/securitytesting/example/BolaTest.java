package io.github.mahennig.securitytesting.example;

import static io.github.mahennig.securitytesting.example.support.TestUsers.ALICE;
import static io.github.mahennig.securitytesting.example.support.TestUsers.BOB;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.hasItem;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.github.mahennig.securitytesting.example.support.TestUsers;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;

/**
 * Broken Object Level Authorization / IDOR (OWASP API1:2023).
 * <p>
 * Decision: a note of another user is answered with {@code 404 Not Found}, exactly like a note
 * that does not exist. A {@code 403} would tell alice that note {@code id} exists, which lets an
 * attacker enumerate IDs. The tests therefore also check that both cases are indistinguishable.
 */
@QuarkusTest
class BolaTest {

    private static final String BOBS_TITLE = "bob's secret";
    private static final String BOBS_CONTENT = "only bob may see this";

    private long bobsNoteId;

    @BeforeEach
    void bobCreatesANote() {
        bobsNoteId = given().auth().oauth2(TestUsers.accessToken(BOB))
                .contentType(ContentType.JSON)
                .body("{\"title\":\"" + BOBS_TITLE + "\",\"content\":\"" + BOBS_CONTENT + "\"}")
                .when().post("/api/notes")
                .then().statusCode(201)
                .extract().jsonPath().getLong("id");
    }

    @Test
    void aliceCannotReadBobsNote() {
        given().auth().oauth2(TestUsers.accessToken(ALICE))
                .when().get("/api/notes/{id}", bobsNoteId)
                .then().statusCode(404);
    }

    @Test
    void aliceCannotUpdateBobsNote() {
        given().auth().oauth2(TestUsers.accessToken(ALICE))
                .contentType(ContentType.JSON)
                .body("{\"title\":\"hacked\",\"content\":\"by alice\"}")
                .when().put("/api/notes/{id}", bobsNoteId)
                .then().statusCode(404);

        assertBobsNoteIsUnchanged();
    }

    @Test
    void aliceCannotDeleteBobsNote() {
        given().auth().oauth2(TestUsers.accessToken(ALICE))
                .when().delete("/api/notes/{id}", bobsNoteId)
                .then().statusCode(404);

        assertBobsNoteIsUnchanged();
    }

    @Test
    void bobsNoteIsNotInAlicesList() {
        given().auth().oauth2(TestUsers.accessToken(ALICE))
                .when().get("/api/notes")
                .then().statusCode(200)
                .body("id", not(hasItem((int) bobsNoteId)));
    }

    @Test
    void foreignNoteIsIndistinguishableFromMissingNote() {
        String aliceToken = TestUsers.accessToken(ALICE);
        long missingId = Long.MAX_VALUE;

        Response foreign = given().auth().oauth2(aliceToken).when().get("/api/notes/{id}", bobsNoteId);
        Response missing = given().auth().oauth2(aliceToken).when().get("/api/notes/{id}", missingId);

        assertEquals(404, foreign.statusCode());
        assertEquals(missing.statusCode(), foreign.statusCode());
        assertEquals(missing.body().asString(), foreign.body().asString());
        assertEquals(missing.contentType(), foreign.contentType());
    }

    @Test
    void ownerStillHasFullAccess() {
        given().auth().oauth2(TestUsers.accessToken(BOB))
                .when().delete("/api/notes/{id}", bobsNoteId)
                .then().statusCode(204);

        given().auth().oauth2(TestUsers.accessToken(BOB))
                .when().get("/api/notes/{id}", bobsNoteId)
                .then().statusCode(404);
    }

    private void assertBobsNoteIsUnchanged() {
        given().auth().oauth2(TestUsers.accessToken(BOB))
                .when().get("/api/notes/{id}", bobsNoteId)
                .then().statusCode(200)
                .body("owner", equalTo(BOB))
                .body("title", equalTo(BOBS_TITLE))
                .body("content", equalTo(BOBS_CONTENT));
    }
}
