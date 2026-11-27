package io.github.mahennig.securitytesting.example;

import static io.github.mahennig.securitytesting.example.support.TestUsers.ALICE;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Named.named;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.time.Instant;
import java.util.function.Supplier;
import java.util.stream.Stream;

import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.mahennig.securitytesting.example.support.ForgedTokens;
import io.github.mahennig.securitytesting.example.support.TestUsers;
import io.github.mahennig.securitytesting.lib.tokens.JwtTampering;
import io.quarkus.test.junit.QuarkusTest;
import io.smallrye.jwt.algorithm.SignatureAlgorithm;

/**
 * Token validation (OWASP API2:2023, Broken Authentication).
 * <p>
 * Apart from the deliberately broken part, every token is a correct access token for alice:
 * the claims-based cases are signed with the realm's real signing key (see {@link ForgedTokens}),
 * so a 401 can only come from the check under test. The first case is the positive control.
 */
@QuarkusTest
class TokenValidationTest {

    static Stream<Arguments> tokens() {
        return Stream.of(
                Arguments.of(token("control: valid token signed with the realm key",
                        () -> ForgedTokens.sign(ForgedTokens.valid(ALICE, "user"))), 200),
                Arguments.of(token("control: real Keycloak token",
                        () -> TestUsers.accessToken(ALICE)), 200),

                Arguments.of(token("expired (exp 10 minutes ago)",
                        () -> ForgedTokens.sign(ForgedTokens.valid(ALICE, "user")
                                .issuedAt(Instant.now().minusSeconds(900))
                                .expiresAt(Instant.now().minusSeconds(600)))), 401),
                Arguments.of(token("wrong audience",
                        () -> ForgedTokens.sign(ForgedTokens.valid(ALICE, "user").audience("another-api"))), 401),
                Arguments.of(token("no audience",
                        () -> ForgedTokens.sign(ForgedTokens.valid(ALICE, "user").remove("aud"))), 401),
                Arguments.of(token("wrong issuer",
                        () -> ForgedTokens.sign(ForgedTokens.valid(ALICE, "user")
                                .issuer("https://attacker.example.org/realms/notes"))), 401),

                Arguments.of(token("payload changed after signing (alice -> admin role)",
                        () -> JwtTampering.withReplacedPayload(ForgedTokens.sign(ForgedTokens.valid(ALICE, "user")),
                                "\"roles\":[\"user\"]", "\"roles\":[\"admin\"]")), 401),
                Arguments.of(token("one bit of the signature flipped",
                        () -> JwtTampering.withFlippedSignatureBit(TestUsers.accessToken(ALICE))), 401),
                Arguments.of(token("signed with an unknown key but the realm's kid",
                        () -> ForgedTokens.valid(ALICE, "user").jws()
                                .algorithm(SignatureAlgorithm.RS256)
                                .keyId(ForgedTokens.keyId())
                                .sign(unknownRsaKey())), 401),
                Arguments.of(token("alg: none (unsigned)",
                        () -> ForgedTokens.unsigned(ForgedTokens.valid(ALICE, "user"))), 401),
                Arguments.of(token("alg confusion: HS256 with the realm's kid",
                        () -> ForgedTokens.valid(ALICE, "user").jws()
                                .algorithm(SignatureAlgorithm.HS256)
                                .keyId(ForgedTokens.keyId())
                                .sign(new SecretKeySpec("0123456789abcdef0123456789abcdef"
                                        .getBytes(StandardCharsets.UTF_8), "HmacSHA256"))), 401));
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @MethodSource("tokens")
    void tokenIsAcceptedOnlyIfFullyValid(Supplier<String> token, int expectedStatus) {
        given().auth().oauth2(token.get())
                .when().get("/api/me")
                .then().statusCode(expectedStatus);
    }

    private static Named<Supplier<String>> token(String description, Supplier<String> token) {
        return named(description, token);
    }

    private static PrivateKey unknownRsaKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair().getPrivate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
