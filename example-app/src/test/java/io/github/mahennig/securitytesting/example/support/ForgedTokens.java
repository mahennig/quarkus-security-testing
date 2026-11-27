package io.github.mahennig.securitytesting.example.support;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import io.github.mahennig.securitytesting.lib.tokens.JwtTampering;
import io.github.mahennig.securitytesting.lib.tokens.TestKeys;
import io.smallrye.jwt.algorithm.SignatureAlgorithm;
import io.smallrye.jwt.build.Jwt;
import io.smallrye.jwt.build.JwtClaimsBuilder;

/**
 * Builds access tokens with arbitrary claims for negative tests.
 * <p>
 * Tokens are signed with the test-only RSA key that the test realm imports as its active signing
 * key ({@code src/test/resources/keycloak/test-signing-key.pem}). A token from {@link #valid(String, String...)}
 * is therefore indistinguishable from a Keycloak token, so a rejected variant proves that the
 * application checks that particular claim, not just the signature.
 * <p>
 * Never use this key outside of tests.
 */
public final class ForgedTokens {

    public static final String AUDIENCE = "notes-api";

    private static volatile PrivateKey privateKey;
    private static volatile String keyId;

    private ForgedTokens() {
    }

    /** Claims of a valid access token for {@code username} as Keycloak would issue it. */
    public static JwtClaimsBuilder valid(String username, String... roles) {
        Instant now = Instant.now();
        return Jwt.claims()
                .issuer(TestUsers.issuer())
                .audience(AUDIENCE)
                .subject("forged-" + username)
                .preferredUserName(username)
                .claim("azp", AUDIENCE)
                .claim("typ", "Bearer")
                .claim("realm_access", Map.of("roles", List.of(roles)))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(300));
    }

    /** Signs the claims with the realm's test signing key and the realm's key ID. */
    public static String sign(JwtClaimsBuilder claims) {
        return claims.jws()
                .algorithm(SignatureAlgorithm.RS256)
                .keyId(keyId())
                .sign(privateKey());
    }

    /** An unsecured JWT ({@code "alg": "none"}, empty signature) with the given claims. */
    public static String unsigned(JwtClaimsBuilder claims) {
        return JwtTampering.unsignedCopy(sign(claims));
    }

    /** The {@code kid} Keycloak assigned to the imported test key. */
    public static String keyId() {
        if (keyId == null) {
            keyId = TestKeys.keyIdFromJwks(TestUsers.issuer() + "/protocol/openid-connect/certs",
                    TestKeys.rsaPublicKeyFromCertificatePem(resource("keycloak/test-signing-cert.pem")));
        }
        return keyId;
    }

    private static PrivateKey privateKey() {
        if (privateKey == null) {
            privateKey = TestKeys.rsaPrivateKeyFromPem(resource("keycloak/test-signing-key.pem"));
        }
        return privateKey;
    }

    private static String resource(String path) {
        try (InputStream in = Thread.currentThread().getContextClassLoader().getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("Missing test resource " + path);
            }
            return new String(in.readAllBytes(), StandardCharsets.US_ASCII);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
