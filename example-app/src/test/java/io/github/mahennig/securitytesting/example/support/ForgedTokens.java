package io.github.mahennig.securitytesting.example.support;

import static io.restassured.RestAssured.given;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;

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

    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64URL_DECODER = Base64.getUrlDecoder();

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
        String signed = sign(claims);
        String payload = signed.split("\\.")[1];
        String header = B64URL.encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        return header + "." + payload + ".";
    }

    /** Returns the token with a different payload but the original signature. */
    public static String withReplacedPayload(String token, String find, String replace) {
        String[] parts = token.split("\\.");
        String json = new String(B64URL_DECODER.decode(parts[1]), StandardCharsets.UTF_8);
        if (!json.contains(find)) {
            throw new IllegalArgumentException("Payload does not contain " + find + ": " + json);
        }
        String tampered = B64URL.encodeToString(json.replace(find, replace).getBytes(StandardCharsets.UTF_8));
        return parts[0] + "." + tampered + "." + parts[2];
    }

    /** Returns the token with one bit of its signature flipped. */
    public static String withFlippedSignatureBit(String token) {
        String[] parts = token.split("\\.");
        byte[] signature = B64URL_DECODER.decode(parts[2]);
        signature[signature.length / 2] ^= 0x01;
        return parts[0] + "." + parts[1] + "." + B64URL.encodeToString(signature);
    }

    private static PrivateKey privateKey() {
        if (privateKey == null) {
            try {
                byte[] der = pemBody("keycloak/test-signing-key.pem");
                privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (Exception e) {
                throw new IllegalStateException("Cannot load test signing key", e);
            }
        }
        return privateKey;
    }

    /** Finds the {@code kid} Keycloak assigned to the imported test key by matching the RSA modulus. */
    private static String keyId() {
        if (keyId == null) {
            BigInteger modulus = testPublicKey().getModulus();
            List<Map<String, String>> keys = given()
                    .get(TestUsers.issuer() + "/protocol/openid-connect/certs")
                    .then().statusCode(200)
                    .extract().jsonPath().getList("keys");
            keyId = keys.stream()
                    .filter(key -> key.get("n") != null)
                    .filter(key -> new BigInteger(1, B64URL_DECODER.decode(key.get("n"))).equals(modulus))
                    .map(key -> key.get("kid"))
                    .findFirst()
                    .orElseThrow(() -> new IllegalStateException("Test signing key not found in realm JWKS"));
        }
        return keyId;
    }

    private static RSAPublicKey testPublicKey() {
        try (InputStream in = resource("keycloak/test-signing-cert.pem")) {
            X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
            return (RSAPublicKey) cert.getPublicKey();
        } catch (Exception e) {
            throw new IllegalStateException("Cannot load test signing certificate", e);
        }
    }

    private static byte[] pemBody(String path) throws IOException {
        try (InputStream in = resource(path)) {
            String pem = new String(in.readAllBytes(), StandardCharsets.US_ASCII);
            String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
            return Base64.getDecoder().decode(body);
        }
    }

    private static InputStream resource(String path) {
        InputStream in = Thread.currentThread().getContextClassLoader().getResourceAsStream(path);
        if (in == null) {
            throw new IllegalStateException("Missing test resource " + path);
        }
        return in;
    }
}
