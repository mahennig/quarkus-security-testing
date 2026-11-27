package io.github.mahennig.securitytesting.lib.tokens;

import static io.restassured.RestAssured.given;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Loads test signing keys and finds the key ID an identity provider assigned to them.
 * <p>
 * Use these only with keys that exist solely for tests.
 */
public final class TestKeys {

    private TestKeys() {
    }

    /** RSA private key from a PKCS#8 PEM ({@code -----BEGIN PRIVATE KEY-----}). */
    public static PrivateKey rsaPrivateKeyFromPem(String pem) {
        try {
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pemBody(pem)));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Not a PKCS#8 RSA private key", e);
        }
    }

    /** RSA public key from an X.509 certificate PEM. */
    public static RSAPublicKey rsaPublicKeyFromCertificatePem(String pem) {
        try {
            X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
            return (RSAPublicKey) certificate.getPublicKey();
        } catch (GeneralSecurityException | ClassCastException e) {
            throw new IllegalArgumentException("Not an X.509 certificate with an RSA key", e);
        }
    }

    /**
     * Fetches a JWKS document and returns the {@code kid} of the RSA key with the same modulus as
     * {@code publicKey}.
     */
    public static String keyIdFromJwks(String jwksUrl, RSAPublicKey publicKey) {
        List<Map<String, String>> keys = given().get(jwksUrl)
                .then().statusCode(200)
                .extract().jsonPath().getList("keys");
        return keys.stream()
                .filter(key -> key.get("n") != null)
                .filter(key -> new BigInteger(1, Base64.getUrlDecoder().decode(key.get("n")))
                        .equals(publicKey.getModulus()))
                .map(key -> key.get("kid"))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("Key not found in JWKS " + jwksUrl));
    }

    private static byte[] pemBody(String pem) {
        String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }
}
