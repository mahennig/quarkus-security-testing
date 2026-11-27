package io.github.mahennig.securitytesting.lib.tokens;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Manipulations of compact JWS tokens ({@code header.payload.signature}) for negative tests.
 */
public final class JwtTampering {

    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64URL_DECODER = Base64.getUrlDecoder();

    private JwtTampering() {
    }

    /** Same payload, but header {@code {"alg":"none","typ":"JWT"}} and an empty signature. */
    public static String unsignedCopy(String token) {
        String[] parts = split(token);
        String header = encode("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        return header + "." + parts[1] + ".";
    }

    /** Replaces text in the decoded payload and keeps the original signature. */
    public static String withReplacedPayload(String token, String find, String replace) {
        String[] parts = split(token);
        String payload = decode(parts[1]);
        if (!payload.contains(find)) {
            throw new IllegalArgumentException("Payload does not contain " + find + ": " + payload);
        }
        return parts[0] + "." + encode(payload.replace(find, replace)) + "." + parts[2];
    }

    /** Flips one bit in the middle of the signature. */
    public static String withFlippedSignatureBit(String token) {
        String[] parts = split(token);
        byte[] signature = B64URL_DECODER.decode(parts[2]);
        if (signature.length == 0) {
            throw new IllegalArgumentException("Token has no signature");
        }
        signature[signature.length / 2] ^= 0x01;
        return parts[0] + "." + parts[1] + "." + B64URL.encodeToString(signature);
    }

    /** The decoded JSON header. */
    public static String header(String token) {
        return decode(split(token)[0]);
    }

    /** The decoded JSON payload. */
    public static String payload(String token) {
        return decode(split(token)[1]);
    }

    private static String[] split(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("Not a compact JWS: expected 3 parts but got " + parts.length);
        }
        return parts;
    }

    private static String encode(String json) {
        return B64URL.encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String decode(String part) {
        return new String(B64URL_DECODER.decode(part), StandardCharsets.UTF_8);
    }
}
