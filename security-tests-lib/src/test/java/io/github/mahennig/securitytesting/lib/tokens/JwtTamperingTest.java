package io.github.mahennig.securitytesting.lib.tokens;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.junit.jupiter.api.Test;

class JwtTamperingTest {

    private static final String TOKEN = part("{\"alg\":\"RS256\",\"kid\":\"k1\"}") + "."
            + part("{\"sub\":\"alice\",\"roles\":[\"user\"]}") + "."
            + Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[] { 1, 2, 3, 4 });

    @Test
    void unsignedCopyUsesAlgNoneAndAnEmptySignature() {
        String unsigned = JwtTampering.unsignedCopy(TOKEN);

        assertEquals("{\"alg\":\"none\",\"typ\":\"JWT\"}", JwtTampering.header(unsigned));
        assertEquals(JwtTampering.payload(TOKEN), JwtTampering.payload(unsigned));
        assertTrue(unsigned.endsWith("."));
    }

    @Test
    void replacedPayloadKeepsHeaderAndSignature() {
        String tampered = JwtTampering.withReplacedPayload(TOKEN, "\"user\"", "\"admin\"");

        assertEquals("{\"sub\":\"alice\",\"roles\":[\"admin\"]}", JwtTampering.payload(tampered));
        assertEquals(TOKEN.split("\\.")[0], tampered.split("\\.")[0]);
        assertEquals(TOKEN.split("\\.")[2], tampered.split("\\.")[2]);
    }

    @Test
    void replacingMissingTextFails() {
        assertThrows(IllegalArgumentException.class, () -> JwtTampering.withReplacedPayload(TOKEN, "carol", "x"));
    }

    @Test
    void flippedSignatureDiffersOnlyInTheSignature() {
        String tampered = JwtTampering.withFlippedSignatureBit(TOKEN);

        assertNotEquals(TOKEN, tampered);
        assertEquals(TOKEN.substring(0, TOKEN.lastIndexOf('.')), tampered.substring(0, tampered.lastIndexOf('.')));
    }

    @Test
    void rejectsTokensThatAreNotCompactJws() {
        assertThrows(IllegalArgumentException.class, () -> JwtTampering.unsignedCopy("abc.def"));
    }

    private static String part(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
}
