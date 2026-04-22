package org.wso2.support.sample.adaptive.function.opentoken;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for OpenToken encoder/decoder.
 *
 * Canonical test vectors from IETF draft-smith-opentoken-02 Appendix, cross-referenced
 * with Crypt::OpenToken Perl reference implementation. All three vectors use:
 *   payload: "foo=bar\nbar=baz\n" (the canonical tokens use LF only, not CRLF)
 *   useDirectKey: true (keys are raw Base64-encoded bytes)
 *
 * Implementation notes discovered by validating against the canonical test vectors:
 * 1. The binary magic bytes are 'P','T','K' (0x50,0x54,0x4B), NOT 'O','T','K'.
 *    The spec document calls the format "OTK" but all implementations use 'PTK'.
 * 2. The payload line separator in canonical tokens is \n, not \r\n (encoder uses
 *    \r\n per spec; decoder accepts both).
 */
class OpenTokenTest {

    // Canonical test vectors
    private static final String PAYLOAD_FOO = "foo";
    private static final String PAYLOAD_BAR = "bar";
    private static final String PAYLOAD_BAR_KEY = "bar";
    private static final String PAYLOAD_BAZ = "baz";

    private static final String KEY_AES128 = "a66C9MvM8eY4qJKyCXKW+w==";
    private static final String TOKEN_AES128 =
            "UFRLAQK9THj0okLTUB663QrJFg5qA58IDhAb93ondvcx7sY6s44eszNqAAAga5W8Dc4XZwtsZ4qV3_lDI-Zn2_yadHHIhkGqNV5J9kw*";

    private static final String KEY_AES256 = "a66C9MvM8eY4qJKyCXKW+19PWDeuc3thDyuiumak+Dc=";
    private static final String TOKEN_AES256 =
            "UFRLAQEujlLGEvmVKDKyvL1vaZ27qMYhTxDSAZwtaufqUff7GQXTjvWBAAAgJJGPta7VOITap4uDZ_OkW_Kt4yYZ4BBQzw_NR2CNE-g*";

    private static final String KEY_3DES = "a66C9MvM8eY4qJKyCXKW+19PWDeuc3th";
    private static final String TOKEN_3DES =
            "UFRLAQNoCsuAwybXOSBpIc9ZvxQVx_3fhghqSjy-pNJpfgAAGGlGgJ79NhX43lLRXAb9Mp5unR7XFWopzw**";

    private final OpenTokenDecoder decoder = new OpenTokenDecoder();
    private final OpenTokenEncoder encoder = new OpenTokenEncoder();

    // -----------------------------------------------------------------------
    // 1. Canonical test vector decoding
    // -----------------------------------------------------------------------

    @Test
    void decodeCanonicalAes128() throws Exception {
        Map<String, String> payload = decoder.decode(TOKEN_AES128, KEY_AES128, true);
        assertEquals("bar", payload.get("foo"));
        assertEquals("baz", payload.get("bar"));
    }

    @Test
    void decodeCanonicalAes256() throws Exception {
        Map<String, String> payload = decoder.decode(TOKEN_AES256, KEY_AES256, true);
        assertEquals("bar", payload.get("foo"));
        assertEquals("baz", payload.get("bar"));
    }

    @Test
    void decodeCanonical3Des() throws Exception {
        Map<String, String> payload = decoder.decode(TOKEN_3DES, KEY_3DES, true);
        assertEquals("bar", payload.get("foo"));
        assertEquals("baz", payload.get("bar"));
    }

    // -----------------------------------------------------------------------
    // 2. Round-trip: encode -> decode for each cipher suite
    // -----------------------------------------------------------------------

    @Test
    void roundTripAes128() throws Exception {
        Map<String, String> original = samplePayload();
        String token = encoder.encode(KEY_AES128, 2, original, true);
        Map<String, String> decoded = decoder.decode(token, KEY_AES128, true);
        assertEquals(original, decoded);
    }

    @Test
    void roundTripAes256() throws Exception {
        Map<String, String> original = samplePayload();
        String token = encoder.encode(KEY_AES256, 1, original, true);
        Map<String, String> decoded = decoder.decode(token, KEY_AES256, true);
        assertEquals(original, decoded);
    }

    @Test
    void roundTrip3Des() throws Exception {
        Map<String, String> original = samplePayload();
        String token = encoder.encode(KEY_3DES, 3, original, true);
        Map<String, String> decoded = decoder.decode(token, KEY_3DES, true);
        assertEquals(original, decoded);
    }

    @Test
    void roundTripPasswordDerived() throws Exception {
        Map<String, String> original = samplePayload();
        String password = "mySharedSecret";
        String token = encoder.encode(password, 2, original, false);
        Map<String, String> decoded = decoder.decode(token, password, false);
        assertEquals(original, decoded);
    }

    // -----------------------------------------------------------------------
    // 3. HMAC tampering: flipping a byte must cause HMAC failure
    // -----------------------------------------------------------------------

    @Test
    void hmacTamperingDetected() throws Exception {
        Map<String, String> payload = samplePayload();
        String token = encoder.encode(KEY_AES128, 2, payload, true);

        // Decode to raw bytes, flip a byte in the encrypted payload area (last byte),
        // re-encode to OTK Base64 and expect HMAC failure.
        String b64 = token.replace('*', '=').replace('-', '+').replace('_', '/');
        byte[] raw = java.util.Base64.getDecoder().decode(b64);
        raw[raw.length - 1] ^= 0xFF; // flip last byte
        String tampered = java.util.Base64.getEncoder().encodeToString(raw)
                .replace('+', '-').replace('/', '_').replace('=', '*');

        assertThrows(SecurityException.class, () -> decoder.decode(tampered, KEY_AES128, true));
    }

    // -----------------------------------------------------------------------
    // 4. Base64 quirks: OTK variant encoding
    // -----------------------------------------------------------------------

    @Test
    void otkBase64HasNoStandardPadding() throws Exception {
        Map<String, String> payload = samplePayload();
        String token = encoder.encode(KEY_AES128, 2, payload, true);
        assertFalse(token.contains("="), "OTK token must not contain '=' padding");
        assertFalse(token.contains("+"), "OTK token must not contain '+'");
        assertFalse(token.contains("/"), "OTK token must not contain '/'");
    }

    @Test
    void canonicalTokensUseStar() {
        assertTrue(TOKEN_AES128.endsWith("*"), "AES-128 canonical token should end with '*'");
        assertTrue(TOKEN_AES256.endsWith("*"), "AES-256 canonical token should end with '*'");
        assertTrue(TOKEN_3DES.endsWith("**"), "3DES canonical token should end with '**'");
    }

    // -----------------------------------------------------------------------
    // 5. Payload fields: verify standard timestamps are ISO 8601
    // -----------------------------------------------------------------------

    @Test
    void encodedPayloadContainsTimestamps() throws Exception {
        Map<String, String> inputPayload = new LinkedHashMap<String, String>();
        inputPayload.put("subject", "testuser");
        inputPayload.put("not-before", "2024-01-01T00:00:00Z");
        inputPayload.put("not-on-or-after", "2024-01-01T00:05:00Z");
        inputPayload.put("renew-until", "2024-01-01T00:05:00Z");

        String token = encoder.encode(KEY_AES128, 2, inputPayload, true);
        Map<String, String> decoded = decoder.decode(token, KEY_AES128, true);

        assertEquals("testuser", decoded.get("subject"));
        assertEquals("2024-01-01T00:00:00Z", decoded.get("not-before"));
        assertEquals("2024-01-01T00:05:00Z", decoded.get("not-on-or-after"));
        assertEquals("2024-01-01T00:05:00Z", decoded.get("renew-until"));
    }

    @Test
    void iso8601Format() {
        // Verify the timestamp pattern we use is parseable
        java.text.SimpleDateFormat sdf = new java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'");
        sdf.setTimeZone(java.util.TimeZone.getTimeZone("UTC"));
        String formatted = sdf.format(new java.util.Date(0));
        assertEquals("1970-01-01T00:00:00Z", formatted);
    }

    // -----------------------------------------------------------------------
    // 6. ZLIB round-trip
    // -----------------------------------------------------------------------

    @Test
    void zlibRoundTrip() throws Exception {
        byte[] input = "Hello, OpenToken! This is a test payload for ZLIB compression.".getBytes("UTF-8");
        byte[] compressed = encoder.zlibCompress(input);

        java.util.zip.Inflater inflater = new java.util.zip.Inflater();
        inflater.setInput(compressed);
        byte[] output = new byte[input.length * 4];
        int len = inflater.inflate(output);
        inflater.end();

        assertArrayEquals(input, java.util.Arrays.copyOf(output, len));
    }

    // -----------------------------------------------------------------------
    // 7. Null cipher round-trip
    // -----------------------------------------------------------------------

    @Test
    void roundTripNullCipher() throws Exception {
        Map<String, String> original = samplePayload();
        String token = encoder.encode("", 0, original, false);
        Map<String, String> decoded = decoder.decode(token, "", false);
        assertEquals(original, decoded);
    }

    // -----------------------------------------------------------------------
    // 8. Payload with '=' in value (delimiter handling)
    // -----------------------------------------------------------------------

    @Test
    void payloadValueContainsEquals() throws Exception {
        Map<String, String> original = new LinkedHashMap<String, String>();
        original.put("subject", "user@example.com");
        original.put("token", "abc=def=ghi");

        String token = encoder.encode(KEY_AES128, 2, original, true);
        Map<String, String> decoded = decoder.decode(token, KEY_AES128, true);

        assertEquals("user@example.com", decoded.get("subject"));
        assertEquals("abc=def=ghi", decoded.get("token"));
    }

    // -----------------------------------------------------------------------
    // Helper
    // -----------------------------------------------------------------------

    private Map<String, String> samplePayload() {
        Map<String, String> payload = new LinkedHashMap<String, String>();
        payload.put("foo", "bar");
        payload.put("bar", "baz");
        return payload;
    }
}
