package org.wso2.support.sample.adaptive.function.opentoken;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.zip.Deflater;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encodes payload maps into OpenToken strings per IETF draft-smith-opentoken-02.
 *
 * HMAC computation follows the Perl Crypt::OpenToken reference implementation:
 *   HMAC-SHA1(key): version(1) + cipher(1) + iv + plaintext_uncompressed
 * The payload length bytes described in spec section 3.1 step 3 are NOT included.
 *
 * Base64 encoding uses OTK variant: '+' -> '-', '/' -> '_', '=' -> '*'
 */
public class OpenTokenEncoder {

    // The actual binary magic bytes used by all OpenToken implementations are 'PTK' (0x50, 0x54, 0x4B).
    // The spec document refers to these as "OTK" in prose, but the canonical IETF test vectors
    // and the Perl/Java reference implementations all use 'PTK' in the binary token.
    private static final byte[] OTK_LITERAL = {'P', 'T', 'K'};
    private static final byte VERSION = 1;

    /**
     * Encodes a payload map into an OpenToken string.
     *
     * @param password       shared secret (UTF-8) or Base64-encoded raw key if useDirectKey=true
     * @param cipherSuiteId  cipher suite ID (0=null, 1=AES-256, 2=AES-128, 3=3DES)
     * @param payload        ordered key-value pairs; subject should be first
     * @param useDirectKey   if true, password is Base64-decoded directly to key bytes
     * @return OTK-Base64 encoded token string
     * @throws Exception on any crypto or encoding failure
     */
    public String encode(String password, int cipherSuiteId, Map<String, String> payload, boolean useDirectKey)
            throws Exception {
        CipherSuite cs = CipherSuite.fromId(cipherSuiteId);

        // 1. Derive key
        byte[] key = deriveKey(password, cs, useDirectKey);

        // 2. Generate random IV
        byte[] iv = new byte[cs.getIvLength()];
        if (cs.getIvLength() > 0) {
            new SecureRandom().nextBytes(iv);
        }

        // 3. Build plaintext payload: "key=value\r\n" per entry
        byte[] plaintext = buildPlaintext(payload);

        // 4. Compute HMAC-SHA1 over: version + cipher + iv + plaintext (NO payload length)
        byte[] hmac = computeHmac(key, cipherSuiteId, iv, plaintext, cs);

        // 5. ZLIB compress plaintext (RFC 1950)
        byte[] compressed = zlibCompress(plaintext);

        // 6. Encrypt compressed payload
        byte[] encrypted;
        if (cs == CipherSuite.NULL_CIPHER) {
            encrypted = compressed;
        } else {
            Cipher cipher = Cipher.getInstance(cs.getTransformation());
            cipher.init(Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(key, cs.getAlgorithm()),
                    new IvParameterSpec(iv));
            encrypted = cipher.doFinal(compressed);
        }

        // 7. Pack binary token
        // Layout: OTK(3) + version(1) + cipher(1) + hmac(20) + ivLen(1) + iv + keyInfoLen(1) + payloadLen(2) + encrypted
        int totalLength = 3 + 1 + 1 + 20 + 1 + iv.length + 1 + 2 + encrypted.length;
        ByteBuffer buf = ByteBuffer.allocate(totalLength);
        buf.order(ByteOrder.BIG_ENDIAN);
        buf.put(OTK_LITERAL);
        buf.put(VERSION);
        buf.put((byte) cipherSuiteId);
        buf.put(hmac);
        buf.put((byte) iv.length);
        buf.put(iv);
        buf.put((byte) 0);                       // Key Info length: 0 (no embedded key info)
        buf.putShort((short) encrypted.length);  // Payload length: big-endian uint16
        buf.put(encrypted);

        // 8. OTK-specific Base64: standard Base64 with '+' -> '-', '/' -> '_', '=' -> '*'
        return toOtkBase64(buf.array());
    }

    private byte[] deriveKey(String password, CipherSuite cs, boolean useDirectKey) throws Exception {
        if (cs == CipherSuite.NULL_CIPHER) {
            return new byte[0];
        }
        if (useDirectKey) {
            byte[] rawKey = Base64.getDecoder().decode(password);
            if (rawKey.length < cs.getKeyLength()) {
                throw new IllegalArgumentException(
                        "Direct key too short: need " + cs.getKeyLength() + " bytes, got " + rawKey.length);
            }
            return Arrays.copyOf(rawKey, cs.getKeyLength());
        }
        // SHA-1 key derivation: hash password, truncate/pad to key length
        byte[] sha1 = MessageDigest.getInstance("SHA-1")
                .digest(password.getBytes(StandardCharsets.UTF_8));
        if (sha1.length >= cs.getKeyLength()) {
            return Arrays.copyOf(sha1, cs.getKeyLength());
        }
        // SHA-1 is 20 bytes; 3DES needs 24. Fall back to SHA-256 and truncate.
        byte[] sha256 = MessageDigest.getInstance("SHA-256")
                .digest(password.getBytes(StandardCharsets.UTF_8));
        return Arrays.copyOf(sha256, cs.getKeyLength());
    }

    private byte[] buildPlaintext(Map<String, String> payload) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : payload.entrySet()) {
            sb.append(entry.getKey()).append('=').append(entry.getValue()).append("\r\n");
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private byte[] computeHmac(byte[] key, int cipherSuiteId, byte[] iv, byte[] plaintext, CipherSuite cs)
            throws Exception {
        if (cs == CipherSuite.NULL_CIPHER) {
            // NULL cipher: plain SHA-1 (no key)
            MessageDigest digest = MessageDigest.getInstance("SHA-1");
            digest.update(VERSION);
            digest.update((byte) cipherSuiteId);
            // iv is empty for NULL cipher, so nothing to feed
            digest.update(plaintext);
            return digest.digest();
        }
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        mac.update(VERSION);
        mac.update((byte) cipherSuiteId);
        if (iv.length > 0) {
            mac.update(iv);
        }
        // key_info is empty (key_len=0), so nothing here
        mac.update(plaintext);
        return mac.doFinal();
    }

    public byte[] zlibCompress(byte[] data) {
        Deflater deflater = new Deflater(); // nowrap=false → ZLIB format (RFC 1950)
        deflater.setInput(data);
        deflater.finish();
        ByteArrayOutputStream baos = new ByteArrayOutputStream(data.length);
        byte[] buffer = new byte[1024];
        while (!deflater.finished()) {
            int count = deflater.deflate(buffer);
            baos.write(buffer, 0, count);
        }
        deflater.end();
        return baos.toByteArray();
    }

    private String toOtkBase64(byte[] data) {
        String b64 = Base64.getEncoder().encodeToString(data);
        // Replace URL-unsafe chars
        b64 = b64.replace('+', '-').replace('/', '_');
        // Replace '=' padding with '*'
        int eqStart = b64.indexOf('=');
        if (eqStart >= 0) {
            StringBuilder sb = new StringBuilder(b64.substring(0, eqStart));
            for (int i = eqStart; i < b64.length(); i++) {
                sb.append('*');
            }
            b64 = sb.toString();
        }
        return b64;
    }
}
