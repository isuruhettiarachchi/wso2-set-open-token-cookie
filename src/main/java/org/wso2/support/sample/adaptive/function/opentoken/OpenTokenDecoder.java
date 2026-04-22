package org.wso2.support.sample.adaptive.function.opentoken;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Decodes OpenToken strings per IETF draft-smith-opentoken-02.
 * Used for testing only; not deployed to the OSGi bundle at runtime.
 */
public class OpenTokenDecoder {

    /**
     * Decodes an OTK-Base64 token string and returns the payload key-value map.
     *
     * @param token        OTK-Base64 encoded token
     * @param password     shared secret or Base64-encoded raw key if useDirectKey=true
     * @param useDirectKey if true, password is Base64-decoded directly to key bytes
     * @return decoded payload map
     * @throws Exception on HMAC mismatch, decryption failure, or malformed token
     */
    public Map<String, String> decode(String token, String password, boolean useDirectKey) throws Exception {
        // 1. Reverse OTK Base64: '*' -> '=', '-' -> '+', '_' -> '/'
        String b64 = token.replace('*', '=').replace('-', '+').replace('_', '/');
        byte[] raw = Base64.getDecoder().decode(b64);

        ByteBuffer buf = ByteBuffer.wrap(raw);

        // 2. Parse header
        byte[] magic = new byte[3];
        buf.get(magic);
        // The binary magic is 'PTK' (0x50, 0x54, 0x4B); the spec prose says 'OTK' but all
        // reference implementations and the canonical IETF test vectors use 'PTK'.
        if (magic[0] != 'P' || magic[1] != 'T' || magic[2] != 'K') {
            throw new IllegalArgumentException("Not an OpenToken: expected PTK magic bytes, got "
                    + (char) magic[0] + (char) magic[1] + (char) magic[2]);
        }
        byte version = buf.get();
        if (version != 1) {
            throw new IllegalArgumentException("Unsupported OpenToken version: " + version);
        }
        int cipherSuiteId = buf.get() & 0xFF;
        CipherSuite cs = CipherSuite.fromId(cipherSuiteId);

        byte[] storedHmac = new byte[20];
        buf.get(storedHmac);

        int ivLen = buf.get() & 0xFF;
        byte[] iv = new byte[ivLen];
        buf.get(iv);

        int keyInfoLen = buf.get() & 0xFF;
        byte[] keyInfo = new byte[keyInfoLen];
        buf.get(keyInfo);

        int payloadLen = buf.getShort() & 0xFFFF;
        byte[] encrypted = new byte[payloadLen];
        buf.get(encrypted);

        // 3. Derive key
        byte[] key = deriveKey(password, cs, useDirectKey);

        // 4. Decrypt — a padding failure means the ciphertext was tampered; surface as SecurityException
        byte[] compressed;
        if (cs == CipherSuite.NULL_CIPHER) {
            compressed = encrypted;
        } else {
            try {
                Cipher cipher = Cipher.getInstance(cs.getTransformation());
                cipher.init(Cipher.DECRYPT_MODE,
                        new SecretKeySpec(key, cs.getAlgorithm()),
                        new IvParameterSpec(iv));
                compressed = cipher.doFinal(encrypted);
            } catch (javax.crypto.BadPaddingException | javax.crypto.IllegalBlockSizeException e) {
                throw new SecurityException("OpenToken decryption failed (token may be tampered): " + e.getMessage());
            }
        }

        // 5. Decompress
        byte[] plaintext = zlibDecompress(compressed);

        // 6. Verify HMAC: version + cipher + iv + plaintext (uncompressed)
        byte[] computedHmac = computeHmac(key, version, cipherSuiteId, iv, plaintext, cs);
        if (!MessageDigest.isEqual(storedHmac, computedHmac)) {
            throw new SecurityException("OpenToken HMAC verification failed");
        }

        // 7. Parse payload: "key=value\r\n" lines
        return parsePayload(plaintext);
    }

    private byte[] deriveKey(String password, CipherSuite cs, boolean useDirectKey) throws Exception {
        if (cs == CipherSuite.NULL_CIPHER) {
            return new byte[0];
        }
        if (useDirectKey) {
            byte[] rawKey = Base64.getDecoder().decode(password);
            return Arrays.copyOf(rawKey, cs.getKeyLength());
        }
        byte[] sha1 = MessageDigest.getInstance("SHA-1")
                .digest(password.getBytes(StandardCharsets.UTF_8));
        if (sha1.length >= cs.getKeyLength()) {
            return Arrays.copyOf(sha1, cs.getKeyLength());
        }
        byte[] sha256 = MessageDigest.getInstance("SHA-256")
                .digest(password.getBytes(StandardCharsets.UTF_8));
        return Arrays.copyOf(sha256, cs.getKeyLength());
    }

    private byte[] computeHmac(byte[] key, byte version, int cipherSuiteId, byte[] iv, byte[] plaintext,
                                CipherSuite cs) throws Exception {
        if (cs == CipherSuite.NULL_CIPHER) {
            MessageDigest digest = MessageDigest.getInstance("SHA-1");
            digest.update(version);
            digest.update((byte) cipherSuiteId);
            digest.update(plaintext);
            return digest.digest();
        }
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        mac.update(version);
        mac.update((byte) cipherSuiteId);
        if (iv.length > 0) {
            mac.update(iv);
        }
        mac.update(plaintext);
        return mac.doFinal();
    }

    private byte[] zlibDecompress(byte[] data) throws DataFormatException {
        Inflater inflater = new Inflater(); // nowrap=false → expects ZLIB header
        inflater.setInput(data);
        ByteArrayOutputStream baos = new ByteArrayOutputStream(data.length * 3);
        byte[] buffer = new byte[1024];
        while (!inflater.finished()) {
            int count = inflater.inflate(buffer);
            if (count == 0 && !inflater.finished()) {
                throw new DataFormatException("Inflater stalled before finishing");
            }
            baos.write(buffer, 0, count);
        }
        inflater.end();
        return baos.toByteArray();
    }

    private Map<String, String> parsePayload(byte[] plaintext) {
        String text = new String(plaintext, StandardCharsets.UTF_8);
        Map<String, String> map = new LinkedHashMap<String, String>();
        // Split on \n and strip trailing \r to handle both \r\n and \n line endings.
        // The canonical IETF test vectors use \n; the spec says \r\n — accept both.
        String[] lines = text.split("\n", -1);
        for (String line : lines) {
            if (line.endsWith("\r")) {
                line = line.substring(0, line.length() - 1);
            }
            if (line.isEmpty()) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String key = line.substring(0, eq);
            String value = line.substring(eq + 1);
            map.put(key, value);
        }
        return map;
    }
}
