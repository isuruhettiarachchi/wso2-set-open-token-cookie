package org.wso2.support.sample.adaptive.function.opentoken;

public enum CipherSuite {
    NULL_CIPHER(0, null, null, 0, 0),
    AES_256_CBC(1, "AES/CBC/PKCS5Padding", "AES", 32, 16),
    AES_128_CBC(2, "AES/CBC/PKCS5Padding", "AES", 16, 16),
    DES3_168_CBC(3, "DESede/CBC/PKCS5Padding", "DESede", 24, 8);

    private final int id;
    private final String transformation;
    private final String algorithm;
    private final int keyLength;
    private final int ivLength;

    CipherSuite(int id, String transformation, String algorithm, int keyLength, int ivLength) {
        this.id = id;
        this.transformation = transformation;
        this.algorithm = algorithm;
        this.keyLength = keyLength;
        this.ivLength = ivLength;
    }

    public int getId() { return id; }
    public String getTransformation() { return transformation; }
    public String getAlgorithm() { return algorithm; }
    public int getKeyLength() { return keyLength; }
    public int getIvLength() { return ivLength; }

    public static CipherSuite fromId(int id) {
        for (CipherSuite cs : values()) {
            if (cs.id == id) {
                return cs;
            }
        }
        throw new IllegalArgumentException("Unknown cipher suite ID: " + id);
    }
}
