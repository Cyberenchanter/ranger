package com.cyberenchanter.ranger.crypto;

import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Helper class for key operations
 */
public class KeyHelper {
    private static final String HMAC_SHA256 = "HmacSHA256";

    /**
     * Decode a public key from its encoded form
     */
    public static PublicKey decodePublicKey(byte[] encodedKey)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(encodedKey);
        return keyFactory.generatePublic(keySpec);
    }

    /**
     * Decode a private key from its encoded form
     */
    public static PrivateKey decodePrivateKey(byte[] encodedKey)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(encodedKey);
        return keyFactory.generatePrivate(keySpec);
    }

    /**
     * Concatenate byte arrays
     */
    public static byte[] concat(byte[]... arrays) {
        int length = 0;
        for (byte[] array : arrays) {
            length += array.length;
        }

        byte[] result = new byte[length];
        int pos = 0;
        for (byte[] array : arrays) {
            System.arraycopy(array, 0, result, pos, array.length);
            pos += array.length;
        }

        return result;
    }

    /**
     * Simple key derivation function using HMAC-SHA256
     * In a production app, use a proper HKDF implementation
     */
    public static byte[] deriveKey(byte[] inputKey, byte[] info) {
        try {
            Mac hmac = Mac.getInstance(HMAC_SHA256);
            SecretKeySpec keySpec = new SecretKeySpec(inputKey, HMAC_SHA256);
            hmac.init(keySpec);
            hmac.update(info);
            return hmac.doFinal();
        } catch (Exception e) {
            throw new RuntimeException("Error deriving key", e);
        }
    }
}