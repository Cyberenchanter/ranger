package com.cyberenchanter.ranger.crypto;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import com.cyberenchanter.ranger.database.DatabaseHelper;
import com.cyberenchanter.ranger.protocol.ProtocolClient;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyAgreement;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Manages cryptographic operations for end-to-end encryption
 * Implements a protocol similar to Signal's X3DH (Extended Triple Diffie-Hellman)
 */
public class CryptoManager {
    private static final String TAG = "CryptoManager";
    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String IDENTITY_KEY_ALIAS = "identity_key";
    private static final String EC_CURVE = "secp256r1";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;
    // Singleton instance
    private static volatile CryptoManager instance;
    private KeyStore keyStore;
    private DatabaseHelper databaseHelper;
    private String deviceId;
    /**
     * Get the singleton instance of CryptoManager.
     *
     * @return The singleton instance
     */
    public static CryptoManager getInstance() {
        if (instance == null){
            throw new RuntimeException("CryptoManager needs to be initialized first!");
        }
        return instance;
    }
    public CryptoManager(DatabaseHelper databaseHelper, String deviceId) {
        this.databaseHelper = databaseHelper;
        this.deviceId = deviceId;
        initKeyStore();
        instance = this;
    }

    /**
     * Initialize the Android KeyStore
     */
    private void initKeyStore() {
        try {
            keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER);
            keyStore.load(null);

            // Create identity key if it doesn't exist
            if (!keyStore.containsAlias(IDENTITY_KEY_ALIAS)) {
                generateIdentityKey();
            }
        } catch (KeyStoreException | CertificateException | NoSuchAlgorithmException | IOException e) {
            Log.e(TAG, "Error initializing KeyStore", e);
        }
    }

    /**
     * Generate a new identity key pair and store it in Android KeyStore
     */
    private void generateIdentityKey() {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER);

            keyPairGenerator.initialize(
                    new KeyGenParameterSpec.Builder(
                            IDENTITY_KEY_ALIAS,
                            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY |
                                    KeyProperties.PURPOSE_AGREE_KEY)
                            .setAlgorithmParameterSpec(new ECGenParameterSpec(EC_CURVE))
                            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                            .setUserAuthenticationRequired(false)
                            .build());

            KeyPair keyPair = keyPairGenerator.generateKeyPair();
            Log.d(TAG, "Identity key generated successfully");
        } catch (NoSuchAlgorithmException | NoSuchProviderException |
                 InvalidAlgorithmParameterException e) {
            Log.e(TAG, "Error generating identity key", e);
        }
    }

    /**
     * Get the public identity key as Base64
     */
    public String getIdentityKeyPublic() {
        try {
            PublicKey publicKey = keyStore.getCertificate(IDENTITY_KEY_ALIAS).getPublicKey();
            return Base64.encodeToString(publicKey.getEncoded(), Base64.NO_WRAP);
        } catch (KeyStoreException e) {
            Log.e(TAG, "Error getting identity public key", e);
            return null;
        }
    }

    /**
     * Get the private identity key
     */
    private PrivateKey getIdentityKeyPrivate() {
        try {
            return (PrivateKey) keyStore.getKey(IDENTITY_KEY_ALIAS, null);
        } catch (KeyStoreException | NoSuchAlgorithmException | UnrecoverableKeyException e) {
            Log.e(TAG, "Error getting identity private key", e);
            return null;
        }
    }

    /**
     * Generate ephemeral EC key pair for X3DH
     */
    private KeyPair generateEphemeralKeyPair() {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC);
            keyPairGenerator.initialize(new ECGenParameterSpec(EC_CURVE));
            return keyPairGenerator.generateKeyPair();
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
            Log.e(TAG, "Error generating ephemeral key pair", e);
            return null;
        }
    }

    /**
     * Generate a batch of pre-keys for future sessions
     * @param count Number of pre-keys to generate
     * @return List of base64-encoded pre-keys
     */
    public List<String> generatePreKeys(int count) {
        List<String> preKeys = new ArrayList<>();

        for (int i = 0; i < count; i++) {
            KeyPair preKeyPair = generateEphemeralKeyPair();
            if (preKeyPair != null) {
                String encodedPublicKey = Base64.encodeToString(
                        preKeyPair.getPublic().getEncoded(), Base64.NO_WRAP);
                String encodedPrivateKey = Base64.encodeToString(
                        preKeyPair.getPrivate().getEncoded(), Base64.NO_WRAP);

                // Store private key in database
                databaseHelper.storePreKey(encodedPublicKey, encodedPrivateKey);

                // Add public key to list for server upload
                preKeys.add(encodedPublicKey);
            }
        }

        return preKeys;
    }

    /**
     * Sign a JSON request with the identity key
     * @param request The request to sign
     * @return Base64-encoded signature
     */
    public String signRequest(JSONObject request) {
        try {
            // Create a copy without the signature field
            JSONObject requestCopy = new JSONObject(request.toString());
            if (requestCopy.has("signature")) {
                requestCopy.remove("signature");
            }

            String dataToSign = requestCopy.toString();

            // Use the identity key to sign
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(getIdentityKeyPrivate());
            signature.update(dataToSign.getBytes());

            byte[] signatureBytes = signature.sign();
            return Base64.encodeToString(signatureBytes, Base64.NO_WRAP);
        } catch (NoSuchAlgorithmException | InvalidKeyException | JSONException | SignatureException e) {
            Log.e(TAG, "Error signing request", e);
            return null;
        }
    }

    /**
     * Initiate a new secure session with a recipient using both username and device ID
     * @param username Recipient's username (used for UI and lookups)
     * @param deviceId Recipient's device ID (used for protocol)
     * @param recipientIdentityKey Recipient's identity key
     * @param recipientPreKey Recipient's pre-key
     * @return Session ID if successful, null otherwise
     */
    public String initiateSession(String username, String deviceId, String recipientIdentityKey, String recipientPreKey) {
        try {
            // Decode recipient keys
            byte[] recipientIdentityKeyBytes = Base64.decode(recipientIdentityKey, Base64.NO_WRAP);
            byte[] recipientPreKeyBytes = Base64.decode(recipientPreKey, Base64.NO_WRAP);

            // Generate ephemeral key for X3DH
            KeyPair ephemeralKey = generateEphemeralKeyPair();
            if (ephemeralKey == null) {
                return null;
            }

            // Get sender identity key
            PrivateKey senderIdentityPrivate = getIdentityKeyPrivate();

            // Perform X3DH key agreement

            // 1. DH1 = DH(IKa, SPKb)
            byte[] dh1 = performKeyAgreement(senderIdentityPrivate,
                    KeyHelper.decodePublicKey(recipientPreKeyBytes));

            // 2. DH2 = DH(EKa, IKb)
            byte[] dh2 = performKeyAgreement(ephemeralKey.getPrivate(),
                    KeyHelper.decodePublicKey(recipientIdentityKeyBytes));

            // 3. DH3 = DH(EKa, SPKb)
            byte[] dh3 = performKeyAgreement(ephemeralKey.getPrivate(),
                    KeyHelper.decodePublicKey(recipientPreKeyBytes));

            // Compute master secret by concatenating DH outputs
            byte[] masterSecret = KeyHelper.concat(dh1, dh2, dh3);

            // Derive symmetric key
            byte[] sessionKey = KeyHelper.deriveKey(masterSecret, "Session Key".getBytes());

            // Generate sessionId using username (for consistency in lookups)
            String existingSessionId = databaseHelper.getSessionByRecipientId(username);
            if(existingSessionId != null){
                databaseHelper.invalidateSession(existingSessionId);
            }
            String sessionId = username + "_" + System.currentTimeMillis();

            // Store session data
            String ephemeralPublicKey = Base64.encodeToString(
                    ephemeralKey.getPublic().getEncoded(), Base64.NO_WRAP);

            // Store session with both username, device ID, and the pre-key
            // This is a new session initiated by us (the initiator)
            databaseHelper.storeSession(sessionId, username, deviceId,
                    Base64.encodeToString(sessionKey, Base64.NO_WRAP),
                    ephemeralPublicKey, recipientPreKey, true);

            Log.d(TAG, "Initiated new session with " + username + " (" + deviceId + ")");
            return sessionId;
        } catch (Exception e) {
            Log.e(TAG, "Error initiating session", e);
            return null;
        }
    }

    /**
     * Process an incoming initial message to establish a session
     * @param username Sender's username (for UI and lookups)
     * @param deviceId Sender's device ID (for protocol)
     * @param senderIdentityKey Sender's identity key
     * @param senderEphemeralKey Sender's ephemeral key
     * @param preKeyId The pre-key ID used
     * @return Session ID if successful, null otherwise
     */
    public String processSession(String username, String deviceId, String senderIdentityKey,
                                 String senderEphemeralKey, String preKeyId) {
        try {
            // Lookup our pre-key private key
            String preKeyPrivate = databaseHelper.getPreKeyPrivate(preKeyId);
            if (preKeyPrivate == null) {
                Log.e(TAG, "Pre-key not found: " + preKeyId);
                return null;
            }

            // Decode keys
            byte[] senderIdentityKeyBytes = Base64.decode(senderIdentityKey, Base64.NO_WRAP);
            byte[] senderEphemeralKeyBytes = Base64.decode(senderEphemeralKey, Base64.NO_WRAP);

            // Get recipient (our) identity key
            PrivateKey recipientIdentityPrivate = getIdentityKeyPrivate();

            // Decode our pre-key
            PrivateKey preKeyPrivateKey = KeyHelper.decodePrivateKey(
                    Base64.decode(preKeyPrivate, Base64.NO_WRAP));

            // Perform X3DH key agreement

            // 1. DH1 = DH(SPKb, IKa)
            byte[] dh1 = performKeyAgreement(preKeyPrivateKey,
                    KeyHelper.decodePublicKey(senderIdentityKeyBytes));

            // 2. DH2 = DH(IKb, EKa)
            byte[] dh2 = performKeyAgreement(recipientIdentityPrivate,
                    KeyHelper.decodePublicKey(senderEphemeralKeyBytes));

            // 3. DH3 = DH(SPKb, EKa)
            byte[] dh3 = performKeyAgreement(preKeyPrivateKey,
                    KeyHelper.decodePublicKey(senderEphemeralKeyBytes));

            // Compute master secret by concatenating DH outputs
            byte[] masterSecret = KeyHelper.concat(dh1, dh2, dh3);

            // Derive symmetric key using HKDF
            byte[] sessionKey = KeyHelper.deriveKey(masterSecret, "Session Key".getBytes());

            // Generate sessionId using username
            String existingSessionId = databaseHelper.getSessionByRecipientId(username);
            if(existingSessionId != null){
                databaseHelper.invalidateSession(existingSessionId);
            }
            String sessionId = username + "_" + System.currentTimeMillis();

            // Store session data with all necessary X3DH information
            // This is NOT a new session from our perspective (we are the responder)
            databaseHelper.storeSession(sessionId, username, deviceId,
                    Base64.encodeToString(sessionKey, Base64.NO_WRAP),
                    senderEphemeralKey, preKeyId, false);

            // Mark pre-key as used
            databaseHelper.markPreKeyUsed(preKeyId);

            Log.d(TAG, "Processed session from " + username + " (" + deviceId + ")");
            return sessionId;
        } catch (Exception e) {
            Log.e(TAG, "Error processing session", e);
            return null;
        }
    }

    /**
     * Perform ECDH key agreement
     */
    private byte[] performKeyAgreement(PrivateKey privateKey, PublicKey publicKey)
            throws NoSuchAlgorithmException, InvalidKeyException {
        KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");
        keyAgreement.init(privateKey);
        keyAgreement.doPhase(publicKey, true);
        return keyAgreement.generateSecret();
    }

    /**
     * Encrypt a message using the session key
     * @param sessionId The session ID
     * @param plaintext The message to encrypt
     * @return Base64-encoded encrypted message
     */
    public String encryptMessage(String sessionId, String plaintext) {
        try {
            String sessionKey = databaseHelper.getSessionKey(sessionId);
            if (sessionKey == null) {
                Log.e(TAG, "Session not found: " + sessionId);
                return null;
            }

            // Decode session key
            byte[] keyBytes = Base64.decode(sessionKey, Base64.NO_WRAP);
            SecretKey key = new SecretKeySpec(keyBytes, "AES");

            // Create random IV
            byte[] iv = new byte[GCM_IV_LENGTH];
            SecureRandom random = new SecureRandom();
            random.nextBytes(iv);

            // Encrypt
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, key, spec);

            byte[] ciphertext = cipher.doFinal(plaintext.getBytes());

            // Combine IV and ciphertext
            byte[] message = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, message, 0, iv.length);
            System.arraycopy(ciphertext, 0, message, iv.length, ciphertext.length);

            return Base64.encodeToString(message, Base64.NO_WRAP);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | InvalidKeyException |
                 InvalidAlgorithmParameterException | IllegalBlockSizeException | BadPaddingException e) {
            Log.e(TAG, "Error encrypting message", e);
            return null;
        }
    }

    /**
     * Decrypt a message using the session key
     * @param sessionId The session ID
     * @param encryptedMessage Base64-encoded encrypted message
     * @return Decrypted plaintext
     */
    public String decryptMessage(String sessionId, String encryptedMessage) {
        try {
            String sessionKey = databaseHelper.getSessionKey(sessionId);
            if (sessionKey == null) {
                Log.e(TAG, "Session not found: " + sessionId);
                return null;
            }

            // Decode session key and message
            byte[] keyBytes = Base64.decode(sessionKey, Base64.NO_WRAP);
            byte[] messageBytes = Base64.decode(encryptedMessage, Base64.NO_WRAP);

            // Extract IV and ciphertext
            byte[] iv = new byte[GCM_IV_LENGTH];
            byte[] ciphertext = new byte[messageBytes.length - GCM_IV_LENGTH];

            System.arraycopy(messageBytes, 0, iv, 0, iv.length);
            System.arraycopy(messageBytes, iv.length, ciphertext, 0, ciphertext.length);

            // Decrypt
            SecretKey key = new SecretKeySpec(keyBytes, "AES");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, key, spec);

            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | InvalidKeyException |
                 InvalidAlgorithmParameterException | IllegalBlockSizeException | BadPaddingException e) {
            Log.e(TAG, "Error decrypting message", e);
            return null;
        }
    }

    /**
     * Check if we have a session with a recipient
     * @param recipientId Recipient's ID
     * @return true if session exists
     */
    public boolean hasSessionWith(String recipientId) {
        return databaseHelper.getSessionByRecipientId(recipientId) != null;
    }

    /**
     * Get session ID for a recipient
     * @param recipientId Recipient's ID
     * @return Session ID or null if not found
     */
    public String getSessionIdForRecipient(String recipientId) {
        return databaseHelper.getSessionByRecipientId(recipientId);
    }
}