package com.cyberenchanter.ranger.crypto;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;
import android.util.Pair;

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
import java.security.MessageDigest;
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
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.Arrays;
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
    // ML-KEM security levels
    public static final int ML_KEM_512 = 0;
    public static final int ML_KEM_768 = 1;
    public static final int ML_KEM_1024 = 2;

    // ML-DSA security levels
    public static final int ML_DSA_44 = 0;
    public static final int ML_DSA_65 = 1;
    public static final int ML_DSA_87 = 2;

    // Singleton instance
    private static volatile CryptoManager instance;
    private KeyStore keyStore;
    private DatabaseHelper databaseHelper;
    private String deviceId;
    static {
        // Load the native library
        System.loadLibrary("ranger");
    }
    // Native methods for ML-KEM

    /**
     * Initialize the native PQC library
     * @return true if initialization was successful
     */
    private native boolean initPqcNative();

    /**
     * Generate an ML-KEM keypair
     * @param securityLevel Security level (ML_KEM_512, ML_KEM_768, or ML_KEM_1024)
     * @return Array containing [base64PublicKey, base64PrivateKey] or null on error
     */
    public native String[] generateMlKemKeypair(int securityLevel);

    /**
     * Encapsulate a shared secret using ML-KEM
     * @param publicKey Base64-encoded ML-KEM public key
     * @param securityLevel Security level (ML_KEM_512, ML_KEM_768, or ML_KEM_1024)
     * @return Array containing [base64Ciphertext, base64SharedSecret] or null on error
     */
    public native String[] mlKemEncapsulate(String publicKey, int securityLevel);

    /**
     * Decapsulate a shared secret using ML-KEM
     * @param ciphertext Base64-encoded ML-KEM ciphertext
     * @param privateKey Base64-encoded ML-KEM private key
     * @param securityLevel Security level (ML_KEM_512, ML_KEM_768, or ML_KEM_1024)
     * @return Base64-encoded shared secret or null on error
     */
    public native String mlKemDecapsulate(String ciphertext, String privateKey, int securityLevel);

    // Native methods for ML-DSA

    /**
     * Generate an ML-DSA keypair
     * @param securityLevel Security level (ML_DSA_44, ML_DSA_65, or ML_DSA_87)
     * @return Array containing [base64PublicKey, base64PrivateKey] or null on error
     */
    public native String[] generateMlDsaKeypair(int securityLevel);

    /**
     * Sign a message using ML-DSA
     * @param message Message to sign
     * @param privateKey Base64-encoded ML-DSA private key
     * @param securityLevel Security level (ML_DSA_44, ML_DSA_65, or ML_DSA_87)
     * @return Base64-encoded signature or null on error
     */
    public native String mlDsaSign(String message, String privateKey, int securityLevel);

    /**
     * Verify a signature using ML-DSA
     * @param message Original message
     * @param signature Base64-encoded signature
     * @param publicKey Base64-encoded ML-DSA public key
     * @param securityLevel Security level (ML_DSA_44, ML_DSA_65, or ML_DSA_87)
     * @return true if the signature is valid, false otherwise
     */
    public native boolean mlDsaVerify(String message, String signature, String publicKey, int securityLevel);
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
        if (!initPqcNative()) {
            Log.e(TAG, "Failed to initialize native PQC library");
        } else {
            Log.d(TAG, "Native PQC library initialized successfully");
        }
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
            
            if(databaseHelper.getPQIdentityKey() == null){
                String[] pqKeyPair = generateMlDsaKeypair(ML_DSA_65);
                if (pqKeyPair != null) {
                    databaseHelper.storeKey(pqKeyPair[0], pqKeyPair[1], 5);
                } else {
                    Log.e(TAG, "Failed to generate ML-DSA keypair");
                }
            }

            String[] pqIdentityKeyPair = databaseHelper.getPQIdentityKey();
            Log.d(TAG, "PQ Identity Key: " + pqIdentityKeyPair[0]);
            generatePreKeys(1);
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
     * @return List of base64-encoded pre-keys and their types
     */
    public List<Pair<String, Integer>> generatePreKeys(int count) {
        List<Pair<String, Integer>> preKeys = new ArrayList<>();
        if (databaseHelper.getSPreKey() == null) {
            KeyPair preKeyPair = generateEphemeralKeyPair();
            if (preKeyPair != null) {
                String encodedPublicKey = Base64.encodeToString(
                        preKeyPair.getPublic().getEncoded(), Base64.NO_WRAP);
                String encodedPrivateKey = Base64.encodeToString(
                        preKeyPair.getPrivate().getEncoded(), Base64.NO_WRAP);

                // Store private key in database
                databaseHelper.storeKey(encodedPublicKey, encodedPrivateKey, 1);
                preKeys.add(new Pair<>(encodedPublicKey, 1));

            }
        }
        if (databaseHelper.getPQSPreKey()== null) {
            String[] keyPair = generateMlKemKeypair(ML_KEM_768);
            if (keyPair != null) {
                databaseHelper.storeKey(keyPair[0], keyPair[1], 3);
                preKeys.add(new Pair<>(keyPair[0], 3));
            } else {
                Log.e(TAG, "Failed to generate ML-KEM keypair");
            }
        }

        for (int i = 0; i < count; i++) {
            KeyPair preKeyPair = generateEphemeralKeyPair();
            if (preKeyPair != null) {
                String encodedPublicKey = Base64.encodeToString(
                        preKeyPair.getPublic().getEncoded(), Base64.NO_WRAP);
                String encodedPrivateKey = Base64.encodeToString(
                        preKeyPair.getPrivate().getEncoded(), Base64.NO_WRAP);

                // Store private key in database
                databaseHelper.storeKey(encodedPublicKey, encodedPrivateKey, 2);
                preKeys.add(new Pair<>(encodedPublicKey, 2));
            }
            String[] pqKeyPair = generateMlKemKeypair(ML_KEM_768);
            if (pqKeyPair != null) {
                databaseHelper.storeKey(pqKeyPair[0], pqKeyPair[1], 4);
                preKeys.add(new Pair<>(pqKeyPair[0], 4));
            } else {
                Log.e(TAG, "Failed to generate ML-KEM keypair");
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
     * Generate signatures for a signed pre-key
     * 
     * @param preKeyPublic The public key to sign
     * @param keyType The type of key (1 for ECDSA signed pre-key, 3 for PQ signed pre-key)
     * @return String array with two signatures: [0] = ECDSA signature, [1] = ML-DSA signature
     */
    public String[] getSignedPreKeySignatures(String preKeyPublic, int keyType) {
        try {
            // Get signing keys
            PrivateKey identityPrivateKey = getIdentityKeyPrivate();
            String[] pqIdentityKeyPair = databaseHelper.getPQIdentityKey();
            
            if (identityPrivateKey == null || pqIdentityKeyPair == null) {
                Log.e(TAG, "Missing identity keys for signing");
                return null;
            }
            
            String[] signatures = new String[2];
            
            // Generate ECDSA signature
            Signature ecdsa = Signature.getInstance("SHA256withECDSA");
            ecdsa.initSign(identityPrivateKey);
            ecdsa.update(preKeyPublic.getBytes());
            byte[] ecdsaSig = ecdsa.sign();
            signatures[0] = Base64.encodeToString(ecdsaSig, Base64.NO_WRAP);
            
            // Generate ML-DSA signature
            signatures[1] = mlDsaSign(preKeyPublic, pqIdentityKeyPair[1], ML_DSA_65);
            return signatures;
        } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException e) {
            Log.e(TAG, "Error generating signatures for pre-key", e);
            return null;
        }
    }

    public boolean verifySignature(String data, byte[] signature, byte[] publicKey) {
       try {
           // Create a new Signature object
           Signature sig = Signature.getInstance("SHA256withECDSA");
           sig.initVerify(KeyHelper.decodePublicKey(publicKey));
           sig.update(data.getBytes());

           // Verify the signature
           return sig.verify(signature);
       } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException |
                InvalidKeySpecException e) {
           Log.e(TAG, "Error verifying signature", e);
           return false;
       }
    }
    public String calculateSessionSecureHash(String localIdentityKey, String localPQIdentityKey,
                                        String remoteIdentityKey, String remotePQIdentityKey) {
        try {
            // Sort keys to ensure the same hash on both sides
            String[] keys = {
                localIdentityKey, 
                localPQIdentityKey, 
                remoteIdentityKey, 
                remotePQIdentityKey
            };
            Arrays.sort(keys);
            
            // Concatenate the sorted keys
            StringBuilder combined = new StringBuilder();
            for (String key : keys) {
                combined.append(key);
            }
            
            // Calculate SHA-256 hash
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(combined.toString().getBytes());
            
            // Convert to hexadecimal string
            StringBuilder hexString = new StringBuilder();
            for (byte b : hashBytes) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) {
                    hexString.append('0');
                }
                hexString.append(hex);
            }
            
            return hexString.toString();
        } catch (NoSuchAlgorithmException e) {
            Log.e(TAG, "Error calculating session secure hash", e);
            return null;
        }
    }
    /**
     * Initiate a new secure session with a recipient using both username and device ID
     * @param username Recipient's username (used for UI and lookups)
     * @param deviceId Recipient's device ID (used for protocol)
     * @param recipientIdentityKey Recipient's identity key
     * @param recipientPQIdentityKey Recipient's ML_DSA identity key
     * @param recipientSPreKey Recipient's signed ecdsa pre-key
     * @param recipientSPreKeySig Recipient's signed ecdsa pre-key signature
     * @param recipientPQSPreKey Recipient's ML_KEM signed pre-key
     * @param recipientPQSPreKeySig Recipient's ML_KEM signed pre-key signature
     * @param recipientOPreKey Recipient's one time ecdsa pre-key
     * @param recipientPQOPreKey Recipient's ML_KEM one time pre-key
     * @return Session ID if successful, null otherwise
     */
    public String initiateSession(String username, String deviceId, String recipientIdentityKey, 
                                String recipientPQIdentityKey, String recipientSPreKey,
                                String[] recipientSPreKeySig, String recipientPQSPreKey,
                                String[] recipientPQSPreKeySig, String recipientOPreKey,
                                String recipientPQOPreKey) {
        try {
            // Decode recipient keys
            if(recipientIdentityKey == null || recipientPQIdentityKey == null || recipientSPreKey == null ||
                    recipientSPreKeySig == null || recipientPQSPreKey == null ||
                    recipientPQSPreKeySig == null) {
                Log.e(TAG, "Missing recipient keys");
                return null;
            }
            byte[] recipientIdentityKeyBytes = Base64.decode(recipientIdentityKey, Base64.NO_WRAP);
            byte[] recipientSPreKeyBytes = Base64.decode(recipientSPreKey, Base64.NO_WRAP);
            byte[] recipientSPreKeySig0Bytes = Base64.decode(recipientSPreKeySig[0], Base64.NO_WRAP);
            byte[] recipientPQSPreKeyBytes = Base64.decode(recipientPQSPreKey, Base64.NO_WRAP);
            byte[] recipientPQSPreKeySig0Bytes = Base64.decode(recipientPQSPreKeySig[0], Base64.NO_WRAP);
            byte[] recipientOPreKeyBytes = (recipientOPreKey != null) ? Base64.decode(recipientOPreKey, Base64.NO_WRAP) : null;
            byte[] recipientPQOPreKeyBytes = (recipientPQOPreKey != null) ? Base64.decode(recipientPQOPreKey, Base64.NO_WRAP) : null;

            if(recipientIdentityKeyBytes == null || recipientSPreKeyBytes == null ||
                    recipientSPreKeySig0Bytes == null || recipientPQSPreKeyBytes == null ||
                    recipientPQSPreKeySig0Bytes == null ) {
                Log.e(TAG, "Failed to decode keys");
                return null;
            }
            if(!verifySignature(recipientSPreKey, recipientSPreKeySig0Bytes,
                    recipientIdentityKeyBytes) || !verifySignature(recipientPQSPreKey,
                    recipientPQSPreKeySig0Bytes, recipientIdentityKeyBytes)) {
                Log.e(TAG, "Failed to verify ECDSA signature for signed pre-key");
                return null;
            }
            if (!mlDsaVerify(recipientSPreKey, recipientSPreKeySig[1], recipientPQIdentityKey, ML_DSA_65)||
                    !mlDsaVerify(recipientPQSPreKey, recipientPQSPreKeySig[1], recipientPQIdentityKey, ML_DSA_65)) {
                Log.e(TAG, "Failed to verify ML-DSA signature for signed pre-key");
                return null;
            }

            // Generate ephemeral key for X3DH
            KeyPair ephemeralKey = generateEphemeralKeyPair();
            if (ephemeralKey == null) {
                return null;
            }

            // Get sender identity key
            PrivateKey senderIdentityPrivate = getIdentityKeyPrivate();
            String[] senderPQIdentityKeyPair = databaseHelper.getPQIdentityKey();

            // Perform X3DH key agreement

            // 1. DH1 = DH(IKa, SPKb)
            byte[] dh1 = performKeyAgreement(senderIdentityPrivate,
                    KeyHelper.decodePublicKey(recipientSPreKeyBytes));

            // 2. DH2 = DH(EKa, IKb)
            byte[] dh2 = performKeyAgreement(ephemeralKey.getPrivate(),
                    KeyHelper.decodePublicKey(recipientIdentityKeyBytes));

            // 3. DH3 = DH(EKa, SPKb)
            byte[] dh3 = performKeyAgreement(ephemeralKey.getPrivate(),
                    KeyHelper.decodePublicKey(recipientSPreKeyBytes));

            String[] pq1 = mlKemEncapsulate(recipientPQSPreKey, ML_KEM_768);
            if (pq1 == null) {
                Log.e(TAG, "Failed to encapsulate ML-KEM");
                return null;
            }
            String c1 = pq1[0];
            String c2 = null;
            String c1sig = mlDsaSign(c1, senderPQIdentityKeyPair[1], ML_DSA_65);
            byte[] pqs1 = Base64.decode(pq1[1], Base64.NO_WRAP);
            // Compute master secret by concatenating DH outputs
            byte[] masterSecret = KeyHelper.concat(dh1, dh2, dh3, pqs1);

            if (recipientOPreKey != null){
                // 4. DH4 = DH(EKa, OPKb)
                byte[] dh4 = performKeyAgreement(ephemeralKey.getPrivate(),
                        KeyHelper.decodePublicKey(recipientOPreKeyBytes));

                // Compute master secret by concatenating DH outputs
                masterSecret = KeyHelper.concat(masterSecret, dh4);
            }

            if (recipientPQOPreKey != null){
                String[] pq2 = mlKemEncapsulate(recipientPQOPreKey, ML_KEM_768);
                if (pq2 == null) {
                    Log.e(TAG, "Failed to encapsulate ML-KEM");
                    return null;
                }
                c2 = pq2[0];
                byte[] pqs2 = Base64.decode(pq2[1], Base64.NO_WRAP);
                masterSecret = KeyHelper.concat(masterSecret, pqs2);
            }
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

            String localIdentityKey = getIdentityKeyPublic();
            String[] localPQIdentityKeyPair = databaseHelper.getPQIdentityKey();
            String localPQIdentityKey = localPQIdentityKeyPair[0];
            
            String secureHash = calculateSessionSecureHash(
                localIdentityKey, 
                localPQIdentityKey, 
                recipientIdentityKey, 
                recipientPQIdentityKey
            );

            // Store session with both username, device ID, and the pre-key
            // This is a new session initiated by us (the initiator)
            databaseHelper.storeSession(sessionId, username, deviceId,
                    Base64.encodeToString(sessionKey, Base64.NO_WRAP),
                    ephemeralPublicKey, recipientSPreKey, recipientPQSPreKey, recipientOPreKey, recipientPQOPreKey, c1, c1sig, c2, secureHash, true);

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
     * @param senderIdentityKey Sender's ECDSA identity key
     * @param senderPQIdentityKey Sender's ML-DSA identity key
     * @param senderEphemeralKey Sender's ephemeral key
     * @param c1 The c1 ciphertext from ML-KEM encapsulation for signed pre-key
     * @param c1sig The signature on c1 using the sender's ML-DSA identity key
     * @param c2 The c2 ciphertext from ML-KEM encapsulation for one-time pre-key (can be null)
     * @param sprekeyId The classical signed pre-key ID used
     * @param pqsprekeyId The post-quantum signed pre-key ID used
     * @param oprekeyId The classical one-time pre-key ID used (can be null)
     * @param pqoprekeyId The post-quantum one-time pre-key ID used (can be null)
     * @return Session ID if successful, null otherwise
     */
    public String processSession(String username, String deviceId, String senderIdentityKey,
                                String senderPQIdentityKey, String senderEphemeralKey,
                                String c1, String c1sig, String c2,
                                String sprekeyId, String pqsprekeyId, 
                                String oprekeyId, String pqoprekeyId) {
        try {
            // Lookup our classical signed pre-key private key
            String spreKeyPrivate = databaseHelper.getPreKeyPrivate(sprekeyId);
            if (spreKeyPrivate == null) {
                Log.e(TAG, "Classical signed pre-key not found: " + sprekeyId);
                return null;
            }

            // Lookup our post-quantum signed pre-key private key
            String pqspreKeyPrivate = databaseHelper.getPreKeyPrivate(pqsprekeyId);
            if (pqspreKeyPrivate == null) {
                Log.e(TAG, "Post-quantum signed pre-key not found: " + pqsprekeyId);
                return null;
            }

            // Lookup classical one-time pre-key private key if used
            String opreKeyPrivate = null;
            if (oprekeyId != null) {
                opreKeyPrivate = databaseHelper.getPreKeyPrivate(oprekeyId);
                if (opreKeyPrivate == null) {
                    Log.e(TAG, "Classical one-time pre-key not found: " + oprekeyId);
                    // Continue anyway, as the session can still be established without the one-time key
                }
            }

            // Lookup post-quantum one-time pre-key private key if used
            String pqopreKeyPrivate = null;
            if (pqoprekeyId != null) {
                pqopreKeyPrivate = databaseHelper.getPreKeyPrivate(pqoprekeyId);
                if (pqopreKeyPrivate == null) {
                    Log.e(TAG, "Post-quantum one-time pre-key not found: " + pqoprekeyId);
                    // Continue anyway, as the session can still be established without the one-time key
                }
            }

            // Verify the signature on c1
            if (!mlDsaVerify(c1, c1sig, senderPQIdentityKey, ML_DSA_65)) {
                Log.e(TAG, "Failed to verify ML-DSA signature for c1");
                return null;
            }

            // Decode keys for classical cryptography
            byte[] senderIdentityKeyBytes = Base64.decode(senderIdentityKey, Base64.NO_WRAP);
            byte[] senderEphemeralKeyBytes = Base64.decode(senderEphemeralKey, Base64.NO_WRAP);

            // Get recipient (our) identity key
            PrivateKey recipientIdentityPrivate = getIdentityKeyPrivate();
            String[] recipientPQIdentityKeyPair = databaseHelper.getPQIdentityKey();
            if (recipientPQIdentityKeyPair == null) {
                Log.e(TAG, "PQ Identity key not found");
                return null;
            }

            // Decode our pre-key for classical cryptography
            PrivateKey spreKeyPrivateKey = KeyHelper.decodePrivateKey(
                    Base64.decode(spreKeyPrivate, Base64.NO_WRAP));

            // Perform classical X3DH key agreement

            // 1. DH1 = DH(SPKb, IKa)
            byte[] dh1 = performKeyAgreement(spreKeyPrivateKey,
                    KeyHelper.decodePublicKey(senderIdentityKeyBytes));

            // 2. DH2 = DH(IKb, EKa)
            byte[] dh2 = performKeyAgreement(recipientIdentityPrivate,
                    KeyHelper.decodePublicKey(senderEphemeralKeyBytes));

            // 3. DH3 = DH(SPKb, EKa)
            byte[] dh3 = performKeyAgreement(spreKeyPrivateKey,
                    KeyHelper.decodePublicKey(senderEphemeralKeyBytes));

            // Perform post-quantum key exchange
            // Decapsulate the shared secret from c1 using our PQ signed pre-key private key
            String pqs1 = mlKemDecapsulate(c1, pqspreKeyPrivate, ML_KEM_768);
            if (pqs1 == null) {
                Log.e(TAG, "Failed to decapsulate ML-KEM for signed pre-key");
                return null;
            }
            byte[] pqs1Bytes = Base64.decode(pqs1, Base64.NO_WRAP);

            // Combine secrets from classical and post-quantum
            byte[] masterSecret = KeyHelper.concat(dh1, dh2, dh3, pqs1Bytes);

            // If classical one-time pre-key was used, include it
            if (oprekeyId != null && opreKeyPrivate != null) {
                // Decode the private key
                PrivateKey opreKeyPrivateKey = KeyHelper.decodePrivateKey(
                        Base64.decode(opreKeyPrivate, Base64.NO_WRAP));
                
                // 4. DH4 = DH(OPKb, EKa)
                byte[] dh4 = performKeyAgreement(opreKeyPrivateKey,
                        KeyHelper.decodePublicKey(senderEphemeralKeyBytes));
                
                // Add to master secret
                masterSecret = KeyHelper.concat(masterSecret, dh4);
            }

            // If c2 is provided, process the post-quantum one-time pre-key
            if (c2 != null && pqopreKeyPrivate != null) {
                String pqs2 = mlKemDecapsulate(c2, pqopreKeyPrivate, ML_KEM_768);
                if (pqs2 == null) {
                    Log.e(TAG, "Failed to decapsulate ML-KEM for one-time pre-key");
                    // Continue anyway, we still have the main key material
                } else {
                    byte[] pqs2Bytes = Base64.decode(pqs2, Base64.NO_WRAP);
                    masterSecret = KeyHelper.concat(masterSecret, pqs2Bytes);
                }
            }

            // Derive symmetric key using HKDF
            byte[] sessionKey = KeyHelper.deriveKey(masterSecret, "Session Key".getBytes());

            // Generate sessionId using username
            String existingSessionId = databaseHelper.getSessionByRecipientId(username);
            if (existingSessionId != null) {
                databaseHelper.invalidateSession(existingSessionId);
            }
            String sessionId = username + "_" + System.currentTimeMillis();
            String localIdentityKey = getIdentityKeyPublic();
            String[] localPQIdentityKeyPair = databaseHelper.getPQIdentityKey();
            String localPQIdentityKey = localPQIdentityKeyPair[0];
            String secureHash = calculateSessionSecureHash(
                localIdentityKey, 
                localPQIdentityKey, 
                senderIdentityKey, 
                senderPQIdentityKey
            );

            // Store session data with all necessary information
            // This is NOT a new session from our perspective (we are the responder)
            databaseHelper.storeSession(sessionId, username, deviceId,
                    Base64.encodeToString(sessionKey, Base64.NO_WRAP),
                    senderEphemeralKey, sprekeyId, pqsprekeyId, 
                    oprekeyId, pqoprekeyId, c1, c1sig, c2, secureHash, false);


            
            if (oprekeyId != null) {
                databaseHelper.markPreKeyUsed(oprekeyId);
            }
            
            if (pqoprekeyId != null) {
                databaseHelper.markPreKeyUsed(pqoprekeyId);
            }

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