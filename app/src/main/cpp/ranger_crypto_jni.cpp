#include <jni.h>
#include <string>
#include <oqs/oqs.h>
#include <android/log.h>

#define LOG_TAG "RangerCryptoJNI"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// Function to convert a byte array to a base64 string
static jstring BytesToBase64(JNIEnv *env, const uint8_t *bytes, size_t len) {
    // Android's Base64 expects 4 bytes for every 3 bytes of input, plus padding
    size_t b64_len = ((len + 2) / 3) * 4;
    char *b64_str = (char*)malloc(b64_len + 1);
    if (b64_str == NULL) {
        return NULL;
    }

    // Call Android's Base64 class
    jclass base64Class = env->FindClass("android/util/Base64");
    jmethodID encodeMethod = env->GetStaticMethodID(base64Class, "encodeToString",
                                                    "([BI)Ljava/lang/String;");

    jbyteArray byteArray = env->NewByteArray(len);
    env->SetByteArrayRegion(byteArray, 0, len, (jbyte*)bytes);

    jint flags = 2; // Base64.NO_WRAP
    jstring result = (jstring)env->CallStaticObjectMethod(base64Class, encodeMethod,
                                                          byteArray, flags);

    env->DeleteLocalRef(byteArray);
    env->DeleteLocalRef(base64Class);
    free(b64_str);

    return result;
}

// Function to convert a base64 string to a byte array
static uint8_t* Base64ToBytes(JNIEnv *env, jstring base64Str, size_t *out_len) {
    jclass base64Class = env->FindClass("android/util/Base64");
    jmethodID decodeMethod = env->GetStaticMethodID(base64Class, "decode",
                                                    "(Ljava/lang/String;I)[B");

    jint flags = 2; // Base64.NO_WRAP
    jbyteArray byteArray = (jbyteArray)env->CallStaticObjectMethod(base64Class,
                                                                   decodeMethod,
                                                                   base64Str, flags);

    jsize len = env->GetArrayLength(byteArray);
    *out_len = (size_t)len;

    uint8_t *bytes = (uint8_t*)malloc(*out_len);
    if (bytes == NULL) {
        env->DeleteLocalRef(byteArray);
        env->DeleteLocalRef(base64Class);
        return NULL;
    }

    env->GetByteArrayRegion(byteArray, 0, len, (jbyte*)bytes);

    env->DeleteLocalRef(byteArray);
    env->DeleteLocalRef(base64Class);

    return bytes;
}

// ML-KEM security levels to algorithm names
static const char* ML_KEM_ALGS[] = {
        OQS_KEM_alg_ml_kem_512,
        OQS_KEM_alg_ml_kem_768,
        OQS_KEM_alg_ml_kem_1024
};

// ML-DSA security levels to algorithm names
static const char* ML_DSA_ALGS[] = {
        OQS_SIG_alg_ml_dsa_44,
        OQS_SIG_alg_ml_dsa_65,
        OQS_SIG_alg_ml_dsa_87
};

extern "C" {

/*
 * Initialize the PQC library
 */
JNIEXPORT jboolean JNICALL
Java_com_cyberenchanter_ranger_crypto_CryptoManager_initPqcNative(JNIEnv *env, jobject thiz) {
    OQS_init();
    return JNI_TRUE;
}

/*
 * Generate an ML-KEM keypair
 */
JNIEXPORT jobjectArray JNICALL
Java_com_cyberenchanter_ranger_crypto_CryptoManager_generateMlKemKeypair(
        JNIEnv *env, jobject thiz, jint security_level) {

    // Validate security level
    if (security_level < 0 || security_level > 2) {
        LOGE("Invalid ML-KEM security level: %d", security_level);
        return NULL;
    }

    const char* kem_name = ML_KEM_ALGS[security_level];
    OQS_KEM *kem = OQS_KEM_new(kem_name);

    if (kem == NULL) {
        LOGE("Failed to initialize ML-KEM algorithm: %s", kem_name);
        return NULL;
    }

    // Allocate memory for keys
    uint8_t *public_key = (uint8_t*)malloc(kem->length_public_key);
    uint8_t *secret_key = (uint8_t*)malloc(kem->length_secret_key);

    if (public_key == NULL || secret_key == NULL) {
        LOGE("Memory allocation failed for ML-KEM keys");
        if (public_key) free(public_key);
        if (secret_key) free(secret_key);
        OQS_KEM_free(kem);
        return NULL;
    }

    // Generate keypair
    OQS_STATUS oresult = OQS_KEM_keypair(kem, public_key, secret_key);

    if (oresult != OQS_SUCCESS) {
        LOGE("ML-KEM keypair generation failed");
        free(public_key);
        free(secret_key);
        OQS_KEM_free(kem);
        return NULL;
    }

    // Convert keys to Base64
    jstring publicKeyB64 = BytesToBase64(env, public_key, kem->length_public_key);
    jstring privateKeyB64 = BytesToBase64(env, secret_key, kem->length_secret_key);

    // Create result array
    jclass stringClass = env->FindClass("java/lang/String");
    jobjectArray result = env->NewObjectArray(2, stringClass, NULL);

    env->SetObjectArrayElement(result, 0, publicKeyB64);
    env->SetObjectArrayElement(result, 1, privateKeyB64);

    // Clean up
    free(public_key);
    free(secret_key);
    OQS_KEM_free(kem);

    return result;
}

/*
 * Encapsulate a shared secret using ML-KEM
 */
JNIEXPORT jobjectArray JNICALL
Java_com_cyberenchanter_ranger_crypto_CryptoManager_mlKemEncapsulate(
        JNIEnv *env, jobject thiz, jstring public_key_b64, jint security_level) {

    // Validate security level
    if (security_level < 0 || security_level > 2) {
        LOGE("Invalid ML-KEM security level: %d", security_level);
        return NULL;
    }

    const char* kem_name = ML_KEM_ALGS[security_level];
    OQS_KEM *kem = OQS_KEM_new(kem_name);

    if (kem == NULL) {
        LOGE("Failed to initialize ML-KEM algorithm: %s", kem_name);
        return NULL;
    }

    // Convert Base64 public key to bytes
    size_t public_key_len;
    uint8_t *public_key = Base64ToBytes(env, public_key_b64, &public_key_len);

    if (public_key == NULL || public_key_len != kem->length_public_key) {
        LOGE("Invalid ML-KEM public key");
        if (public_key) free(public_key);
        OQS_KEM_free(kem);
        return NULL;
    }

    // Allocate memory for ciphertext and shared secret
    uint8_t *ciphertext = (uint8_t*)malloc(kem->length_ciphertext);
    uint8_t *shared_secret = (uint8_t*)malloc(kem->length_shared_secret);

    if (ciphertext == NULL || shared_secret == NULL) {
        LOGE("Memory allocation failed for ML-KEM encapsulation");
        if (ciphertext) free(ciphertext);
        if (shared_secret) free(shared_secret);
        free(public_key);
        OQS_KEM_free(kem);
        return NULL;
    }

    // Encapsulate
    OQS_STATUS oresult = OQS_KEM_encaps(kem, ciphertext, shared_secret, public_key);

    if (oresult != OQS_SUCCESS) {
        LOGE("ML-KEM encapsulation failed");
        free(public_key);
        free(ciphertext);
        free(shared_secret);
        OQS_KEM_free(kem);
        return NULL;
    }

    // Convert to Base64
    jstring ciphertextB64 = BytesToBase64(env, ciphertext, kem->length_ciphertext);
    jstring sharedSecretB64 = BytesToBase64(env, shared_secret, kem->length_shared_secret);

    // Create result array
    jclass stringClass = env->FindClass("java/lang/String");
    jobjectArray result = env->NewObjectArray(2, stringClass, NULL);

    env->SetObjectArrayElement(result, 0, ciphertextB64);
    env->SetObjectArrayElement(result, 1, sharedSecretB64);

    // Clean up
    free(public_key);
    free(ciphertext);
    free(shared_secret);
    OQS_KEM_free(kem);

    return result;
}

/*
 * Decapsulate a shared secret using ML-KEM
 */
JNIEXPORT jstring JNICALL
Java_com_cyberenchanter_ranger_crypto_CryptoManager_mlKemDecapsulate(
        JNIEnv *env, jobject thiz, jstring ciphertext_b64, jstring private_key_b64, jint security_level) {

    // Validate security level
    if (security_level < 0 || security_level > 2) {
        LOGE("Invalid ML-KEM security level: %d", security_level);
        return NULL;
    }

    const char* kem_name = ML_KEM_ALGS[security_level];
    OQS_KEM *kem = OQS_KEM_new(kem_name);

    if (kem == NULL) {
        LOGE("Failed to initialize ML-KEM algorithm: %s", kem_name);
        return NULL;
    }

    // Convert Base64 to bytes
    size_t ciphertext_len, private_key_len;
    uint8_t *ciphertext = Base64ToBytes(env, ciphertext_b64, &ciphertext_len);
    uint8_t *private_key = Base64ToBytes(env, private_key_b64, &private_key_len);

    if (ciphertext == NULL || ciphertext_len != kem->length_ciphertext ||
        private_key == NULL || private_key_len != kem->length_secret_key) {
        LOGE("Invalid ML-KEM ciphertext or private key");
        if (ciphertext) free(ciphertext);
        if (private_key) free(private_key);
        OQS_KEM_free(kem);
        return NULL;
    }

    // Allocate memory for shared secret
    uint8_t *shared_secret = (uint8_t*)malloc(kem->length_shared_secret);

    if (shared_secret == NULL) {
        LOGE("Memory allocation failed for ML-KEM decapsulation");
        free(ciphertext);
        free(private_key);
        OQS_KEM_free(kem);
        return NULL;
    }

    // Decapsulate
    OQS_STATUS result = OQS_KEM_decaps(kem, shared_secret, ciphertext, private_key);

    if (result != OQS_SUCCESS) {
        LOGE("ML-KEM decapsulation failed");
        free(ciphertext);
        free(private_key);
        free(shared_secret);
        OQS_KEM_free(kem);
        return NULL;
    }

    // Convert to Base64
    jstring sharedSecretB64 = BytesToBase64(env, shared_secret, kem->length_shared_secret);

    // Clean up
    free(ciphertext);
    free(private_key);
    free(shared_secret);
    OQS_KEM_free(kem);

    return sharedSecretB64;
}

/*
 * Generate an ML-DSA keypair
 */
JNIEXPORT jobjectArray JNICALL
Java_com_cyberenchanter_ranger_crypto_CryptoManager_generateMlDsaKeypair(
        JNIEnv *env, jobject thiz, jint security_level) {

    // Validate security level
    if (security_level < 0 || security_level > 2) {
        LOGE("Invalid ML-DSA security level: %d", security_level);
        return NULL;
    }

    const char* sig_name = ML_DSA_ALGS[security_level];
    OQS_SIG *sig = OQS_SIG_new(sig_name);

    if (sig == NULL) {
        LOGE("Failed to initialize ML-DSA algorithm: %s", sig_name);
        return NULL;
    }

    // Allocate memory for keys
    uint8_t *public_key = (uint8_t*)malloc(sig->length_public_key);
    uint8_t *secret_key = (uint8_t*)malloc(sig->length_secret_key);

    if (public_key == NULL || secret_key == NULL) {
        LOGE("Memory allocation failed for ML-DSA keys");
        if (public_key) free(public_key);
        if (secret_key) free(secret_key);
        OQS_SIG_free(sig);
        return NULL;
    }

    // Generate keypair
    OQS_STATUS oresult = OQS_SIG_keypair(sig, public_key, secret_key);

    if (oresult != OQS_SUCCESS) {
        LOGE("ML-DSA keypair generation failed");
        free(public_key);
        free(secret_key);
        OQS_SIG_free(sig);
        return NULL;
    }

    // Convert keys to Base64
    jstring publicKeyB64 = BytesToBase64(env, public_key, sig->length_public_key);
    jstring privateKeyB64 = BytesToBase64(env, secret_key, sig->length_secret_key);

    // Create result array
    jclass stringClass = env->FindClass("java/lang/String");
    jobjectArray result = env->NewObjectArray(2, stringClass, NULL);

    env->SetObjectArrayElement(result, 0, publicKeyB64);
    env->SetObjectArrayElement(result, 1, privateKeyB64);

    // Clean up
    free(public_key);
    free(secret_key);
    OQS_SIG_free(sig);

    return result;
}

/*
 * Sign a message using ML-DSA
 */
JNIEXPORT jstring JNICALL
Java_com_cyberenchanter_ranger_crypto_CryptoManager_mlDsaSign(
        JNIEnv *env, jobject thiz, jstring message_str, jstring private_key_b64, jint security_level) {

    // Validate security level
    if (security_level < 0 || security_level > 2) {
        LOGE("Invalid ML-DSA security level: %d", security_level);
        return NULL;
    }

    const char* sig_name = ML_DSA_ALGS[security_level];
    OQS_SIG *sig = OQS_SIG_new(sig_name);

    if (sig == NULL) {
        LOGE("Failed to initialize ML-DSA algorithm: %s", sig_name);
        return NULL;
    }

    // Get message bytes
    const char *message = env->GetStringUTFChars(message_str, NULL);
    size_t message_len = env->GetStringUTFLength(message_str);

    // Convert Base64 private key to bytes
    size_t private_key_len;
    uint8_t *private_key = Base64ToBytes(env, private_key_b64, &private_key_len);

    if (private_key == NULL || private_key_len != sig->length_secret_key) {
        LOGE("Invalid ML-DSA private key");
        if (private_key) free(private_key);
        env->ReleaseStringUTFChars(message_str, message);
        OQS_SIG_free(sig);
        return NULL;
    }

    // Allocate memory for signature
    uint8_t *signature = (uint8_t*)malloc(sig->length_signature);
    size_t signature_len;

    if (signature == NULL) {
        LOGE("Memory allocation failed for ML-DSA signature");
        free(private_key);
        env->ReleaseStringUTFChars(message_str, message);
        OQS_SIG_free(sig);
        return NULL;
    }

    // Sign message
    OQS_STATUS result = OQS_SIG_sign(sig, signature, &signature_len,
                                     (const uint8_t*)message, message_len, private_key);

    if (result != OQS_SUCCESS) {
        LOGE("ML-DSA signing failed");
        free(private_key);
        free(signature);
        env->ReleaseStringUTFChars(message_str, message);
        OQS_SIG_free(sig);
        return NULL;
    }

    // Convert signature to Base64
    jstring signatureB64 = BytesToBase64(env, signature, signature_len);

    // Clean up
    free(private_key);
    free(signature);
    env->ReleaseStringUTFChars(message_str, message);
    OQS_SIG_free(sig);

    return signatureB64;
}

/*
 * Verify a signature using ML-DSA
 */
JNIEXPORT jboolean JNICALL
Java_com_cyberenchanter_ranger_crypto_CryptoManager_mlDsaVerify(
        JNIEnv *env, jobject thiz, jstring message_str, jstring signature_b64,
        jstring public_key_b64, jint security_level) {

    // Validate security level
    if (security_level < 0 || security_level > 2) {
        LOGE("Invalid ML-DSA security level: %d", security_level);
        return JNI_FALSE;
    }

    const char* sig_name = ML_DSA_ALGS[security_level];
    OQS_SIG *sig = OQS_SIG_new(sig_name);

    if (sig == NULL) {
        LOGE("Failed to initialize ML-DSA algorithm: %s", sig_name);
        return JNI_FALSE;
    }

    // Get message bytes
    const char *message = env->GetStringUTFChars(message_str, NULL);
    size_t message_len = env->GetStringUTFLength(message_str);

    // Convert Base64 to bytes
    size_t signature_len, public_key_len;
    uint8_t *signature = Base64ToBytes(env, signature_b64, &signature_len);
    uint8_t *public_key = Base64ToBytes(env, public_key_b64, &public_key_len);

    if (signature == NULL || public_key == NULL || public_key_len != sig->length_public_key) {
        LOGE("Invalid ML-DSA signature or public key");
        if (signature) free(signature);
        if (public_key) free(public_key);
        env->ReleaseStringUTFChars(message_str, message);
        OQS_SIG_free(sig);
        return JNI_FALSE;
    }

    // Verify signature
    OQS_STATUS result = OQS_SIG_verify(sig, (const uint8_t*)message, message_len,
                                       signature, signature_len, public_key);

    // Clean up
    free(signature);
    free(public_key);
    env->ReleaseStringUTFChars(message_str, message);
    OQS_SIG_free(sig);

    return (result == OQS_SUCCESS) ? JNI_TRUE : JNI_FALSE;
}

} // extern "C"