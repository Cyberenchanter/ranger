#include <jni.h>
#include <string>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netdb.h>
#include <android/log.h>

#define TAG "RangerSSL"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

/** \brief The initialization function of oqsprovider. */
extern "C" OSSL_provider_init_fn oqs_provider_init;

/** \brief Name of the oqsprovider. */
static const char *kOQSProviderName = "oqsprovider";

struct SSLConnection {
    int socket;
    SSL* ssl;
    SSL_CTX* ctx;
    OSSL_LIB_CTX *lib_ctx;
    std::string host;
    int port;
    bool connected;
};

// Forward declarations
extern "C" {
JNIEXPORT jboolean JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_initialize(JNIEnv* env, jobject thiz);
JNIEXPORT jlong JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_createSocket(JNIEnv* env, jobject thiz, jstring host, jint port);
JNIEXPORT jboolean JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_connect(JNIEnv* env, jobject thiz, jlong socketPtr);
JNIEXPORT jint JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_write(JNIEnv* env, jobject thiz, jlong socketPtr, jbyteArray data);
JNIEXPORT jbyteArray JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_read(JNIEnv* env, jobject thiz, jlong socketPtr, jint maxLen);
JNIEXPORT void JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_closeSocket(JNIEnv* env, jobject thiz, jlong socketPtr);
JNIEXPORT jstring JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_getCertificateFingerprint(JNIEnv* env, jobject thiz, jlong socketPtr);
JNIEXPORT void JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_setTimeout(JNIEnv* env, jobject thiz, jlong socketPtr, jint timeoutMs);
}

static int load_oqs_provider(OSSL_LIB_CTX *libctx)
{
    OSSL_PROVIDER *provider;
    int ret;

    ret = OSSL_PROVIDER_available(libctx, kOQSProviderName);
    if (ret != 0) {
        LOGE("OSSL_PROVIDER_available, but 0 was expected");
        return -1;
    }

    ret = OSSL_PROVIDER_add_builtin(libctx, kOQSProviderName, oqs_provider_init);
    if (ret != 1) {
        LOGE("OSSL_PROVIDER_add_builtin failed");
        return -1;
    }

    provider = OSSL_PROVIDER_load(libctx, kOQSProviderName);
    if (provider == NULL) {
        LOGE("OSSL_PROVIDER_load failed");
        return -1;
    }

    ret = OSSL_PROVIDER_available(libctx, kOQSProviderName);
    if (ret != 1) {
        LOGE("OSSL_PROVIDER_available, but 1 was expected");
        return -1;
    }

    return 0;
}

// Helper function to convert OpenSSL errors to string
std::string getOpenSSLError() {
    char err_buf[256];
    unsigned long err = ERR_get_error();
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    return std::string(err_buf);
}

// Helper function to get SHA256 fingerprint of a certificate
std::string getCertificateSHA256(X509* cert) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int n;

    if (!X509_digest(cert, EVP_sha256(), md, &n)) {
        return "Error calculating fingerprint";
    }

    std::string fingerprint;
    for (unsigned int i = 0; i < n; i++) {
        char hex[3];
        sprintf(hex, "%02X", md[i]);
        fingerprint += hex;
        if (i < n - 1) {
            fingerprint += ":";
        }
    }

    return fingerprint;
}

// Initialize OpenSSL library
JNIEXPORT jboolean JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_initialize(JNIEnv* env, jobject thiz) {
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    ERR_load_crypto_strings();

    LOGD("OpenSSL initialized");
    return JNI_TRUE;
}

// Create a new SSL socket
JNIEXPORT jlong JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_createSocket(JNIEnv* env, jobject thiz, jstring hostJStr, jint port) {
    const char* host = env->GetStringUTFChars(hostJStr, NULL);

    SSLConnection* conn = new SSLConnection();
    conn->host = host;
    conn->port = port;
    conn->connected = false;

    // Create SSL context - TLS 1.3 only
    conn->lib_ctx = OSSL_LIB_CTX_new();
    if ( conn->lib_ctx == NULL) {
        LOGE("OSSL_LIB_CTX_new` failed. Cannot initialize OpenSSL.");
        delete conn;
        env->ReleaseStringUTFChars(hostJStr, host);
        return 0;
    }

    if (load_oqs_provider(conn->lib_ctx) != 0) {
        LOGE("`load_oqs_provider` failed. Dumping OpenSSL error queue.");
        delete conn;
        env->ReleaseStringUTFChars(hostJStr, host);
        return 0;
    }
    conn->ctx = SSL_CTX_new_ex(conn->lib_ctx, nullptr, TLS_client_method());
    if (!conn->ctx) {
        LOGE("Failed to create SSL context: %s", getOpenSSLError().c_str());
        delete conn;
        env->ReleaseStringUTFChars(hostJStr, host);
        return 0;
    }

    // Configure for TLS 1.3 only
    SSL_CTX_set_min_proto_version(conn->ctx, TLS1_3_VERSION);
    if (SSL_CTX_set1_groups_list(conn->ctx, "p384_mlkem768") != 1){
        LOGE("Failed to set TLS 1.3 key exchange group: %s", getOpenSSLError().c_str());
        SSL_CTX_free(conn->ctx);
        delete conn;
        env->ReleaseStringUTFChars(hostJStr, host);
        return 0;
    }
    if (!SSL_CTX_set_ciphersuites(conn->ctx, "TLS_AES_256_GCM_SHA384")) {
        LOGE("Failed to set TLS 1.3 ciphersuites: %s", getOpenSSLError().c_str());
        SSL_CTX_free(conn->ctx);
        delete conn;
        env->ReleaseStringUTFChars(hostJStr, host);
        return 0;
    }

    // Create socket
    conn->socket = socket(AF_INET, SOCK_STREAM, 0);
    if (conn->socket < 0) {
        LOGE("Failed to create socket");
        SSL_CTX_free(conn->ctx);
        delete conn;
        env->ReleaseStringUTFChars(hostJStr, host);
        return 0;
    }

    // Create SSL
    conn->ssl = SSL_new(conn->ctx);
    if (!conn->ssl) {
        LOGE("Failed to create SSL: %s", getOpenSSLError().c_str());
        close(conn->socket);
        SSL_CTX_free(conn->ctx);
        delete conn;
        env->ReleaseStringUTFChars(hostJStr, host);
        return 0;
    }

    // Set hostname for SNI
    SSL_set_tlsext_host_name(conn->ssl, host);

    // Set hostname verification
    X509_VERIFY_PARAM* param = SSL_get0_param(conn->ssl);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    X509_VERIFY_PARAM_set1_host(param, host, strlen(host));

    env->ReleaseStringUTFChars(hostJStr, host);
    return reinterpret_cast<jlong>(conn);
}

// Connect the socket
JNIEXPORT jboolean JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_connect(JNIEnv* env, jobject thiz, jlong socketPtr) {
    SSLConnection* conn = reinterpret_cast<SSLConnection*>(socketPtr);
    if (!conn) {
        LOGE("Invalid connection pointer");
        return JNI_FALSE;
    }

    // Resolve hostname
    struct addrinfo hints = {}, *result;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    int ret = getaddrinfo(conn->host.c_str(), std::to_string(conn->port).c_str(), &hints, &result);
    if (ret != 0) {
        LOGE("Failed to resolve hostname: %s", gai_strerror(ret));
        return JNI_FALSE;
    }

    // Connect to the server
    if (connect(conn->socket, result->ai_addr, result->ai_addrlen) != 0) {
        LOGE("Failed to connect to server: %s", strerror(errno));
        freeaddrinfo(result);
        return JNI_FALSE;
    }

    freeaddrinfo(result);

    // Bind SSL to the socket
    if (!SSL_set_fd(conn->ssl, conn->socket)) {
        LOGE("Failed to bind SSL to socket: %s", getOpenSSLError().c_str());
        return JNI_FALSE;
    }

    // Perform SSL handshake
    int err = SSL_connect(conn->ssl);
    if (err <= 0) {
        int ssl_err = SSL_get_error(conn->ssl, err);
        LOGE("SSL handshake failed: %d, %s", ssl_err, getOpenSSLError().c_str());
        return JNI_FALSE;
    }

    // Verify the connection is using TLS 1.3
    const char* version = SSL_get_version(conn->ssl);
    if (strcmp(version, "TLSv1.3") != 0) {
        LOGE("Expected TLS 1.3, but got: %s", version);
        return JNI_FALSE;
    }

    LOGD("Connected using %s, cipher: %s", SSL_get_version(conn->ssl), SSL_get_cipher(conn->ssl));
    conn->connected = true;
    return JNI_TRUE;
}

// Write data to the socket
JNIEXPORT jint JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_write(JNIEnv* env, jobject thiz, jlong socketPtr, jbyteArray dataJBytes) {
    SSLConnection* conn = reinterpret_cast<SSLConnection*>(socketPtr);
    if (!conn || !conn->connected) {
        LOGE("Invalid connection or not connected");
        return -1;
    }

    jbyte* data = env->GetByteArrayElements(dataJBytes, NULL);
    jsize len = env->GetArrayLength(dataJBytes);

    int written = SSL_write(conn->ssl, data, len);

    env->ReleaseByteArrayElements(dataJBytes, data, JNI_ABORT);

    if (written <= 0) {
        int ssl_err = SSL_get_error(conn->ssl, written);
        LOGE("SSL write failed: %d, %s", ssl_err, getOpenSSLError().c_str());
        return -1;
    }

    return written;
}

// Read data from the socket
JNIEXPORT jbyteArray JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_read(JNIEnv* env, jobject thiz, jlong socketPtr, jint maxLen) {
    SSLConnection* conn = reinterpret_cast<SSLConnection*>(socketPtr);
    if (!conn || !conn->connected) {
        LOGE("Invalid connection or not connected");
        return env->NewByteArray(0);
    }

    char* buffer = new char[maxLen];
    int read = SSL_read(conn->ssl, buffer, maxLen);

    if (read <= 0) {
        int ssl_err = SSL_get_error(conn->ssl, read);
        delete[] buffer;

        if (ssl_err == SSL_ERROR_ZERO_RETURN) {
            // Connection closed
            LOGD("SSL connection closed");
        } else {
            LOGE("SSL read failed: %d, %s", ssl_err, getOpenSSLError().c_str());
        }

        return env->NewByteArray(0);
    }

    jbyteArray result = env->NewByteArray(read);
    env->SetByteArrayRegion(result, 0, read, reinterpret_cast<jbyte*>(buffer));

    delete[] buffer;
    return result;
}

// Close and free the socket
JNIEXPORT void JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_closeSocket(JNIEnv* env, jobject thiz, jlong socketPtr) {
    SSLConnection* conn = reinterpret_cast<SSLConnection*>(socketPtr);
    if (!conn) {
        return;
    }

    if (conn->ssl) {
        SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
    }

    if (conn->socket >= 0) {
        close(conn->socket);
    }

    if (conn->ctx) {
        SSL_CTX_free(conn->ctx);
    }

    delete conn;
}

// Get the server certificate fingerprint
JNIEXPORT jstring JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_getCertificateFingerprint(JNIEnv* env, jobject thiz, jlong socketPtr) {
    SSLConnection* conn = reinterpret_cast<SSLConnection*>(socketPtr);
    if (!conn || !conn->connected) {
        LOGE("Invalid connection or not connected");
        return env->NewStringUTF("");
    }

    X509* cert = SSL_get_peer_certificate(conn->ssl);
    if (!cert) {
        LOGE("No certificate from server");
        return env->NewStringUTF("NO_CERTIFICATE");
    }

    std::string fingerprint = getCertificateSHA256(cert);
    X509_free(cert);

    return env->NewStringUTF(fingerprint.c_str());
}

// Set socket timeout
JNIEXPORT void JNICALL Java_com_cyberenchanter_ranger_protocol_RangerSSL_setTimeout(JNIEnv* env, jobject thiz, jlong socketPtr, jint timeoutMs) {
    SSLConnection* conn = reinterpret_cast<SSLConnection*>(socketPtr);
    if (!conn) {
        return;
    }

    struct timeval tv;
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    setsockopt(conn->socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(conn->socket, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}