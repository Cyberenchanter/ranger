package com.cyberenchanter.ranger.protocol;

public class RangerSSL {
    static {
        System.loadLibrary("ranger");
    }

    // Initialize the native OpenSSL library
    public native boolean initialize();

    // Create a new SSL socket
    public native long createSocket(String host, int port);

    // Connect the socket
    public native boolean connect(long socketPtr);

    // Write data to the socket
    public native int write(long socketPtr, byte[] data);

    // Read data from the socket
    public native byte[] read(long socketPtr, int maxLen);

    // Close and free the socket
    public native void closeSocket(long socketPtr);

    // Get the server certificate fingerprint
    public native String getCertificateFingerprint(long socketPtr);

    // Set socket timeout
    public native void setTimeout(long socketPtr, int timeoutMs);
}
