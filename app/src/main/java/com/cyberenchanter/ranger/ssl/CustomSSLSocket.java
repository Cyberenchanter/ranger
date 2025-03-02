package com.cyberenchanter.ranger.ssl;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.security.Principal;
import java.security.cert.Certificate;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * SSL Socket implementation that uses our native OpenSSL library.
 */
public class CustomSSLSocket extends SSLSocket {
    private final RangerSSL RangerSSL;
    private final String host;
    private final int port;
    private long socketPtr;
    private boolean connected = false;
    private boolean closed = false;
    private CustomInputStream inputStream;
    private CustomOutputStream outputStream;
    private int timeout = 30000; // Default 30 seconds
    private SSLSession session; // Added for getSession() implementation
    private final List<HandshakeCompletedListener> handshakeListeners = new CopyOnWriteArrayList<>();

    public CustomSSLSocket(RangerSSL RangerSSL, String host, int port) {
        this.RangerSSL = RangerSSL;
        this.host = host;
        this.port = port;
        this.inputStream = new CustomInputStream();
        this.outputStream = new CustomOutputStream();
    }

    @Override
    public void connect(SocketAddress endpoint) throws IOException {
        connect(endpoint, timeout);
    }

    @Override
    public void connect(SocketAddress endpoint, int timeout) throws IOException {
        if (!(endpoint instanceof InetSocketAddress)) {
            throw new IllegalArgumentException("Unsupported address type");
        }

        if (connected) {
            throw new SocketException("Already connected");
        }

        this.socketPtr = RangerSSL.createSocket(host, port);
        if (this.socketPtr == 0) {
            throw new IOException("Failed to create native SSL socket");
        }

        RangerSSL.setTimeout(socketPtr, timeout);
        boolean success = RangerSSL.connect(socketPtr);
        if (!success) {
            RangerSSL.closeSocket(socketPtr);
            throw new IOException("Failed to connect using native SSL");
        }

        connected = true;

        // Notify handshake completed listeners
        if (!handshakeListeners.isEmpty()) {
            HandshakeCompletedEvent event = new HandshakeCompletedEvent(this, getSession());
            for (HandshakeCompletedListener listener : handshakeListeners) {
                listener.handshakeCompleted(event);
            }
        }
    }

    /**
     * Registers an event listener to receive notifications that an
     * SSL handshake has completed on this connection.
     *
     * @param listener the HandShake Completed event listener
     * @throws IllegalArgumentException if the argument is null.
     */
    @Override
    public void addHandshakeCompletedListener(HandshakeCompletedListener listener) {
        if (listener == null) {
            throw new IllegalArgumentException("Handshake listener cannot be null");
        }
        handshakeListeners.add(listener);
    }

    /**
     * Removes a previously registered handshake completion listener.
     *
     * @param listener the HandShake Completed event listener
     * @throws IllegalArgumentException if the listener is not registered,
     *                                  or the argument is null.
     */
    @Override
    public void removeHandshakeCompletedListener(HandshakeCompletedListener listener) {
        if (listener == null) {
            throw new IllegalArgumentException("Handshake listener cannot be null");
        }
        if (!handshakeListeners.remove(listener)) {
            throw new IllegalArgumentException("Handshake listener not registered");
        }
    }

    /**
     * Starts an SSL handshake on this connection.
     *
     * @throws IOException on a network level error
     */
    @Override
    public void startHandshake() throws IOException {
        if (closed) {
            throw new IOException("Socket is closed");
        }

        if (!connected) {
            throw new IOException("Socket is not connected");
        }

        // This is a simplified implementation - in a real system you'd want to:
        // 1. Check if we're already in the middle of a handshake
        // 2. Properly handle renegotiation which requires more complex native code

        // For our TLS 1.3 implementation, renegotiation is not supported
        // TLS 1.3 has a different mechanism for "key updates" which would need
        // to be implemented in the native code

        // For now, we'll just notify listeners that the handshake is complete
        // since we don't support renegotiation
        if (!handshakeListeners.isEmpty()) {
            HandshakeCompletedEvent event = new HandshakeCompletedEvent(this, getSession());
            for (HandshakeCompletedListener listener : handshakeListeners) {
                listener.handshakeCompleted(event);
            }
        }
    }

    /**
     * Get the certificate fingerprint from the server
     */
    public String getCertificateFingerprint() {
        if (!connected || closed) {
            return null;
        }
        return RangerSSL.getCertificateFingerprint(socketPtr);
    }

    @Override
    public InputStream getInputStream() throws IOException {
        if (!connected) {
            throw new SocketException("Socket is not connected");
        }
        if (closed) {
            throw new SocketException("Socket is closed");
        }
        return inputStream;
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        if (!connected) {
            throw new SocketException("Socket is not connected");
        }
        if (closed) {
            throw new SocketException("Socket is closed");
        }
        return outputStream;
    }

    @Override
    public synchronized void close() throws IOException {
        if (!closed) {
            closed = true;
            RangerSSL.closeSocket(socketPtr);
        }
    }

    // InputStream implementation using native methods
    private class CustomInputStream extends InputStream {
        @Override
        public int read() throws IOException {
            byte[] buffer = new byte[1];
            int result = read(buffer, 0, 1);
            return result > 0 ? buffer[0] & 0xff : -1;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (b == null) {
                throw new NullPointerException();
            }
            if (off < 0 || len < 0 || len > b.length - off) {
                throw new IndexOutOfBoundsException();
            }
            if (len == 0) {
                return 0;
            }
            if (!connected) {
                throw new IOException("Socket is not connected");
            }
            if (closed) {
                throw new IOException("Socket is closed");
            }

            byte[] data = RangerSSL.read(socketPtr, len);
            if (data.length == 0) {
                return -1; // EOF
            }
            System.arraycopy(data, 0, b, off, data.length);
            return data.length;
        }
    }

    // OutputStream implementation using native methods
    private class CustomOutputStream extends OutputStream {
        @Override
        public void write(int b) throws IOException {
            write(new byte[] { (byte) b }, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            if (b == null) {
                throw new NullPointerException();
            }
            if (off < 0 || len < 0 || len > b.length - off) {
                throw new IndexOutOfBoundsException();
            }
            if (!connected) {
                throw new IOException("Socket is not connected");
            }
            if (closed) {
                throw new IOException("Socket is closed");
            }

            byte[] data = new byte[len];
            System.arraycopy(b, off, data, 0, len);
            int bytesWritten = RangerSSL.write(socketPtr, data);
            if (bytesWritten < 0) {
                throw new IOException("Write error");
            }
        }
    }

    // Unimplemented SSLSocket methods - implement as needed

    @Override
    public String[] getSupportedCipherSuites() {
        // Only TLS 1.3 ciphers would be returned here
        return new String[] {
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256"
        };
    }

    @Override
    public String[] getEnabledCipherSuites() {
        // Only TLS 1.3 ciphers are enabled
        return getSupportedCipherSuites();
    }

    @Override
    public void setEnabledCipherSuites(String[] suites) {
        // No-op since we only use TLS 1.3
    }

    @Override
    public String[] getSupportedProtocols() {
        // Only TLS 1.3
        return new String[] { "TLSv1.3" };
    }

    @Override
    public String[] getEnabledProtocols() {
        return getSupportedProtocols();
    }

    @Override
    public void setEnabledProtocols(String[] protocols) {
        // No-op since we only use TLS 1.3
    }

    // Implement necessary stubs for other SSLSocket methods
    // These can be implemented as needed or left as stubs
    @Override public boolean getEnableSessionCreation() { return true; }
    @Override public void setEnableSessionCreation(boolean flag) { }
    @Override public boolean getUseClientMode() { return true; }
    @Override public void setUseClientMode(boolean mode) { }
    @Override public boolean getNeedClientAuth() { return false; }
    @Override public void setNeedClientAuth(boolean need) { }
    @Override public boolean getWantClientAuth() { return false; }
    @Override public void setWantClientAuth(boolean want) { }
    @Override public void setSoTimeout(int timeout) { this.timeout = timeout; }

    @Override
    public SSLSession getSession() {
        // This implementation is required by the abstract parent class
        if (session == null) {
            // Create a basic implementation of SSLSession
            session = new CustomSSLSession(host, port);
        }
        return session;
    }

    // Other necessary socket methods

    // Custom implementation of SSLSession
    private static class CustomSSLSession implements SSLSession {
        private final String host;
        private final int port;
        private final long creationTime;

        public CustomSSLSession(String host, int port) {
            this.host = host;
            this.port = port;
            this.creationTime = System.currentTimeMillis();
        }

        @Override public byte[] getId() { return new byte[0]; }
        @Override public SSLSessionContext getSessionContext() { return null; }
        @Override public long getCreationTime() { return creationTime; }
        @Override public long getLastAccessedTime() { return creationTime; }
        @Override public void invalidate() { }
        @Override public boolean isValid() { return true; }
        @Override public void putValue(String name, Object value) { }
        @Override public Object getValue(String name) { return null; }
        @Override public void removeValue(String name) { }
        @Override public String[] getValueNames() { return new String[0]; }
        @Override public Certificate[] getPeerCertificates() { return new Certificate[0]; }
        @Override public Certificate[] getLocalCertificates() { return new Certificate[0]; }
        @Override public javax.security.cert.X509Certificate[] getPeerCertificateChain() { return new javax.security.cert.X509Certificate[0]; }
        @Override public Principal getPeerPrincipal() { return null; }
        @Override public Principal getLocalPrincipal() { return null; }
        @Override public String getCipherSuite() { return "TLS_AES_256_GCM_SHA384"; }
        @Override public String getProtocol() { return "TLSv1.3"; }
        @Override public String getPeerHost() { return host; }
        @Override public int getPeerPort() { return port; }
        @Override public int getPacketBufferSize() { return 16384; }
        @Override public int getApplicationBufferSize() { return 16384; }
    }
}