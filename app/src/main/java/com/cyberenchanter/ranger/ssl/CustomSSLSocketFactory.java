package com.cyberenchanter.ranger.ssl;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import javax.net.ssl.SSLSocketFactory;

/**
 * Factory for creating SSL sockets that use our native OpenSSL library.
 */
public class CustomSSLSocketFactory extends SSLSocketFactory {
    private final RangerSSL RangerSSL;

    public CustomSSLSocketFactory() {
        RangerSSL = new RangerSSL();
        boolean initialized = RangerSSL.initialize();
        if (!initialized) {
            throw new RuntimeException("Failed to initialize native SSL library");
        }
    }

    @Override
    public Socket createSocket() throws IOException {
        // This method doesn't connect the socket yet, just creates it
        // Host and port will be set later when connect is called
        return new CustomSSLSocket(RangerSSL, null, 0);
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException, UnknownHostException {
        CustomSSLSocket socket = new CustomSSLSocket(RangerSSL, host, port);
        socket.connect(new java.net.InetSocketAddress(host, port));
        return socket;
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort)
            throws IOException, UnknownHostException {
        CustomSSLSocket socket = new CustomSSLSocket(RangerSSL, host, port);
        socket.bind(new java.net.InetSocketAddress(localHost, localPort));
        socket.connect(new java.net.InetSocketAddress(host, port));
        return socket;
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        CustomSSLSocket socket = new CustomSSLSocket(RangerSSL, host.getHostAddress(), port);
        socket.connect(new java.net.InetSocketAddress(host, port));
        return socket;
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
            throws IOException {
        CustomSSLSocket socket = new CustomSSLSocket(RangerSSL, address.getHostAddress(), port);
        socket.bind(new java.net.InetSocketAddress(localAddress, localPort));
        socket.connect(new java.net.InetSocketAddress(address, port));
        return socket;
    }

    @Override
    public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
        throw new UnsupportedOperationException("Method not supported by custom SSL implementation");
    }

    @Override
    public String[] getDefaultCipherSuites() {
        // Only TLS 1.3 ciphers
        return new String[] {
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256"
        };
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return getDefaultCipherSuites();
    }
}