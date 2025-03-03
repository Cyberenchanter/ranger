package com.cyberenchanter.ranger.protocol;

import android.util.Log;
import android.widget.Toast;

import com.cyberenchanter.ranger.AuthActivity;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Client for the custom JSON protocol using RangerSSL directly.
 */
public class ProtocolClient {
    private static final String TAG = "ProtocolClient";
    private static final int DEFAULT_TIMEOUT_MS = 30000; // 30 seconds
    private static final int READ_BUFFER_SIZE = 8192; // 8KB read buffer

    private final String host;
    private final int port;
    private final RangerSSL rangerSSL;
    private long socketPtr;
    private boolean connected = false;
    private boolean running = false;
    private String certificateFingerprint;

    private final ConcurrentHashMap<String, CompletableFuture<JSONObject>> pendingRequests = new ConcurrentHashMap<>();
    private final ExecutorService executorService = Executors.newSingleThreadExecutor();
    private final ScheduledExecutorService scheduledExecutor = Executors.newSingleThreadScheduledExecutor();

    /**
     * Callback interface for server connection status.
     */
    public interface ServerConnectionCallback {
        void onSuccess(String certificateFingerprint);
        void onFailure(String errorMessage);
    }

    /**
     * Callback interface for login.
     */
    public interface LoginCallback {
        void onSuccess(String username);
        void onFailure(String errorMessage);
    }

    /**
     * Callback interface for registration.
     */
    public interface RegisterCallback {
        void onSuccess();
        void onFailure(String errorMessage);
    }

    /**
     * Creates a new protocol client.
     *
     * @param serverUrl The server URL (e.g., "192.168.1.100:8880")
     */
    public ProtocolClient(String serverUrl) {
        rangerSSL = new RangerSSL();
        boolean initialized = rangerSSL.initialize();
        if (!initialized) {
            throw new RuntimeException("Failed to initialize RangerSSL");
        }

        // Parse server URL to extract host and port
        String[] parts = serverUrl.split(":");
        if (parts.length == 2) {
            host = parts[0];
            try {
                port = Integer.parseInt(parts[1]);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid port in server URL: " + serverUrl);
            }
        } else {
            throw new RuntimeException("Invalid server url:"+serverUrl);
        }
    }

    /**
     * Connect to the server.
     *
     * @param callback Callback to be invoked when connection completes or fails
     */
    public void connect(ServerConnectionCallback callback) {
        if (connected) {
            callback.onSuccess(certificateFingerprint);
            return;
        }

        executorService.submit(() -> {
            try {
                // Create socket
                socketPtr = rangerSSL.createSocket(host, port);
                if (socketPtr == 0) {
                    callback.onFailure("Failed to create socket");
                    return;
                }

                // Set timeout
                rangerSSL.setTimeout(socketPtr, DEFAULT_TIMEOUT_MS);

                // Connect
                boolean success = rangerSSL.connect(socketPtr);
                if (!success) {
                    rangerSSL.closeSocket(socketPtr);
                    socketPtr = 0;
                    callback.onFailure("Failed to connect to server");
                    return;
                }
                // Get certificate fingerprint
                certificateFingerprint = rangerSSL.getCertificateFingerprint(socketPtr);
                connected = true;
                running = true;

                // Start reader thread
                executorService.submit(this::readMessages);

                // Send status request to verify protocol
                getStatus().thenAccept(response -> {
                    callback.onSuccess(certificateFingerprint);
                }).exceptionally(e -> {
                    Log.e(TAG, "Status request failed", e);
                    callback.onFailure("Failed to verify protocol: " + e.getMessage());
                    close();
                    return null;
                });
            } catch (Exception e) {
                Log.e(TAG, "Connection failed", e);
                if (socketPtr != 0) {
                    rangerSSL.closeSocket(socketPtr);
                    socketPtr = 0;
                }
                callback.onFailure("Connection error: " + e.getMessage());
            }
        });
    }

    /**
     * Close the connection and clean up resources.
     */
    public void close() {
        running = false;
        connected = false;

        if (socketPtr != 0) {
            rangerSSL.closeSocket(socketPtr);
            socketPtr = 0;
        }

        // Complete all pending requests with an error
        for (CompletableFuture<JSONObject> future : pendingRequests.values()) {
            future.completeExceptionally(new IOException("Connection closed"));
        }
        pendingRequests.clear();

        scheduledExecutor.shutdownNow();
        executorService.shutdownNow();
    }

    /**
     * Get the server certificate fingerprint.
     */
    public String getCertificateFingerprint() {
        return certificateFingerprint;
    }

    /**
     * Send a status request to the server.
     */
    public CompletableFuture<JSONObject> getStatus() {
        JSONObject request = new JSONObject();
        try {
            request.put("type", "request");
            request.put("operation", "status");
            request.put("id", UUID.randomUUID().toString());
            request.put("data", new JSONObject());

            return sendRequest(request);
        } catch (JSONException e) {
            CompletableFuture<JSONObject> future = new CompletableFuture<>();
            future.completeExceptionally(e);
            return future;
        }
    }

    /**
     * Send a login request to the server.
     */
    public void login(String username, String password, String deviceId,
                      String publicKey, LoginCallback callback) {
        if (!connected) {
            // auto reconnect
            this.connect(new ProtocolClient.ServerConnectionCallback() {
                @Override
                public void onSuccess(String fingerprint) {
                    if(!fingerprint.equals(certificateFingerprint)){
                        Log.e(TAG,"Certificate Fingerprint changed! Connection Aborted.");
                        connected=false;
                        callback.onFailure("Certificate Fingerprint changed!");
                    }
                }

                @Override
                public void onFailure(String errorMessage) {
                    Log.e(TAG,"Reconnect with server failed!");
                    callback.onFailure("Reconnect failed: "+ errorMessage);
                }
            });
            if(!connected){
                return;
            }
        }

        JSONObject request = new JSONObject();
        try {
            request.put("type", "request");
            request.put("operation", "login");
            request.put("id", UUID.randomUUID().toString());

            JSONObject data = new JSONObject();
            data.put("username", username);
            data.put("password", password);
            data.put("deviceId", deviceId);
            data.put("publicKey", publicKey);
            request.put("data", data);

            sendRequest(request).thenAccept(response -> {
                try {
                    String type = response.getString("type");
                    if ("error".equals(type)) {
                        JSONObject responseData = response.optJSONObject("data");
                        if (responseData != null) {
                            callback.onFailure(responseData.optString("message", "Login failed"));
                        } else {
                            callback.onFailure("Login failed");
                        }
                        return;
                    }

                    callback.onSuccess(username);
                } catch (JSONException e) {
                    Log.e(TAG, "Error parsing login response", e);
                    callback.onFailure("Error parsing server response");
                }
            }).exceptionally(e -> {
                Log.e(TAG, "Login request failed", e);
                callback.onFailure("Network error: " + e.getMessage());
                return null;
            });
        } catch (JSONException e) {
            Log.e(TAG, "Error creating login request", e);
            callback.onFailure("Error creating login request");
        }
    }

    /**
     * Send a register request to the server.
     */
    public void register(String username, String password, String deviceId,
                         String publicKey, RegisterCallback callback) {
        if (!connected) {
            // auto reconnect
            this.connect(new ProtocolClient.ServerConnectionCallback() {
                @Override
                public void onSuccess(String fingerprint) {
                    if(!fingerprint.equals(certificateFingerprint)){
                        Log.e(TAG,"Certificate Fingerprint changed! Connection Aborted.");
                        connected=false;
                        callback.onFailure("Certificate Fingerprint changed!");
                    }
                }

                @Override
                public void onFailure(String errorMessage) {
                    Log.e(TAG,"Reconnect with server failed!");
                    callback.onFailure("Reconnect failed: "+ errorMessage);
                }
            });
            if(!connected){
                return;
            }
        }

        JSONObject request = new JSONObject();
        try {
            request.put("type", "request");
            request.put("operation", "register");
            request.put("id", UUID.randomUUID().toString());

            JSONObject data = new JSONObject();
            data.put("username", username);
            data.put("password", password);
            data.put("deviceId", deviceId);
            data.put("publicKey", publicKey);
            request.put("data", data);

            sendRequest(request).thenAccept(response -> {
                try {
                    String type = response.getString("type");
                    if ("error".equals(type)) {
                        JSONObject responseData = response.optJSONObject("data");
                        if (responseData != null) {
                            callback.onFailure(responseData.optString("message", "Registration failed"));
                        } else {
                            callback.onFailure("Registration failed");
                        }
                        return;
                    }

                    JSONObject responseData = response.getJSONObject("data");
                    boolean success = responseData.optBoolean("success", false);

                    if (success) {
                        callback.onSuccess();
                    } else {
                        String message = responseData.optString("message", "Registration failed");
                        callback.onFailure(message);
                    }
                } catch (JSONException e) {
                    Log.e(TAG, "Error parsing registration response", e);
                    callback.onFailure("Error parsing server response");
                }
            }).exceptionally(e -> {
                Log.e(TAG, "Registration request failed", e);
                callback.onFailure("Network error: " + e.getMessage());
                return null;
            });
        } catch (JSONException e) {
            Log.e(TAG, "Error creating registration request", e);
            callback.onFailure("Error creating registration request");
        }
    }

    /**
     * Send a request to the server and get a future for the response.
     */
    private CompletableFuture<JSONObject> sendRequest(JSONObject request) {
        if (!connected) {
            CompletableFuture<JSONObject> future = new CompletableFuture<>();
            future.completeExceptionally(new IOException("Not connected to server"));
            return future;
        }

        try {
            Log.w(TAG,"Sending Request:"+ request.toString());
            String id = request.getString("id");
            CompletableFuture<JSONObject> future = new CompletableFuture<>();
            pendingRequests.put(id, future);

            // Schedule timeout
            scheduledExecutor.schedule(() -> {
                CompletableFuture<JSONObject> pendingFuture = pendingRequests.remove(id);
                if (pendingFuture != null && !pendingFuture.isDone()) {
                    pendingFuture.completeExceptionally(new IOException("Request timed out"));
                }
            }, DEFAULT_TIMEOUT_MS, TimeUnit.MILLISECONDS);

            // Send the request
            byte[] messageBytes = request.toString().getBytes(StandardCharsets.UTF_8);

            // Add length prefix (4 bytes, big-endian)
            byte[] lengthBytes = ByteBuffer.allocate(4).putInt(messageBytes.length).array();

            // Combine length and message
            byte[] data = new byte[4 + messageBytes.length];
            System.arraycopy(lengthBytes, 0, data, 0, 4);
            System.arraycopy(messageBytes, 0, data, 4, messageBytes.length);

            // Write to socket
            int written = rangerSSL.write(socketPtr, data);
            if (written < 0) {
                pendingRequests.remove(id);
                future.completeExceptionally(new IOException("Failed to write to socket"));
            }

            return future;
        } catch (JSONException e) {
            CompletableFuture<JSONObject> future = new CompletableFuture<>();
            future.completeExceptionally(e);
            return future;
        }
    }

    /**
     * Reader thread that continuously reads messages from the server.
     */
    private void readMessages() {
        byte[] lengthBuffer = new byte[4];

        while (running && connected) {
            try {
                // Read message length (4 bytes)
                byte[] lengthBytes = rangerSSL.read(socketPtr, 4);
                if (lengthBytes.length < 4) {
                    throw new IOException("Failed to read message length");
                }

                // Convert bytes to integer (big-endian)
                int messageLength = ByteBuffer.wrap(lengthBytes).getInt();

                if (messageLength <= 0 || messageLength > 1024 * 1024) { // Max 1MB message
                    throw new IOException("Invalid message length: " + messageLength);
                }

                // Read the message
                byte[] messageBytes = new byte[0];
                int remaining = messageLength;

                while (remaining > 0) {
                    int toRead = Math.min(remaining, READ_BUFFER_SIZE);
                    byte[] chunk = rangerSSL.read(socketPtr, toRead);

                    if (chunk.length == 0) {
                        throw new IOException("Connection closed by server");
                    }

                    // Append to message bytes
                    byte[] newBytes = new byte[messageBytes.length + chunk.length];
                    System.arraycopy(messageBytes, 0, newBytes, 0, messageBytes.length);
                    System.arraycopy(chunk, 0, newBytes, messageBytes.length, chunk.length);
                    messageBytes = newBytes;

                    remaining -= chunk.length;
                }

                // Parse JSON
                String messageStr = new String(messageBytes, StandardCharsets.UTF_8);
                Log.w(TAG,"Message Received:"+ messageStr);
                JSONObject message = new JSONObject(messageStr);

                // Process message
                handleMessage(message);

            } catch (JSONException e) {
                Log.e(TAG, "Error parsing message", e);
            } catch (IOException e) {
                if (running) {
                    Log.e(TAG, "Connection error", e);
                    close();
                }
                break;
            }
        }
    }

    /**
     * Handle a received message.
     */
    private void handleMessage(JSONObject message) {
        try {
            String type = message.getString("type");
            String id = message.getString("id");

            if ("response".equals(type) || "error".equals(type)) {
                // Complete pending request
                CompletableFuture<JSONObject> future = pendingRequests.remove(id);
                if (future != null) {
                    future.complete(message);
                } else {
                    Log.w(TAG, "Received response for unknown request: " + id);
                }
            } else {
                Log.w(TAG, "Received unknown message type: " + type);
            }
        } catch (JSONException e) {
            Log.e(TAG, "Error handling message", e);
        }
    }
}