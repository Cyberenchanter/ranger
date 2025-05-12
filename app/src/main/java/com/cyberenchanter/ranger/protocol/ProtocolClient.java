package com.cyberenchanter.ranger.protocol;

import android.content.Context;
import android.util.Log;
import android.util.Pair;

import com.cyberenchanter.ranger.crypto.CryptoManager;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Singleton client for the custom JSON protocol using RangerSSL directly.
 * Enhanced with proper connection management and heartbeats.
 */
public class ProtocolClient {
    private static final String TAG = "ProtocolClient";
    private static final int DEFAULT_TIMEOUT_MS = 30000; // 30 seconds
    private static final int READ_BUFFER_SIZE = 32768; // 32KB read buffer
    private static final int HEARTBEAT_INTERVAL_MS = 25000; // 25 seconds
    private static final int MAX_RECONNECT_ATTEMPTS = 5;
    private static final int RECONNECT_BACKOFF_MS = 5000; // Initial backoff, will increase exponentially

    // Singleton instance
    private static volatile ProtocolClient instance;

    // Connection states
    public enum ConnectionState {
        DISCONNECTED,
        CONNECTING,
        CONNECTED,
        AUTHENTICATED,
        RECONNECTING,
        FAILED
    }

    private String host;
    private int port;
    private final RangerSSL rangerSSL;
    private long socketPtr;
    private ConnectionState connectionState = ConnectionState.DISCONNECTED;
    private String certificateFingerprint;
    private String authenticatedUsername;
    private AtomicInteger reconnectAttempts = new AtomicInteger(0);

    private final ConcurrentHashMap<String, CompletableFuture<JSONObject>> pendingRequests = new ConcurrentHashMap<>();
    private final ExecutorService executorService = Executors.newSingleThreadExecutor();
    private final ScheduledExecutorService scheduledExecutor = Executors.newSingleThreadScheduledExecutor();
    private ScheduledFuture<?> heartbeatFuture;

    // Callbacks and interfaces
    public interface ServerConnectionCallback {
        void onSuccess(String certificateFingerprint);
        void onFailure(String errorMessage);
    }

    public interface LoginCallback {
        void onSuccess(String username);
        void onFailure(String errorMessage);
    }

    public interface RegisterCallback {
        void onSuccess();
        void onFailure(String errorMessage);
    }

    public interface MessageCallback {
        void onMessage(JSONObject message);
        void onConnectionStateChanged(ConnectionState newState, String reason);
    }

    public interface PreKeyUploadCallback {
        void onSuccess(int storedCount);
        void onFailure(String errorMessage);
    }

    public interface PreKeyCountCallback {
        void onSuccess(int count);
        void onFailure(String errorMessage);
    }

    public interface PreKeyFetchCallback {
        void onSuccess(JSONObject prekeys);
        void onFailure(String errorMessage);
    }

    public interface SendMessageCallback {
        void onSuccess();
        void onFailure(String errorMessage);
    }

    public interface GetMessagesCallback {
        void onSuccess(JSONArray messages, int count);
        void onFailure(String errorMessage);
    }
    private MessageCallback messageCallback;

    /**
     * Get the singleton instance of ProtocolClient.
     *
     * @return The singleton instance
     */
    public static ProtocolClient getInstance() {
        if (instance == null) {
            synchronized (ProtocolClient.class) {
                if (instance == null) {
                    instance = new ProtocolClient();
                }
            }
        }
        return instance;
    }

    /**
     * Private constructor for singleton pattern.
     */
    private ProtocolClient() {
        rangerSSL = new RangerSSL();
        boolean initialized = rangerSSL.initialize();
        if (!initialized) {
            throw new RuntimeException("Failed to initialize RangerSSL");
        }
    }

    /**
     * Initialize the client with server details.
     * This must be called before using the client.
     *
     * @param serverUrl The server URL (e.g., "192.168.1.100:8880")
     * @return true if initialization was successful
     */
    public boolean initialize(String serverUrl) {
        // Parse server URL to extract host and port
        String[] parts = serverUrl.split(":");
        if (parts.length == 2) {
            host = parts[0];
            try {
                port = Integer.parseInt(parts[1]);
                return true;
            } catch (NumberFormatException e) {
                Log.e(TAG, "Invalid port in server URL: " + serverUrl, e);
                return false;
            }
        } else {
            Log.e(TAG, "Invalid server URL format: " + serverUrl);
            return false;
        }
    }

    /**
     * Set a callback to receive unsolicited messages and connection state changes.
     */
    public void setMessageCallback(MessageCallback callback) {
        this.messageCallback = callback;
    }

    /**
     * Get the current connection state.
     */
    public ConnectionState getConnectionState() {
        return connectionState;
    }

    /**
     * Updates the connection state and notifies listeners.
     */
    private void updateConnectionState(ConnectionState newState, String reason) {
        ConnectionState oldState = connectionState;
        connectionState = newState;

        Log.d(TAG, "Connection state changed from " + oldState + " to " + newState +
                (reason != null ? ": " + reason : ""));

        if (messageCallback != null) {
            messageCallback.onConnectionStateChanged(newState, reason);
        }
    }

    /**
     * Connect to the server.
     *
     * @param callback Callback to be invoked when connection completes or fails
     */
    public void connect(ServerConnectionCallback callback) {
        // Check if we have host and port set
        if (host == null || port == 0) {
            callback.onFailure("Client not initialized. Call initialize() first.");
            return;
        }

        // If already connected or connecting, handle appropriately
        if (connectionState == ConnectionState.CONNECTED ||
                connectionState == ConnectionState.AUTHENTICATED) {
            callback.onSuccess(certificateFingerprint);
            return;
        }

        if (connectionState == ConnectionState.CONNECTING ||
                connectionState == ConnectionState.RECONNECTING) {
            callback.onFailure("Connection attempt already in progress");
            return;
        }

        // Start fresh connection attempt
        updateConnectionState(ConnectionState.CONNECTING, "Initiating connection to " + host + ":" + port);
        reconnectAttempts.set(0);

        executorService.submit(() -> {
            try {
                // Create socket
                socketPtr = rangerSSL.createSocket(host, port);
                if (socketPtr == 0) {
                    updateConnectionState(ConnectionState.FAILED, "Failed to create socket");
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
                    updateConnectionState(ConnectionState.FAILED, "SSL handshake failed");
                    callback.onFailure("Failed to connect to server");
                    return;
                }

                // Get certificate fingerprint
                certificateFingerprint = rangerSSL.getCertificateFingerprint(socketPtr);
                updateConnectionState(ConnectionState.CONNECTED, "SSL connection established");

                // Start reader thread
                executorService.submit(this::readMessages);

                // Start heartbeat
                startHeartbeat();

                // Send status request to verify protocol
                getStatus().thenAccept(response -> {
                    callback.onSuccess(certificateFingerprint);
                }).exceptionally(e -> {
                    Log.e(TAG, "Status request failed", e);
                    updateConnectionState(ConnectionState.FAILED, "Protocol verification failed");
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
                updateConnectionState(ConnectionState.FAILED, "Connection error: " + e.getMessage());
                callback.onFailure("Connection error: " + e.getMessage());
            }
        });
    }

    /**
     * Attempt to reconnect to the server with exponential backoff.
     */
    private void attemptReconnect() {
        int attempts = reconnectAttempts.incrementAndGet();

        if (attempts > MAX_RECONNECT_ATTEMPTS) {
            updateConnectionState(ConnectionState.FAILED, "Max reconnection attempts exceeded");
            return;
        }

        // Exponential backoff
        long delayMs = RECONNECT_BACKOFF_MS * (long)Math.pow(2, attempts - 1);

        Log.d(TAG, "Scheduling reconnection attempt " + attempts + " in " + delayMs + "ms");

        updateConnectionState(ConnectionState.RECONNECTING,
                "Connection lost. Reconnection attempt " + attempts +
                        " scheduled in " + (delayMs/1000) + " seconds");

        scheduledExecutor.schedule(() -> {
            if (connectionState == ConnectionState.RECONNECTING) {
                // Close any existing socket
                if (socketPtr != 0) {
                    rangerSSL.closeSocket(socketPtr);
                    socketPtr = 0;
                }

                connect(new ServerConnectionCallback() {
                    @Override
                    public void onSuccess(String fingerprint) {
                        Log.d(TAG, "Reconnection successful");
                        // Verify certificate hasn't changed
                        if (!fingerprint.equals(certificateFingerprint)) {
                            updateConnectionState(ConnectionState.FAILED,
                                    "Certificate fingerprint changed during reconnection");
                            return;
                        }

                        // If we were authenticated before, try to re-authenticate
                        if (authenticatedUsername != null) {
                            // In a real implementation, you would need to store credentials securely
                            // and re-authenticate here. This is just a placeholder.
                            Log.d(TAG, "Would re-authenticate as " + authenticatedUsername);
                        }
                    }

                    @Override
                    public void onFailure(String errorMessage) {
                        Log.e(TAG, "Reconnection failed: " + errorMessage);
                        // Schedule another reconnection attempt
                        attemptReconnect();
                    }
                });
            }
        }, delayMs, TimeUnit.MILLISECONDS);
    }

    /**
     * Start sending periodic heartbeats to keep the connection alive.
     */
    private void startHeartbeat() {
        // Cancel any existing heartbeat
        if (heartbeatFuture != null && !heartbeatFuture.isDone()) {
            heartbeatFuture.cancel(false);
        }

        heartbeatFuture = scheduledExecutor.scheduleAtFixedRate(() -> {
            if (connectionState == ConnectionState.CONNECTED ||
                    connectionState == ConnectionState.AUTHENTICATED) {

                Log.d(TAG, "Sending heartbeat");
                getStatus().exceptionally(e -> {
                    Log.e(TAG, "Heartbeat failed", e);
                    if (connectionState == ConnectionState.CONNECTED ||
                            connectionState == ConnectionState.AUTHENTICATED) {
                        // Connection appears to be lost, attempt to reconnect
                        attemptReconnect();
                    }
                    return null;
                });
            }
        }, HEARTBEAT_INTERVAL_MS, HEARTBEAT_INTERVAL_MS, TimeUnit.MILLISECONDS);
    }

    /**
     * Close the connection and clean up resources.
     */
    public void close() {
        // Cancel heartbeat
        if (heartbeatFuture != null) {
            heartbeatFuture.cancel(false);
            heartbeatFuture = null;
        }

        // Update state
        ConnectionState oldState = connectionState;
        updateConnectionState(ConnectionState.DISCONNECTED, "Connection closed by client");

        // Close socket
        if (socketPtr != 0) {
            rangerSSL.closeSocket(socketPtr);
            socketPtr = 0;
        }

        // Complete all pending requests with an error
        for (CompletableFuture<JSONObject> future : pendingRequests.values()) {
            future.completeExceptionally(new IOException("Connection closed"));
        }
        pendingRequests.clear();

        // Reset authentication state
        authenticatedUsername = null;
    }

    /**
     * Reset the singleton instance.
     * This should be called when the app is being shut down to clean up resources.
     */
    public static void resetInstance() {
        synchronized (ProtocolClient.class) {
            if (instance != null) {
                instance.close();
                instance = null;
            }
        }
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

    public void login(String username, String password, String deviceId,
                    String publicKey, String pqPublicKey, LoginCallback callback) {
        // Ensure we're connected first
        ensureConnected(new ServerConnectionCallback() {
            @Override
            public void onSuccess(String fingerprint) {
                // Now that we're connected, send the login request
                performLogin(username, password, deviceId, publicKey, pqPublicKey, callback);
            }

            @Override
            public void onFailure(String errorMessage) {
                callback.onFailure("Connection failed: " + errorMessage);
            }
        });
    }

    private void performLogin(String username, String password, String deviceId,
                            String publicKey, String pqPublicKey, LoginCallback callback) {
        JSONObject request = new JSONObject();
        try {
            request.put("type", "request");
            request.put("operation", "login");
            request.put("id", UUID.randomUUID().toString());

            JSONObject data = new JSONObject();
            data.put("username", username);
            data.put("password", password);
            data.put("deviceid", deviceId);
            data.put("publicKey", publicKey);
            data.put("pqPublicKey", pqPublicKey);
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

                    // Update state to authenticated
                    authenticatedUsername = username;
                    updateConnectionState(ConnectionState.AUTHENTICATED, "Logged in as " + username);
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
    public void register(String username, String password, String deviceid,
                         String publicKey, RegisterCallback callback) {
        // Ensure we're connected first
        ensureConnected(new ServerConnectionCallback() {
            @Override
            public void onSuccess(String fingerprint) {
                // Now that we're connected, send the register request
                performRegister(username, password, deviceid, publicKey, callback);
            }

            @Override
            public void onFailure(String errorMessage) {
                callback.onFailure("Connection failed: " + errorMessage);
            }
        });
    }

    /**
     * Perform the actual registration once connection is established.
     */
    private void performRegister(String username, String password, String deviceid,
                                 String publicKey, RegisterCallback callback) {
        JSONObject request = new JSONObject();
        try {
            request.put("type", "request");
            request.put("operation", "register");
            request.put("id", UUID.randomUUID().toString());

            JSONObject data = new JSONObject();
            data.put("username", username);
            data.put("password", password);
            //data.put("deviceid", deviceid);
            //data.put("publicKey", publicKey);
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

    public void registerPreKeys(List<Pair<String, Integer>> preKeys, String deviceId, PreKeyUploadCallback callback) {
        try {
            JSONObject request = new JSONObject();
            request.put("id", UUID.randomUUID().toString());
            request.put("type", "request");
            request.put("operation", "register_prekeys");
            request.put("deviceid", deviceId);
            
            JSONObject data = new JSONObject();
            JSONArray preKeysArray = new JSONArray();

            for (Pair<String, Integer> preKey : preKeys) {
                JSONObject preKeyObj = new JSONObject();
                preKeyObj.put("prekey", preKey.first);
                preKeyObj.put("type", preKey.second);
                
                // Add signatures if this is a signed prekey (type 1 or 3)
                if (preKey.second == 1 || preKey.second == 3) {
                    // Get signatures from CryptoManager
                    String[] signatures = CryptoManager.getInstance().getSignedPreKeySignatures(preKey.first, preKey.second);
                    if (signatures != null && signatures.length >= 2) {
                        preKeyObj.put("signature", signatures[0]);  // ECDSA signature
                        preKeyObj.put("pqsignature", signatures[1]); // ML-DSA signature
                    }
                }
                
                preKeysArray.put(preKeyObj);
            }

            data.put("preKeys", preKeysArray);
            request.put("data", data);
            
            sendRequest(request).thenAccept(response -> {
                try {
                    String type = response.getString("type");
                    if ("error".equals(type)) {
                        JSONObject responseData = response.optJSONObject("data");
                        if (responseData != null) {
                            callback.onFailure(responseData.optString("message", "Prekey Registration failed"));
                        } else {
                            callback.onFailure("Registration failed");
                        }
                        return;
                    }

                    JSONObject responseData = response.getJSONObject("data");
                    boolean success = responseData.optBoolean("success", false);
                    int storedCount = responseData.optInt("storedCount", 0);

                    if (success) {
                        callback.onSuccess(storedCount);
                    } else {
                        String message = responseData.optString("message", "Registration failed");
                        callback.onFailure(message);
                    }
                } catch (JSONException e) {
                    Log.e(TAG, "Error parsing prekey registration response", e);
                    callback.onFailure("Error parsing server response");
                }
            }).exceptionally(e -> {
                Log.e(TAG, "Prekey registration request failed", e);
                callback.onFailure("Network error: " + e.getMessage());
                return null;
            });
        } catch (Exception e) {
            Log.e(TAG, "Error creating prekey registration request", e);
            callback.onFailure("Error creating registration request");
        }
    }

    // Get prekey count
    public void getPreKeyCount(String deviceid, final PreKeyCountCallback callback) {
        try {
            JSONObject request = new JSONObject();
            request.put("id", UUID.randomUUID().toString());
            request.put("type", "request");
            request.put("operation", "get_prekey_count");
            request.put("deviceid", deviceid);
//            String signature = CryptoManager.getInstance().signRequest(request);
//            request.put("signature", signature);
            sendRequest(request).thenAccept(response -> {
                try {
                    String type = response.getString("type");
                    if ("error".equals(type)) {
                        JSONObject responseData = response.optJSONObject("data");
                        if (responseData != null) {
                            callback.onFailure(responseData.optString("message", "Get prekey count failed"));
                        } else {
                            callback.onFailure("Get prekey count failed");
                        }
                        return;
                    }

                    JSONObject responseData = response.getJSONObject("data");
                    int count = responseData.optInt("count", 0);
                    callback.onSuccess(count);
                } catch (JSONException e) {
                    Log.e(TAG, "Error parsing prekey count response", e);
                    callback.onFailure("Error parsing server response");
                }
            }).exceptionally(e -> {
                Log.e(TAG, "Prekey count request failed", e);
                callback.onFailure("Network error: " + e.getMessage());
                return null;
            });
        } catch (Exception e) {
            Log.e(TAG, "Error creating prekey count request", e);
            callback.onFailure("Error creating request");
        }
    }

    // Get prekeys for a user
    public void getPreKeys(String userId, String deviceId, final PreKeyFetchCallback callback) {
        try {
            JSONObject request = new JSONObject();
            request.put("id", UUID.randomUUID().toString());
            request.put("type", "request");
            request.put("operation", "get_prekeys");
            request.put("deviceid", deviceId);

            JSONObject data = new JSONObject();
            data.put("userId", userId);

            request.put("data", data);

            sendRequest(request).thenAccept(response -> {
                try {
                    String type = response.getString("type");
                    if ("error".equals(type)) {
                        JSONObject responseData = response.optJSONObject("data");
                        if (responseData != null) {
                            callback.onFailure(responseData.optString("message", "Get prekeys failed"));
                        } else {
                            callback.onFailure("Get prekeys failed");
                        }
                        return;
                    }

                    JSONObject responseData = response.getJSONObject("data");
                    callback.onSuccess(responseData);
                } catch (JSONException e) {
                    Log.e(TAG, "Error parsing prekeys response", e);
                    callback.onFailure("Error parsing server response");
                }
            }).exceptionally(e -> {
                Log.e(TAG, "Get prekeys request failed", e);
                callback.onFailure("Network error: " + e.getMessage());
                return null;
            });
        } catch (Exception e) {
            Log.e(TAG, "Error creating get prekeys request", e);
            callback.onFailure("Error creating request");
        }
    }

    // Send a message
    public void getMessages(String deviceid, final GetMessagesCallback callback) {
        try {
            JSONObject request = new JSONObject();
            request.put("id", UUID.randomUUID().toString());
            request.put("type", "request");
            request.put("operation", "get_messages");
            request.put("deviceid", deviceid);

            // Sign the request
//            String signature = CryptoManager.getInstance().signRequest(request);
//            request.put("signature", signature);
            sendRequest(request).thenAccept(response -> {
                try {
                    String type = response.getString("type");
                    if ("error".equals(type)) {
                        JSONObject responseData = response.optJSONObject("data");
                        if (responseData != null) {
                            callback.onFailure(responseData.optString("message", "Get messages failed"));
                        } else {
                            callback.onFailure("Get messages failed");
                        }
                        return;
                    }

                    JSONObject responseData = response.getJSONObject("data");
                    JSONArray messages = responseData.optJSONArray("messages");
                    int count = responseData.optInt("count", 0);

                    if (messages != null) {
                        // Process the updated message format with sender_user_id and data field
                        for (int i = 0; i < messages.length(); i++) {
                            JSONObject message = messages.getJSONObject(i);
                            // Ensure message has the necessary fields for the new format
                            if (!message.has("sender_user_id") || !message.has("data")) {
                                Log.w(TAG, "Message missing required fields in new format");
                            }
                        }
                        callback.onSuccess(messages, count);
                    } else {
                        callback.onSuccess(new JSONArray(), 0);
                    }
                } catch (JSONException e) {
                    Log.e(TAG, "Error parsing get messages response", e);
                    callback.onFailure("Error parsing server response");
                }
            }).exceptionally(e -> {
                Log.e(TAG, "Get messages request failed", e);
                callback.onFailure("Network error: " + e.getMessage());
                return null;
            });
        } catch (Exception e) {
            Log.e(TAG, "Error creating get messages request", e);
            callback.onFailure("Error creating request");
        }
    }

// New internal method that includes the targetdeviceid parameter
    /**
     * Send a message with X3DH handshake initialization data.
     * This establishes a secure session with the first message.
     *

     */
    public void initiateX3DHHandshake(
            String deviceId, 
            String recipientDeviceId,
            String identityKey, 
            String pqIdentityKey,
            String ephemeralKey,
            String c1, 
            String c1sig,
            String c2,
            String sprekeyId,
            String pqsprekeyId,
            String oprekeyId,
            String pqoprekeyId,
            String encryptedMessage,
            final SendMessageCallback callback) {
        
        try {
            JSONObject request = new JSONObject();
            request.put("id", UUID.randomUUID().toString());
            request.put("type", "request");
            request.put("operation", "send_message");
            request.put("deviceid", deviceId);
            request.put("targetdeviceid", recipientDeviceId);

            // Simplified: server now takes the entire data portion as a whole
            JSONObject data = new JSONObject();
            data.put("identitykey", identityKey);
            data.put("pqidentitykey", pqIdentityKey);
            data.put("sessionkey", ephemeralKey);
            data.put("c1", c1);
            data.put("c1sig", c1sig);
            
            // Only add optional fields if they exist
            if (c2 != null) {
                data.put("c2", c2);
            }
            
            data.put("sprekey", sprekeyId);
            data.put("pqsprekey", pqsprekeyId);
            
            if (oprekeyId != null) {
                data.put("oprekey", oprekeyId);
            }
            
            if (pqoprekeyId != null) {
                data.put("pqoprekey", pqoprekeyId);
            }
            
            data.put("encryptedMessage", encryptedMessage);

            request.put("data", data);

            //calculate the request payload size
            int payloadSize = request.toString().getBytes(StandardCharsets.UTF_8).length;
            Log.d(TAG, "CMetric Payload size: " + payloadSize + "Sent at: " + System.currentTimeMillis());

            sendRequest(request).thenAccept(response -> {
                try {
                    String type = response.getString("type");
                    if ("error".equals(type)) {
                        JSONObject responseData = response.optJSONObject("data");
                        if (responseData != null) {
                            callback.onFailure(responseData.optString("message", "Send message failed"));
                        } else {
                            callback.onFailure("Send message failed");
                        }
                        return;
                    }

                    JSONObject responseData = response.getJSONObject("data");
                    boolean success = responseData.optBoolean("success", false);

                    if (success) {
                        callback.onSuccess();
                    } else {
                        String message = responseData.optString("message", "Send message failed");
                        callback.onFailure(message);
                    }
                } catch (JSONException e) {
                    Log.e(TAG, "Error parsing send message response", e);
                    callback.onFailure("Error parsing server response");
                }
            }).exceptionally(e -> {
                Log.e(TAG, "Send message request failed", e);
                callback.onFailure("Network error: " + e.getMessage());
                return null;
            });
        } catch (Exception e) {
            Log.e(TAG, "Error creating send message request", e);
            callback.onFailure("Error creating request");
        }
    }

    /**
     * Request session renegotiation using X3DH.
     * Sends a message asking the recipient to discard the current session
     * and be ready for a new X3DH handshake.
     *
     */
    public void requestX3DHRenegotiation(String deviceid, String recipientid, final SendMessageCallback callback) {
        try {
            JSONObject request = new JSONObject();
            request.put("id", UUID.randomUUID().toString());
            request.put("type", "request");
            request.put("operation", "send_message");
            request.put("deviceid", deviceid);
            request.put("targetdeviceid", recipientid);

            // Simplified: server now takes the entire data portion as a whole
            JSONObject data = new JSONObject();
            data.put("resetsession", true);

            request.put("data", data);

            // Sign the request
//            String signature = CryptoManager.getInstance().signRequest(request);
//            request.put("signature", signature);

            sendRequest(request).thenAccept(response -> {
                try {
                    String type = response.getString("type");
                    if ("error".equals(type)) {
                        JSONObject responseData = response.optJSONObject("data");
                        if (responseData != null) {
                            callback.onFailure(responseData.optString("message", "Send message failed"));
                        } else {
                            callback.onFailure("Send message failed");
                        }
                        return;
                    }

                    JSONObject responseData = response.getJSONObject("data");
                    boolean success = responseData.optBoolean("success", false);

                    if (success) {
                        callback.onSuccess();
                    } else {
                        String message = responseData.optString("message", "Send message failed");
                        callback.onFailure(message);
                    }
                } catch (JSONException e) {
                    Log.e(TAG, "Error parsing send message response", e);
                    callback.onFailure("Error parsing server response");
                }
            }).exceptionally(e -> {
                Log.e(TAG, "Send message request failed", e);
                callback.onFailure("Network error: " + e.getMessage());
                return null;
            });
        } catch (Exception e) {
            Log.e(TAG, "Error creating send message request", e);
            callback.onFailure("Error creating request");
        }
    }

    public void sendMessage(String deviceid, String recipientid, String encryptedMessage, final SendMessageCallback callback) {
        try {
            JSONObject request = new JSONObject();
            request.put("id", UUID.randomUUID().toString());
            request.put("type", "request");
            request.put("operation", "send_message");
            request.put("deviceid", deviceid);
            request.put("targetdeviceid", recipientid);
            JSONObject data = new JSONObject();
            data.put("encryptedMessage", encryptedMessage);

            request.put("data", data);

            // Sign the request
//            String signature = CryptoManager.getInstance().signRequest(request);
//            request.put("signature", signature);

            sendRequest(request).thenAccept(response -> {
                try {
                    String type = response.getString("type");
                    if ("error".equals(type)) {
                        JSONObject responseData = response.optJSONObject("data");
                        if (responseData != null) {
                            callback.onFailure(responseData.optString("message", "Send message failed"));
                        } else {
                            callback.onFailure("Send message failed");
                        }
                        return;
                    }

                    JSONObject responseData = response.getJSONObject("data");
                    boolean success = responseData.optBoolean("success", false);

                    if (success) {
                        callback.onSuccess();
                    } else {
                        String message = responseData.optString("message", "Send message failed");
                        callback.onFailure(message);
                    }
                } catch (JSONException e) {
                    Log.e(TAG, "Error parsing send message response", e);
                    callback.onFailure("Error parsing server response");
                }
            }).exceptionally(e -> {
                Log.e(TAG, "Send message request failed", e);
                callback.onFailure("Network error: " + e.getMessage());
                return null;
            });
        } catch (Exception e) {
            Log.e(TAG, "Error creating send message request", e);
            callback.onFailure("Error creating request");
        }
    }
    /**
     * Ensure we have a connection before proceeding with an operation.
     * This will reconnect if necessary.
     */
    private void ensureConnected(ServerConnectionCallback callback) {
        if (connectionState == ConnectionState.CONNECTED ||
                connectionState == ConnectionState.AUTHENTICATED) {
            // Already connected
            callback.onSuccess(certificateFingerprint);
            return;
        }

        // Need to connect or reconnect
        connect(new ServerConnectionCallback() {
            @Override
            public void onSuccess(String fingerprint) {
                // Verify certificate against known fingerprint if we had one
                if (certificateFingerprint != null && !certificateFingerprint.equals(fingerprint)) {
                    Log.e(TAG, "Certificate fingerprint changed! Connection aborted.");
                    updateConnectionState(ConnectionState.FAILED, "Certificate fingerprint changed");
                    callback.onFailure("Certificate fingerprint changed");
                    return;
                }

                callback.onSuccess(fingerprint);
            }

            @Override
            public void onFailure(String errorMessage) {
                callback.onFailure(errorMessage);
            }
        });
    }

    /**
     * Send a request to the server and get a future for the response.
     */
    private CompletableFuture<JSONObject> sendRequest(JSONObject request) {
        if (connectionState != ConnectionState.CONNECTED &&
                connectionState != ConnectionState.AUTHENTICATED) {
            CompletableFuture<JSONObject> future = new CompletableFuture<>();
            future.completeExceptionally(new IOException("Not connected to server"));
            return future;
        }

        try {
            Log.d(TAG, "Sending request: " + request.toString());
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
     * Enhanced with better error handling and connection status verification.
     */
    private void readMessages() {
        while (connectionState == ConnectionState.CONNECTED ||
                connectionState == ConnectionState.AUTHENTICATED) {
            try {
                // Read message length (4 bytes)
                byte[] lengthBytes = rangerSSL.read(socketPtr, 4);

                // Check if we got a valid length
                if (lengthBytes == null || lengthBytes.length < 4) {
                    throw new IOException("Connection closed or invalid data received");
                }

                // Convert bytes to integer (big-endian)
                int messageLength = ByteBuffer.wrap(lengthBytes).getInt();

                if (messageLength <= 0 || messageLength > 1024 * 1024) { // Max 1MB message
                    throw new IOException("Invalid message length: " + messageLength);
                }

                // Read the message in chunks
                ByteBuffer messageBuffer = ByteBuffer.allocate(messageLength);
                int remaining = messageLength;

                while (remaining > 0) {
                    int toRead = Math.min(remaining, READ_BUFFER_SIZE);
                    byte[] chunk = rangerSSL.read(socketPtr, toRead);

                    if (chunk == null || chunk.length == 0) {
                        throw new IOException("Connection closed by server during message read");
                    }

                    messageBuffer.put(chunk);
                    remaining -= chunk.length;
                }

                messageBuffer.flip();
                byte[] messageBytes = new byte[messageBuffer.remaining()];
                messageBuffer.get(messageBytes);

                // Parse JSON
                String messageStr = new String(messageBytes, StandardCharsets.UTF_8);
                Log.d(TAG, "Message received: " + messageStr);
                JSONObject message = new JSONObject(messageStr);

                // Process message
                handleMessage(message);

            } catch (JSONException e) {
                Log.e(TAG, "Error parsing message", e);
            } catch (IOException e) {
                if (connectionState == ConnectionState.CONNECTED ||
                        connectionState == ConnectionState.AUTHENTICATED) {
                    Log.e(TAG, "Connection error in read thread", e);

                    // The connection is lost, attempt to reconnect
                    attemptReconnect();
                }
                break;
            }
        }

        Log.d(TAG, "Read message loop exited. Connection state: " + connectionState);
    }

    /**
     * Handle a received message.
     * Enhanced to support push messages.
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
            } else if ("push".equals(type)) {
                // Handle push message
                if (messageCallback != null) {
                    messageCallback.onMessage(message);
                } else {
                    Log.w(TAG, "Received push message but no callback is registered");
                }
            } else {
                Log.w(TAG, "Received unknown message type: " + type);
            }
        } catch (JSONException e) {
            Log.e(TAG, "Error handling message", e);
        }
    }
}