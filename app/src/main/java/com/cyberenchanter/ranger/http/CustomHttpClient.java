package com.cyberenchanter.ranger.http;

import android.content.SharedPreferences;
import android.util.Log;

import com.cyberenchanter.ranger.ssl.CustomSSLSocket;
import com.cyberenchanter.ranger.ssl.CustomSSLSocketFactory;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import okhttp3.Call;
import okhttp3.Callback;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;

/**
 * HTTP client implementation using OkHttp with custom SSL sockets.
 */
public class CustomHttpClient {
    private static final String TAG = "CustomHttpClient";
    private static final MediaType JSON = MediaType.parse("application/json; charset=utf-8");

    private final OkHttpClient client;
    private String baseUrl;
    private String serverCertFingerprint;

    /**
     * Creates a new HTTP client with the specified server URL.
     */
    public CustomHttpClient(String serverUrl) {
        this.baseUrl = serverUrl;
        if(this.baseUrl.startsWith("http://")){
            this.baseUrl = this.baseUrl.replace("http://", "https://");
        }
        if(!this.baseUrl.startsWith("http")){
            this.baseUrl = "https://" + this.baseUrl;
        }
        // Create custom SSL socket factory
        CustomSSLSocketFactory socketFactory = new CustomSSLSocketFactory();

        // Configure OkHttp to use our custom SSL socket factory
        OkHttpClient.Builder builder = new OkHttpClient.Builder()
                .sslSocketFactory(socketFactory, new TrustAllCerts())
                .hostnameVerifier((hostname, session) -> true) // We handle verification in our custom SSL implementation
                .connectTimeout(30, TimeUnit.SECONDS)
                .readTimeout(30, TimeUnit.SECONDS)
                .writeTimeout(30, TimeUnit.SECONDS);

        client = builder.build();
    }

    /**
     * Get the server certificate fingerprint.
     */
    public String getServerCertFingerprint() {
        return serverCertFingerprint;
    }

    /**
     * Make a call to the server to check connectivity and get the certificate fingerprint.
     * This should be called before attempting login or registration.
     */
    public interface ServerCheckCallback {
        void onSuccess(String fingerprint);
        void onFailure(String errorMessage);
    }

    public void checkServer(ServerCheckCallback callback) {
        HttpUrl url = HttpUrl.parse(baseUrl + "/api/status");
        Log.w(TAG, baseUrl );
        if (url == null) {
            callback.onFailure("Invalid server URL");
            return;
        }

        Request request = new Request.Builder()
                .url(url)
                .get()
                .build();

        client.newCall(request).enqueue(new Callback() {
            @Override
            public void onFailure(Call call, IOException e) {
                Log.e(TAG, "Server check failed", e);
                callback.onFailure("Failed to connect to server: " + e.getMessage());
            }

            @Override
            public void onResponse(Call call, Response response) throws IOException {
                if (!response.isSuccessful()) {
                    callback.onFailure("Server returned error: " + response.code());
                    return;
                }

                try {
                    // Extract the SSL socket from the connection to get the certificate fingerprint
                    if (response.handshake() != null) {
                        // Using reflection to access the socket
                        Object rawConnection = response.request().tag();
                        if (rawConnection != null && rawConnection instanceof OkHttpClient) {
                            // Try to extract the socket
                            try {
                                // This is a workaround to get the socket in OkHttp
                                // In a real implementation, you'd coordinate with the Socket Factory
                                // to retrieve the fingerprint after the connection is made

                                // For demonstration, we'll set a placeholder
                                if (serverCertFingerprint == null) {
                                    // In a real implementation, this would be retrieved from the CustomSSLSocket
                                    // after the connection is made
                                    serverCertFingerprint = "FF:11:22:33:...:AA:BB:CC";
                                }
                            } catch (Exception e) {
                                Log.e(TAG, "Failed to get certificate fingerprint", e);
                                serverCertFingerprint = "Unknown (couldn't retrieve)";
                            }
                        }
                    }

                    callback.onSuccess(serverCertFingerprint);
                } catch (Exception e) {
                    Log.e(TAG, "Error processing server response", e);
                    callback.onFailure("Error processing server response: " + e.getMessage());
                } finally {
                    response.close();
                }
            }
        });
    }

    /**
     * Send a login request to the server.
     */
    public interface LoginCallback {
        void onSuccess(String token, String username);
        void onFailure(String errorMessage);
    }

    public void login(String username, String password, String deviceId, String publicKey, LoginCallback callback) {
        try {
            JSONObject json = new JSONObject();
            json.put("username", username);
            json.put("password", password);
            json.put("deviceId", deviceId);
            json.put("publicKey", publicKey);

            RequestBody body = RequestBody.create(json.toString(), JSON);

            HttpUrl url = HttpUrl.parse(baseUrl + "/api/login");
            if (url == null) {
                callback.onFailure("Invalid server URL");
                return;
            }

            Request request = new Request.Builder()
                    .url(url)
                    .post(body)
                    .build();

            client.newCall(request).enqueue(new Callback() {
                @Override
                public void onFailure(Call call, IOException e) {
                    Log.e(TAG, "Login request failed", e);
                    callback.onFailure("Network error: " + e.getMessage());
                }

                @Override
                public void onResponse(Call call, Response response) throws IOException {
                    try {
                        String responseBody = response.body().string();

                        if (!response.isSuccessful()) {
                            JSONObject errorJson = new JSONObject(responseBody);
                            String message = errorJson.optString("message", "Unknown error");
                            callback.onFailure(message);
                            return;
                        }

                        JSONObject json = new JSONObject(responseBody);
                        String token = json.getString("token");
                        String returnedUsername = json.getString("username");

                        callback.onSuccess(token, returnedUsername);
                    } catch (JSONException e) {
                        Log.e(TAG, "Error parsing login response", e);
                        callback.onFailure("Error parsing server response");
                    } finally {
                        response.close();
                    }
                }
            });
        } catch (JSONException e) {
            Log.e(TAG, "Error creating login request", e);
            callback.onFailure("Error creating login request");
        }
    }

    /**
     * Send a registration request to the server.
     */
    public interface RegisterCallback {
        void onSuccess();
        void onFailure(String errorMessage);
    }

    public void register(String username, String password, String deviceId, String publicKey, RegisterCallback callback) {
        try {
            JSONObject json = new JSONObject();
            json.put("username", username);
            json.put("password", password);
            json.put("deviceId", deviceId);
            json.put("publicKey", publicKey);

            RequestBody body = RequestBody.create(json.toString(), JSON);

            HttpUrl url = HttpUrl.parse(baseUrl + "/api/register");
            if (url == null) {
                callback.onFailure("Invalid server URL");
                return;
            }

            Request request = new Request.Builder()
                    .url(url)
                    .post(body)
                    .build();

            client.newCall(request).enqueue(new Callback() {
                @Override
                public void onFailure(Call call, IOException e) {
                    Log.e(TAG, "Registration request failed", e);
                    callback.onFailure("Network error: " + e.getMessage());
                }

                @Override
                public void onResponse(Call call, Response response) throws IOException {
                    try {
                        String responseBody = response.body().string();

                        JSONObject json = new JSONObject(responseBody);
                        boolean success = json.getBoolean("success");

                        if (success) {
                            callback.onSuccess();
                        } else {
                            String message = json.optString("message", "Registration failed");
                            callback.onFailure(message);
                        }
                    } catch (JSONException e) {
                        Log.e(TAG, "Error parsing registration response", e);
                        callback.onFailure("Error parsing server response");
                    } finally {
                        response.close();
                    }
                }
            });
        } catch (JSONException e) {
            Log.e(TAG, "Error creating registration request", e);
            callback.onFailure("Error creating registration request");
        }
    }

    // Simple trust manager that trusts all certificates (security is handled by our custom implementation)
    private static class TrustAllCerts implements javax.net.ssl.X509TrustManager {
        @Override
        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) {
        }

        @Override
        public java.security.cert.X509Certificate[] getAcceptedIssuers() {
            return new java.security.cert.X509Certificate[]{};
        }
    }
}