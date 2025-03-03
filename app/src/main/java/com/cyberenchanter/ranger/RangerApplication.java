package com.cyberenchanter.ranger;

import android.app.Application;
import android.content.SharedPreferences;
import android.util.Log;

import com.cyberenchanter.ranger.protocol.ProtocolClient;

/**
 * Main application class for the Ranger app.
 * Handles global initialization and lifecycle events.
 */
public class RangerApplication extends Application {
    private static final String TAG = "RangerApplication";
    private static final String PREFS_NAME = "RangerPrefs";

    @Override
    public void onCreate() {
        super.onCreate();

        // Initialize the protocol client with the last known server URL
        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        String serverUrl = prefs.getString("server_url", "");

        if (!serverUrl.isEmpty()) {
            ProtocolClient client = ProtocolClient.getInstance();
            if (client.initialize(serverUrl)) {
                Log.d(TAG, "Protocol client initialized with server: " + serverUrl);
            } else {
                Log.e(TAG, "Failed to initialize protocol client with server: " + serverUrl);
            }
        }else {
            Log.e(TAG, "Empty server URL!");
        }
    }

    @Override
    public void onTerminate() {
        // Clean up protocol client resources
        ProtocolClient.resetInstance();
        super.onTerminate();
    }
}