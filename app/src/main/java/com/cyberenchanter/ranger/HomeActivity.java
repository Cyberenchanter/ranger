package com.cyberenchanter.ranger;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.cyberenchanter.ranger.protocol.ProtocolClient;

import org.json.JSONException;
import org.json.JSONObject;

public class HomeActivity extends AppCompatActivity implements ProtocolClient.MessageCallback {
    private static final String TAG = "HomeActivity";

    private TextView welcomeTextView;
    private TextView connectionStatusText;
    private TextView messageLogText;
    private Button logoutButton;
    private SharedPreferences preferences;
    private ProtocolClient protocolClient;
    private Handler mainHandler;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_home);

        // Initialize handler for UI updates
        mainHandler = new Handler(Looper.getMainLooper());

        // Initialize preferences
        preferences = getSharedPreferences("LoginAppPrefs", MODE_PRIVATE);

        // Initialize UI components
        welcomeTextView = findViewById(R.id.welcome_text);
        connectionStatusText = findViewById(R.id.connection_status);
        messageLogText = findViewById(R.id.message_log);
        logoutButton = findViewById(R.id.logout_button);

        // Display username
        String username = preferences.getString("username", "User");
        welcomeTextView.setText("Welcome, " + username + "!");

        // Get the singleton protocol client
        protocolClient = ProtocolClient.getInstance();

        // Register for message callbacks
        protocolClient.setMessageCallback(this);

        // Update connection status
        updateConnectionStatus(protocolClient.getConnectionState(), null);

        // Set logout button click listener
        logoutButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                // Close the connection before logging out
                protocolClient.close();

                // Clear username
                preferences.edit()
                        .remove("username")
                        .apply();

                // Navigate back to auth activity
                Intent intent = new Intent(HomeActivity.this, MainActivity.class);
                intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
                startActivity(intent);
                finish();
            }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        // Register for callbacks when activity is visible
        protocolClient.setMessageCallback(this);
    }

    @Override
    protected void onPause() {
        super.onPause();
        // Don't receive callbacks when activity is not visible
        protocolClient.setMessageCallback(null);
    }

    @Override
    public void onMessage(JSONObject message) {
        // Handle push messages from the server
        try {
            String operation = message.optString("operation", "unknown");
            final String logEntry = "Received message: " + operation + "\n" + message.toString(2);

            mainHandler.post(() -> {
                // Append to the message log
                String currentLog = messageLogText.getText().toString();
                if (currentLog.length() > 1000) {
                    // Trim old messages if log gets too long
                    currentLog = currentLog.substring(currentLog.length() - 1000);
                    currentLog = currentLog.substring(currentLog.indexOf("\n") + 1);
                }

                messageLogText.setText(currentLog + "\n" + logEntry);

                // Notify user based on message type
                Toast.makeText(HomeActivity.this,
                        "New message: " + operation,
                        Toast.LENGTH_SHORT).show();
            });
        } catch (JSONException e) {
            Log.e(TAG, "Error parsing push message", e);
        }
    }

    @Override
    public void onConnectionStateChanged(ProtocolClient.ConnectionState newState, String reason) {
        mainHandler.post(() -> updateConnectionStatus(newState, reason));
    }

    private void updateConnectionStatus(ProtocolClient.ConnectionState state, String reason) {
        String statusText = "Connection: " + state;
        if (reason != null && !reason.isEmpty()) {
            statusText += " - " + reason;
        }
        connectionStatusText.setText(statusText);

        // Handle disconnections
        if (state != ProtocolClient.ConnectionState.CONNECTED &&
                state != ProtocolClient.ConnectionState.AUTHENTICATED) {

            // If the connection is lost and not reconnecting, show a message
            if (state != ProtocolClient.ConnectionState.RECONNECTING &&
                    state != ProtocolClient.ConnectionState.CONNECTING) {
                Toast.makeText(this,
                        "Connection lost: " + state,
                        Toast.LENGTH_SHORT).show();
            }
        }
    }
}