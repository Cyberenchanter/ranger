package com.cyberenchanter.ranger;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.Log;
import android.util.Pair;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ProgressBar;
import android.widget.TabHost;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.cyberenchanter.ranger.crypto.CryptoManager;
import com.cyberenchanter.ranger.database.DatabaseHelper;
import com.cyberenchanter.ranger.protocol.ProtocolClient;

import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

public class AuthActivity extends AppCompatActivity implements ProtocolClient.MessageCallback {
    private static final String TAG = "AuthActivity";

    private EditText usernameLoginEditText, passwordLoginEditText;
    private EditText usernameRegisterEditText, passwordRegisterEditText, confirmPasswordEditText;
    private Button loginButton, registerButton;
    private TextView certFingerprintText, connectionStatusText;
    private ProgressBar progressBar;
    private SharedPreferences preferences;
    private ProtocolClient protocolClient;
    private String deviceId;
    private Handler mainHandler;

    private DatabaseHelper dbHelper;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_auth);

        // Initialize preferences
        preferences = getSharedPreferences("LoginAppPrefs", MODE_PRIVATE);

        // Initialize main thread handler
        mainHandler = new Handler(Looper.getMainLooper());

        // Get device ID
        deviceId = Settings.Secure.getString(getContentResolver(), Settings.Secure.ANDROID_ID);
        dbHelper = new DatabaseHelper(this);
        new CryptoManager(dbHelper, deviceId);

        // Initialize UI components
        usernameLoginEditText = findViewById(R.id.username_login);
        passwordLoginEditText = findViewById(R.id.password_login);
        usernameRegisterEditText = findViewById(R.id.username_register);
        passwordRegisterEditText = findViewById(R.id.password_register);
        confirmPasswordEditText = findViewById(R.id.confirm_password);
        loginButton = findViewById(R.id.login_button);
        registerButton = findViewById(R.id.register_button);
        certFingerprintText = findViewById(R.id.cert_fingerprint);
        connectionStatusText = findViewById(R.id.connection_status);
        progressBar = findViewById(R.id.progress_bar);

        // Setup TabHost
        TabHost tabHost = findViewById(R.id.tabHost);
        tabHost.setup();

        // Tab for Login
        TabHost.TabSpec loginTab = tabHost.newTabSpec("Login");
        loginTab.setContent(R.id.login_tab);
        loginTab.setIndicator("Login");
        tabHost.addTab(loginTab);

        // Tab for Register
        TabHost.TabSpec registerTab = tabHost.newTabSpec("Register");
        registerTab.setContent(R.id.register_tab);
        registerTab.setIndicator("Register");
        tabHost.addTab(registerTab);

        // Get server URL
        String serverUrl = "";
        Intent intent = getIntent();
        if (intent != null && intent.hasExtra("server_url")) {
            serverUrl = intent.getStringExtra("server_url");
        }
        if (serverUrl.isEmpty()) {
            Log.e(TAG, "Server URL is empty!");
            Toast.makeText(this, "Server URL is missing", Toast.LENGTH_LONG).show();
            finish();
            return;
        }

        // Get singleton protocol client
        protocolClient = ProtocolClient.getInstance();

        // Register message callback
        protocolClient.setMessageCallback(this);

        // Check server connection and get cert fingerprint
        showProgress(true);
        connectionStatusText.setText("Connecting to server...");

        protocolClient.connect(new ProtocolClient.ServerConnectionCallback() {
            @Override
            public void onSuccess(String fingerprint) {
                mainHandler.post(() -> {
                    showProgress(false);
                    displayCertificateFingerprint(fingerprint);
                    connectionStatusText.setText("Connected to server");
                });
            }

            @Override
            public void onFailure(String errorMessage) {
                mainHandler.post(() -> {
                    showProgress(false);
                    Toast.makeText(AuthActivity.this, "Server connection error: " + errorMessage, Toast.LENGTH_LONG).show();
                    connectionStatusText.setText("Server connection failed: " + errorMessage);
                });
            }
        });

        // Set login button click listener
        loginButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                login();
            }
        });

        // Set register button click listener
        registerButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                register();
            }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        // Set callback when activity is visible
        protocolClient.setMessageCallback(this);
    }

    @Override
    protected void onPause() {
        super.onPause();
        // Don't receive callbacks when activity is not visible
        // Only if we're not moving to HomeActivity (authentication successful)
        if (protocolClient.getConnectionState() != ProtocolClient.ConnectionState.AUTHENTICATED) {
            protocolClient.setMessageCallback(null);
        }
    }

    @Override
    public void onMessage(JSONObject message) {
        // Handle push messages - not needed in auth activity but required by interface
        Log.d(TAG, "Received push message: " + message.toString());
    }

    @Override
    public void onConnectionStateChanged(ProtocolClient.ConnectionState newState, String reason) {
        mainHandler.post(() -> {
            String statusText = "Connection status: " + newState;
            if (reason != null && !reason.isEmpty()) {
                statusText += " - " + reason;
            }
            connectionStatusText.setText(statusText);

            // Enable/disable buttons based on connection state
            boolean connected = (newState == ProtocolClient.ConnectionState.CONNECTED ||
                    newState == ProtocolClient.ConnectionState.AUTHENTICATED);
            loginButton.setEnabled(connected);
            registerButton.setEnabled(connected);

            if (!connected && newState != ProtocolClient.ConnectionState.CONNECTING &&
                    newState != ProtocolClient.ConnectionState.RECONNECTING) {
                Toast.makeText(AuthActivity.this,
                        "Connection lost: " + newState,
                        Toast.LENGTH_SHORT).show();
            }
        });
    }

    private void displayCertificateFingerprint(String fingerprint) {
        if (fingerprint == null || fingerprint.isEmpty()) {
            certFingerprintText.setText("Certificate information unavailable");
            return;
        }

        // Display only the start and end of the fingerprint for length consideration
        String[] parts = fingerprint.split(":");
        if (parts.length > 8) {
            String shortened = parts[0] + ":" + parts[1] + ":" + parts[2] + ":...:" +
                    parts[parts.length - 3] + ":" + parts[parts.length - 2] + ":" + parts[parts.length - 1];
            certFingerprintText.setText("Server Certificate: " + shortened);
        } else {
            certFingerprintText.setText("Server Certificate: " + fingerprint);
        }
    }

    private void login() {
        String username = usernameLoginEditText.getText().toString().trim();
        String password = passwordLoginEditText.getText().toString().trim();

        if (username.isEmpty() || password.isEmpty()) {
            Toast.makeText(this, "Please fill in all fields", Toast.LENGTH_SHORT).show();
            return;
        }

        showProgress(true);

        // Get public keys
        String publicKeyString = CryptoManager.getInstance().getIdentityKeyPublic();
        String[] pqIdentityKeyPair = dbHelper.getPQIdentityKey();
        String pqPublicKeyString = pqIdentityKeyPair != null ? pqIdentityKeyPair[0] : null;
        
        if (pqPublicKeyString == null) {
            // Generate PQ identity key if missing
            pqIdentityKeyPair = CryptoManager.getInstance().generateMlDsaKeypair(CryptoManager.ML_DSA_65);
            if (pqIdentityKeyPair != null) {
                dbHelper.storeKey(pqIdentityKeyPair[0], pqIdentityKeyPair[1], 5);
                pqPublicKeyString = pqIdentityKeyPair[0];
            } else {
                showProgress(false);
                Toast.makeText(this, "Failed to generate post-quantum keys", Toast.LENGTH_SHORT).show();
                return;
            }
        }
        
        protocolClient.login(username, password, deviceId, publicKeyString, pqPublicKeyString, new ProtocolClient.LoginCallback() {
            @Override
            public void onSuccess(String username) {
                mainHandler.post(() -> {
                    showProgress(false);
                    String sprekey = dbHelper.getSPreKey()[0];
                    String pqsprekey = dbHelper.getPQSPreKey()[0];
                    List<Pair<String, Integer>> preKeys = new ArrayList<>();
                    preKeys.add(new Pair<>(sprekey, 1));
                    preKeys.add(new Pair<>(pqsprekey, 3));
                    protocolClient.registerPreKeys(preKeys, deviceId, new ProtocolClient.PreKeyUploadCallback() {
                        @Override
                        public void onSuccess(int storedCount) {

                        }

                        @Override
                        public void onFailure(String errorMessage) {
                            Log.e(TAG, "Failed to upload spre-keys: " + errorMessage);
                        }
                    });
                    // Save username
                    preferences.edit()
                            .putString("username", username)
                            .apply();

                    // We're now authenticated, keep the connection alive
                    // Navigate to home activity
                    Intent intent = new Intent(AuthActivity.this, HomeActivity.class);
                    startActivity(intent);
                    finish();
                });
            }

            @Override
            public void onFailure(String errorMessage) {
                mainHandler.post(() -> {
                    showProgress(false);
                    Toast.makeText(AuthActivity.this, "Login failed: " + errorMessage, Toast.LENGTH_SHORT).show();
                });
            }
        });
    }

    private void register() {
        String username = usernameRegisterEditText.getText().toString().trim();
        String password = passwordRegisterEditText.getText().toString().trim();
        String confirmPassword = confirmPasswordEditText.getText().toString().trim();

        if (username.isEmpty() || password.isEmpty() || confirmPassword.isEmpty()) {
            Toast.makeText(this, "Please fill in all fields", Toast.LENGTH_SHORT).show();
            return;
        }

        if (!password.equals(confirmPassword)) {
            Toast.makeText(this, "Passwords do not match", Toast.LENGTH_SHORT).show();
            return;
        }

        showProgress(true);

        // Get public key
        String publicKeyString = CryptoManager.getInstance().getIdentityKeyPublic();

        protocolClient.register(username, password, deviceId, publicKeyString, new ProtocolClient.RegisterCallback() {
            @Override
            public void onSuccess() {
                mainHandler.post(() -> {
                    showProgress(false);
                    Toast.makeText(AuthActivity.this, "Registration successful", Toast.LENGTH_SHORT).show();

                    // Switch to login tab
                    TabHost tabHost = findViewById(R.id.tabHost);
                    tabHost.setCurrentTab(0);

                    // Pre-fill username
                    usernameLoginEditText.setText(username);
                });
            }

            @Override
            public void onFailure(String errorMessage) {
                mainHandler.post(() -> {
                    showProgress(false);
                    Toast.makeText(AuthActivity.this, "Registration failed: " + errorMessage, Toast.LENGTH_SHORT).show();
                });
            }
        });
    }

    private void showProgress(boolean show) {
        progressBar.setVisibility(show ? View.VISIBLE : View.GONE);
        loginButton.setEnabled(!show);
        registerButton.setEnabled(!show);
    }
}