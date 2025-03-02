package com.cyberenchanter.ranger;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ProgressBar;
import android.widget.TabHost;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.cyberenchanter.ranger.http.CustomHttpClient;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;

public class AuthActivity extends AppCompatActivity {
    private static final String TAG = "AuthActivity";

    private EditText usernameLoginEditText, passwordLoginEditText;
    private EditText usernameRegisterEditText, passwordRegisterEditText, confirmPasswordEditText;
    private Button loginButton, registerButton;
    private TextView certFingerprintText;
    private ProgressBar progressBar;
    private SharedPreferences preferences;
    private CustomHttpClient httpClient;
    private String deviceId;
    private KeyPair keyPair;
    private Handler mainHandler;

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

        // Generate key pair for encryption
        generateKeyPair();

        // Initialize UI components
        usernameLoginEditText = findViewById(R.id.username_login);
        passwordLoginEditText = findViewById(R.id.password_login);
        usernameRegisterEditText = findViewById(R.id.username_register);
        passwordRegisterEditText = findViewById(R.id.password_register);
        confirmPasswordEditText = findViewById(R.id.confirm_password);
        loginButton = findViewById(R.id.login_button);
        registerButton = findViewById(R.id.register_button);
        certFingerprintText = findViewById(R.id.cert_fingerprint);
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

        // Initialize HTTP client with server URL
        String serverUrl = "";
        Intent intent = getIntent();
        if (intent != null && intent.hasExtra("server_url")) {
            serverUrl = intent.getStringExtra("server_url");
        }
        if(serverUrl.isEmpty()){
            Log.e(TAG, "Server URL is empty!");
            return;
        }
        httpClient = new CustomHttpClient(serverUrl);

        // Check server connection and get cert fingerprint
        showProgress(true);
        certFingerprintText.setText("Connecting to server...");

        httpClient.checkServer(new CustomHttpClient.ServerCheckCallback() {
            @Override
            public void onSuccess(String fingerprint) {
                mainHandler.post(() -> {
                    showProgress(false);
                    displayCertificateFingerprint(fingerprint);
                });
            }

            @Override
            public void onFailure(String errorMessage) {
                mainHandler.post(() -> {
                    showProgress(false);
                    Toast.makeText(AuthActivity.this, "Server connection error: " + errorMessage, Toast.LENGTH_LONG).show();
                    certFingerprintText.setText("Server connection failed");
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

    private void generateKeyPair() {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            keyPair = keyPairGenerator.generateKeyPair();

            // Save private key securely (in a real app, use Android Keystore)
            String privateKeyString = Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded());
            preferences.edit().putString("private_key", privateKeyString).apply();

            Log.d(TAG, "Key pair generated successfully");
        } catch (NoSuchAlgorithmException e) {
            Log.e(TAG, "Error generating key pair", e);
            Toast.makeText(this, "Error generating security keys", Toast.LENGTH_SHORT).show();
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

        // Get public key
        String publicKeyString = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());

        httpClient.login(username, password, deviceId, publicKeyString, new CustomHttpClient.LoginCallback() {
            @Override
            public void onSuccess(String token, String username) {
                mainHandler.post(() -> {
                    showProgress(false);

                    // Save auth token and username
                    preferences.edit()
                            .putString("auth_token", token)
                            .putString("username", username)
                            .apply();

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
        String publicKeyString = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());

        httpClient.register(username, password, deviceId, publicKeyString, new CustomHttpClient.RegisterCallback() {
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