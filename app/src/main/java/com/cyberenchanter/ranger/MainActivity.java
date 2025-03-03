package com.cyberenchanter.ranger;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.cyberenchanter.ranger.protocol.ProtocolClient;

public class MainActivity extends AppCompatActivity {
    private static final String TAG = "MainActivity";
    private EditText serverUrlEditText;
    private Button connectButton;
    private SharedPreferences preferences;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        // Initialize preferences
        preferences = getSharedPreferences("RangerPrefs", MODE_PRIVATE);

        // Initialize UI components
        serverUrlEditText = findViewById(R.id.server_url);
        connectButton = findViewById(R.id.connect_button);

        // Load last saved server URL if available
        String savedServerUrl = preferences.getString("server_url", "");
        if (!savedServerUrl.isEmpty()) {
            serverUrlEditText.setText(savedServerUrl);
        }

        // Set connect button click listener
        connectButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String serverUrl = serverUrlEditText.getText().toString().trim();
                if (serverUrl.isEmpty()) {
                    Toast.makeText(MainActivity.this, "Please enter server URL", Toast.LENGTH_SHORT).show();
                    return;
                }

                // Save server URL to preferences
                SharedPreferences.Editor editor = preferences.edit();
                editor.putString("server_url", serverUrl);
                editor.apply();

                // Initialize the protocol client with the new URL
                ProtocolClient client = ProtocolClient.getInstance();
                if (!client.initialize(serverUrl)) {
                    Toast.makeText(MainActivity.this, "Invalid server URL format", Toast.LENGTH_SHORT).show();
                    return;
                }

                // Navigate to Login/Register activity
                Intent intent = new Intent(MainActivity.this, AuthActivity.class);
                intent.putExtra("server_url", serverUrl);
                startActivity(intent);
            }
        });
    }
}