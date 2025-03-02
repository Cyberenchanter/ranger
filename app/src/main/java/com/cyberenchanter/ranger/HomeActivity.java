package com.cyberenchanter.ranger;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

public class HomeActivity extends AppCompatActivity {
    private TextView welcomeTextView;
    private Button logoutButton;
    private SharedPreferences preferences;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_home);

        // Initialize preferences
        preferences = getSharedPreferences("LoginAppPrefs", MODE_PRIVATE);

        // Initialize UI components
        welcomeTextView = findViewById(R.id.welcome_text);
        logoutButton = findViewById(R.id.logout_button);

        // Display username
        String username = preferences.getString("username", "User");
        welcomeTextView.setText("Welcome, " + username + "!");

        // Set logout button click listener
        logoutButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                // Clear auth token and username
                preferences.edit()
                        .remove("auth_token")
                        .remove("username")
                        .apply();

                // Navigate back to auth activity
                Intent intent = new Intent(HomeActivity.this, AuthActivity.class);
                intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
                startActivity(intent);
                finish();
            }
        });
    }
}