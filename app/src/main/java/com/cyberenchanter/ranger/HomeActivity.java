package com.cyberenchanter.ranger;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.Log;
import android.util.Pair;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.recyclerview.widget.DividerItemDecoration;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import androidx.swiperefreshlayout.widget.SwipeRefreshLayout;

import com.cyberenchanter.ranger.crypto.CryptoManager;
import com.cyberenchanter.ranger.database.DatabaseHelper;
import com.cyberenchanter.ranger.protocol.ProtocolClient;
import com.google.android.material.floatingactionbutton.FloatingActionButton;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Timer;
import java.util.TimerTask;

public class HomeActivity extends AppCompatActivity implements ProtocolClient.MessageCallback {
    private static final String TAG = "HomeActivity";
    private static final int CHECK_MESSAGES_INTERVAL = 10000; // 10 seconds
    private static final int MIN_PREKEY_COUNT = 10;

    private RecyclerView conversationsRecyclerView;
    private SwipeRefreshLayout swipeRefresh;
    private FloatingActionButton newChatFab;
    private TextView emptyStateTextView;
    private TextView connectionStatusText;

    private SharedPreferences preferences;
    private ProtocolClient protocolClient;
    private DatabaseHelper dbHelper;
    private ConversationAdapter adapter;
    private Handler mainHandler;
    private Timer messageCheckTimer;
    private String username;
    private String deviceId;
    private List<DatabaseHelper.Conversation> conversations = new ArrayList<>();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_home);

        // Initialize preferences
        preferences = getSharedPreferences("LoginAppPrefs", MODE_PRIVATE);
        username = preferences.getString("username", "User");

        // Get device ID
        deviceId = Settings.Secure.getString(getContentResolver(), Settings.Secure.ANDROID_ID);

        // Initialize handler for UI updates
        mainHandler = new Handler(Looper.getMainLooper());

        // Initialize UI components
        conversationsRecyclerView = findViewById(R.id.conversations_recycler_view);
        swipeRefresh = findViewById(R.id.swipe_refresh);
        newChatFab = findViewById(R.id.new_chat_fab);
        emptyStateTextView = findViewById(R.id.empty_state_text);
        connectionStatusText = findViewById(R.id.connection_status);

        // Initialize database helper
        dbHelper = new DatabaseHelper(this);

        // Initialize CryptoManager
        new CryptoManager(dbHelper, deviceId);

        // Set up RecyclerView
        conversationsRecyclerView.setLayoutManager(new LinearLayoutManager(this));
        conversationsRecyclerView.addItemDecoration(new DividerItemDecoration(this, DividerItemDecoration.VERTICAL));
        adapter = new ConversationAdapter();
        conversationsRecyclerView.setAdapter(adapter);

        // Set title with username
        setTitle("Chats - " + username);

        // Get the singleton protocol client
        protocolClient = ProtocolClient.getInstance();

        // Register for message callbacks
        protocolClient.setMessageCallback(this);

        // Set up swipe to refresh
        swipeRefresh.setOnRefreshListener(this::refreshConversations);

        // Set up new chat button
        newChatFab.setOnClickListener(v -> showNewChatDialog());

        // Initial load of conversations
        loadConversations();

        // Initial check for PreKey count
        checkPreKeyCount();

        // Start periodic message check
        startMessageCheck();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // Register for callbacks when activity is visible
        protocolClient.setMessageCallback(this);

        // Refresh conversations
        loadConversations();

        // Start message check timer if not already running
        startMessageCheck();

        // Check for messages
        fetchMessages();
    }

    @Override
    protected void onPause() {
        super.onPause();
        // Don't receive callbacks when activity is not visible
        protocolClient.setMessageCallback(null);

        // Stop message check timer
        stopMessageCheck();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.menu_home, menu);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        int id = item.getItemId();
        if (id == R.id.action_logout) {
            logout();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void logout() {
        // Close the connection before logging out
        protocolClient.close();

        // Clear username
        preferences.edit()
                .remove("username")
                .apply();

        // Navigate back to auth activity
        Intent intent = new Intent(this, MainActivity.class);
        intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        startActivity(intent);
        finish();
    }

    private void loadConversations() {
        conversations = dbHelper.getAllConversations();
        adapter.notifyDataSetChanged();

        // Show empty state if no conversations
        if (conversations.isEmpty()) {
            emptyStateTextView.setVisibility(View.VISIBLE);
            conversationsRecyclerView.setVisibility(View.GONE);
        } else {
            emptyStateTextView.setVisibility(View.GONE);
            conversationsRecyclerView.setVisibility(View.VISIBLE);
        }
    }

    private void refreshConversations() {
        fetchMessages();
        loadConversations();
        swipeRefresh.setRefreshing(false);
    }

    private void startMessageCheck() {
        if (messageCheckTimer == null) {
            messageCheckTimer = new Timer();
            messageCheckTimer.scheduleAtFixedRate(new TimerTask() {
                @Override
                public void run() {
                    mainHandler.post(() -> fetchMessages());
                }
            }, 0, CHECK_MESSAGES_INTERVAL);
        }
    }

    private void stopMessageCheck() {
        if (messageCheckTimer != null) {
            messageCheckTimer.cancel();
            messageCheckTimer = null;
        }
    }

    private void fetchMessages() {
        protocolClient.getMessages(deviceId, new ProtocolClient.GetMessagesCallback() {
            @Override
            public void onSuccess(JSONArray messages, int count) {
                if (count > 0) {
                    processMessages(messages);
                }
            }

            @Override
            public void onFailure(String errorMessage) {
                Log.e(TAG, "Failed to fetch messages: " + errorMessage);
            }
        });
    }

    private void processMessages(JSONArray messages) {
        try {
            CryptoManager cryptoManager = CryptoManager.getInstance();

            for (int i = 0; i < messages.length(); i++) {
                JSONObject message = messages.getJSONObject(i);
                String senderId = message.getString("sender_id");
                String senderUserId = message.optString("sender_user_id", senderId);
                JSONObject data = message.getJSONObject("data");

                // Check if this is a session reset request
                if (data.optBoolean("resetsession", false)) {
                    Log.d(TAG, "Received session reset request from: " + senderUserId);

                    // Drop the current session with this user
                    String currentSessionId = cryptoManager.getSessionIdForRecipient(senderUserId);
                    if (currentSessionId != null) {
                        // Delete or invalidate the session in your database
                        dbHelper.invalidateSession(currentSessionId);
                        Log.d(TAG, "Dropped session as requested by peer: " + currentSessionId);
                    }

                    // We'll re-establish a session on next message send
                    continue;
                }

                // Check if this is a regular message or X3DH initiation
                if (data.has("encryptedMessage")) {
                    String encryptedMessage = data.getString("encryptedMessage");

                    // Find or create session
                    String sessionId = cryptoManager.getSessionIdForRecipient(senderUserId);

                    if (data.has("identitykey") && data.has("pqidentitykey") &&
                            data.has("sessionkey") && data.has("c1") &&
                            data.has("sprekey") && data.has("pqsprekey")) {
                        // Process X3DH handshake
                        String identityKey = data.getString("identitykey");
                        String pqIdentityKey = data.getString("pqidentitykey");
                        String sessionKey = data.getString("sessionkey");
                        String c1 = data.getString("c1");
                        String c1sig = data.getString("c1sig");
                        String c2 = data.optString("c2", null);
                        String sprekey = data.getString("sprekey");
                        String pqsprekey = data.getString("pqsprekey");
                        String oprekey = data.optString("oprekey", null);
                        String pqoprekey = data.optString("pqoprekey", null);

                        // Process the X3DH session
                        sessionId = cryptoManager.processSession(
                                senderUserId, senderId, identityKey, pqIdentityKey,
                                sessionKey, c1, c1sig, c2, sprekey, pqsprekey,
                                oprekey, pqoprekey);

                        Log.d(TAG, "CMetric New session established at:" + System.currentTimeMillis());
                    }

                    if (sessionId != null) {
                        // We have a session, try to decrypt
                        String decryptedMessage = cryptoManager.decryptMessage(sessionId, encryptedMessage);

                        if (decryptedMessage != null) {
                            // If this was a new session and we received a message, mark it as not new
                            if (dbHelper.getSessionDetail(sessionId).isNewSession()) {
                                dbHelper.markSessionAsNotNew(sessionId);
                            }

                            // Store message
                            dbHelper.storeMessage(sessionId, senderId, decryptedMessage, false);
                            // Refresh UI
                            mainHandler.post(() -> loadConversations());
                        } else {
                            // Decryption failed, send a reset request to the sender
                            Log.d(TAG, "Decryption failed, sending reset request to sender");
                            dbHelper.invalidateSession(sessionId);
                            protocolClient.requestX3DHRenegotiation(deviceId, senderId, new ProtocolClient.SendMessageCallback() {
                                @Override
                                public void onSuccess() {
                                    Log.d(TAG, "Successfully sent session reset request");
                                    // Drop our own session as well
                                }

                                @Override
                                public void onFailure(String errorMessage) {
                                    Log.e(TAG, "Failed to send session reset request: " + errorMessage);
                                }
                            });
                        }
                    }
                }
            }
        } catch (JSONException e) {
            Log.e(TAG, "Error processing messages", e);
        }
    }

    private void checkPreKeyCount() {
        protocolClient.getPreKeyCount(deviceId, new ProtocolClient.PreKeyCountCallback() {
            @Override
            public void onSuccess(int count) {
                if (count < MIN_PREKEY_COUNT) {
                    // Generate more prekeys
                    int newKeysNeeded = MIN_PREKEY_COUNT - count;
                    List<Pair<String, Integer>> preKeys = CryptoManager.getInstance().generatePreKeys(newKeysNeeded);

                    // Upload to server
                    if (!preKeys.isEmpty()) {
                        protocolClient.registerPreKeys(preKeys, deviceId,
                                new ProtocolClient.PreKeyUploadCallback() {
                                    @Override
                                    public void onSuccess(int storedCount) {
                                        Log.d(TAG, "Uploaded " + storedCount + " new prekeys");
                                    }

                                    @Override
                                    public void onFailure(String errorMessage) {
                                        Log.e(TAG, "Failed to upload prekeys: " + errorMessage);
                                    }
                                });
                    }
                }
            }

            @Override
            public void onFailure(String errorMessage) {
                Log.e(TAG, "Failed to get prekey count: " + errorMessage);
            }
        });
    }

    private void showNewChatDialog() {
        AlertDialog.Builder builder = new AlertDialog.Builder(this);
        builder.setTitle("New Chat");

        View view = getLayoutInflater().inflate(R.layout.dialog_new_chat, null);
        EditText usernameInput = view.findViewById(R.id.username_input);

        builder.setView(view);
        builder.setPositiveButton("Start Chat", (dialog, which) -> {
            String recipientUsername = usernameInput.getText().toString().trim();
            if (!recipientUsername.isEmpty()) {
                startChatWithUser(recipientUsername);
            }
        });
        builder.setNegativeButton("Cancel", null);

        builder.show();
    }

    private void startChatWithUser(String recipientUsername) {
        // First check if we have a session with this user
        if (CryptoManager.getInstance().hasSessionWith(recipientUsername)) {
            // We already have a session, open chat directly
            openChat(recipientUsername);
        } else {
            // We need to establish a session
            protocolClient.getPreKeys(recipientUsername, deviceId, new ProtocolClient.PreKeyFetchCallback() {
                @Override
                public void onSuccess(JSONObject prekeys) {
                    try {
                        JSONArray keys = prekeys.getJSONArray("keys");
                        if (keys.length() > 0) {
                            JSONObject key = keys.getJSONObject(0);
                            String recipientDeviceId = key.getString("deviceid");
                            String identityKey = key.getString("identitykey");
                            String pqIdentityKey = key.getString("pqidentitykey");
                            String spreKey = key.getString("sprekey");
                            String pqspreKey = key.getString("pqsprekey");
                            
                            // These might be null/optional
                            String opreKey = key.has("oprekey") ? key.getString("oprekey") : null;
                            String pqopreKey = key.has("pqoprekey") ? key.getString("pqoprekey") : null;
                            
                            // Get signatures
                            String[] sprekeySignatures = new String[2];
                            sprekeySignatures[0] = key.getString("sprekey_sig");
                            sprekeySignatures[1] = key.getString("sprekey_pqsig");

                            String[] pqsprekeySignatures = new String[2];
                            pqsprekeySignatures[0] = key.getString("pqsprekey_sig");
                            pqsprekeySignatures[1] = key.getString("pqsprekey_pqsig");

                            // Create session - note we pass both username and device ID
                            String sessionId = CryptoManager.getInstance().initiateSession(
                                    recipientUsername, recipientDeviceId, identityKey, 
                                    pqIdentityKey, spreKey, sprekeySignatures, 
                                    pqspreKey, pqsprekeySignatures, 
                                    opreKey, pqopreKey);

                            if (sessionId != null) {
                                // Session established, open chat with username
                                openChat(recipientUsername);
                            } else {
                                mainHandler.post(() -> Toast.makeText(HomeActivity.this,
                                        "Failed to establish secure session",
                                        Toast.LENGTH_SHORT).show());
                            }
                        } else {
                            mainHandler.post(() -> Toast.makeText(HomeActivity.this,
                                    "User has no available keys",
                                    Toast.LENGTH_SHORT).show());
                        }
                    } catch (JSONException e) {
                        Log.e(TAG, "Error processing prekeys", e);
                        mainHandler.post(() -> Toast.makeText(HomeActivity.this,
                                "Error starting chat: " + e.getMessage(),
                                Toast.LENGTH_SHORT).show());
                    }
                }

                @Override
                public void onFailure(String errorMessage) {
                    mainHandler.post(() -> Toast.makeText(HomeActivity.this,
                            "Failed to fetch keys: " + errorMessage,
                            Toast.LENGTH_SHORT).show());
                }
            });
        }
    }

    private void openChat(String recipientId) {
        Intent intent = new Intent(this, ChatActivity.class);
        intent.putExtra("recipient_id", recipientId);
        startActivity(intent);
    }

    @Override
    public void onMessage(JSONObject message) {
        // Handle push messages
        try {
            Log.d(TAG, "Push message received: " + message.toString());
            // In a real implementation, this would handle different types of push messages
            // For now, just refresh conversations
            mainHandler.post(this::refreshConversations);
        } catch (Exception e) {
            Log.e(TAG, "Error handling push message", e);
        }
    }

    @Override
    public void onConnectionStateChanged(ProtocolClient.ConnectionState newState, String reason) {
        mainHandler.post(() -> {
            String statusText = "Connection: " + newState;
            if (reason != null && !reason.isEmpty()) {
                statusText += " - " + reason;
            }
            connectionStatusText.setText(statusText);
        });
    }

    /**
     * Adapter for the conversations list
     */
    private class ConversationAdapter extends RecyclerView.Adapter<ConversationViewHolder> {
        @NonNull
        @Override
        public ConversationViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View view = LayoutInflater.from(parent.getContext())
                    .inflate(R.layout.item_conversation, parent, false);
            return new ConversationViewHolder(view);
        }

        @Override
        public void onBindViewHolder(@NonNull ConversationViewHolder holder, int position) {
            DatabaseHelper.Conversation conversation = conversations.get(position);
            holder.bind(conversation);
        }

        @Override
        public int getItemCount() {
            return conversations.size();
        }
    }

    /**
     * ViewHolder for conversations
     */
    private class ConversationViewHolder extends RecyclerView.ViewHolder {
        private TextView usernameTextView;
        private TextView lastMessageTextView;
        private TextView timestampTextView;
        private TextView unreadCountTextView;
        private SimpleDateFormat dateFormat = new SimpleDateFormat("MMM d, h:mm a", Locale.getDefault());

        public ConversationViewHolder(@NonNull View itemView) {
            super(itemView);
            usernameTextView = itemView.findViewById(R.id.username_text);
            lastMessageTextView = itemView.findViewById(R.id.last_message_text);
            timestampTextView = itemView.findViewById(R.id.timestamp_text);
            unreadCountTextView = itemView.findViewById(R.id.unread_count);

            itemView.setOnClickListener(v -> {
                int position = getAdapterPosition();
                if (position != RecyclerView.NO_POSITION) {
                    DatabaseHelper.Conversation conversation = conversations.get(position);
                    openChat(conversation.getRecipientId());
                }
            });
        }

        public void bind(DatabaseHelper.Conversation conversation) {
            usernameTextView.setText(conversation.getRecipientId());

            String lastMessage = conversation.getLastMessage();
            if (lastMessage != null && !lastMessage.isEmpty()) {
                lastMessageTextView.setText(lastMessage);
            } else {
                lastMessageTextView.setText("No messages yet");
            }

            if (conversation.getTimestamp() > 0) {
                String formattedDate = dateFormat.format(new Date(conversation.getTimestamp() * 1000L));
                timestampTextView.setText(formattedDate);
            } else {
                timestampTextView.setText("");
            }

            int unreadCount = conversation.getUnreadCount();
            if (unreadCount > 0) {
                unreadCountTextView.setVisibility(View.VISIBLE);
                unreadCountTextView.setText(String.valueOf(unreadCount));
            } else {
                unreadCountTextView.setVisibility(View.GONE);
            }
        }
    }
}