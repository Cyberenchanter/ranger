package com.cyberenchanter.ranger;

import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.cyberenchanter.ranger.crypto.CryptoManager;
import com.cyberenchanter.ranger.database.DatabaseHelper;
import com.cyberenchanter.ranger.protocol.ProtocolClient;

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

public class ChatActivity extends AppCompatActivity implements ProtocolClient.MessageCallback {
    private static final String TAG = "ChatActivity";
    private static final int CHECK_MESSAGES_INTERVAL = 5000; // 5 seconds

    private RecyclerView messagesRecyclerView;
    private EditText messageInput;
    private ImageButton sendButton;
    private TextView statusTextView;
    private TextView usernameTopTextView; // Added
    private TextView secureHashTopTextView; // Added

    private ProtocolClient protocolClient;
    private DatabaseHelper dbHelper;
    private MessageAdapter adapter;
    private Handler mainHandler;
    private Timer messageCheckTimer;

    private String recipientId;
    private String sessionId;
    private String deviceId;
    private List<DatabaseHelper.Message> messages = new ArrayList<>();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_chat);

        // Get recipientId from intent
        recipientId = getIntent().getStringExtra("recipient_id");
        if (recipientId == null) {
            Toast.makeText(this, "No recipient specified", Toast.LENGTH_SHORT).show();
            finish();
            return;
        }

        // Get device ID
        deviceId = Settings.Secure.getString(getContentResolver(), Settings.Secure.ANDROID_ID);

        // Initialize handler
        mainHandler = new Handler(Looper.getMainLooper());

        // Initialize UI components
        messagesRecyclerView = findViewById(R.id.messages_recycler_view);
        messageInput = findViewById(R.id.message_input);
        sendButton = findViewById(R.id.send_button);
        statusTextView = findViewById(R.id.status_text);
        usernameTopTextView = findViewById(R.id.username_top_text); // Added
        secureHashTopTextView = findViewById(R.id.securehash_top_text); // Added


        // Initialize database helper
        dbHelper = new DatabaseHelper(this);

        // Get session for recipient
        sessionId = CryptoManager.getInstance().getSessionIdForRecipient(recipientId);
        if (sessionId == null) {
            Toast.makeText(this, "No active session", Toast.LENGTH_SHORT).show();
            finish();
            return;
        }
        
        // Update top bar info
        updateTopBarInfo();


        // Set up RecyclerView
        LinearLayoutManager layoutManager = new LinearLayoutManager(this);
        layoutManager.setStackFromEnd(true); // Messages appear from bottom
        messagesRecyclerView.setLayoutManager(layoutManager);
        adapter = new MessageAdapter();
        messagesRecyclerView.setAdapter(adapter);

        // Set up title (you might choose to remove this if username_top_text is sufficient)
        setTitle(recipientId);
        //getSupportActionBar().setDisplayHomeAsUpEnabled(true);

        // Get protocol client
        protocolClient = ProtocolClient.getInstance();
        protocolClient.setMessageCallback(this);

        // Load messages
        loadMessages();

        // Set up send button
        sendButton.setOnClickListener(v -> sendMessage());

        // Start message check timer
        startMessageCheck();
    }


    private void updateTopBarInfo() {
        if (sessionId != null) {
            DatabaseHelper.Session session = dbHelper.getSessionDetail(sessionId);
            if (session != null) {
                String username = session.getRecipientId(); // This is likely the recipientId
                String secureHash = session.getSecureHash();
                String formattedSecureHash = "N/A";

                if (secureHash != null && secureHash.length() >= 12) {
                    formattedSecureHash = secureHash.substring(0, 6) + "..." + secureHash.substring(secureHash.length() - 6);
                } else if (secureHash != null) {
                    formattedSecureHash = secureHash; // Show full hash if less than 8 chars
                }
                
                usernameTopTextView.setText("User: " + username);
                secureHashTopTextView.setText("SecureID: " + formattedSecureHash);
            } else {
                usernameTopTextView.setText("User: " + recipientId); // Fallback to recipientId
                secureHashTopTextView.setText("SecureID: N/A");
                 Log.w(TAG, "Session details not found for session ID: " + sessionId);
            }
        } else {
            // If sessionId itself is null, use recipientId for username and N/A for hash
            usernameTopTextView.setText("User: " + recipientId);
            secureHashTopTextView.setText("SecureID: N/A");
            Log.w(TAG, "SessionId is null. Cannot fetch secure hash.");
        }
    }


    @Override
    protected void onResume() {
        super.onResume();
        protocolClient.setMessageCallback(this);
        // Re-fetch session ID and update top bar in case it changed or was established
        sessionId = CryptoManager.getInstance().getSessionIdForRecipient(recipientId);
        updateTopBarInfo();
        loadMessages();
        startMessageCheck();
    }

    @Override
    protected void onPause() {
        super.onPause();
        protocolClient.setMessageCallback(null);
        stopMessageCheck();
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            onBackPressed();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void loadMessages() {
        messages = dbHelper.getMessagesForSession(sessionId);

        // Mark all messages as read
        for (DatabaseHelper.Message message : messages) {
            if (!message.isRead()) {
                dbHelper.markMessageRead(message.getId());
            }
        }

        adapter.notifyDataSetChanged();

        // Scroll to bottom
        if (messages.size() > 0) {
            messagesRecyclerView.scrollToPosition(messages.size() - 1);
        }
    }

    private void sendMessage() {
        String text = messageInput.getText().toString().trim();
        if (text.isEmpty()) {
            return;
        }

        // Clear input field
        messageInput.setText("");

        // Encrypt message
        String encryptedMessage = CryptoManager.getInstance().encryptMessage(sessionId, text);
        if (encryptedMessage == null) {
            Toast.makeText(this, "Encryption failed", Toast.LENGTH_SHORT).show();
            return;
        }

        // Store message locally
        long messageId = dbHelper.storeMessage(sessionId, deviceId, text, false);
        DatabaseHelper.Session session = dbHelper.getSessionDetail(sessionId);

        // Check if this is a new session that we initiated
        if (session.isNewSession()) {
            // Get session details for X3DH handshake
            String ephemeralKey = session.getEphemeralKey();
            String sprekey = session.getSprekey();
            String pqsprekey = session.getPqsprekey();
            String oprekey = session.getOprekey();
            String pqoprekey = session.getPqoprekey();
            String c1 = session.getC1();
            String c1sig = session.getC1sig();
            String c2 = session.getC2();
            String identityKey = CryptoManager.getInstance().getIdentityKeyPublic();
            String[] pqIdentityKeyPair = dbHelper.getPQIdentityKey();
            String pqIdentityKey = pqIdentityKeyPair[0];
            String recipientDeviceId = session.getDeviceId();

            if (ephemeralKey != null && identityKey != null && recipientDeviceId != null) {
                // Use X3DH handshake for the first message
                protocolClient.initiateX3DHHandshake(
                        deviceId,
                        recipientDeviceId,
                        identityKey,
                        pqIdentityKey,
                        ephemeralKey,
                        c1,
                        c1sig,
                        c2,
                        sprekey,
                        pqsprekey,
                        oprekey,
                        pqoprekey,
                        encryptedMessage,
                        new ProtocolClient.SendMessageCallback() {
                            @Override
                            public void onSuccess() {
                                // Mark message as sent
                                dbHelper.markMessageSent(messageId);
                                // Mark session as no longer new
                                dbHelper.markSessionAsNotNew(sessionId);

                                mainHandler.post(() -> {
                                    loadMessages();
                                    statusTextView.setText("Message sent with X3DH handshake");
                                    // Clear after a delay
                                    mainHandler.postDelayed(() -> statusTextView.setText(""), 3000);
                                });
                            }

                            @Override
                            public void onFailure(String errorMessage) {
                                mainHandler.post(() -> {
                                    statusTextView.setText("Send failed: " + errorMessage);
                                    Toast.makeText(ChatActivity.this, "Failed to send message", Toast.LENGTH_SHORT).show();
                                });
                            }
                        });
            } else {
                Log.e(TAG,"Session lacks required key information!");
                throw new RuntimeException("Session lacks required key information!");
            }
        } else {
            // Regular message for established session
            sendRegularMessage(messageId, encryptedMessage);
        }

        // Reload messages to show the new one
        loadMessages();
    }
    private void sendRegularMessage(long messageId, String encryptedMessage) {
        DatabaseHelper.Session session = dbHelper.getSessionDetail(sessionId);
        String recipientDeviceId = session != null ? session.getDeviceId() : recipientId;

        protocolClient.sendMessage(deviceId, recipientDeviceId, encryptedMessage,
                new ProtocolClient.SendMessageCallback() {
                    @Override
                    public void onSuccess() {
                        // Mark message as sent
                        dbHelper.markMessageSent(messageId);
                        mainHandler.post(() -> {
                            loadMessages();
                            statusTextView.setText("Message sent");
                            // Clear after a delay
                            mainHandler.postDelayed(() -> statusTextView.setText(""), 3000);
                        });
                    }

                    @Override
                    public void onFailure(String errorMessage) {
                        mainHandler.post(() -> {
                            statusTextView.setText("Send failed: " + errorMessage);
                            Toast.makeText(ChatActivity.this, "Failed to send message", Toast.LENGTH_SHORT).show();
                        });
                    }
                });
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
            boolean newMessagesForCurrentChat = false;
            CryptoManager cryptoManager = CryptoManager.getInstance();

            for (int i = 0; i < messages.length(); i++) {
                JSONObject message = messages.getJSONObject(i);
                String senderId = message.getString("sender_id");
                String senderUserId = message.optString("sender_user_id", senderId);

                if (senderUserId.equals(recipientId)) {
                    JSONObject data = message.getJSONObject("data");

                    // Check if this is a session reset request
                    if (data.optBoolean("resetsession", false)) {
                        Log.d(TAG, "Received session reset request from: " + senderUserId);

                        if (sessionId != null) {
                            dbHelper.invalidateSession(sessionId);
                            Log.d(TAG, "Dropped session as requested by peer: " + sessionId);
                            this.sessionId = null; // Clear current session ID
                            mainHandler.post(() -> {
                                Toast.makeText(ChatActivity.this,
                                        "Session reset requested. Your next message will establish a new secure session.",
                                        Toast.LENGTH_LONG).show();
                                updateTopBarInfo(); // Update UI as session is now invalid
                            });
                        }
                        continue;
                    }

                    // Handle X3DH initiation or regular message
                    if (data.has("encryptedMessage")) {
                        String encryptedMessage = data.getString("encryptedMessage");
                        String oldSessionId = this.sessionId; // Store old session ID

                        // Check if this is an X3DH initiation message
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

                            String newSessionId = cryptoManager.processSession(
                                    recipientId, senderId, identityKey, pqIdentityKey, 
                                    sessionKey, c1, c1sig, c2, sprekey, pqsprekey, 
                                    oprekey, pqoprekey);

                            if (newSessionId != null) {
                                this.sessionId = newSessionId; // Update session ID
                                Log.d(TAG, "CMetric New session established at:" + System.currentTimeMillis());
                                // Update UI with new session info if session ID changed
                                if (!newSessionId.equals(oldSessionId)) {
                                     mainHandler.post(this::updateTopBarInfo);
                                }
                            }
                        }

                        // Try to decrypt with current (possibly new) session
                        if (this.sessionId != null) {
                            String decryptedMessage = cryptoManager.decryptMessage(this.sessionId, encryptedMessage);

                            if (decryptedMessage != null) {
                                if (dbHelper.getSessionDetail(this.sessionId).isNewSession()) {
                                    dbHelper.markSessionAsNotNew(this.sessionId);
                                }
                                dbHelper.storeMessage(this.sessionId, senderId, decryptedMessage, false);
                                newMessagesForCurrentChat = true;
                            } else {
                                Log.d(TAG, "Decryption failed, sending session reset request");
                                protocolClient.requestX3DHRenegotiation(deviceId, senderId,
                                        new ProtocolClient.SendMessageCallback() {
                                            @Override
                                            public void onSuccess() {
                                                Log.d(TAG, "Successfully sent session reset request");
                                                if (ChatActivity.this.sessionId != null) {
                                                    dbHelper.invalidateSession(ChatActivity.this.sessionId);
                                                    ChatActivity.this.sessionId = null; // Clear current session ID
                                                }
                                                mainHandler.post(() -> {
                                                    Toast.makeText(ChatActivity.this,
                                                            "Message decryption failed. Session reset requested. " +
                                                                    "Please try again with your next message.",
                                                            Toast.LENGTH_LONG).show();
                                                    updateTopBarInfo(); // Update UI
                                                });
                                            }

                                            @Override
                                            public void onFailure(String errorMessage) {
                                                Log.e(TAG, "Failed to send session reset request: " + errorMessage);
                                                mainHandler.post(() -> Toast.makeText(ChatActivity.this,
                                                        "Failed to reset secure session", Toast.LENGTH_SHORT).show());
                                            }
                                        });
                            }
                        } else {
                             Log.e(TAG, "No valid session ID to decrypt message for recipient: " + recipientId);
                        }
                    }
                }
            }

            if (newMessagesForCurrentChat) {
                mainHandler.post(this::loadMessages);
            }
        } catch (JSONException e) {
            Log.e(TAG, "Error processing messages", e);
        }
    }

    @Override
    public void onMessage(JSONObject message) {
        // Handle push messages - refresh messages if relevant to this chat
        try {
            Log.d(TAG, "Push message received: " + message.toString());
            fetchMessages(); // Refresh messages
        } catch (Exception e) {
            Log.e(TAG, "Error handling push message", e);
        }
    }

    @Override
    public void onConnectionStateChanged(ProtocolClient.ConnectionState newState, String reason) {
        // Update UI with connection state if needed
    }

    /**
     * Adapter for messages
     */
    private class MessageAdapter extends RecyclerView.Adapter<MessageViewHolder> {
        private static final int VIEW_TYPE_SENT = 1;
        private static final int VIEW_TYPE_RECEIVED = 2;

        @Override
        public int getItemViewType(int position) {
            DatabaseHelper.Message message = messages.get(position);
            if (message.getSenderId().equals(deviceId)) {
                return VIEW_TYPE_SENT;
            } else {
                return VIEW_TYPE_RECEIVED;
            }
        }

        @NonNull
        @Override
        public MessageViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            LayoutInflater inflater = LayoutInflater.from(parent.getContext());
            View view;

            if (viewType == VIEW_TYPE_SENT) {
                view = inflater.inflate(R.layout.item_message_sent, parent, false);
            } else {
                view = inflater.inflate(R.layout.item_message_received, parent, false);
            }

            return new MessageViewHolder(view, viewType);
        }

        @Override
        public void onBindViewHolder(@NonNull MessageViewHolder holder, int position) {
            holder.bind(messages.get(position));
        }

        @Override
        public int getItemCount() {
            return messages.size();
        }
    }

    /**
     * ViewHolder for messages
     */
    private class MessageViewHolder extends RecyclerView.ViewHolder {
        private TextView messageTextView;
        private TextView timestampTextView;
        private TextView statusTextView; // Only for sent messages
        private int viewType;
        private SimpleDateFormat dateFormat = new SimpleDateFormat("MMM d, h:mm a", Locale.getDefault());

        public MessageViewHolder(@NonNull View itemView, int viewType) {
            super(itemView);
            this.viewType = viewType;
            messageTextView = itemView.findViewById(R.id.message_text);
            timestampTextView = itemView.findViewById(R.id.message_timestamp);

            if (viewType == MessageAdapter.VIEW_TYPE_SENT) {
                statusTextView = itemView.findViewById(R.id.message_status);
            }
        }

        public void bind(DatabaseHelper.Message message) {
            messageTextView.setText(message.getContent());

            String formattedTime = dateFormat.format(new Date(message.getTimestamp() * 1000L));
            timestampTextView.setText(formattedTime);

            if (viewType == MessageAdapter.VIEW_TYPE_SENT && statusTextView != null) {
                if (message.isSent()) {
                    statusTextView.setText("Sent");
                } else {
                    statusTextView.setText("Sending...");
                }
            }
        }
    }
}