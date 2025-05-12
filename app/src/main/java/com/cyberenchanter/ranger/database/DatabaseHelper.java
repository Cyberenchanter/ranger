package com.cyberenchanter.ranger.database;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.util.Log;

import java.util.ArrayList;
import java.util.List;

/**
 * SQLite database helper for managing encrypted messages and cryptographic keys
 */
public class DatabaseHelper extends SQLiteOpenHelper {
    private static final String TAG = "DatabaseHelper";

    // Database information
    private static final String DATABASE_NAME = "ranger_crypto.db";
    private static final int DATABASE_VERSION = 3;

    // Tables
    private static final String TABLE_PREKEYS = "prekeys";
    private static final String TABLE_SESSIONS = "sessions";
    private static final String TABLE_MESSAGES = "messages";

    // Common columns
    private static final String COLUMN_ID = "id";
    private static final String COLUMN_CREATED_AT = "created_at";

    // Pre-keys table columns
    private static final String COLUMN_PUBLIC_KEY = "public_key";
    private static final String COLUMN_PRIVATE_KEY = "private_key";
    private static final String COLUMN_TYPE = "type";
    private static final String COLUMN_USED = "used";

    // Sessions table columns
    private static final String COLUMN_SESSION_ID = "session_id";
    private static final String COLUMN_RECIPIENT_ID = "recipient_id";
    private static final String COLUMN_SESSION_KEY = "session_key";
    private static final String COLUMN_DEVICE_ID = "device_id";
    private static final String COLUMN_EPHEMERAL_KEY = "ephemeral_key";

    // Messages table columns
    private static final String COLUMN_SENDER_ID = "sender_id";
    private static final String COLUMN_CONTENT = "content";
    private static final String COLUMN_SENT = "sent";
    private static final String COLUMN_TIMESTAMP = "timestamp";
    private static final String COLUMN_READ = "read";

    // SQL statements to create tables
    private static final String CREATE_TABLE_PREKEYS =
            "CREATE TABLE IF NOT EXISTS " + TABLE_PREKEYS + " (" +
                    COLUMN_ID + " INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    COLUMN_PUBLIC_KEY + " TEXT NOT NULL, " +
                    COLUMN_PRIVATE_KEY + " TEXT NOT NULL, " +
                    COLUMN_TYPE + " INTEGER NOT NULL DEFAULT 0, " +
                    COLUMN_USED + " INTEGER DEFAULT 0, " +
                    COLUMN_CREATED_AT + " INTEGER DEFAULT (strftime('%s', 'now')))";

    private static final String CREATE_TABLE_SESSIONS =
            "CREATE TABLE IF NOT EXISTS " + TABLE_SESSIONS + " (" +
                    COLUMN_ID + " INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    COLUMN_SESSION_ID + " TEXT UNIQUE NOT NULL, " +
                    COLUMN_RECIPIENT_ID + " TEXT NOT NULL, " +
                    COLUMN_DEVICE_ID + " TEXT NOT NULL, " +
                    COLUMN_SESSION_KEY + " TEXT NOT NULL, " +
                    COLUMN_EPHEMERAL_KEY + " TEXT, " +
                    "sprekey TEXT, " +
                    "pqsprekey TEXT, " +
                    "oprekey TEXT, " +
                    "pqoprekey TEXT, " +
                    "c1 TEXT, " +
                    "c1sig TEXT, " +
                    "c2 TEXT, " +
                    "secure_hash TEXT, " +  // Add the new secure_hash column
                    "is_new_session INTEGER DEFAULT 1, " +
                    COLUMN_CREATED_AT + " INTEGER DEFAULT (strftime('%s', 'now')))";

    private static final String CREATE_TABLE_MESSAGES =
            "CREATE TABLE IF NOT EXISTS " + TABLE_MESSAGES + " (" +
                    COLUMN_ID + " INTEGER PRIMARY KEY AUTOINCREMENT, " +
                    COLUMN_SESSION_ID + " TEXT NOT NULL, " +
                    COLUMN_SENDER_ID + " TEXT NOT NULL, " +
                    COLUMN_CONTENT + " TEXT NOT NULL, " +
                    COLUMN_SENT + " INTEGER DEFAULT 0, " +
                    COLUMN_READ + " INTEGER DEFAULT 0, " +
                    COLUMN_TIMESTAMP + " INTEGER DEFAULT (strftime('%s', 'now')))";

    // Constructor
    public DatabaseHelper(Context context) {
        super(context, DATABASE_NAME, null, DATABASE_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL(CREATE_TABLE_PREKEYS);
        db.execSQL(CREATE_TABLE_SESSIONS);
        db.execSQL(CREATE_TABLE_MESSAGES);
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        // In a real app, you would implement proper migration strategies
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_PREKEYS);
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_SESSIONS);
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_MESSAGES);
        onCreate(db);
    }

    /**
     * Store a pre-key pair
     */
    public long storeKey(String publicKey, String privateKey, int type) {
        SQLiteDatabase db = getWritableDatabase();
        if( type == 5){
            // Check if the pre-key already exists
            String[] keys = getPQIdentityKey();
            if (keys != null && keys.length > 0) {
                // Delete the existing pre-key
                db.delete(TABLE_PREKEYS, COLUMN_PUBLIC_KEY + " = ?", new String[]{keys[0]});
            }
        }
        ContentValues values = new ContentValues();
        values.put(COLUMN_PUBLIC_KEY, publicKey);
        values.put(COLUMN_PRIVATE_KEY, privateKey);
        values.put(COLUMN_TYPE, type);

        long id = db.insert(TABLE_PREKEYS, null, values);
        Log.d(TAG, "Stored pre-key with ID: " + id);
        return id;
    }

    public String[] getPQIdentityKey(){
        SQLiteDatabase db = getReadableDatabase();
        String[] keys = null;

        Cursor cursor = db.query(
                TABLE_PREKEYS,
                new String[]{COLUMN_PUBLIC_KEY, COLUMN_PRIVATE_KEY},
                COLUMN_TYPE + " = ?",
                new String[]{"5"},
                null, null, null);

        if (cursor != null && cursor.moveToFirst()) {
            keys = new String[2];
            keys[0] = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_PUBLIC_KEY));
            keys[1] = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_PRIVATE_KEY));
            cursor.close();
        }

        return keys;
    }
    public String[] getSPreKey(){
        SQLiteDatabase db = getReadableDatabase();
        String[] keys = null;

        Cursor cursor = db.query(
                TABLE_PREKEYS,
                new String[]{COLUMN_PUBLIC_KEY, COLUMN_PRIVATE_KEY},
                COLUMN_TYPE + " = ?",
                new String[]{"1"},
                null, null, null);

        if (cursor != null && cursor.moveToFirst()) {
            keys = new String[2];
            keys[0] = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_PUBLIC_KEY));
            keys[1] = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_PRIVATE_KEY));
            cursor.close();
        }

        return keys;
    }
        public String[] getPQSPreKey(){
        SQLiteDatabase db = getReadableDatabase();
        String[] keys = null;

        Cursor cursor = db.query(
                TABLE_PREKEYS,
                new String[]{COLUMN_PUBLIC_KEY, COLUMN_PRIVATE_KEY},
                COLUMN_TYPE + " = ?",
                new String[]{"3"},
                null, null, null);

        if (cursor != null && cursor.moveToFirst()) {
            keys = new String[2];
            keys[0] = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_PUBLIC_KEY));
            keys[1] = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_PRIVATE_KEY));
            cursor.close();
        }

        return keys;
    }
    /**
     * Get a pre-key private key by its public key
     */
    public String getPreKeyPrivate(String publicKey) {
        SQLiteDatabase db = getReadableDatabase();
        String privateKey = null;

        Cursor cursor = db.query(
                TABLE_PREKEYS,
                new String[]{COLUMN_PRIVATE_KEY},
                COLUMN_PUBLIC_KEY + " = ? AND " + COLUMN_USED + " = 0",
                new String[]{publicKey},
                null, null, null);

        if (cursor != null && cursor.moveToFirst()) {
            privateKey = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_PRIVATE_KEY));
            cursor.close();
        }

        return privateKey;
    }

    /**
     * Mark a pre-key as used
     */
    public void markPreKeyUsed(String publicKey) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(COLUMN_USED, 1);

        db.update(
                TABLE_PREKEYS,
                values,
                COLUMN_PUBLIC_KEY + " = ?",
                new String[]{publicKey});
    }

    /**
     * Get the number of unused pre-keys
     */
    public int getUnusedPreKeyCount() {
        SQLiteDatabase db = getReadableDatabase();
        int count = 0;

        Cursor cursor = db.rawQuery(
                "SELECT COUNT(*) FROM " + TABLE_PREKEYS + " WHERE " + COLUMN_USED + " = 0",
                null);

        if (cursor != null && cursor.moveToFirst()) {
            count = cursor.getInt(0);
            cursor.close();
        }

        return count;
    }

    /**
     * Store a session
     */

    /**
     * Get a session key by session ID
     */
    public String getSessionKey(String sessionId) {
        SQLiteDatabase db = getReadableDatabase();
        String sessionKey = null;

        Cursor cursor = db.query(
                TABLE_SESSIONS,
                new String[]{COLUMN_SESSION_KEY},
                COLUMN_SESSION_ID + " = ?",
                new String[]{sessionId},
                null, null, null);

        if (cursor != null && cursor.moveToFirst()) {
            sessionKey = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_SESSION_KEY));
            cursor.close();
        }

        return sessionKey;
    }

    /**
     * Get a session ID by recipient ID
     */
    public String getSessionByRecipientId(String recipientId) {
        SQLiteDatabase db = getReadableDatabase();
        String sessionId = null;

        Cursor cursor = db.query(
                TABLE_SESSIONS,
                new String[]{COLUMN_SESSION_ID},
                COLUMN_RECIPIENT_ID + " = ?",
                new String[]{recipientId},
                null, null, COLUMN_CREATED_AT + " DESC");

        if (cursor != null && cursor.moveToFirst()) {
            sessionId = cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_SESSION_ID));
            cursor.close();
        }

        return sessionId;
    }

    /**
     * List all active sessions
     */
    public List<String[]> listSessions() {
        SQLiteDatabase db = getReadableDatabase();
        List<String[]> sessions = new ArrayList<>();

        Cursor cursor = db.query(
                TABLE_SESSIONS,
                new String[]{COLUMN_SESSION_ID, COLUMN_RECIPIENT_ID},
                null, null, null, null, COLUMN_CREATED_AT + " DESC");

        if (cursor != null) {
            int sessionIdIndex = cursor.getColumnIndexOrThrow(COLUMN_SESSION_ID);
            int recipientIdIndex = cursor.getColumnIndexOrThrow(COLUMN_RECIPIENT_ID);

            while (cursor.moveToNext()) {
                String[] session = new String[2];
                session[0] = cursor.getString(sessionIdIndex);
                session[1] = cursor.getString(recipientIdIndex);
                sessions.add(session);
            }

            cursor.close();
        }

        return sessions;
    }

    /**
     * Store a message
     */
    public long storeMessage(String sessionId, String senderId, String content, boolean sent) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(COLUMN_SESSION_ID, sessionId);
        values.put(COLUMN_SENDER_ID, senderId);
        values.put(COLUMN_CONTENT, content);
        values.put(COLUMN_SENT, sent ? 1 : 0);

        long id = db.insert(TABLE_MESSAGES, null, values);
        Log.d(TAG, "Stored message with ID: " + id);
        return id;
    }

    /**
     * Update a message as sent
     */
    public void markMessageSent(long messageId) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(COLUMN_SENT, 1);

        db.update(
                TABLE_MESSAGES,
                values,
                COLUMN_ID + " = ?",
                new String[]{String.valueOf(messageId)});
    }

    /**
     * Mark message as read
     */
    public void markMessageRead(long messageId) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(COLUMN_READ, 1);

        db.update(
                TABLE_MESSAGES,
                values,
                COLUMN_ID + " = ?",
                new String[]{String.valueOf(messageId)});
    }

    /**
     * Get messages for a specific session
     */
    public List<Message> getMessagesForSession(String sessionId) {
        SQLiteDatabase db = getReadableDatabase();
        List<Message> messages = new ArrayList<>();

        Cursor cursor = db.query(
                TABLE_MESSAGES,
                new String[]{COLUMN_ID, COLUMN_SENDER_ID, COLUMN_CONTENT,
                        COLUMN_SENT, COLUMN_READ, COLUMN_TIMESTAMP},
                COLUMN_SESSION_ID + " = ?",
                new String[]{sessionId},
                null, null, COLUMN_TIMESTAMP + " ASC");

        if (cursor != null) {
            int idIndex = cursor.getColumnIndexOrThrow(COLUMN_ID);
            int senderIdIndex = cursor.getColumnIndexOrThrow(COLUMN_SENDER_ID);
            int contentIndex = cursor.getColumnIndexOrThrow(COLUMN_CONTENT);
            int sentIndex = cursor.getColumnIndexOrThrow(COLUMN_SENT);
            int readIndex = cursor.getColumnIndexOrThrow(COLUMN_READ);
            int timestampIndex = cursor.getColumnIndexOrThrow(COLUMN_TIMESTAMP);

            while (cursor.moveToNext()) {
                Message message = new Message(
                        cursor.getLong(idIndex),
                        cursor.getString(senderIdIndex),
                        cursor.getString(contentIndex),
                        cursor.getInt(sentIndex) == 1,
                        cursor.getInt(readIndex) == 1,
                        cursor.getLong(timestampIndex)
                );
                messages.add(message);
            }

            cursor.close();
        }

        return messages;
    }

    /**
     * Get all sessions with latest message
     */
    public List<Conversation> getAllConversations() {
        SQLiteDatabase db = getReadableDatabase();
        List<Conversation> conversations = new ArrayList<>();

        // This is a complex query that joins sessions with the latest message for each
        String query =
                "SELECT s." + COLUMN_SESSION_ID + ", " +
                        "s." + COLUMN_RECIPIENT_ID + ", " +
                        "m." + COLUMN_CONTENT + ", " +
                        "m." + COLUMN_TIMESTAMP + ", " +
                        "COUNT(CASE WHEN m." + COLUMN_READ + " = 0 THEN 1 END) AS unread_count " +
                        "FROM " + TABLE_SESSIONS + " s " +
                        "LEFT JOIN " + TABLE_MESSAGES + " m ON s." + COLUMN_SESSION_ID + " = m." + COLUMN_SESSION_ID + " " +
                        "GROUP BY s." + COLUMN_SESSION_ID + " " +
                        "ORDER BY m." + COLUMN_TIMESTAMP + " DESC";

        Cursor cursor = db.rawQuery(query, null);

        if (cursor != null) {
            int sessionIdIndex = cursor.getColumnIndexOrThrow(COLUMN_SESSION_ID);
            int recipientIdIndex = cursor.getColumnIndexOrThrow(COLUMN_RECIPIENT_ID);
            int contentIndex = cursor.getColumnIndexOrThrow(COLUMN_CONTENT);
            int timestampIndex = cursor.getColumnIndexOrThrow(COLUMN_TIMESTAMP);
            int unreadCountIndex = cursor.getColumnIndexOrThrow("unread_count");

            while (cursor.moveToNext()) {
                Conversation conversation = new Conversation(
                        cursor.getString(sessionIdIndex),
                        cursor.getString(recipientIdIndex),
                        cursor.getString(contentIndex),
                        cursor.getLong(timestampIndex),
                        cursor.getInt(unreadCountIndex)
                );
                conversations.add(conversation);
            }

            cursor.close();
        }

        return conversations;
    }

    public Session getSessionDetail(String sessionId) {
        SQLiteDatabase db = getReadableDatabase();
        Session session = null;

        Cursor cursor = db.query(
                TABLE_SESSIONS,
                new String[]{
                    COLUMN_SESSION_ID, COLUMN_RECIPIENT_ID, COLUMN_DEVICE_ID,
                    COLUMN_SESSION_KEY, COLUMN_EPHEMERAL_KEY, 
                    "sprekey", "pqsprekey", "oprekey", "pqoprekey",
                    "c1", "c1sig", "c2", "secure_hash",
                    "is_new_session", COLUMN_CREATED_AT
                },
                COLUMN_SESSION_ID + " = ?",
                new String[]{sessionId},
                null, null, null);

        if (cursor != null && cursor.moveToFirst()) {
            session = new Session(
                    cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_SESSION_ID)),
                    cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_RECIPIENT_ID)),
                    cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_DEVICE_ID)),
                    cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_SESSION_KEY)),
                    cursor.getString(cursor.getColumnIndexOrThrow(COLUMN_EPHEMERAL_KEY)),
                    cursor.getString(cursor.getColumnIndexOrThrow("sprekey")),
                    cursor.getString(cursor.getColumnIndexOrThrow("pqsprekey")),
                    cursor.getString(cursor.getColumnIndexOrThrow("oprekey")),
                    cursor.getString(cursor.getColumnIndexOrThrow("pqoprekey")),
                    cursor.getString(cursor.getColumnIndexOrThrow("c1")),
                    cursor.getString(cursor.getColumnIndexOrThrow("c1sig")),
                    cursor.getString(cursor.getColumnIndexOrThrow("c2")),
                    cursor.getString(cursor.getColumnIndexOrThrow("secure_hash")),
                    cursor.getInt(cursor.getColumnIndexOrThrow("is_new_session")) == 1,
                    cursor.getLong(cursor.getColumnIndexOrThrow(COLUMN_CREATED_AT))
            );
            cursor.close();
        }

        return session;
    }
    // Add method to mark a session as no longer new
    public void markSessionAsNotNew(String sessionId) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put("is_new_session", 0);

        db.update(
                TABLE_SESSIONS,
                values,
                COLUMN_SESSION_ID + " = ?",
                new String[]{sessionId});

        Log.d(TAG, "Session marked as not new: " + sessionId);
    }

    // Update the storeSessionWithPreKey method to include the isNewSession parameter
    public long storeSession(String sessionId, String username, String deviceId,
                            String sessionKey, String ephemeralKey, 
                            String sprekey, String pqsprekey, String oprekey, String pqoprekey,
                            String c1, String c1sig, String c2, String secureHash,
                            boolean isNewSession) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put(COLUMN_SESSION_ID, sessionId);
        values.put(COLUMN_RECIPIENT_ID, username);
        values.put(COLUMN_DEVICE_ID, deviceId);
        values.put(COLUMN_SESSION_KEY, sessionKey);
        values.put(COLUMN_EPHEMERAL_KEY, ephemeralKey);
        values.put("sprekey", sprekey);
        values.put("pqsprekey", pqsprekey);
        values.put("oprekey", oprekey);
        values.put("pqoprekey", pqoprekey);
        values.put("c1", c1);
        values.put("c1sig", c1sig);
        values.put("c2", c2);
        values.put("secure_hash", secureHash);
        values.put("is_new_session", isNewSession ? 1 : 0);

        long id = db.insertWithOnConflict(TABLE_SESSIONS, null, values,
                SQLiteDatabase.CONFLICT_REPLACE);
        Log.d(TAG, "Stored session with ID: " + sessionId + " for user: " + username
                + " (new session: " + isNewSession + ")");
        return id;
    }
    /**
     * Invalidate a session when reset is requested
     */
    public void invalidateSession(String sessionId) {
        SQLiteDatabase db = getWritableDatabase();

        // Option 1: Delete the session
        db.delete(TABLE_SESSIONS, COLUMN_SESSION_ID + " = ?", new String[]{sessionId});

        // Option 2: Alternatively, you could mark it as invalid instead of deleting
        // ContentValues values = new ContentValues();
        // values.put("is_valid", 0);
        // db.update(TABLE_SESSIONS, values, COLUMN_SESSION_ID + " = ?", new String[]{sessionId});

        Log.d(TAG, "Session invalidated: " + sessionId);
    }

    /**
     * Message model class
     */
    public static class Message {
        private long id;
        private String senderId;
        private String content;
        private boolean sent;
        private boolean read;
        private long timestamp;

        public Message(long id, String senderId, String content, boolean sent, boolean read, long timestamp) {
            this.id = id;
            this.senderId = senderId;
            this.content = content;
            this.sent = sent;
            this.read = read;
            this.timestamp = timestamp;
        }

        public long getId() {
            return id;
        }

        public String getSenderId() {
            return senderId;
        }

        public String getContent() {
            return content;
        }

        public boolean isSent() {
            return sent;
        }

        public boolean isRead() {
            return read;
        }

        public long getTimestamp() {
            return timestamp;
        }
    }

    /**
     * Conversation model class
     */
    public static class Conversation {
        private String sessionId;
        private String recipientId;
        private String lastMessage;
        private long timestamp;
        private int unreadCount;

        public Conversation(String sessionId, String recipientId, String lastMessage,
                            long timestamp, int unreadCount) {
            this.sessionId = sessionId;
            this.recipientId = recipientId;
            this.lastMessage = lastMessage;
            this.timestamp = timestamp;
            this.unreadCount = unreadCount;
        }

        public String getSessionId() {
            return sessionId;
        }

        public String getRecipientId() {
            return recipientId;
        }

        public String getLastMessage() {
            return lastMessage;
        }

        public long getTimestamp() {
            return timestamp;
        }

        public int getUnreadCount() {
            return unreadCount;
        }
    }
    public static class Session {
        private String sessionId;
        private String recipientId;
        private String deviceId;
        private String sessionKey;
        private String ephemeralKey;
        private String sprekey;
        private String pqsprekey;
        private String oprekey;
        private String pqoprekey;
        private String c1;
        private String c1sig;
        private String c2;
        private String secureHash;  // New field
        private boolean isNewSession;
        private long timestamp;

        public Session(String sessionId, String recipientId, String deviceId,
                    String sessionKey, String ephemeralKey, String sprekey,
                    String pqsprekey, String oprekey, String pqoprekey,
                    String c1, String c1sig, String c2, String secureHash,
                    boolean isNewSession, long timestamp) {
            this.sessionId = sessionId;
            this.recipientId = recipientId;
            this.deviceId = deviceId;
            this.sessionKey = sessionKey;
            this.ephemeralKey = ephemeralKey;
            this.sprekey = sprekey;
            this.pqsprekey = pqsprekey;
            this.oprekey = oprekey;
            this.pqoprekey = pqoprekey;
            this.c1 = c1;
            this.c1sig = c1sig;
            this.c2 = c2;
            this.secureHash = secureHash;
            this.isNewSession = isNewSession;
            this.timestamp = timestamp;
        }

        // Original getters
        public String getSessionId() {
            return sessionId;
        }

        public String getRecipientId() {
            return recipientId;
        }

        public String getDeviceId() {
            return deviceId;
        }

        public String getSessionKey() {
            return sessionKey;
        }

        public String getEphemeralKey() {
            return ephemeralKey;
        }

        // New getters for additional fields
        public String getSprekey() {
            return sprekey;
        }

        public String getPqsprekey() {
            return pqsprekey;
        }

        public String getOprekey() {
            return oprekey;
        }

        public String getPqoprekey() {
            return pqoprekey;
        }

        public String getC1() {
            return c1;
        }

        public String getC1sig() {
            return c1sig;
        }

        public String getC2() {
            return c2;
        }

        public boolean isNewSession() {
            return isNewSession;
        }

        public long getTimestamp() {
            return timestamp;
        }

        public String getSecureHash() {
            return secureHash;
        }
    }

}