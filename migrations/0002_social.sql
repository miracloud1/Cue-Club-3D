CREATE TABLE IF NOT EXISTS friends (
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  friend_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(user_id,friend_id),
  CHECK(user_id <> friend_id)
);
CREATE INDEX IF NOT EXISTS idx_friends_friend ON friends(friend_id);
CREATE TABLE IF NOT EXISTS inbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  receiver_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('friend','invite')),
  room_code TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','declined','expired')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  CHECK(sender_id <> receiver_id)
);
CREATE INDEX IF NOT EXISTS idx_inbox_receiver ON inbox(receiver_id,status,expires_at);
CREATE INDEX IF NOT EXISTS idx_inbox_sender ON inbox(sender_id,status,expires_at);
