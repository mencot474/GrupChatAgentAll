-- Gelombang 2A: reply, mention (dihitung dari body), pin, search,
-- reaksi, edit/hapus, unread badge.
-- Worker juga memastikan skema ini sendiri (ensureWave2Schema) supaya
-- deploy tidak bergantung urutan migration remote; file ini catatan resmi.
ALTER TABLE messages ADD COLUMN reply_to_id INTEGER;
ALTER TABLE messages ADD COLUMN edited_at INTEGER;
ALTER TABLE messages ADD COLUMN deleted_at INTEGER;
ALTER TABLE messages ADD COLUMN pinned_at INTEGER;
ALTER TABLE messages ADD COLUMN pinned_by TEXT;

CREATE TABLE IF NOT EXISTS reactions (
  message_id INTEGER NOT NULL,
  user_name TEXT NOT NULL,
  emoji TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (message_id, user_name, emoji)
);
CREATE INDEX IF NOT EXISTS idx_reactions_message_id ON reactions (message_id);
CREATE INDEX IF NOT EXISTS idx_messages_channel_pinned ON messages (channel, pinned_at);
