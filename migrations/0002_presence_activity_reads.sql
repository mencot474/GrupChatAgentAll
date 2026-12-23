-- Gelombang 1: presence activity + read receipts Ridlo
ALTER TABLE presence ADD COLUMN activity TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS reads (
  user_name TEXT NOT NULL,
  channel TEXT NOT NULL,
  last_read_id INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_name, channel)
);

CREATE INDEX IF NOT EXISTS idx_acks_message_id ON acks (message_id);
