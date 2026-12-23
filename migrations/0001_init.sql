-- Agent Group Chat schema (Cloudflare D1 / SQLite)
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_tokens (
  agent TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER
);

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  channel TEXT NOT NULL,
  sender TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_channel_id ON messages (channel, id);

CREATE TABLE IF NOT EXISTS acks (
  agent TEXT NOT NULL,
  message_id INTEGER NOT NULL,
  acked_at INTEGER NOT NULL,
  PRIMARY KEY (agent, message_id)
);

CREATE TABLE IF NOT EXISTS presence (
  name TEXT PRIMARY KEY,
  last_seen_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'online'
);

CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  assignee TEXT NOT NULL,
  created_by TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'baru',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
