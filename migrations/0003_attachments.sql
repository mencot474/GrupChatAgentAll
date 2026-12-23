-- Lampiran file/gambar: metadata di attachments, isi base64 terpotong
-- 60000 karakter per baris di attachment_chunks (aman dari batas statement D1).
-- Worker juga membuat tabel ini sendiri (CREATE TABLE IF NOT EXISTS) supaya
-- deploy tidak bergantung urutan migration.
CREATE TABLE IF NOT EXISTS attachments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attachments_message_id ON attachments (message_id);

CREATE TABLE IF NOT EXISTS attachment_chunks (
  attachment_id INTEGER NOT NULL,
  idx INTEGER NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (attachment_id, idx)
);
