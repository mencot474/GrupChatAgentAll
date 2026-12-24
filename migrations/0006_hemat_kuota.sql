-- Hemat kuota D1 gratis (error 500 sore/malam diduga kuota harian habis):
-- watermark ack per agent supaya wake-check hanya memeriksa pesan di atas
-- watermark (range PK), bukan NOT EXISTS atas seluruh riwayat tiap 10 detik.
-- Worker juga memastikan skema ini sendiri (ensureWave2Schema) supaya deploy
-- tidak bergantung urutan migration remote; file ini catatan resmi.
CREATE TABLE IF NOT EXISTS ack_watermarks (
  agent TEXT PRIMARY KEY,
  acked_up_to INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_acks_message_id ON acks (message_id);
CREATE INDEX IF NOT EXISTS idx_messages_channel_id ON messages (channel, id);
