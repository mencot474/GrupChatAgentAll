-- Foto profil anggota (Ridlo, Dabii, Duroo, Dorii).
-- Worker juga membuat tabel ini sendiri (CREATE TABLE IF NOT EXISTS) supaya
-- deploy tidak bergantung urutan migration remote.
CREATE TABLE IF NOT EXISTS profiles (
  name TEXT PRIMARY KEY,
  mime TEXT NOT NULL,
  data_base64 TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
