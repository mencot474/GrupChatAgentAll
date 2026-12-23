#!/usr/bin/env node
// Membuat hash password Ridlo untuk secret ADMIN_PASSWORD_HASH.
// Pakai: node scripts/hash-password.mjs   (password diminta interaktif, tidak tampil)
// Hasil hash yang dicetak aman disimpan sebagai secret; password aslinya tidak dicetak.
import { pbkdf2Sync, randomBytes } from "node:crypto";
import { createInterface } from "node:readline";

const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
rl.question("Password Ridlo untuk aplikasi: ", (password) => {
  rl.close();
  if (!password || password.length < 10) {
    console.error("Password minimal 10 karakter. Ulangi dengan password yang lebih kuat.");
    process.exit(1);
  }
  const iterations = 210000;
  const salt = randomBytes(16);
  const hash = pbkdf2Sync(password, salt, iterations, 32, "sha256");
  console.log(`pbkdf2$${iterations}$${salt.toString("hex")}$${hash.toString("hex")}`);
});
