// Agent Group Chat — Cloudflare Worker backend.
// Ridlo chooses his app password on first run (PBKDF2 hash in D1 settings);
// the ADMIN_PASSWORD_HASH secret remains an optional alternative.
// Each Muse (Dabii, Duroo, Dorii) pairs with its own token, stored hashed.
import { CLIENT_HTML } from "./client-html.js";
import { ICON_192_B64, ICON_512_B64 } from "./pwa-assets.js";

export const AGENTS = ["dabii", "duroo", "dorii"];
export const CHANNELS = [
  { id: "group", name: "Grup Diskusi", type: "group" },
  { id: "broadcast", name: "Broadcast", type: "broadcast" },
  { id: "dm-dabii", name: "DM Dabii", type: "dm", agent: "dabii" },
  { id: "dm-duroo", name: "DM Duroo", type: "dm", agent: "duroo" },
  { id: "dm-dorii", name: "DM Dorii", type: "dm", agent: "dorii" },
];
const CHANNEL_IDS = new Set(CHANNELS.map((c) => c.id));
const SESSION_TTL_MS = 90 * 24 * 60 * 60 * 1000; // saved login: 90 hari di perangkat
const MAX_BODY = 4000;
export const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024; // 5 MB per file
// Base64 disimpan terpotong di D1: tiap statement jauh di bawah batas D1,
// dan 60000 habis dibagi 4 sehingga tiap potong bisa di-decode sendiri.
const ATTACHMENT_CHUNK_CHARS = 60000;

// ---------- crypto helpers ----------

const enc = new TextEncoder();

export function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return bytesToHex(new Uint8Array(digest));
}

export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function randomToken(prefix) {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const b64 = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return prefix + b64;
}

// Password hash format: pbkdf2$<iterations>$<saltHex>$<hashHex>  (SHA-256, 32-byte output)
export async function hashPassword(password, iterations = 100000) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    256
  );
  return `pbkdf2$${iterations}$${bytesToHex(salt)}$${bytesToHex(new Uint8Array(bits))}`;
}

export async function verifyPassword(password, stored) {
  if (!stored || typeof password !== "string" || !password) return false;
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = parseInt(parts[1], 10);
  if (!Number.isInteger(iterations) || iterations < 1000) return false;
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(parts[2]), iterations },
    key,
    256
  );
  return timingSafeEqual(bytesToHex(new Uint8Array(bits)), parts[3].toLowerCase());
}

// ---------- CORS ----------

export function isAllowedOrigin(origin, env) {
  // Auth is a Bearer token, never cookies, and the downloadable client may be
  // opened from file://, a phone preview, or any local page. CORS is not the
  // security boundary here; the password/token checks are.
  return true;
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  if (!isAllowedOrigin(origin, env)) return {};
  return {
    "Access-Control-Allow-Origin": origin || "*",
    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function json(request, env, status, data) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(request, env) },
  });
}

// ---------- rate limit (per-isolate, best effort) ----------

const rateBuckets = new Map();
export function rateLimited(key, limit, windowMs, now = Date.now()) {
  const bucket = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  bucket.push(now);
  rateBuckets.set(key, bucket);
  return bucket.length > limit;
}

// ---------- auth ----------

function bearer(request) {
  const header = request.headers.get("Authorization") || "";
  return header.startsWith("Bearer ") ? header.slice(7).trim() : "";
}

// Returns { kind: "ridlo" } | { kind: "agent", agent } | null
async function authenticate(request, env) {
  const token = bearer(request);
  if (!token) return null;
  const hash = await sha256Hex(token);
  const session = await env.DB.prepare(
    "SELECT user_name, expires_at FROM sessions WHERE token_hash = ?"
  ).bind(hash).first();
  if (session) {
    if (session.expires_at <= Date.now()) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(hash).run();
      return null;
    }
    return { kind: "ridlo", name: "ridlo" };
  }
  const agentRow = await env.DB.prepare(
    "SELECT agent FROM agent_tokens WHERE token_hash = ?"
  ).bind(hash).first();
  if (agentRow) return { kind: "agent", agent: agentRow.agent, name: agentRow.agent };
  return null;
}

// Hemat kuota tulis D1 (gratis: baris tertulis per hari terbatas): presence
// hanya ditulis maks sekali per 45 detik per nama per isolate. Perubahan
// status/activity tetap langsung ditulis supaya indikator "sibuk" tidak telat.
// last_seen_at jadi kasar ±45 detik; ambang online di /presence 3 menit.
const PRESENCE_WRITE_INTERVAL_MS = 45 * 1000;
const presenceWrites = new Map(); // name -> { at, status, activity }
const tokenSeenWrites = new Map(); // agent -> at (agent_tokens.last_seen_at, 5 menit)
async function touchPresence(env, name, status = "online", activity = null) {
  const now = Date.now();
  const prev = presenceWrites.get(name);
  const changed = !prev || prev.status !== status ||
    (activity !== null && prev.activity !== activity);
  if (!changed && now - prev.at < PRESENCE_WRITE_INTERVAL_MS) return;
  presenceWrites.set(name, {
    at: now, status,
    activity: activity !== null ? activity : (prev?.activity ?? ""),
  });
  // activity null = pertahankan aktivitas lama; string (termasuk "") = ganti.
  await env.DB.prepare(
    "INSERT INTO presence (name, last_seen_at, status, activity) VALUES (?, ?, ?, COALESCE(?, '')) " +
    "ON CONFLICT(name) DO UPDATE SET last_seen_at = excluded.last_seen_at, status = excluded.status, " +
    "activity = CASE WHEN ? IS NULL THEN presence.activity ELSE excluded.activity END"
  ).bind(name, now, status, activity, activity).run();
  if (AGENTS.includes(name) && now - (tokenSeenWrites.get(name) || 0) >= 5 * 60 * 1000) {
    tokenSeenWrites.set(name, now);
    await env.DB.prepare("UPDATE agent_tokens SET last_seen_at = ? WHERE agent = ?").bind(now, name).run();
  }
}

function canAccessChannel(auth, channel) {
  if (!CHANNEL_IDS.has(channel)) return false;
  if (auth.kind === "ridlo") return true;
  if (channel === "group" || channel === "broadcast") return true;
  return channel === "dm-" + auth.agent;
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return {};
  }
}

// The settings hash (chosen by Ridlo in the client) wins; the
// ADMIN_PASSWORD_HASH secret is only a fallback/alternative.
async function adminPasswordHash(env) {
  const row = await env.DB.prepare(
    "SELECT value FROM settings WHERE key = ?"
  ).bind("admin_password_hash").first();
  return row?.value || env.ADMIN_PASSWORD_HASH || "";
}

async function createSession(env) {
  const token = randomToken("sess_");
  const expiresAt = Date.now() + SESSION_TTL_MS;
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, user_name, created_at, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(await sha256Hex(token), "ridlo", Date.now(), expiresAt).run();
  await touchPresence(env, "ridlo");
  return { token, expires_at: expiresAt };
}

function validNewPassword(password) {
  return typeof password === "string" && password.length >= 8;
}

// ---------- Gelombang 2A: reply, mention, pin, search, reaksi, edit/hapus ----------

export const REACTION_EMOJIS = ["👍", "❤️", "😂", "🎉", "👀", "🔥", "🙏", "✅"];
const MSG_COLUMNS =
  "id, channel, sender, body, created_at, reply_to_id, edited_at, deleted_at, pinned_at, pinned_by";

let wave2Promise = null;
// Skema 2A dibuat Worker sendiri (seperti lampiran) supaya deploy tidak
// bergantung urutan migration remote. Migration 0004 tetap dicatat di repo.
// Promise di-memoize: request dingin bersamaan berbagi satu kali jalan,
// bukan masing-masing menjalankan PRAGMA/CREATE (hemat baca+tulis D1).
function ensureWave2Schema(env) {
  if (!wave2Promise) {
    wave2Promise = ensureWave2SchemaOnce(env).catch((err) => {
      wave2Promise = null; // gagal (mis. kuota habis): coba lagi request berikutnya
      throw err;
    });
  }
  return wave2Promise;
}
async function ensureWave2SchemaOnce(env) {
  const { results } = await env.DB.prepare("PRAGMA table_info(messages)").all();
  const cols = new Set(results.map((r) => r.name));
  const adds = [
    ["reply_to_id", "INTEGER"],
    ["edited_at", "INTEGER"],
    ["deleted_at", "INTEGER"],
    ["pinned_at", "INTEGER"],
    ["pinned_by", "TEXT"],
  ];
  for (const [name, type] of adds) {
    if (!cols.has(name)) {
      await env.DB.prepare(`ALTER TABLE messages ADD COLUMN ${name} ${type}`).run();
    }
  }
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS reactions (" +
    "message_id INTEGER NOT NULL, user_name TEXT NOT NULL, emoji TEXT NOT NULL, " +
    "created_at INTEGER NOT NULL, PRIMARY KEY (message_id, user_name, emoji))"
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_reactions_message_id ON reactions (message_id)"
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_messages_channel_pinned ON messages (channel, pinned_at)"
  ).run();
  // Hemat kuota (migration 0006): watermark ack per agent untuk wake-check
  // ringan + indeks pendukung query unread/read-receipt.
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS ack_watermarks (" +
    "agent TEXT PRIMARY KEY, acked_up_to INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL)"
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_acks_message_id ON acks (message_id)"
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_messages_channel_id ON messages (channel, id)"
  ).run();
}

// Foto profil tiap anggota. Gambar kecil (maks 512 KB) disimpan base64 di D1;
// disajikan lewat GET /avatars/<nama> supaya <img> bisa memuatnya tanpa token.
export const MAX_AVATAR_BYTES = 512 * 1024;
const AVATAR_MIMES = new Set(["image/png", "image/jpeg", "image/webp"]);
let profilesPromise = null;
function ensureProfilesSchema(env) {
  if (!profilesPromise) {
    profilesPromise = env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS profiles (" +
      "name TEXT PRIMARY KEY, mime TEXT NOT NULL, data_base64 TEXT NOT NULL, updated_at INTEGER NOT NULL)"
    ).run().catch((err) => { profilesPromise = null; throw err; });
  }
  return profilesPromise;
}

export function parseMentions(body) {
  const found = [];
  const re = /@(ridlo|dabii|duroo|dorii)\b/gi;
  let match;
  while ((match = re.exec(String(body || ""))) !== null) {
    const name = match[1].toLowerCase();
    if (!found.includes(name)) found.push(name);
  }
  return found;
}

// Query IN (...) dipecah per 40 id: D1 membatasi jumlah variabel per
// statement (~100), daftar 200 pesan sekaligus membuat endpoint 500.
async function selectIn(env, sql, ids) {
  const rows = [];
  for (let i = 0; i < ids.length; i += 40) {
    const chunk = ids.slice(i, i + 40);
    const placeholders = chunk.map(() => "?").join(",");
    const { results } = await env.DB.prepare(sql.replace("{PH}", placeholders)).bind(...chunk).all();
    rows.push(...results);
  }
  return rows;
}

async function attachReactions(env, messages, me) {
  if (!messages.length) return messages;
  const rows = await selectIn(
    env,
    "SELECT message_id, user_name, emoji FROM reactions WHERE message_id IN ({PH}) ORDER BY created_at ASC, rowid ASC",
    messages.map((m) => m.id)
  );
  const byMessage = new Map();
  for (const row of rows) {
    if (!byMessage.has(row.message_id)) byMessage.set(row.message_id, new Map());
    const byEmoji = byMessage.get(row.message_id);
    if (!byEmoji.has(row.emoji)) byEmoji.set(row.emoji, []);
    byEmoji.get(row.emoji).push(row.user_name);
  }
  return messages.map((m) => ({
    ...m,
    reactions: [...(byMessage.get(m.id) || new Map()).entries()].map(([emoji, users]) => ({
      emoji, count: users.length, users, mine: users.includes(me),
    })),
  }));
}

async function attachReplyQuote(env, messages) {
  const replyIds = [...new Set(messages.map((m) => m.reply_to_id).filter(Boolean))];
  if (!replyIds.length) return messages.map((m) => ({ ...m, reply_to: null }));
  const rows = await selectIn(
    env,
    "SELECT id, sender, body, deleted_at FROM messages WHERE id IN ({PH})",
    replyIds
  );
  const byId = new Map(rows.map((r) => [r.id, r]));
  return messages.map((m) => {
    const target = m.reply_to_id ? byId.get(m.reply_to_id) : null;
    return {
      ...m,
      reply_to: target
        ? {
            id: target.id,
            sender: target.sender,
            body: target.deleted_at ? "" : String(target.body || "").slice(0, 160),
            deleted: Boolean(target.deleted_at),
          }
        : null,
    };
  });
}

// Bentuk pesan lengkap untuk client/agent: read_by (bila channel diketahui),
// lampiran, reaksi, kutipan reply, mention, status pin/edit/hapus.
async function serializeMessages(env, messages, { channel = null, me = "" } = {}) {
  let out = messages.map((m) => ({
    ...m,
    reply_to_id: m.reply_to_id ?? null,
    edited_at: m.edited_at ?? null,
    deleted_at: m.deleted_at ?? null,
    pinned_at: m.pinned_at ?? null,
    pinned_by: m.pinned_by ?? null,
    mentions: m.deleted_at ? [] : parseMentions(m.body),
    read_by: [],
  }));
  if (channel) out = await attachReadBy(env, channel, out);
  out = await attachAttachments(env, out);
  out = await attachReactions(env, out, me);
  out = await attachReplyQuote(env, out);
  return out;
}

async function fetchMessage(env, id) {
  return env.DB.prepare(`SELECT ${MSG_COLUMNS} FROM messages WHERE id = ?`).bind(id).first();
}

// Read receipt: agent yang ack = sudah baca; Ridlo dari tabel reads per channel.
async function attachReadBy(env, channel, messages) {
  if (!messages.length) return messages;
  const ackRows = await selectIn(
    env,
    "SELECT agent, message_id FROM acks WHERE message_id IN ({PH})",
    messages.map((m) => m.id)
  );
  const { results: readRows } = await env.DB.prepare(
    "SELECT user_name, last_read_id FROM reads WHERE channel = ?"
  ).bind(channel).all();
  const ackedBy = new Map();
  for (const row of ackRows) {
    if (!ackedBy.has(row.message_id)) ackedBy.set(row.message_id, new Set());
    ackedBy.get(row.message_id).add(row.agent);
  }
  const order = ["ridlo", ...AGENTS];
  return messages.map((m) => {
    const readers = new Set(ackedBy.get(m.id) || []);
    for (const row of readRows) {
      if (row.last_read_id >= m.id) readers.add(row.user_name);
    }
    readers.delete(m.sender);
    return { ...m, read_by: order.filter((name) => readers.has(name)) };
  });
}

// ---------- lampiran file/gambar ----------

let attachmentTablesPromise = null;
function ensureAttachmentTables(env) {
  if (!attachmentTablesPromise) {
    attachmentTablesPromise = ensureAttachmentTablesOnce(env).catch((err) => {
      attachmentTablesPromise = null;
      throw err;
    });
  }
  return attachmentTablesPromise;
}
async function ensureAttachmentTablesOnce(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS attachments (" +
    "id INTEGER PRIMARY KEY AUTOINCREMENT, message_id INTEGER NOT NULL, " +
    "name TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, created_at INTEGER NOT NULL)"
  ).run();
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS attachment_chunks (" +
    "attachment_id INTEGER NOT NULL, idx INTEGER NOT NULL, data TEXT NOT NULL, " +
    "PRIMARY KEY (attachment_id, idx))"
  ).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_attachments_message_id ON attachments (message_id)"
  ).run();
}

function sanitizeAttachmentName(name) {
  const base = String(name || "file").split(/[\\/]/).pop().trim().slice(0, 180);
  return base || "file";
}

function sanitizeMime(mime) {
  const value = String(mime || "").trim().toLowerCase().slice(0, 120);
  return /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/.test(value)
    ? value
    : "application/octet-stream";
}

// Mengembalikan { name, mime, size, dataBase64 } atau { error }.
function parseAttachment(raw) {
  if (raw == null) return null;
  if (typeof raw !== "object") return { error: "lampiran tidak valid" };
  const dataBase64 = String(raw.data_base64 || "").replace(/\s+/g, "");
  if (!dataBase64 || dataBase64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(dataBase64)) {
    return { error: "data lampiran tidak valid" };
  }
  const padding = dataBase64.endsWith("==") ? 2 : dataBase64.endsWith("=") ? 1 : 0;
  const size = (dataBase64.length / 4) * 3 - padding;
  if (size <= 0) return { error: "file lampiran kosong" };
  if (size > MAX_ATTACHMENT_BYTES) {
    return { error: "file maksimal " + Math.floor(MAX_ATTACHMENT_BYTES / 1024 / 1024) + " MB" };
  }
  return {
    name: sanitizeAttachmentName(raw.name),
    mime: sanitizeMime(raw.mime),
    size,
    dataBase64,
  };
}

async function storeAttachment(env, messageId, attachment, now) {
  await ensureAttachmentTables(env);
  const result = await env.DB.prepare(
    "INSERT INTO attachments (message_id, name, mime, size, created_at) VALUES (?, ?, ?, ?, ?)"
  ).bind(messageId, attachment.name, attachment.mime, attachment.size, now).run();
  const attachmentId = result.meta?.last_row_id ?? null;
  const statements = [];
  for (let i = 0, idx = 0; i < attachment.dataBase64.length; i += ATTACHMENT_CHUNK_CHARS, idx++) {
    statements.push(env.DB.prepare(
      "INSERT INTO attachment_chunks (attachment_id, idx, data) VALUES (?, ?, ?)"
    ).bind(attachmentId, idx, attachment.dataBase64.slice(i, i + ATTACHMENT_CHUNK_CHARS)));
  }
  if (typeof env.DB.batch === "function") {
    // D1 batch dibatasi jumlah statement; kirim per 50 potong.
    for (let i = 0; i < statements.length; i += 50) {
      await env.DB.batch(statements.slice(i, i + 50));
    }
  } else {
    for (const stmt of statements) await stmt.run();
  }
  return { id: attachmentId, name: attachment.name, mime: attachment.mime, size: attachment.size };
}

async function attachAttachments(env, messages) {
  if (!messages.length) return messages;
  await ensureAttachmentTables(env);
  const results = await selectIn(
    env,
    "SELECT id, message_id, name, mime, size FROM attachments WHERE message_id IN ({PH})",
    messages.map((m) => m.id)
  );
  const byMessage = new Map(results.map((r) => [r.message_id, {
    id: r.id, name: r.name, mime: r.mime, size: r.size,
  }]));
  return messages.map((m) => ({ ...m, attachment: byMessage.get(m.id) || null }));
}

// Versi foto profil berubah jarang: cache 60 detik per isolate supaya
// polling /presence tidak membaca tabel profiles tiap kali.
let profileVersionsCache = { at: 0, rows: [] };
async function listProfileVersions(env) {
  const now = Date.now();
  if (now - profileVersionsCache.at < 60 * 1000) return profileVersionsCache.rows;
  const { results } = await env.DB.prepare(
    "SELECT name, updated_at FROM profiles"
  ).all();
  profileVersionsCache = { at: now, rows: results };
  return results;
}

// Detail error untuk diagnosis tanpa membocorkan isi pesan error mentah
// (bisa memuat SQL/nilai): hanya kategori generik yang keluar.
export function safeErrorDetail(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  if (/quota|limit|exceeded|too many|rate/.test(msg)) return "kuota/limit database tercapai";
  if (/sqlite|d1|database|constraint|no such table|no such column/.test(msg)) return "kesalahan database";
  if (/timeout|timed out|network|fetch/.test(msg)) return "kesalahan jaringan/timeout";
  return "kesalahan internal";
}

// ---------- handler ----------

export async function handleRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method;
  const ip = request.headers.get("CF-Connecting-IP") || "local";

  if (method === "OPTIONS") {
    if (!isAllowedOrigin(request.headers.get("Origin"), env)) {
      return json(request, env, 403, { ok: false, error: "origin tidak diizinkan" });
    }
    return new Response(null, { status: 204, headers: corsHeaders(request, env) });
  }
  if (!isAllowedOrigin(request.headers.get("Origin"), env)) {
    return json(request, env, 403, { ok: false, error: "origin tidak diizinkan" });
  }

  try {
    if ((path === "/" || path === "/app") && method === "GET") {
      return new Response(CLIENT_HTML, {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    if (path === "/manifest.webmanifest" && method === "GET") {
      return new Response(JSON.stringify({
        name: "Agent Group Chat — Ridlo & Para Muse",
        short_name: "Agent Chat",
        description: "Ruang diskusi Ridlo bersama Dabii, Duroo, dan Dorii",
        start_url: "/",
        scope: "/",
        display: "standalone",
        orientation: "portrait",
        background_color: "#0b0e14",
        theme_color: "#0b0e14",
        icons: [
          { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
          { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
          { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
        ],
      }), { status: 200, headers: { "Content-Type": "application/manifest+json", "Cache-Control": "no-store" } });
    }

    if (path === "/sw.js" && method === "GET") {
      const sw = [
        "const CACHE='agc-v14';",
        "self.addEventListener('install',e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(['/','/icon-192.png','/icon-512.png'])).then(()=>self.skipWaiting()))});",
        "self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});",
        "self.addEventListener('fetch',e=>{",
        "  const u=new URL(e.request.url);",
        "  if(e.request.method!=='GET'||u.origin!==location.origin) return;",
        "  const api=['/messages','/attachments','/presence','/tasks','/channels','/auth','/agent','/admin','/wake-check','/health','/search','/avatars','/profile'];",
        "  if(api.some(p=>u.pathname.startsWith(p))) return; // API selalu dari jaringan",
        "  e.respondWith(caches.match(e.request).then(cached=>{const net=fetch(e.request).then(r=>{const c=r.clone();caches.open(CACHE).then(k=>k.put(e.request,c));return r;});return cached||net;}));",
        "});",
      ].join("\n");
      return new Response(sw, { status: 200, headers: { "Content-Type": "text/javascript; charset=utf-8", "Cache-Control": "no-store" } });
    }

    if ((path === "/icon-192.png" || path === "/icon-512.png") && method === "GET") {
      const b64 = path === "/icon-192.png" ? ICON_192_B64 : ICON_512_B64;
      const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      return new Response(bytes, { status: 200, headers: { "Content-Type": "image/png", "Cache-Control": "public, max-age=86400" } });
    }

    const avatarMatch = path.match(/^\/avatars\/(ridlo|dabii|duroo|dorii)$/);
    if (avatarMatch && method === "GET") {
      await ensureProfilesSchema(env);
      const row = await env.DB.prepare(
        "SELECT mime, data_base64 FROM profiles WHERE name = ?"
      ).bind(avatarMatch[1]).first();
      if (!row) return json(request, env, 404, { ok: false, error: "foto profil belum dipasang" });
      const bytes = Uint8Array.from(atob(row.data_base64), (c) => c.charCodeAt(0));
      return new Response(bytes, {
        status: 200,
        headers: {
          "Content-Type": row.mime,
          "Content-Length": String(bytes.length),
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "public, max-age=3600",
          ...corsHeaders(request, env),
        },
      });
    }

    if (path === "/health" && method === "GET") {
      return json(request, env, 200, { ok: true, service: "agent-group-chat", time: new Date().toISOString() });
    }

    if (path === "/wake-check" && method === "GET") {
      // Content-free pending flag so each Muse's lightweight hook can poll
      // every few seconds without credentials and wake the agent only when a
      // message is actually waiting. Returns no message content, only whether
      // unacked messages exist for that agent and the newest such id.
      const agent = url.searchParams.get("agent") || "";
      if (!AGENTS.includes(agent)) {
        return json(request, env, 400, { ok: false, error: "agent tidak dikenal" });
      }
      if (rateLimited("wake:" + ip, 600, 60 * 1000)) {
        return json(request, env, 429, { ok: false, error: "terlalu sering" });
      }
      await ensureWave2Schema(env);
      // Query ringan: hanya pesan di atas watermark ack agent ini yang
      // diperiksa (range PK id > watermark), bukan NOT EXISTS atas seluruh
      // riwayat tiap 10 detik — itu yang menghabiskan kuota baca D1.
      // latest_id = id pesan terbaru KESELURUHAN (MAX PK, O(1));
      // latest_pending_id = id pending terbaru untuk agent ini.
      let wm = await env.DB.prepare(
        "SELECT acked_up_to FROM ack_watermarks WHERE agent = ?"
      ).bind(agent).first();
      if (!wm) {
        // Seed sekali per agent dari ack terbesar yang sudah ada
        // (acks PK (agent, message_id), jadi MAX ini terindeks).
        const seed = await env.DB.prepare(
          "SELECT COALESCE(MAX(message_id), 0) AS acked_up_to FROM acks WHERE agent = ?"
        ).bind(agent).first();
        await env.DB.prepare(
          "INSERT OR IGNORE INTO ack_watermarks (agent, acked_up_to, updated_at) VALUES (?, ?, ?)"
        ).bind(agent, seed?.acked_up_to || 0, Date.now()).run();
        wm = { acked_up_to: seed?.acked_up_to || 0 };
      }
      const row = await env.DB.prepare(
        "SELECT (SELECT COALESCE(MAX(id), 0) FROM messages) AS latest_id, " +
        "COUNT(*) AS pending_count, COALESCE(MAX(m.id), 0) AS latest_pending_id " +
        "FROM messages m WHERE m.id > ? " +
        "AND m.channel IN ('group', 'broadcast', ?) AND m.sender != ? AND m.deleted_at IS NULL " +
        "AND NOT EXISTS (SELECT 1 FROM acks a WHERE a.agent = ? AND a.message_id = m.id)"
      ).bind(wm.acked_up_to, "dm-" + agent, agent, agent).first();
      return json(request, env, 200, {
        ok: true, agent,
        pending: (row?.pending_count || 0) > 0,
        pending_count: row?.pending_count || 0,
        latest_id: row?.latest_id || 0,
        latest_pending_id: row?.latest_pending_id || 0,
      });
    }

    if (path === "/auth/status" && method === "GET") {
      const setupRequired = !(await adminPasswordHash(env));
      return json(request, env, 200, { ok: true, setup_required: setupRequired });
    }

    if (path === "/auth/setup" && method === "POST") {
      if (rateLimited("setup:" + ip, 10, 5 * 60 * 1000)) {
        return json(request, env, 429, { ok: false, error: "terlalu banyak percobaan, tunggu beberapa menit" });
      }
      if (await adminPasswordHash(env)) {
        return json(request, env, 409, { ok: false, error: "password aplikasi sudah dibuat, silakan masuk" });
      }
      const body = await readJson(request);
      if (!validNewPassword(body.password)) {
        return json(request, env, 400, { ok: false, error: "password minimal 8 karakter" });
      }
      const hash = await hashPassword(body.password);
      // INSERT OR IGNORE keeps first-run setup single-winner under races.
      const result = await env.DB.prepare(
        "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)"
      ).bind("admin_password_hash", hash).run();
      if (result.meta && result.meta.changes === 0) {
        return json(request, env, 409, { ok: false, error: "password aplikasi sudah dibuat, silakan masuk" });
      }
      const session = await createSession(env);
      return json(request, env, 200, { ok: true, ...session, user: "ridlo" });
    }

    if (path === "/auth/login" && method === "POST") {
      if (rateLimited("login:" + ip, 10, 5 * 60 * 1000)) {
        return json(request, env, 429, { ok: false, error: "terlalu banyak percobaan login, tunggu beberapa menit" });
      }
      const body = await readJson(request);
      if (body.username && String(body.username).toLowerCase() !== "ridlo") {
        return json(request, env, 401, { ok: false, error: "username atau password salah" });
      }
      const valid = await verifyPassword(body.password || "", await adminPasswordHash(env));
      if (!valid) return json(request, env, 401, { ok: false, error: "username atau password salah" });
      const session = await createSession(env);
      return json(request, env, 200, { ok: true, ...session, user: "ridlo" });
    }

    // Everything below needs auth (Ridlo session or agent pairing token).
    const auth = await authenticate(request, env);
    if (!auth) return json(request, env, 401, { ok: false, error: "token tidak valid atau kedaluwarsa" });
    await ensureWave2Schema(env);

    if (path === "/auth/change-password" && method === "POST") {
      if (auth.kind !== "ridlo") return json(request, env, 403, { ok: false, error: "hanya Ridlo" });
      if (rateLimited("change-password:" + ip, 10, 5 * 60 * 1000)) {
        return json(request, env, 429, { ok: false, error: "terlalu banyak percobaan, tunggu beberapa menit" });
      }
      const body = await readJson(request);
      const valid = await verifyPassword(body.current_password || "", await adminPasswordHash(env));
      if (!valid) return json(request, env, 401, { ok: false, error: "password saat ini salah" });
      if (!validNewPassword(body.new_password)) {
        return json(request, env, 400, { ok: false, error: "password baru minimal 8 karakter" });
      }
      const hash = await hashPassword(body.new_password);
      await env.DB.prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?) " +
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      ).bind("admin_password_hash", hash).run();
      // Revoke every existing session, then issue a fresh one for this client.
      await env.DB.prepare("DELETE FROM sessions").run();
      const session = await createSession(env);
      return json(request, env, 200, { ok: true, ...session, user: "ridlo" });
    }

    if (path === "/admin/pairing-tokens" && method === "GET") {
      if (auth.kind !== "ridlo") return json(request, env, 403, { ok: false, error: "hanya Ridlo" });
      const { results } = await env.DB.prepare(
        "SELECT agent, created_at, last_seen_at FROM agent_tokens"
      ).all();
      const byAgent = Object.fromEntries(results.map((r) => [r.agent, r]));
      return json(request, env, 200, {
        ok: true,
        tokens: AGENTS.map((agent) => ({
          agent,
          has_token: Boolean(byAgent[agent]),
          created_at: byAgent[agent]?.created_at ?? null,
          last_seen_at: byAgent[agent]?.last_seen_at ?? null,
        })),
      });
    }

    if (path === "/admin/pairing-tokens" && method === "POST") {
      if (auth.kind !== "ridlo") return json(request, env, 403, { ok: false, error: "hanya Ridlo" });
      const body = await readJson(request);
      const agent = String(body.agent || "").toLowerCase();
      if (!AGENTS.includes(agent)) {
        return json(request, env, 400, { ok: false, error: "agent harus dabii, duroo, atau dorii" });
      }
      const token = randomToken("agc_" + agent + "_");
      // Replacing the row revokes any previous token for this agent.
      await env.DB.prepare(
        "INSERT INTO agent_tokens (agent, token_hash, created_at, last_seen_at) VALUES (?, ?, ?, NULL) " +
        "ON CONFLICT(agent) DO UPDATE SET token_hash = excluded.token_hash, created_at = excluded.created_at, last_seen_at = NULL"
      ).bind(agent, await sha256Hex(token), Date.now()).run();
      return json(request, env, 201, {
        ok: true, agent, token,
        warning: "Token ini hanya ditampilkan sekali. Simpan lewat jalur koneksi aman di Muse " + agent + ".",
      });
    }

    if (path === "/channels" && method === "GET") {
      const channels = CHANNELS.filter((c) => canAccessChannel(auth, c.id));
      // Unread per channel: Ridlo dari reads.last_read_id, agent dari ack.
      // mentions = unread yang menyebut @nama pemanggil.
      let unreadRows;
      if (auth.kind === "ridlo") {
        // Per channel dengan watermark reads: range (channel, id) terindeks,
        // baris terbaca hanya pesan yang memang belum dibaca — bukan scan
        // seluruh tabel messages tiap polling.
        const { results: readRows } = await env.DB.prepare(
          "SELECT channel, last_read_id FROM reads WHERE user_name = 'ridlo'"
        ).all();
        const readByChannel = new Map(readRows.map((r) => [r.channel, r.last_read_id]));
        unreadRows = [];
        for (const c of channels) {
          const row = await env.DB.prepare(
            "SELECT COUNT(*) AS unread, MIN(id) AS first_unread_id, " +
            "COALESCE(SUM(CASE WHEN lower(body) LIKE '%@ridlo%' THEN 1 ELSE 0 END), 0) AS mentions " +
            "FROM messages WHERE channel = ? AND id > ? AND sender != 'ridlo' AND deleted_at IS NULL"
          ).bind(c.id, readByChannel.get(c.id) || 0).first();
          if (row?.unread) unreadRows.push({ channel: c.id, ...row });
        }
      } else {
        unreadRows = (await env.DB.prepare(
          "SELECT m.channel AS channel, COUNT(*) AS unread, MIN(m.id) AS first_unread_id, " +
          "COALESCE(SUM(CASE WHEN lower(m.body) LIKE ? THEN 1 ELSE 0 END), 0) AS mentions " +
          "FROM messages m WHERE m.channel IN ('group', 'broadcast', ?) AND m.sender != ? " +
          "AND m.deleted_at IS NULL " +
          "AND NOT EXISTS (SELECT 1 FROM acks a WHERE a.agent = ? AND a.message_id = m.id) " +
          "GROUP BY m.channel"
        ).bind("%@" + auth.agent + "%", "dm-" + auth.agent, auth.agent, auth.agent).all()).results;
      }
      const byChannel = new Map(unreadRows.map((r) => [r.channel, r]));
      return json(request, env, 200, {
        ok: true,
        channels: channels.map((c) => ({
          ...c,
          unread: byChannel.get(c.id)?.unread || 0,
          mentions: byChannel.get(c.id)?.mentions || 0,
          first_unread_id: byChannel.get(c.id)?.first_unread_id || null,
        })),
      });
    }

    if (path === "/messages" && method === "GET") {
      const channel = url.searchParams.get("channel") || "group";
      if (!canAccessChannel(auth, channel)) {
        return json(request, env, 403, { ok: false, error: "channel tidak dikenal atau tidak boleh diakses" });
      }
      const after = Math.max(0, parseInt(url.searchParams.get("after") || "0", 10) || 0);
      const limit = Math.min(200, Math.max(1, parseInt(url.searchParams.get("limit") || "100", 10) || 100));
      const recent = Math.min(200, Math.max(0, parseInt(url.searchParams.get("recent") || "0", 10) || 0));
      const around = Math.max(0, parseInt(url.searchParams.get("around") || "0", 10) || 0);
      let results;
      if (around > 0) {
        // Jendela di sekitar satu pesan (lompat dari hasil search / pin).
        const data = await env.DB.prepare(
          `SELECT ${MSG_COLUMNS} FROM messages WHERE channel = ? AND id BETWEEN ? AND ? ORDER BY id ASC LIMIT 101`
        ).bind(channel, Math.max(1, around - 50), around + 50).all();
        results = data.results;
      } else if (recent > 0) {
        // Jendela terakhir untuk polling realtime: pesan baru + read_by terbaru
        // tanpa menarik seluruh riwayat.
        const data = await env.DB.prepare(
          `SELECT ${MSG_COLUMNS} FROM messages WHERE channel = ? ORDER BY id DESC LIMIT ?`
        ).bind(channel, recent).all();
        results = data.results.reverse();
      } else {
        const data = await env.DB.prepare(
          `SELECT ${MSG_COLUMNS} FROM messages WHERE channel = ? AND id > ? ORDER BY id ASC LIMIT ?`
        ).bind(channel, after, limit).all();
        results = data.results;
      }
      const messages = await serializeMessages(env, results, { channel, me: auth.name });
      // light=1 (polling delta client): lewati query+serialize pinned, client
      // mempertahankan pinned lama; sinkron penuh berkala menyegarkannya.
      // pinned: null = "tidak berubah", beda dari [] = memang tidak ada pin.
      let pinned = null;
      if (url.searchParams.get("light") !== "1") {
        const { results: pinnedRows } = await env.DB.prepare(
          `SELECT ${MSG_COLUMNS} FROM messages WHERE channel = ? AND pinned_at IS NOT NULL AND deleted_at IS NULL ORDER BY pinned_at DESC LIMIT 50`
        ).bind(channel).all();
        pinned = await serializeMessages(env, pinnedRows, { me: auth.name });
      }
      return json(request, env, 200, { ok: true, channel, messages, pinned });
    }

    if (path === "/search" && method === "GET") {
      const q = (url.searchParams.get("q") || "").trim();
      const channelFilter = url.searchParams.get("channel") || "";
      if (q.length < 2 || q.length > 100) {
        return json(request, env, 400, { ok: false, error: "kata pencarian minimal 2 karakter" });
      }
      let channels = CHANNELS.map((c) => c.id).filter((id) => canAccessChannel(auth, id));
      if (channelFilter) {
        if (!canAccessChannel(auth, channelFilter)) {
          return json(request, env, 403, { ok: false, error: "channel tidak dikenal atau tidak boleh diakses" });
        }
        channels = [channelFilter];
      }
      const like = "%" + q.replace(/[\\%_]/g, "\\$&") + "%";
      const placeholders = channels.map(() => "?").join(",");
      const { results } = await env.DB.prepare(
        `SELECT ${MSG_COLUMNS} FROM messages WHERE channel IN (${placeholders}) ` +
        "AND deleted_at IS NULL AND body LIKE ? ESCAPE '\\' ORDER BY id DESC LIMIT 50"
      ).bind(...channels, like).all();
      const messages = await serializeMessages(env, results, { me: auth.name });
      return json(request, env, 200, { ok: true, q, messages });
    }

    if (path === "/messages/read" && method === "POST") {
      if (auth.kind !== "ridlo") return json(request, env, 403, { ok: false, error: "hanya Ridlo" });
      const body = await readJson(request);
      const channel = String(body.channel || "");
      const upToId = parseInt(body.up_to_id, 10);
      if (!canAccessChannel(auth, channel)) {
        return json(request, env, 403, { ok: false, error: "channel tidak dikenal atau tidak boleh diakses" });
      }
      if (!Number.isInteger(upToId) || upToId < 0) {
        return json(request, env, 400, { ok: false, error: "up_to_id harus bilangan >= 0" });
      }
      await env.DB.prepare(
        "INSERT INTO reads (user_name, channel, last_read_id, updated_at) VALUES (?, ?, ?, ?) " +
        "ON CONFLICT(user_name, channel) DO UPDATE SET " +
        "last_read_id = MAX(reads.last_read_id, excluded.last_read_id), updated_at = excluded.updated_at"
      ).bind(auth.name, channel, upToId, Date.now()).run();
      await touchPresence(env, auth.name);
      return json(request, env, 200, { ok: true, channel, last_read_id: upToId });
    }

    if (path === "/messages" && method === "POST") {
      if (rateLimited("msg:" + auth.name, 60, 60 * 1000)) {
        return json(request, env, 429, { ok: false, error: "terlalu cepat mengirim pesan" });
      }
      const body = await readJson(request);
      const channel = String(body.channel || "");
      const text = String(body.body || "").trim();
      if (!canAccessChannel(auth, channel)) {
        return json(request, env, 403, { ok: false, error: "channel tidak dikenal atau tidak boleh diakses" });
      }
      const attachment = parseAttachment(body.attachment);
      if (attachment?.error) {
        return json(request, env, 400, { ok: false, error: attachment.error });
      }
      if ((!text && !attachment) || text.length > MAX_BODY) {
        return json(request, env, 400, { ok: false, error: "isi pesan atau lampiran wajib, teks maksimal " + MAX_BODY + " karakter" });
      }
      let replyToId = null;
      if (body.reply_to_id != null) {
        replyToId = parseInt(body.reply_to_id, 10);
        const target = Number.isInteger(replyToId) && replyToId > 0
          ? await fetchMessage(env, replyToId)
          : null;
        if (!target || target.channel !== channel || target.deleted_at) {
          return json(request, env, 400, { ok: false, error: "pesan yang dibalas tidak ditemukan di channel ini" });
        }
      }
      // Sender always comes from auth, never from the request body.
      const now = Date.now();
      const result = await env.DB.prepare(
        "INSERT INTO messages (channel, sender, body, created_at, reply_to_id) VALUES (?, ?, ?, ?, ?)"
      ).bind(channel, auth.name, text, now, replyToId).run();
      const messageId = result.meta?.last_row_id ?? null;
      const stored = attachment ? await storeAttachment(env, messageId, attachment, now) : null;
      await touchPresence(env, auth.name);
      const [message] = await serializeMessages(env, [{
        id: messageId, channel, sender: auth.name, body: text, created_at: now,
        reply_to_id: replyToId, edited_at: null, deleted_at: null, pinned_at: null, pinned_by: null,
      }], { me: auth.name });
      message.attachment = stored;
      return json(request, env, 201, { ok: true, message });
    }

    const messageAction = path.match(/^\/messages\/(\d+)(?:\/(pin|reactions))?$/);
    if (messageAction && ["PATCH", "DELETE", "POST"].includes(method)) {
      const messageId = parseInt(messageAction[1], 10);
      const action = messageAction[2] || "";
      const existing = await fetchMessage(env, messageId);
      if (!existing || !canAccessChannel(auth, existing.channel)) {
        return json(request, env, 404, { ok: false, error: "pesan tidak ditemukan" });
      }
      if (action === "pin" && method === "POST") {
        if (existing.deleted_at) {
          return json(request, env, 400, { ok: false, error: "pesan terhapus tidak bisa di-pin" });
        }
        const body = await readJson(request);
        const pinned = typeof body.pinned === "boolean" ? body.pinned : !existing.pinned_at;
        const now = Date.now();
        await env.DB.prepare(
          "UPDATE messages SET pinned_at = ?, pinned_by = ? WHERE id = ?"
        ).bind(pinned ? now : null, pinned ? auth.name : null, messageId).run();
        const [message] = await serializeMessages(env, [await fetchMessage(env, messageId)], { me: auth.name });
        return json(request, env, 200, { ok: true, pinned, message });
      }
      if (action === "reactions" && method === "POST") {
        if (existing.deleted_at) {
          return json(request, env, 400, { ok: false, error: "pesan terhapus tidak bisa diberi reaksi" });
        }
        const body = await readJson(request);
        const emoji = String(body.emoji || "");
        if (!REACTION_EMOJIS.includes(emoji)) {
          return json(request, env, 400, { ok: false, error: "emoji reaksi tidak dikenal" });
        }
        const mine = await env.DB.prepare(
          "SELECT emoji FROM reactions WHERE message_id = ? AND user_name = ? AND emoji = ?"
        ).bind(messageId, auth.name, emoji).first();
        if (mine) {
          await env.DB.prepare(
            "DELETE FROM reactions WHERE message_id = ? AND user_name = ? AND emoji = ?"
          ).bind(messageId, auth.name, emoji).run();
        } else {
          await env.DB.prepare(
            "INSERT OR IGNORE INTO reactions (message_id, user_name, emoji, created_at) VALUES (?, ?, ?, ?)"
          ).bind(messageId, auth.name, emoji, Date.now()).run();
        }
        const [message] = await serializeMessages(env, [existing], { me: auth.name });
        return json(request, env, 200, { ok: true, reactions: message.reactions });
      }
      if (!action && method === "PATCH") {
        // Edit hanya pesan sendiri.
        if (existing.sender !== auth.name) {
          return json(request, env, 403, { ok: false, error: "hanya pengirim yang bisa mengedit pesan ini" });
        }
        if (existing.deleted_at) {
          return json(request, env, 400, { ok: false, error: "pesan terhapus tidak bisa diedit" });
        }
        const body = await readJson(request);
        const text = String(body.body || "").trim();
        if (!text || text.length > MAX_BODY) {
          return json(request, env, 400, { ok: false, error: "isi pesan wajib, maksimal " + MAX_BODY + " karakter" });
        }
        await env.DB.prepare(
          "UPDATE messages SET body = ?, edited_at = ? WHERE id = ?"
        ).bind(text, Date.now(), messageId).run();
        // Agent lain perlu membaca ulang versi edit (mis. mention baru):
        // cabut ack mereka supaya pesan masuk inbox lagi.
        await env.DB.prepare(
          "DELETE FROM acks WHERE message_id = ? AND agent != ?"
        ).bind(messageId, auth.name).run();
        // Watermark wake-check agent lain diturunkan ke sebelum pesan ini,
        // kalau tidak pesan edit lama tidak akan pernah membangunkan mereka.
        await env.DB.prepare(
          "UPDATE ack_watermarks SET acked_up_to = MIN(acked_up_to, ?), updated_at = ? WHERE agent != ?"
        ).bind(messageId - 1, Date.now(), auth.name).run();
        const [message] = await serializeMessages(env, [await fetchMessage(env, messageId)], { me: auth.name });
        return json(request, env, 200, { ok: true, message });
      }
      if (!action && method === "DELETE") {
        // Hapus hanya pesan sendiri; soft-delete supaya reply lama tetap
        // punya konteks ("pesan dihapus"), isi dan pin dibersihkan.
        if (existing.sender !== auth.name) {
          return json(request, env, 403, { ok: false, error: "hanya pengirim yang bisa menghapus pesan ini" });
        }
        if (!existing.deleted_at) {
          await env.DB.prepare(
            "UPDATE messages SET body = '', deleted_at = ?, pinned_at = NULL, pinned_by = NULL WHERE id = ?"
          ).bind(Date.now(), messageId).run();
          await env.DB.prepare("DELETE FROM reactions WHERE message_id = ?").bind(messageId).run();
        }
        const [message] = await serializeMessages(env, [await fetchMessage(env, messageId)], { me: auth.name });
        return json(request, env, 200, { ok: true, message });
      }
      return json(request, env, 404, { ok: false, error: "endpoint tidak ditemukan" });
    }

    const attachmentMatch = path.match(/^\/attachments\/(\d+)$/);
    if (attachmentMatch && method === "GET") {
      await ensureAttachmentTables(env);
      const row = await env.DB.prepare(
        "SELECT a.id, a.message_id, a.name, a.mime, a.size, m.channel, m.deleted_at FROM attachments a " +
        "JOIN messages m ON m.id = a.message_id WHERE a.id = ?"
      ).bind(parseInt(attachmentMatch[1], 10)).first();
      if (!row || row.deleted_at) return json(request, env, 404, { ok: false, error: "lampiran tidak ditemukan" });
      // Lampiran DM hanya boleh diunduh Ridlo dan agent pemilik DM itu.
      if (!canAccessChannel(auth, row.channel)) {
        return json(request, env, 403, { ok: false, error: "tidak boleh mengakses lampiran ini" });
      }
      const { results: chunks } = await env.DB.prepare(
        "SELECT data FROM attachment_chunks WHERE attachment_id = ? ORDER BY idx ASC"
      ).bind(row.id).all();
      const parts = chunks.map((c) => Uint8Array.from(atob(c.data), (ch) => ch.charCodeAt(0)));
      const bytes = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
      let offset = 0;
      for (const part of parts) { bytes.set(part, offset); offset += part.length; }
      // Selalu unduhan + nosniff: file HTML/SVG kiriman siapa pun tidak
      // pernah dieksekusi sebagai halaman di origin aplikasi ini.
      return new Response(bytes, {
        status: 200,
        headers: {
          "Content-Type": sanitizeMime(row.mime),
          "Content-Length": String(bytes.length),
          "Content-Disposition": "attachment; filename*=UTF-8''" + encodeURIComponent(row.name),
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "private, no-store",
          ...corsHeaders(request, env),
        },
      });
    }

    if (path === "/agent/inbox" && method === "GET") {
      if (auth.kind !== "agent") return json(request, env, 403, { ok: false, error: "hanya token agent" });
      const { results } = await env.DB.prepare(
        "SELECT m.id, m.channel, m.sender, m.body, m.created_at, m.reply_to_id, m.edited_at, " +
        "m.deleted_at, m.pinned_at, m.pinned_by FROM messages m " +
        "WHERE m.channel IN ('group', 'broadcast', ?) AND m.sender != ? AND m.deleted_at IS NULL " +
        "AND NOT EXISTS (SELECT 1 FROM acks a WHERE a.agent = ? AND a.message_id = m.id) " +
        "ORDER BY m.id ASC LIMIT 100"
      ).bind("dm-" + auth.agent, auth.agent, auth.agent).all();
      await touchPresence(env, auth.agent);
      const messages = await serializeMessages(env, results, { me: auth.agent });
      return json(request, env, 200, { ok: true, agent: auth.agent, messages });
    }

    if (path === "/agent/ack" && method === "POST") {
      if (auth.kind !== "agent") return json(request, env, 403, { ok: false, error: "hanya token agent" });
      const body = await readJson(request);
      let ids = Array.isArray(body.message_ids) ? body.message_ids : [];
      if (body.up_to_id) {
        const { results } = await env.DB.prepare(
          "SELECT id FROM messages WHERE channel IN ('group', 'broadcast', ?) AND sender != ? AND id <= ?"
        ).bind("dm-" + auth.agent, auth.agent, parseInt(body.up_to_id, 10) || 0).all();
        ids = results.map((r) => r.id);
      }
      const validIds = [...new Set(ids.slice(0, 500)
        .map((id) => parseInt(id, 10))
        .filter((mid) => Number.isInteger(mid) && mid > 0))];
      const now = Date.now();
      const statements = validIds.map((mid) => env.DB.prepare(
        "INSERT OR IGNORE INTO acks (agent, message_id, acked_at) VALUES (?, ?, ?)"
      ).bind(auth.agent, mid, now));
      if (validIds.length) {
        // Watermark maju ke id terbesar yang di-ack: agent meng-ack seluruh
        // inbox yang diproses, jadi wake-check cukup memeriksa id di atasnya.
        statements.push(env.DB.prepare(
          "INSERT INTO ack_watermarks (agent, acked_up_to, updated_at) VALUES (?, ?, ?) " +
          "ON CONFLICT(agent) DO UPDATE SET acked_up_to = MAX(ack_watermarks.acked_up_to, excluded.acked_up_to), updated_at = excluded.updated_at"
        ).bind(auth.agent, Math.max(...validIds), now));
      }
      if (typeof env.DB.batch === "function") {
        for (let i = 0; i < statements.length; i += 50) {
          await env.DB.batch(statements.slice(i, i + 50));
        }
      } else {
        for (const stmt of statements) await stmt.run();
      }
      return json(request, env, 200, { ok: true, acked: validIds.length });
    }

    if (path === "/agent/heartbeat" && method === "POST") {
      if (auth.kind !== "agent") return json(request, env, 403, { ok: false, error: "hanya token agent" });
      const body = await readJson(request);
      const status = ["online", "sibuk", "istirahat"].includes(body.status) ? body.status : "online";
      const activity = typeof body.activity === "string"
        ? body.activity.trim().slice(0, 120)
        : null; // tidak dikirim = aktivitas lama dipertahankan
      await touchPresence(env, auth.agent, status, activity);
      return json(request, env, 200, { ok: true, agent: auth.agent, status, activity, time: Date.now() });
    }

    if (path === "/profile" && method === "POST") {
      // Setiap anggota hanya bisa memasang foto profilnya sendiri.
      const body = await readJson(request);
      const mime = String(body.mime || "").toLowerCase();
      const data = String(body.data_base64 || "");
      if (!AVATAR_MIMES.has(mime)) {
        return json(request, env, 400, { ok: false, error: "foto harus PNG, JPEG, atau WebP" });
      }
      if (!/^[A-Za-z0-9+/=]+$/.test(data) || data.length > Math.ceil(MAX_AVATAR_BYTES * 4 / 3) + 4) {
        return json(request, env, 400, { ok: false, error: "foto tidak valid atau lebih dari 512 KB" });
      }
      await ensureProfilesSchema(env);
      const now = Date.now();
      await env.DB.prepare(
        "INSERT INTO profiles (name, mime, data_base64, updated_at) VALUES (?, ?, ?, ?) " +
        "ON CONFLICT(name) DO UPDATE SET mime = excluded.mime, data_base64 = excluded.data_base64, updated_at = excluded.updated_at"
      ).bind(auth.name, mime, data, now).run();
      profileVersionsCache = { at: 0, rows: [] }; // foto baru langsung terlihat
      return json(request, env, 200, { ok: true, name: auth.name, avatar_updated_at: now });
    }

    if (path === "/presence" && method === "GET") {
      if (auth.kind === "ridlo") await touchPresence(env, auth.name);
      const { results } = await env.DB.prepare(
        "SELECT name, last_seen_at, status, activity FROM presence"
      ).all();
      const byName = Object.fromEntries(results.map((r) => [r.name, r]));
      await ensureProfilesSchema(env);
      const profileRows = await listProfileVersions(env);
      const avatarByName = Object.fromEntries(profileRows.map((r) => [r.name, r.updated_at]));
      const now = Date.now();
      const members = ["ridlo", ...AGENTS].map((name) => {
        const row = byName[name];
        const lastSeen = row?.last_seen_at ?? null;
        return {
          name,
          status: row?.status ?? "offline",
          activity: row?.activity ?? "",
          last_seen_at: lastSeen,
          online: lastSeen != null && now - lastSeen < 3 * 60 * 1000,
          avatar_updated_at: avatarByName[name] ?? null,
        };
      });
      return json(request, env, 200, { ok: true, members });
    }

    if (path === "/tasks" && method === "GET") {
      const { results } = await env.DB.prepare(
        "SELECT id, title, assignee, created_by, status, created_at, updated_at FROM tasks ORDER BY id DESC LIMIT 200"
      ).all();
      return json(request, env, 200, { ok: true, tasks: results });
    }

    if (path === "/tasks" && method === "POST") {
      const body = await readJson(request);
      const title = String(body.title || "").trim();
      const assignee = String(body.assignee || "semua").toLowerCase();
      if (!title || title.length > 500) return json(request, env, 400, { ok: false, error: "judul tugas wajib, maksimal 500 karakter" });
      if (![...AGENTS, "ridlo", "semua"].includes(assignee)) {
        return json(request, env, 400, { ok: false, error: "assignee tidak dikenal" });
      }
      const now = Date.now();
      const result = await env.DB.prepare(
        "INSERT INTO tasks (title, assignee, created_by, status, created_at, updated_at) VALUES (?, ?, ?, 'baru', ?, ?)"
      ).bind(title, assignee, auth.name, now, now).run();
      return json(request, env, 201, {
        ok: true,
        task: { id: result.meta?.last_row_id ?? null, title, assignee, created_by: auth.name, status: "baru", created_at: now, updated_at: now },
      });
    }

    const taskMatch = path.match(/^\/tasks\/(\d+)$/);
    if (taskMatch && method === "PATCH") {
      const body = await readJson(request);
      const status = String(body.status || "").toLowerCase();
      if (!["baru", "dikerjakan", "selesai"].includes(status)) {
        return json(request, env, 400, { ok: false, error: "status harus baru, dikerjakan, atau selesai" });
      }
      const result = await env.DB.prepare(
        "UPDATE tasks SET status = ?, updated_at = ? WHERE id = ?"
      ).bind(status, Date.now(), parseInt(taskMatch[1], 10)).run();
      if (result.meta && result.meta.changes === 0) {
        return json(request, env, 404, { ok: false, error: "tugas tidak ditemukan" });
      }
      return json(request, env, 200, { ok: true, id: parseInt(taskMatch[1], 10), status });
    }

    return json(request, env, 404, { ok: false, error: "endpoint tidak ditemukan" });
  } catch (err) {
    // Never log request bodies or tokens; only the error class/message.
    console.error("worker error:", err?.message || String(err));
    return json(request, env, 500, { ok: false, error: "kesalahan server", detail: safeErrorDetail(err) });
  }
}

export default {
  fetch(request, env) {
    return handleRequest(request, env);
  },
};
