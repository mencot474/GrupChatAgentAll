import { test } from "node:test";
import assert from "node:assert/strict";
import { pbkdf2Sync, randomBytes } from "node:crypto";
import { handleRequest, sha256Hex, hashPassword, verifyPassword, isAllowedOrigin, safeErrorDetail } from "../src/index.js";

// --- Mock D1: implements only the statements src/index.js issues. ---
function mockDb() {
  const db = { settings: [], sessions: [], agent_tokens: [], messages: [], acks: [], presence: [], tasks: [], reads: [], attachments: [], attachment_chunks: [], reactions: [], profiles: [], ack_watermarks: [], seq: 0, attSeq: 0 };
  function stmt(sql) {
    let args = [];
    const s = {
      bind(...a) { args = a; return s; },
      async first() { return run("first"); },
      async all() { return { results: run("all") }; },
      async run() { return run("run"); },
    };
    function run(mode) {
      const q = sql.replace(/\s+/g, " ");
      if (q.startsWith("SELECT value FROM settings")) {
        return db.settings.find((r) => r.key === args[0]) || null;
      }
      if (q.startsWith("INSERT OR IGNORE INTO settings")) {
        if (db.settings.some((r) => r.key === args[0])) return { meta: { changes: 0 } };
        db.settings.push({ key: args[0], value: args[1] });
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("INSERT INTO settings")) {
        const i = db.settings.findIndex((r) => r.key === args[0]);
        if (i >= 0) db.settings[i].value = args[1];
        else db.settings.push({ key: args[0], value: args[1] });
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("SELECT user_name, expires_at FROM sessions")) {
        return db.sessions.find((r) => r.token_hash === args[0]) || null;
      }
      if (q.startsWith("DELETE FROM sessions WHERE")) {
        db.sessions = db.sessions.filter((r) => r.token_hash !== args[0]);
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("DELETE FROM sessions")) {
        const changes = db.sessions.length;
        db.sessions = [];
        return { meta: { changes } };
      }
      if (q.startsWith("SELECT agent FROM agent_tokens")) {
        return db.agent_tokens.find((r) => r.token_hash === args[0]) || null;
      }
      if (q.startsWith("SELECT agent, created_at, last_seen_at FROM agent_tokens")) {
        return db.agent_tokens.map((r) => ({ agent: r.agent, created_at: r.created_at, last_seen_at: r.last_seen_at }));
      }
      if (q.startsWith("INSERT INTO sessions")) {
        db.sessions.push({ token_hash: args[0], user_name: args[1], created_at: args[2], expires_at: args[3] });
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("INSERT INTO agent_tokens")) {
        const row = { agent: args[0], token_hash: args[1], created_at: args[2], last_seen_at: null };
        const i = db.agent_tokens.findIndex((r) => r.agent === args[0]);
        if (i >= 0) db.agent_tokens[i] = row; else db.agent_tokens.push(row);
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("INSERT INTO presence")) {
        const i = db.presence.findIndex((r) => r.name === args[0]);
        const activity = args[3] == null ? (i >= 0 ? db.presence[i].activity : "") : args[3];
        const row = { name: args[0], last_seen_at: args[1], status: args[2], activity };
        if (i >= 0) db.presence[i] = row; else db.presence.push(row);
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("UPDATE agent_tokens SET last_seen_at")) {
        const row = db.agent_tokens.find((r) => r.agent === args[1]);
        if (row) row.last_seen_at = args[0];
        return { meta: { changes: row ? 1 : 0 } };
      }
      if (q.startsWith("PRAGMA table_info(messages)")) {
        return ["id", "channel", "sender", "body", "created_at", "reply_to_id", "edited_at", "deleted_at", "pinned_at", "pinned_by"]
          .map((name) => ({ name }));
      }
      if (q.startsWith("ALTER TABLE messages ADD COLUMN")) return { meta: { changes: 0 } };
      if (q.startsWith("SELECT id, channel, sender, body, created_at, reply_to_id, edited_at, deleted_at, pinned_at, pinned_by FROM messages WHERE channel = ? AND id BETWEEN")) {
        return db.messages.filter((m) => m.channel === args[0] && m.id >= args[1] && m.id <= args[2]);
      }
      if (q.startsWith("SELECT id, channel, sender, body, created_at, reply_to_id, edited_at, deleted_at, pinned_at, pinned_by FROM messages WHERE channel = ? AND pinned_at IS NOT NULL")) {
        return db.messages.filter((m) => m.channel === args[0] && m.pinned_at && !m.deleted_at)
          .sort((a, b) => b.pinned_at - a.pinned_at);
      }
      if (q.startsWith("SELECT id, channel, sender, body, created_at, reply_to_id, edited_at, deleted_at, pinned_at, pinned_by FROM messages WHERE channel = ? ORDER BY id DESC")) {
        return db.messages.filter((m) => m.channel === args[0]).slice(-args[1]).reverse();
      }
      if (q.startsWith("SELECT id, channel, sender, body, created_at, reply_to_id, edited_at, deleted_at, pinned_at, pinned_by FROM messages WHERE channel = ?")) {
        return db.messages.filter((m) => m.channel === args[0] && m.id > args[1]).slice(0, args[2]);
      }
      if (q.startsWith("SELECT id, channel, sender, body, created_at, reply_to_id, edited_at, deleted_at, pinned_at, pinned_by FROM messages WHERE channel IN")) {
        const like = args[args.length - 1];
        const channels = args.slice(0, -1);
        const needle = like.slice(1, -1).replace(/\\(.)/g, "$1").toLowerCase();
        return db.messages.filter((m) => channels.includes(m.channel) && !m.deleted_at &&
          m.body.toLowerCase().includes(needle)).slice().reverse().slice(0, 50);
      }
      if (q.startsWith("SELECT id, channel, sender, body, created_at, reply_to_id, edited_at, deleted_at, pinned_at, pinned_by FROM messages WHERE id = ?")) {
        return db.messages.find((m) => m.id === args[0]) || null;
      }
      if (q.startsWith("SELECT id, sender, body, deleted_at FROM messages WHERE id IN")) {
        return db.messages.filter((m) => args.includes(m.id));
      }
      if (q.startsWith("SELECT m.channel AS channel")) {
        // Unread: versi Ridlo (tanpa args, dari reads) dan versi agent.
        const rows = new Map();
        const bump = (m, mentioned) => {
          const row = rows.get(m.channel) || { channel: m.channel, unread: 0, mentions: 0, first_unread_id: null };
          row.unread++;
          if (row.first_unread_id == null || m.id < row.first_unread_id) row.first_unread_id = m.id;
          if (mentioned) row.mentions++;
          rows.set(m.channel, row);
        };
        if (args.length === 0) {
          for (const m of db.messages) {
            const read = db.reads.find((r) => r.user_name === "ridlo" && r.channel === m.channel);
            if (m.sender !== "ridlo" && !m.deleted_at && m.id > (read?.last_read_id || 0)) {
              bump(m, m.body.toLowerCase().includes("@ridlo"));
            }
          }
        } else {
          const [, dm, agent] = args;
          for (const m of db.messages) {
            if (["group", "broadcast", dm].includes(m.channel) && m.sender !== agent && !m.deleted_at &&
                !db.acks.some((a) => a.agent === agent && a.message_id === m.id)) {
              bump(m, m.body.toLowerCase().includes("@" + agent));
            }
          }
        }
        return [...rows.values()];
      }
      if (q.startsWith("UPDATE messages SET pinned_at")) {
        const row = db.messages.find((m) => m.id === args[2]);
        if (row) { row.pinned_at = args[0]; row.pinned_by = args[1]; }
        return { meta: { changes: row ? 1 : 0 } };
      }
      if (q.startsWith("UPDATE messages SET body = ?, edited_at")) {
        const row = db.messages.find((m) => m.id === args[2]);
        if (row) { row.body = args[0]; row.edited_at = args[1]; }
        return { meta: { changes: row ? 1 : 0 } };
      }
      if (q.startsWith("UPDATE messages SET body = '', deleted_at")) {
        const row = db.messages.find((m) => m.id === args[1]);
        if (row) { row.body = ""; row.deleted_at = args[0]; row.pinned_at = null; row.pinned_by = null; }
        return { meta: { changes: row ? 1 : 0 } };
      }
      if (q.startsWith("DELETE FROM acks WHERE message_id")) {
        db.acks = db.acks.filter((a) => !(a.message_id === args[0] && a.agent !== args[1]));
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("SELECT message_id, user_name, emoji FROM reactions WHERE message_id IN")) {
        return db.reactions.filter((r) => args.includes(r.message_id));
      }
      if (q.startsWith("SELECT emoji FROM reactions")) {
        return db.reactions.find((r) => r.message_id === args[0] && r.user_name === args[1] && r.emoji === args[2]) || null;
      }
      if (q.startsWith("INSERT OR IGNORE INTO reactions")) {
        if (!db.reactions.some((r) => r.message_id === args[0] && r.user_name === args[1] && r.emoji === args[2])) {
          db.reactions.push({ message_id: args[0], user_name: args[1], emoji: args[2], created_at: args[3] });
        }
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("DELETE FROM reactions WHERE message_id = ? AND user_name")) {
        db.reactions = db.reactions.filter((r) => !(r.message_id === args[0] && r.user_name === args[1] && r.emoji === args[2]));
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("DELETE FROM reactions WHERE message_id = ?")) {
        db.reactions = db.reactions.filter((r) => r.message_id !== args[0]);
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("SELECT agent, message_id FROM acks")) {
        return db.acks.filter((a) => args.includes(a.message_id));
      }
      if (q.startsWith("SELECT user_name, last_read_id FROM reads")) {
        return db.reads.filter((r) => r.channel === args[0]);
      }
      if (q.startsWith("INSERT INTO reads")) {
        const i = db.reads.findIndex((r) => r.user_name === args[0] && r.channel === args[1]);
        if (i >= 0) {
          db.reads[i].last_read_id = Math.max(db.reads[i].last_read_id, args[2]);
          db.reads[i].updated_at = args[3];
        } else {
          db.reads.push({ user_name: args[0], channel: args[1], last_read_id: args[2], updated_at: args[3] });
        }
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("INSERT INTO messages")) {
        const row = {
          id: ++db.seq, channel: args[0], sender: args[1], body: args[2], created_at: args[3],
          reply_to_id: args[4] ?? null, edited_at: null, deleted_at: null, pinned_at: null, pinned_by: null,
        };
        db.messages.push(row);
        return { meta: { changes: 1, last_row_id: row.id } };
      }
      if (q.startsWith("SELECT m.id")) {
        const [dm, agent] = args;
        return db.messages.filter((m) =>
          ["group", "broadcast", dm].includes(m.channel) && m.sender !== agent && !m.deleted_at &&
          !db.acks.some((a) => a.agent === agent && a.message_id === m.id));
      }
      if (q.startsWith("SELECT id FROM messages WHERE channel IN")) {
        const [dm, agent, upTo] = args;
        return db.messages
          .filter((m) => ["group", "broadcast", dm].includes(m.channel) && m.sender !== agent && m.id <= upTo)
          .map((m) => ({ id: m.id }));
      }
      if (q.startsWith("INSERT OR IGNORE INTO acks")) {
        if (!db.acks.some((a) => a.agent === args[0] && a.message_id === args[1])) {
          db.acks.push({ agent: args[0], message_id: args[1], acked_at: args[2] });
        }
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("SELECT name, last_seen_at, status, activity FROM presence")) return db.presence;
      if (q.startsWith("CREATE TABLE IF NOT EXISTS profiles")) return { meta: { changes: 0 } };
      if (q.startsWith("INSERT INTO profiles")) {
        const row = { name: args[0], mime: args[1], data_base64: args[2], updated_at: args[3] };
        const i = db.profiles.findIndex((r) => r.name === args[0]);
        if (i >= 0) db.profiles[i] = row; else db.profiles.push(row);
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("SELECT mime, data_base64 FROM profiles")) {
        return db.profiles.find((r) => r.name === args[0]) || null;
      }
      if (q.startsWith("SELECT name, updated_at FROM profiles")) return db.profiles;
      if (q.startsWith("SELECT id, title, assignee")) return [...db.tasks].reverse();
      if (q.startsWith("INSERT INTO tasks")) {
        const row = { id: ++db.seq, title: args[0], assignee: args[1], created_by: args[2], status: "baru", created_at: args[3], updated_at: args[4] };
        db.tasks.push(row);
        return { meta: { changes: 1, last_row_id: row.id } };
      }
      if (q.startsWith("UPDATE tasks SET status")) {
        const row = db.tasks.find((t) => t.id === args[2]);
        if (row) { row.status = args[0]; row.updated_at = args[1]; }
        return { meta: { changes: row ? 1 : 0 } };
      }
      if (q.startsWith("CREATE TABLE IF NOT EXISTS attachments") ||
          q.startsWith("CREATE TABLE IF NOT EXISTS attachment_chunks") ||
          q.startsWith("CREATE TABLE IF NOT EXISTS reactions") ||
          q.startsWith("CREATE INDEX IF NOT EXISTS")) {
        return { meta: { changes: 0 } };
      }
      if (q.startsWith("INSERT INTO attachments")) {
        const row = { id: ++db.attSeq, message_id: args[0], name: args[1], mime: args[2], size: args[3], created_at: args[4] };
        db.attachments.push(row);
        return { meta: { changes: 1, last_row_id: row.id } };
      }
      if (q.startsWith("INSERT INTO attachment_chunks")) {
        db.attachment_chunks.push({ attachment_id: args[0], idx: args[1], data: args[2] });
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("SELECT id, message_id, name, mime, size FROM attachments WHERE message_id IN")) {
        return db.attachments.filter((a) => args.includes(a.message_id));
      }
      if (q.startsWith("SELECT a.id")) {
        const att = db.attachments.find((a) => a.id === args[0]);
        if (!att) return null;
        const msg = db.messages.find((m) => m.id === att.message_id);
        return { ...att, channel: msg.channel, deleted_at: msg.deleted_at };
      }
      if (q.startsWith("SELECT data FROM attachment_chunks")) {
        return db.attachment_chunks
          .filter((c) => c.attachment_id === args[0])
          .sort((a, b) => a.idx - b.idx)
          .map((c) => ({ data: c.data }));
      }
      if (q.startsWith("CREATE TABLE IF NOT EXISTS ack_watermarks")) return { meta: { changes: 0 } };
      if (q.startsWith("SELECT acked_up_to FROM ack_watermarks")) {
        return db.ack_watermarks.find((r) => r.agent === args[0]) || null;
      }
      if (q.startsWith("SELECT COALESCE(MAX(message_id), 0) AS acked_up_to FROM acks")) {
        const ids = db.acks.filter((a) => a.agent === args[0]).map((a) => a.message_id);
        return { acked_up_to: ids.length ? Math.max(...ids) : 0 };
      }
      if (q.startsWith("INSERT OR IGNORE INTO ack_watermarks")) {
        if (!db.ack_watermarks.some((r) => r.agent === args[0])) {
          db.ack_watermarks.push({ agent: args[0], acked_up_to: args[1], updated_at: args[2] });
        }
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("INSERT INTO ack_watermarks")) {
        const i = db.ack_watermarks.findIndex((r) => r.agent === args[0]);
        if (i >= 0) {
          db.ack_watermarks[i].acked_up_to = Math.max(db.ack_watermarks[i].acked_up_to, args[1]);
          db.ack_watermarks[i].updated_at = args[2];
        } else db.ack_watermarks.push({ agent: args[0], acked_up_to: args[1], updated_at: args[2] });
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("UPDATE ack_watermarks SET acked_up_to = MIN")) {
        for (const r of db.ack_watermarks) {
          if (r.agent !== args[2]) { r.acked_up_to = Math.min(r.acked_up_to, args[0]); r.updated_at = args[1]; }
        }
        return { meta: { changes: 1 } };
      }
      if (q.startsWith("SELECT (SELECT COALESCE(MAX(id), 0) FROM messages) AS latest_id")) {
        const [watermark, dm, agent] = args;
        const pending = db.messages.filter((m) => m.id > watermark &&
          ["group", "broadcast", dm].includes(m.channel) && m.sender !== agent && !m.deleted_at &&
          !db.acks.some((a) => a.agent === agent && a.message_id === m.id));
        return {
          latest_id: db.messages.length ? Math.max(...db.messages.map((m) => m.id)) : 0,
          pending_count: pending.length,
          latest_pending_id: pending.length ? Math.max(...pending.map((m) => m.id)) : 0,
        };
      }
      if (q.startsWith("SELECT channel, last_read_id FROM reads")) {
        return db.reads.filter((r) => r.user_name === "ridlo");
      }
      if (q.startsWith("SELECT COUNT(*) AS unread")) {
        const rows = db.messages.filter((m) => m.channel === args[0] && m.id > args[1] &&
          m.sender !== "ridlo" && !m.deleted_at);
        return {
          unread: rows.length,
          first_unread_id: rows.length ? Math.min(...rows.map((m) => m.id)) : null,
          mentions: rows.filter((m) => m.body.toLowerCase().includes("@ridlo")).length,
        };
      }
      throw new Error("mock D1: SQL tidak dikenal: " + q);
    }
    return s;
  }
  return { _data: db, prepare: stmt };
}

function makeEnv({ withSecret = true } = {}) {
  const salt = randomBytes(16);
  const iterations = 5000; // kecil untuk tes; produksi 100000 (batas PBKDF2 Cloudflare Workers)
  const hash = pbkdf2Sync("password-tes-kuat", salt, iterations, 32, "sha256");
  return {
    DB: mockDb(),
    ADMIN_PASSWORD_HASH: withSecret
      ? `pbkdf2$${iterations}$${salt.toString("hex")}$${hash.toString("hex")}`
      : "",
  };
}

function req(path, { method = "GET", token, body, origin, ip } = {}) {
  const headers = {};
  if (ip) headers["CF-Connecting-IP"] = ip;
  if (token) headers.Authorization = "Bearer " + token;
  if (origin) headers.Origin = origin;
  if (body) headers["Content-Type"] = "application/json";
  return new Request("https://chat.example" + path, {
    method, headers, body: body ? JSON.stringify(body) : undefined,
  });
}

test("verifyPassword menerima password benar, menolak yang salah", async () => {
  const env = makeEnv();
  assert.equal(await verifyPassword("password-tes-kuat", env.ADMIN_PASSWORD_HASH), true);
  assert.equal(await verifyPassword("salah", env.ADMIN_PASSWORD_HASH), false);
  assert.equal(await verifyPassword("password-tes-kuat", "format-rusak"), false);
});

test("hashPassword menghasilkan format yang bisa diverifikasi verifyPassword", async () => {
  const stored = await hashPassword("password-pilihan-ridlo");
  assert.match(stored, /^pbkdf2\$100000\$[0-9a-f]{32}\$[0-9a-f]{64}$/);
  assert.equal(await verifyPassword("password-pilihan-ridlo", stored), true);
  assert.equal(await verifyPassword("bukan-passwordnya", stored), false);
});

test("first-run setup: buat password sendiri sekali, lalu login & ganti password", async () => {
  const env = makeEnv({ withSecret: false });

  let res = await handleRequest(req("/auth/status"), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).setup_required, true);

  // Password terlalu pendek ditolak, setup belum terkunci.
  res = await handleRequest(req("/auth/setup", { method: "POST", body: { password: "pendek" } }), env);
  assert.equal(res.status, 400);
  assert.equal(env.DB._data.settings.length, 0);

  // Setup pertama berhasil dan langsung memberi sesi.
  res = await handleRequest(req("/auth/setup", { method: "POST", body: { password: "password-pilihan-ridlo" } }), env);
  assert.equal(res.status, 200);
  const setup = await res.json();
  assert.ok(setup.token.startsWith("sess_"));
  assert.equal(env.DB._data.settings[0].key, "admin_password_hash");
  assert.match(env.DB._data.settings[0].value, /^pbkdf2\$100000\$/);
  assert.ok(!env.DB._data.settings[0].value.includes("password-pilihan-ridlo"));

  res = await handleRequest(req("/auth/status"), env);
  assert.equal((await res.json()).setup_required, false);

  // Setup kedua ditolak 409, password tidak tertimpa.
  res = await handleRequest(req("/auth/setup", { method: "POST", body: { password: "password-penyusup" } }), env);
  assert.equal(res.status, 409);

  // Login memakai password pilihan; yang salah ditolak.
  res = await handleRequest(req("/auth/login", { method: "POST", body: { password: "password-penyusup" } }), env);
  assert.equal(res.status, 401);
  res = await handleRequest(req("/auth/login", { method: "POST", body: { username: "ridlo", password: "password-pilihan-ridlo" } }), env);
  assert.equal(res.status, 200);
  const { token: session } = await res.json();

  // Ganti password: current salah -> 401, password baru pendek -> 400.
  res = await handleRequest(req("/auth/change-password", {
    method: "POST", token: session,
    body: { current_password: "salah-total", new_password: "password-baru-ridlo" },
  }), env);
  assert.equal(res.status, 401);
  res = await handleRequest(req("/auth/change-password", {
    method: "POST", token: session,
    body: { current_password: "password-pilihan-ridlo", new_password: "pendek" },
  }), env);
  assert.equal(res.status, 400);

  res = await handleRequest(req("/auth/change-password", {
    method: "POST", token: session,
    body: { current_password: "password-pilihan-ridlo", new_password: "password-baru-ridlo" },
  }), env);
  assert.equal(res.status, 200);
  const { token: freshSession } = await res.json();
  assert.ok(freshSession.startsWith("sess_"));
  assert.notEqual(freshSession, session);

  // Semua sesi lama dicabut; sesi baru dari response berlaku.
  res = await handleRequest(req("/channels", { token: session }), env);
  assert.equal(res.status, 401);
  res = await handleRequest(req("/channels", { token: setup.token }), env);
  assert.equal(res.status, 401);
  res = await handleRequest(req("/channels", { token: freshSession }), env);
  assert.equal(res.status, 200);

  // Password lama tidak bisa login lagi, password baru bisa.
  res = await handleRequest(req("/auth/login", { method: "POST", body: { password: "password-pilihan-ridlo" } }), env);
  assert.equal(res.status, 401);
  res = await handleRequest(req("/auth/login", { method: "POST", body: { password: "password-baru-ridlo" } }), env);
  assert.equal(res.status, 200);
});

test("secret ADMIN_PASSWORD_HASH tetap alternatif: setup tidak diperlukan", async () => {
  const env = makeEnv();
  let res = await handleRequest(req("/auth/status"), env);
  assert.equal((await res.json()).setup_required, false);
  res = await handleRequest(req("/auth/setup", { method: "POST", body: { password: "password-pilihan-ridlo" } }), env);
  assert.equal(res.status, 409);
});

test("CORS: client download boleh dibuka dari origin mana pun, auth token yang menjaga", () => {
  assert.equal(isAllowedOrigin("null", {}), true);
  assert.equal(isAllowedOrigin("http://localhost:5173", {}), true);
  assert.equal(isAllowedOrigin("https://muse.ai", {}), true);
});

test("alur penuh: login, pairing, grup, inbox, ack, DM, tugas, presence", async () => {
  const env = makeEnv();

  let res = await handleRequest(req("/health"), env);
  assert.equal(res.status, 200);

  res = await handleRequest(req("/auth/login", { method: "POST", body: { password: "salah" } }), env);
  assert.equal(res.status, 401);

  res = await handleRequest(req("/auth/login", { method: "POST", body: { username: "ridlo", password: "password-tes-kuat" } }), env);
  assert.equal(res.status, 200);
  const { token: session } = await res.json();
  assert.ok(session.startsWith("sess_"));
  // Session tersimpan hashed, bukan plaintext.
  assert.equal(env.DB._data.sessions[0].token_hash, await sha256Hex(session));
  assert.notEqual(env.DB._data.sessions[0].token_hash, session);

  // Tanpa auth ditolak.
  res = await handleRequest(req("/channels"), env);
  assert.equal(res.status, 401);

  // Pairing token Dabii.
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: session, body: { agent: "dabii" } }), env);
  assert.equal(res.status, 201);
  const { token: dabiiToken } = await res.json();
  assert.ok(dabiiToken.startsWith("agc_dabii_"));
  assert.equal(env.DB._data.agent_tokens[0].token_hash, await sha256Hex(dabiiToken));

  // Status token aktif untuk Ridlo (tanpa hash/token), agent tidak boleh lihat.
  res = await handleRequest(req("/admin/pairing-tokens", { token: session }), env);
  assert.equal(res.status, 200);
  const tokenStatus = (await res.json()).tokens;
  assert.deepEqual(tokenStatus.map((x) => [x.agent, x.has_token]),
    [["dabii", true], ["duroo", false], ["dorii", false]]);
  assert.ok(tokenStatus[0].created_at > 0);
  assert.equal(JSON.stringify(tokenStatus).includes("token_hash"), false);
  res = await handleRequest(req("/admin/pairing-tokens", { token: dabiiToken }), env);
  assert.equal(res.status, 403);

  // Ridlo broadcast + DM ke Duroo (Dabii tidak boleh lihat DM itu).
  await handleRequest(req("/messages", { method: "POST", token: session, body: { channel: "broadcast", body: "Halo bertiga", sender: "dabii" } }), env);
  await handleRequest(req("/messages", { method: "POST", token: session, body: { channel: "dm-duroo", body: "Khusus Duroo" } }), env);
  // Sender dipaksa dari auth, bukan body.
  assert.equal(env.DB._data.messages[0].sender, "ridlo");

  res = await handleRequest(req("/agent/inbox", { token: dabiiToken }), env);
  let data = await res.json();
  assert.equal(data.messages.length, 1);
  assert.equal(data.messages[0].channel, "broadcast");

  // Dabii balas di grup, lalu ack broadcast.
  res = await handleRequest(req("/messages", { method: "POST", token: dabiiToken, body: { channel: "group", body: "Siap, Dabii di sini" } }), env);
  assert.equal(res.status, 201);
  assert.equal((await res.json()).message.sender, "dabii");

  res = await handleRequest(req("/agent/ack", { method: "POST", token: dabiiToken, body: { message_ids: [data.messages[0].id] } }), env);
  assert.equal((await res.json()).acked, 1);
  res = await handleRequest(req("/agent/inbox", { token: dabiiToken }), env);
  assert.equal((await res.json()).messages.length, 0);

  // Dabii tidak boleh baca/kirim DM Duroo, tidak boleh buat pairing token.
  res = await handleRequest(req("/messages?channel=dm-duroo", { token: dabiiToken }), env);
  assert.equal(res.status, 403);
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: dabiiToken, body: { agent: "dorii" } }), env);
  assert.equal(res.status, 403);

  // Heartbeat + presence.
  res = await handleRequest(req("/agent/heartbeat", { method: "POST", token: dabiiToken, body: {} }), env);
  assert.equal(res.status, 200);
  res = await handleRequest(req("/presence", { token: session }), env);
  data = await res.json();
  assert.equal(data.members.find((m) => m.name === "dabii").online, true);
  assert.equal(data.members.find((m) => m.name === "dorii").online, false);

  // Tugas: buat + ubah status.
  res = await handleRequest(req("/tasks", { method: "POST", token: session, body: { title: "Cek setup EMAS", assignee: "dabii" } }), env);
  assert.equal(res.status, 201);
  const taskId = (await res.json()).task.id;
  res = await handleRequest(req("/tasks/" + taskId, { method: "PATCH", token: dabiiToken, body: { status: "selesai" } }), env);
  assert.equal(res.status, 200);
  res = await handleRequest(req("/tasks", { token: session }), env);
  assert.equal((await res.json()).tasks[0].status, "selesai");

  // Pairing ulang mencabut token lama.
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: session, body: { agent: "dabii" } }), env);
  const { token: dabiiToken2 } = await res.json();
  res = await handleRequest(req("/agent/inbox", { token: dabiiToken }), env);
  assert.equal(res.status, 401);
  res = await handleRequest(req("/agent/inbox", { token: dabiiToken2 }), env);
  assert.equal(res.status, 200);
});

test("gelombang 1: presence activity, read receipt, recent window", async () => {
  const env = makeEnv();
  let res = await handleRequest(req("/auth/login", { method: "POST", body: { username: "ridlo", password: "password-tes-kuat" } }), env);
  const { token: session } = await res.json();
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: session, body: { agent: "dabii" } }), env);
  const { token: dabiiToken } = await res.json();
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: session, body: { agent: "duroo" } }), env);
  const { token: durooToken } = await res.json();

  // Heartbeat dengan status + activity, tampil di presence.
  res = await handleRequest(req("/agent/heartbeat", {
    method: "POST", token: dabiiToken, body: { status: "sibuk", activity: "lagi mikir gelombang 1" },
  }), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).activity, "lagi mikir gelombang 1");
  res = await handleRequest(req("/presence", { token: session }), env);
  let data = await res.json();
  let dabii = data.members.find((m) => m.name === "dabii");
  assert.equal(dabii.status, "sibuk");
  assert.equal(dabii.activity, "lagi mikir gelombang 1");
  assert.equal(dabii.online, true);

  // Heartbeat tanpa activity mempertahankan aktivitas lama; activity kosong membersihkan.
  await handleRequest(req("/agent/heartbeat", { method: "POST", token: dabiiToken, body: {} }), env);
  res = await handleRequest(req("/presence", { token: session }), env);
  dabii = (await res.json()).members.find((m) => m.name === "dabii");
  assert.equal(dabii.activity, "lagi mikir gelombang 1");
  await handleRequest(req("/agent/heartbeat", { method: "POST", token: dabiiToken, body: { activity: "" } }), env);
  res = await handleRequest(req("/presence", { token: session }), env);
  dabii = (await res.json()).members.find((m) => m.name === "dabii");
  assert.equal(dabii.activity, "");

  // Activity kepanjangan dipotong 120 karakter.
  await handleRequest(req("/agent/heartbeat", {
    method: "POST", token: dabiiToken, body: { activity: "x".repeat(200) },
  }), env);
  res = await handleRequest(req("/presence", { token: session }), env);
  dabii = (await res.json()).members.find((m) => m.name === "dabii");
  assert.equal(dabii.activity.length, 120);

  // Read receipt: Ridlo kirim, Dabii ack, Duroo belum.
  res = await handleRequest(req("/messages", { method: "POST", token: session, body: { channel: "group", body: "Halo grup" } }), env);
  const msg1 = (await res.json()).message;
  assert.deepEqual(msg1.read_by, []);
  await handleRequest(req("/agent/ack", { method: "POST", token: dabiiToken, body: { message_ids: [msg1.id] } }), env);

  res = await handleRequest(req("/messages?channel=group", { token: session }), env);
  data = await res.json();
  assert.deepEqual(data.messages.find((m) => m.id === msg1.id).read_by, ["dabii"]);

  // Dabii kirim, Ridlo tandai dibaca lewat /messages/read.
  res = await handleRequest(req("/messages", { method: "POST", token: dabiiToken, body: { channel: "group", body: "Balasan Dabii" } }), env);
  const msg2 = (await res.json()).message;
  res = await handleRequest(req("/messages/read", {
    method: "POST", token: session, body: { channel: "group", up_to_id: msg2.id },
  }), env);
  assert.equal(res.status, 200);
  // Agent tidak boleh memakai endpoint read Ridlo; channel asing ditolak.
  res = await handleRequest(req("/messages/read", {
    method: "POST", token: durooToken, body: { channel: "group", up_to_id: msg2.id },
  }), env);
  assert.equal(res.status, 403);
  res = await handleRequest(req("/messages/read", {
    method: "POST", token: session, body: { channel: "ngawur", up_to_id: 1 },
  }), env);
  assert.equal(res.status, 403);

  // Pengirim tidak masuk read_by dirinya; urutan ridlo, dabii, duroo, dorii.
  await handleRequest(req("/agent/ack", { method: "POST", token: durooToken, body: { message_ids: [msg1.id, msg2.id] } }), env);
  res = await handleRequest(req("/messages?channel=group", { token: session }), env);
  data = await res.json();
  assert.deepEqual(data.messages.find((m) => m.id === msg1.id).read_by, ["dabii", "duroo"]);
  assert.deepEqual(data.messages.find((m) => m.id === msg2.id).read_by, ["ridlo", "duroo"]);

  // last_read_id tidak mundur.
  await handleRequest(req("/messages/read", {
    method: "POST", token: session, body: { channel: "group", up_to_id: msg1.id },
  }), env);
  assert.equal(env.DB._data.reads[0].last_read_id, msg2.id);

  // Recent window: hanya N terakhir, urutan menaik, read_by tetap ada.
  for (let i = 0; i < 5; i++) {
    await handleRequest(req("/messages", { method: "POST", token: session, body: { channel: "group", body: "pesan " + i } }), env);
  }
  res = await handleRequest(req("/messages?channel=group&recent=3", { token: session }), env);
  data = await res.json();
  assert.equal(data.messages.length, 3);
  assert.ok(data.messages[0].id < data.messages[1].id && data.messages[1].id < data.messages[2].id);
  assert.ok(Array.isArray(data.messages[2].read_by));
});

test("lampiran: kirim gambar/file, metadata di pesan+inbox, unduh, akses DM", async () => {
  const env = makeEnv();
  let res = await handleRequest(req("/auth/login", { method: "POST", body: { username: "ridlo", password: "password-tes-kuat" } }), env);
  const { token: session } = await res.json();
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: session, body: { agent: "dabii" } }), env);
  const { token: dabiiToken } = await res.json();
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: session, body: { agent: "duroo" } }), env);
  const { token: durooToken } = await res.json();

  // PNG 1x1 + teks kosong: pesan boleh tanpa teks asal ada lampiran.
  const pngB64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";
  res = await handleRequest(req("/messages", {
    method: "POST", token: session,
    body: { channel: "group", body: "", attachment: { name: "screenshot.png", mime: "image/png", data_base64: pngB64 } },
  }), env);
  assert.equal(res.status, 201);
  const msg = (await res.json()).message;
  assert.equal(msg.attachment.name, "screenshot.png");
  assert.equal(msg.attachment.mime, "image/png");
  assert.equal(msg.attachment.size, Buffer.from(pngB64, "base64").length);

  // Metadata ikut di daftar pesan dan inbox agent; pesan teks biasa attachment null.
  await handleRequest(req("/messages", { method: "POST", token: session, body: { channel: "group", body: "teks biasa" } }), env);
  res = await handleRequest(req("/messages?channel=group", { token: session }), env);
  let data = await res.json();
  assert.equal(data.messages.find((m) => m.id === msg.id).attachment.id, msg.attachment.id);
  assert.equal(data.messages.find((m) => m.body === "teks biasa").attachment, null);
  res = await handleRequest(req("/agent/inbox", { token: dabiiToken }), env);
  data = await res.json();
  assert.equal(data.messages.find((m) => m.id === msg.id).attachment.name, "screenshot.png");

  // Unduh: isi persis, header unduhan + nosniff.
  res = await handleRequest(req("/attachments/" + msg.attachment.id, { token: dabiiToken }), env);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), "image/png");
  assert.match(res.headers.get("content-disposition"), /^attachment;/);
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.deepEqual(Buffer.from(await res.arrayBuffer()), Buffer.from(pngB64, "base64"));

  // Lampiran DM Dabii: Duroo tidak boleh unduh, Dabii boleh.
  res = await handleRequest(req("/messages", {
    method: "POST", token: session,
    body: { channel: "dm-dabii", body: "khusus", attachment: { name: "rahasia.txt", mime: "text/plain", data_base64: Buffer.from("isi rahasia").toString("base64") } },
  }), env);
  const dmAtt = (await res.json()).message.attachment;
  res = await handleRequest(req("/attachments/" + dmAtt.id, { token: durooToken }), env);
  assert.equal(res.status, 403);
  res = await handleRequest(req("/attachments/" + dmAtt.id, { token: dabiiToken }), env);
  assert.equal(res.status, 200);
  assert.equal(await res.text(), "isi rahasia");

  // Tanpa auth, id ngawur, base64 rusak, dan pesan kosong tanpa lampiran ditolak.
  res = await handleRequest(req("/attachments/" + msg.attachment.id), env);
  assert.equal(res.status, 401);
  res = await handleRequest(req("/attachments/99999", { token: session }), env);
  assert.equal(res.status, 404);
  res = await handleRequest(req("/messages", {
    method: "POST", token: session,
    body: { channel: "group", body: "", attachment: { name: "x.png", mime: "image/png", data_base64: "!!!bukan-base64!!!" } },
  }), env);
  assert.equal(res.status, 400);
  res = await handleRequest(req("/messages", { method: "POST", token: session, body: { channel: "group", body: "" } }), env);
  assert.equal(res.status, 400);
});

test("gelombang 2A: reply, mention, unread, pin, reaksi, edit/hapus, search", async () => {
  const env = makeEnv();
  let res = await handleRequest(req("/auth/login", { method: "POST", body: { username: "ridlo", password: "password-tes-kuat" } }), env);
  const { token: session } = await res.json();
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: session, body: { agent: "dabii" } }), env);
  const { token: dabiiToken } = await res.json();
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: session, body: { agent: "duroo" } }), env);
  const { token: durooToken } = await res.json();

  // Mention terdeteksi dari body; reply membawa kutipan pesan asal.
  res = await handleRequest(req("/messages", {
    method: "POST", token: session,
    body: { channel: "group", body: "@dabii tolong cek gelombang 2A ya, @Duroo juga" },
  }), env);
  assert.equal(res.status, 201);
  const msg1 = (await res.json()).message;
  assert.deepEqual(msg1.mentions, ["dabii", "duroo"]);

  res = await handleRequest(req("/messages", {
    method: "POST", token: dabiiToken,
    body: { channel: "group", body: "Siap, lagi kukerjakan", reply_to_id: msg1.id },
  }), env);
  assert.equal(res.status, 201);
  const msg2 = (await res.json()).message;
  assert.equal(msg2.reply_to_id, msg1.id);
  assert.equal(msg2.reply_to.sender, "ridlo");
  assert.match(msg2.reply_to.body, /gelombang 2A/);

  // Reply ke channel lain / pesan ngawur ditolak.
  res = await handleRequest(req("/messages", {
    method: "POST", token: dabiiToken,
    body: { channel: "broadcast", body: "salah ruang", reply_to_id: msg1.id },
  }), env);
  assert.equal(res.status, 400);
  res = await handleRequest(req("/messages", {
    method: "POST", token: dabiiToken,
    body: { channel: "group", body: "ngawur", reply_to_id: 99999 },
  }), env);
  assert.equal(res.status, 400);

  // Inbox agent membawa mention + kutipan reply.
  res = await handleRequest(req("/agent/inbox", { token: durooToken }), env);
  let data = await res.json();
  assert.deepEqual(data.messages.find((m) => m.id === msg1.id).mentions, ["dabii", "duroo"]);
  assert.equal(data.messages.find((m) => m.id === msg2.id).reply_to.id, msg1.id);

  // Unread badge: Ridlo belum baca balasan Dabii; Dabii belum ack pesan Ridlo.
  res = await handleRequest(req("/channels", { token: session }), env);
  data = await res.json();
  assert.equal(data.channels.find((c) => c.id === "group").unread, 1);
  assert.equal(data.channels.find((c) => c.id === "group").first_unread_id, msg2.id);
  res = await handleRequest(req("/channels", { token: dabiiToken }), env);
  data = await res.json();
  assert.equal(data.channels.find((c) => c.id === "group").unread, 1);
  assert.equal(data.channels.find((c) => c.id === "group").mentions, 1);
  // DM orang lain tidak muncul untuk agent.
  assert.equal(data.channels.some((c) => c.id === "dm-duroo"), false);

  // Ridlo tandai dibaca -> unread grup nol.
  await handleRequest(req("/messages/read", {
    method: "POST", token: session, body: { channel: "group", up_to_id: msg2.id },
  }), env);
  res = await handleRequest(req("/channels", { token: session }), env);
  assert.equal((await res.json()).channels.find((c) => c.id === "group").unread, 0);

  // Pin: tampil di daftar pinned, toggle lepas lagi.
  res = await handleRequest(req("/messages/" + msg1.id + "/pin", { method: "POST", token: session, body: {} }), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).pinned, true);
  res = await handleRequest(req("/messages?channel=group&recent=10", { token: session }), env);
  data = await res.json();
  assert.equal(data.pinned.length, 1);
  assert.equal(data.pinned[0].id, msg1.id);
  assert.equal(data.pinned[0].pinned_by, "ridlo");
  res = await handleRequest(req("/messages/" + msg1.id + "/pin", { method: "POST", token: dabiiToken, body: { pinned: false } }), env);
  assert.equal((await res.json()).pinned, false);

  // Reaksi: toggle tambah/lepas, agregat per emoji, emoji asing ditolak.
  res = await handleRequest(req("/messages/" + msg2.id + "/reactions", {
    method: "POST", token: session, body: { emoji: "👍" },
  }), env);
  data = await res.json();
  assert.deepEqual(data.reactions, [{ emoji: "👍", count: 1, users: ["ridlo"], mine: true }]);
  await handleRequest(req("/messages/" + msg2.id + "/reactions", {
    method: "POST", token: durooToken, body: { emoji: "👍" },
  }), env);
  res = await handleRequest(req("/messages?channel=group&recent=10", { token: session }), env);
  data = await res.json();
  assert.deepEqual(data.messages.find((m) => m.id === msg2.id).reactions,
    [{ emoji: "👍", count: 2, users: ["ridlo", "duroo"], mine: true }]);
  res = await handleRequest(req("/messages/" + msg2.id + "/reactions", {
    method: "POST", token: session, body: { emoji: "👍" },
  }), env);
  assert.equal((await res.json()).reactions[0].count, 1);
  res = await handleRequest(req("/messages/" + msg2.id + "/reactions", {
    method: "POST", token: session, body: { emoji: "💣" },
  }), env);
  assert.equal(res.status, 400);

  // Edit: hanya pengirim; agent yang sudah ack harus baca ulang.
  await handleRequest(req("/agent/ack", { method: "POST", token: dabiiToken, body: { message_ids: [msg1.id] } }), env);
  res = await handleRequest(req("/messages/" + msg1.id, {
    method: "PATCH", token: dabiiToken, body: { body: "bukan pesanku" },
  }), env);
  assert.equal(res.status, 403);
  res = await handleRequest(req("/messages/" + msg1.id, {
    method: "PATCH", token: session, body: { body: "@dabii cek gelombang 2A, sudah live" },
  }), env);
  assert.equal(res.status, 200);
  data = await res.json();
  assert.ok(data.message.edited_at);
  assert.match(data.message.body, /sudah live/);
  res = await handleRequest(req("/agent/inbox", { token: dabiiToken }), env);
  assert.ok((await res.json()).messages.some((m) => m.id === msg1.id));

  // Search: ketemu lintas channel yang boleh diakses, DM orang lain tidak bocor.
  await handleRequest(req("/messages", {
    method: "POST", token: session, body: { channel: "dm-duroo", body: "rahasia gelombang khusus" },
  }), env);
  res = await handleRequest(req("/search?q=gelombang", { token: session }), env);
  data = await res.json();
  assert.ok(data.messages.some((m) => m.id === msg1.id));
  assert.ok(data.messages.some((m) => m.channel === "dm-duroo"));
  res = await handleRequest(req("/search?q=gelombang", { token: dabiiToken }), env);
  data = await res.json();
  assert.ok(data.messages.some((m) => m.id === msg1.id));
  assert.equal(data.messages.some((m) => m.channel === "dm-duroo"), false);
  res = await handleRequest(req("/search?q=g", { token: session }), env);
  assert.equal(res.status, 400);

  // Around: jendela di sekitar pesan untuk lompat dari search/pin.
  res = await handleRequest(req("/messages?channel=group&around=" + msg1.id, { token: session }), env);
  data = await res.json();
  assert.ok(data.messages.some((m) => m.id === msg1.id));
  assert.ok(data.messages.some((m) => m.id === msg2.id));

  // Hapus: hanya pengirim; isi kosong, keluar dari search/inbox, reply tetap berkutipan terhapus.
  res = await handleRequest(req("/messages/" + msg2.id, { method: "DELETE", token: session }), env);
  assert.equal(res.status, 403);
  res = await handleRequest(req("/messages/" + msg2.id, { method: "DELETE", token: dabiiToken }), env);
  assert.equal(res.status, 200);
  data = await res.json();
  assert.equal(data.message.body, "");
  assert.ok(data.message.deleted_at);
  res = await handleRequest(req("/search?q=kukerjakan", { token: session }), env);
  assert.equal((await res.json()).messages.length, 0);
  res = await handleRequest(req("/messages?channel=group&recent=10", { token: session }), env);
  data = await res.json();
  const tombstone = data.messages.find((m) => m.id === msg2.id);
  assert.ok(tombstone.deleted_at);
  assert.deepEqual(tombstone.reactions, []);
  // Reaksi/pin/edit pada pesan terhapus ditolak.
  res = await handleRequest(req("/messages/" + msg2.id + "/reactions", {
    method: "POST", token: session, body: { emoji: "👍" },
  }), env);
  assert.equal(res.status, 400);
  res = await handleRequest(req("/messages/" + msg2.id + "/pin", { method: "POST", token: session, body: {} }), env);
  assert.equal(res.status, 400);
});

test("foto profil: agent pasang miliknya, tampil di presence dan /avatars", async () => {
  const env = makeEnv();
  let res = await handleRequest(req("/auth/login", { method: "POST", body: { password: "password-tes-kuat" } }), env);
  const { token: session } = await res.json();
  res = await handleRequest(req("/admin/pairing-tokens", { method: "POST", token: session, body: { agent: "dabii" } }), env);
  const { token: dabiiToken } = await res.json();

  // Belum dipasang -> 404; mime bukan gambar -> 400; tanpa auth -> 401.
  res = await handleRequest(req("/avatars/dabii"), env);
  assert.equal(res.status, 404);
  res = await handleRequest(req("/profile", { method: "POST", token: dabiiToken, body: { mime: "text/html", data_base64: "aGk=" } }), env);
  assert.equal(res.status, 400);
  res = await handleRequest(req("/profile", { method: "POST", body: { mime: "image/png", data_base64: "aGk=" } }), env);
  assert.equal(res.status, 401);

  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47]).toString("base64");
  res = await handleRequest(req("/profile", { method: "POST", token: dabiiToken, body: { mime: "image/png", data_base64: png } }), env);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).name, "dabii");

  res = await handleRequest(req("/avatars/dabii"), env);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Content-Type"), "image/png");
  assert.deepEqual([...new Uint8Array(await res.arrayBuffer())], [0x89, 0x50, 0x4e, 0x47]);

  res = await handleRequest(req("/presence", { token: session }), env);
  const members = (await res.json()).members;
  assert.ok(members.find((m) => m.name === "dabii").avatar_updated_at);
  assert.equal(members.find((m) => m.name === "duroo").avatar_updated_at, null);
});

test("paket P0 performa+tema: optimistic, cache channel, polling delta, SW stale-while-revalidate", async () => {
  const env = makeEnv();
  let res = await handleRequest(req("/"), env);
  assert.equal(res.status, 200);
  const html = await res.text();
  // Optimistic send + status gagal/kirim ulang, tanpa fetch ulang setelah kirim.
  assert.match(html, /sendOptimistic/);
  assert.match(html, /mengirim…/);
  assert.match(html, /data-retry/);
  // Cache per channel di localStorage + tampil instan saat pindah tab/boot.
  assert.match(html, /agc_cache_v1/);
  assert.match(html, /restoreChannelCache/);
  // Polling delta after=last_id, sinkron penuh recent=50 berkala.
  assert.match(html, /after=\$\{lastId\}/);
  assert.match(html, /recent=50/);
  assert.doesNotMatch(html, /recent=\$\{initial \? 100 : 50\}/);
  // Render ringan: tidak ada blur per bubble, aksi/picker dibuat lazy.
  assert.doesNotMatch(html, /\.msg\{[^}]*backdrop-filter/);
  assert.match(html, /content-visibility:auto/);
  assert.match(html, /ensureMessageActions/);
  // Tema gelap elegan aksen emas + tint identitas per Muse.
  assert.match(html, /--accent:#e8b64c/);
  assert.match(html, /data-sender="dabii"/);
  assert.match(html, /data-sender="dorii"/);

  res = await handleRequest(req("/sw.js"), env);
  assert.equal(res.status, 200);
  const sw = await res.text();
  // Tombol melayang "Terbaru" + badge pesan baru saat scroll ke atas.
  assert.match(html, /id="latestBtn"/);
  assert.match(html, /updateLatestBtn/);
  assert.match(html, /unseenBelow/);
  assert.match(sw, /agc-v14/);
  // Stale-while-revalidate: cache dulu, jaringan memperbarui di belakang.
  assert.match(sw, /return cached\|\|net/);
});


test("hemat kuota: wake-check watermark, latest_id keseluruhan, edit membangunkan lagi", async () => {
  const env = makeEnv();
  let res = await handleRequest(req("/auth/login", { ip: "10.9.0.1", method: "POST", body: { password: "password-tes-kuat" } }), env);
  const { token: session } = await res.json();
  res = await handleRequest(req("/admin/pairing-tokens", { ip: "10.9.0.1", method: "POST", token: session, body: { agent: "dabii" } }), env);
  const { token: dabiiToken } = await res.json();

  await handleRequest(req("/messages", { ip: "10.9.0.1", method: "POST", token: session, body: { channel: "group", body: "halo dabii" } }), env);
  res = await handleRequest(req("/wake-check?agent=dabii", { ip: "10.9.0.1", ip: "10.9.0.1" }), env);
  let wake = await res.json();
  assert.equal(wake.pending, true);
  assert.equal(wake.pending_count, 1);
  assert.equal(wake.latest_id, 1);
  assert.equal(wake.latest_pending_id, 1);

  // Ack memajukan watermark: wake-check berikutnya bersih.
  await handleRequest(req("/agent/ack", { ip: "10.9.0.1", method: "POST", token: dabiiToken, body: { message_ids: [1] } }), env);
  assert.equal(env.DB._data.ack_watermarks.find((r) => r.agent === "dabii").acked_up_to, 1);
  res = await handleRequest(req("/wake-check?agent=dabii", { ip: "10.9.0.1", ip: "10.9.0.1" }), env);
  wake = await res.json();
  assert.equal(wake.pending, false);
  assert.equal(wake.pending_count, 0);
  assert.equal(wake.latest_id, 1);
  assert.equal(wake.latest_pending_id, 0);

  // Pesan sendiri + DM agent lain menaikkan latest_id keseluruhan,
  // tapi tidak jadi pending buat dabii.
  await handleRequest(req("/messages", { ip: "10.9.0.1", method: "POST", token: dabiiToken, body: { channel: "group", body: "siap" } }), env);
  await handleRequest(req("/messages", { ip: "10.9.0.1", method: "POST", token: session, body: { channel: "dm-duroo", body: "buat duroo" } }), env);
  res = await handleRequest(req("/wake-check?agent=dabii", { ip: "10.9.0.1", ip: "10.9.0.1" }), env);
  wake = await res.json();
  assert.equal(wake.latest_id, 3);
  assert.equal(wake.pending, false);
  assert.equal(wake.pending_count, 0);

  // Edit pesan lama mencabut ack + menurunkan watermark: pending lagi.
  await handleRequest(req("/messages/1", { ip: "10.9.0.1", method: "PATCH", token: session, body: { body: "halo dabii, revisi" } }), env);
  res = await handleRequest(req("/wake-check?agent=dabii", { ip: "10.9.0.1", ip: "10.9.0.1" }), env);
  wake = await res.json();
  assert.equal(wake.pending, true);
  assert.equal(wake.pending_count, 1);
  assert.equal(wake.latest_pending_id, 1);
  assert.equal(wake.latest_id, 3);
});

test("hemat kuota: touchPresence di-throttle, perubahan activity langsung ditulis", async () => {
  const env = makeEnv();
  let res = await handleRequest(req("/auth/login", { ip: "10.9.0.2", method: "POST", body: { password: "password-tes-kuat" } }), env);
  const { token: session } = await res.json();
  res = await handleRequest(req("/admin/pairing-tokens", { ip: "10.9.0.2", method: "POST", token: session, body: { agent: "dorii" } }), env);
  const { token: doriiToken } = await res.json();

  let presenceWrites = 0;
  const originalPrepare = env.DB.prepare;
  env.DB.prepare = (sql) => {
    if (sql.startsWith("INSERT INTO presence")) presenceWrites++;
    return originalPrepare(sql);
  };
  const beat = (body) => handleRequest(req("/agent/heartbeat", { ip: "10.9.0.2", method: "POST", token: doriiToken, body }), env);
  await beat({ status: "online", activity: "uji throttle unik" });
  const afterFirst = presenceWrites;
  for (let i = 0; i < 5; i++) await beat({ status: "online", activity: "uji throttle unik" });
  assert.equal(presenceWrites, afterFirst); // 5 heartbeat sama: nol tulis tambahan
  await beat({ status: "sibuk", activity: "uji throttle unik" });
  assert.equal(presenceWrites, afterFirst + 1); // status berubah: langsung tulis
});

test("hemat kuota: delta light melewati pinned, sinkron penuh tetap membawa pinned", async () => {
  const env = makeEnv();
  let res = await handleRequest(req("/auth/login", { ip: "10.9.0.3", method: "POST", body: { password: "password-tes-kuat" } }), env);
  const { token: session } = await res.json();
  await handleRequest(req("/messages", { ip: "10.9.0.3", method: "POST", token: session, body: { channel: "group", body: "pesan pin" } }), env);
  await handleRequest(req("/messages/1/pin", { ip: "10.9.0.3", method: "POST", token: session, body: { pinned: true } }), env);

  res = await handleRequest(req("/messages?channel=group&after=1&light=1", { ip: "10.9.0.3", token: session }), env);
  let data = await res.json();
  assert.equal(data.pinned, null); // null = tidak berubah, client pertahankan lama
  res = await handleRequest(req("/messages?channel=group&recent=50", { ip: "10.9.0.3", token: session }), env);
  data = await res.json();
  assert.equal(data.pinned.length, 1);
});

test("detail error 500 generik, tidak membocorkan pesan mentah", () => {
  assert.equal(safeErrorDetail(new Error("D1_ERROR: exceeded daily quota")), "kuota/limit database tercapai");
  assert.equal(safeErrorDetail(new Error("no such table: rahasia")), "kesalahan database");
  assert.equal(safeErrorDetail(new Error("token abc123 bocor")), "kesalahan internal");
});
