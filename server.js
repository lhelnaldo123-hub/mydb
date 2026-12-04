// MyDB: self-hosted document database + REST API + realtime. Zero dependencies.
// Requires Node >= 22.13 (built-in SQLite).
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { spawn } = require('node:child_process');
const sync = require('./s3sync');
if (sync.enabled && process.env.MYDB_BOOTSTRAPPED !== '1') { console.error('Cloud sync is configured. Start with "node start.js" (not server.js) so data is restored first.'); process.exit(1); }

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'change-me';
if ((ADMIN_PASSWORD === 'change-me' || ADMIN_PASSWORD.length < 8) && process.env.ALLOW_INSECURE !== '1') {
  console.error('Refusing to start: set ADMIN_PASSWORD to something of 8+ characters (for local testing only, set ALLOW_INSECURE=1).'); process.exit(1);
}
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const FILES_DIR = path.join(DATA_DIR, 'files');
fs.mkdirSync(FILES_DIR, { recursive: true });
const MAX_FILE_MB = Number(process.env.MAX_FILE_MB) || 25;
// Token signing secret: from env, or generated once and saved next to the database.
const SECRET_FILE = path.join(DATA_DIR, 'secret.key');
const JWT_SECRET = process.env.JWT_SECRET || (fs.existsSync(SECRET_FILE) ? fs.readFileSync(SECRET_FILE, 'utf8') : (() => { const k = crypto.randomBytes(48).toString('hex'); fs.writeFileSync(SECRET_FILE, k, { mode: 0o600 }); return k; })());

const db = new DatabaseSync(path.join(DATA_DIR, 'mydb.sqlite'));
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, api_key TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS docs (
    project_id TEXT NOT NULL, collection TEXT NOT NULL, id TEXT NOT NULL,
    data TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
    PRIMARY KEY (project_id, collection, id));
  CREATE TABLE IF NOT EXISTS users (
    project_id TEXT NOT NULL, id TEXT NOT NULL, email TEXT, password TEXT, phone TEXT, name TEXT, photo TEXT,
    email_verified INTEGER NOT NULL DEFAULT 0, tv INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
    PRIMARY KEY (project_id, id), UNIQUE (project_id, email), UNIQUE (project_id, phone));
  CREATE TABLE IF NOT EXISTS identities (
    project_id TEXT NOT NULL, provider TEXT NOT NULL, subject TEXT NOT NULL, user_id TEXT NOT NULL,
    PRIMARY KEY (project_id, provider, subject));
  CREATE TABLE IF NOT EXISTS settings (project_id TEXT PRIMARY KEY, data TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS phone_codes (
    project_id TEXT NOT NULL, phone TEXT NOT NULL, hash TEXT NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (project_id, phone));
  CREATE TABLE IF NOT EXISTS phone_sends (project_id TEXT NOT NULL, phone TEXT NOT NULL, ts INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS files (
    project_id TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL, size INTEGER NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY (project_id, id));
  CREATE INDEX IF NOT EXISTS idx_docs_created ON docs (project_id, collection, created_at);
  CREATE TABLE IF NOT EXISTS payments (
    project_id TEXT NOT NULL, ref TEXT NOT NULL, provider TEXT NOT NULL, provider_ref TEXT, amount INTEGER NOT NULL, currency TEXT NOT NULL,
    status TEXT NOT NULL, uid TEXT, email TEXT, order_id TEXT, created_at INTEGER NOT NULL, paid_at INTEGER,
    PRIMARY KEY (project_id, ref));
`);

// migrations for databases created by earlier versions
const colsOf = (t) => db.prepare(`PRAGMA table_info(${t})`).all().map((c) => c.name);
if (!colsOf('projects').includes('secret_key')) db.exec('ALTER TABLE projects ADD COLUMN secret_key TEXT');
if (!colsOf('users').includes('phone')) { // upgrade users table from an older version (keeps all users and passwords)
  db.exec(`BEGIN;
    CREATE TABLE users_new (project_id TEXT NOT NULL, id TEXT NOT NULL, email TEXT, password TEXT, phone TEXT, name TEXT, photo TEXT,
      email_verified INTEGER NOT NULL DEFAULT 0, tv INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
      PRIMARY KEY (project_id, id), UNIQUE (project_id, email), UNIQUE (project_id, phone));
    INSERT INTO users_new (project_id,id,email,password,created_at) SELECT project_id,id,email,password,created_at FROM users;
    DROP TABLE users; ALTER TABLE users_new RENAME TO users; COMMIT;`);
}
if (!colsOf('files').includes('uid')) db.exec('ALTER TABLE files ADD COLUMN uid TEXT');
db.exec('CREATE TABLE IF NOT EXISTS rules (project_id TEXT PRIMARY KEY, rules TEXT NOT NULL)');
db.exec(`CREATE TABLE IF NOT EXISTS rules_history (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, rules TEXT NOT NULL, created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS apps (id TEXT PRIMARY KEY, project_id TEXT NOT NULL, name TEXT NOT NULL, origin TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS sites (slug TEXT PRIMARY KEY, project_id TEXT NOT NULL, files INTEGER NOT NULL, bytes INTEGER NOT NULL, updated_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS site_files (slug TEXT NOT NULL, path TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY (slug, path));`);
if (!colsOf('users').includes('disabled')) db.exec('ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0');
// usage counters per project / day / area (db, auth, files), shown in the console's Usage tabs
db.exec('CREATE TABLE IF NOT EXISTS usage (project_id TEXT NOT NULL, day TEXT NOT NULL, kind TEXT NOT NULL, reads INTEGER NOT NULL DEFAULT 0, writes INTEGER NOT NULL DEFAULT 0, deletes INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (project_id, day, kind))');
function track(pid, kind, method) {
  const f = method === 'DELETE' ? 'deletes' : method === 'GET' ? 'reads' : 'writes';
  db.prepare(`INSERT INTO usage (project_id,day,kind,${f}) VALUES (?,?,?,1) ON CONFLICT(project_id,day,kind) DO UPDATE SET ${f}=${f}+1`).run(pid, new Date().toISOString().slice(0, 10), kind);
}
const newSecret = () => 'mydb_secret_' + crypto.randomBytes(24).toString('hex');
for (const p of db.prepare('SELECT id FROM projects WHERE secret_key IS NULL').all()) db.prepare('UPDATE projects SET secret_key=? WHERE id=?').run(newSecret(), p.id);

// ---------- security rules ----------
// Levels: public (anyone with the API key) | auth (signed-in user) | owner (signed-in user who created the doc) | none (secret key only)
const LEVELS = ['public', 'auth', 'owner', 'none'];
const OPS = ['read', 'create', 'update', 'delete'];
const DEFAULT_RULES = { read: 'auth', create: 'auth', update: 'owner', delete: 'owner' };
const FILE_DEFAULT = { read: 'public', create: 'auth', update: 'none', delete: 'owner' };
const storedRules = (pid) => { const r = db.prepare('SELECT rules FROM rules WHERE project_id=?').get(pid); return r ? JSON.parse(r.rules) : null; };
// payments and orders are written by the server only (a customer must never be able to mark an order "paid" themselves)
const PAY_DEFAULT = { read: 'owner', create: 'auth', update: 'none', delete: 'none' }; // create = who may start a checkout from the app
const ORDER_DEFAULT = { read: 'owner', create: 'none', update: 'none', delete: 'none' };
function rulesFor(pid, col, draft) {
  const all = draft || storedRules(pid) || {};
  if (col === 'payments') return { ...PAY_DEFAULT, ...(all.payments || {}) };
  if (col === 'orders') return { ...ORDER_DEFAULT, ...(all.orders || {}) };
  if (col === 'files') return { ...FILE_DEFAULT, ...(all.files || {}) }; // files don't inherit "*"
  return { ...DEFAULT_RULES, ...(all['*'] || {}), ...(all[col] || {}) };
}
// owner === undefined means "no specific document" (create / list); null means "document has no owner"
const allow = (lvl, user, owner) => lvl === 'public' || (lvl === 'auth' && !!user) || (lvl === 'owner' && !!user && (owner === undefined || owner === user.id));

const uid = () => crypto.randomUUID().replace(/-/g, '').slice(0, 20);
const now = () => Date.now();
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const sign = (pid, uidv, tv = 0) => { const h = b64({ alg: 'HS256', typ: 'JWT' }) + '.' + b64({ sub: uidv, pid, tv, exp: Math.floor(now() / 1000) + 30 * 86400 });
  return h + '.' + crypto.createHmac('sha256', JWT_SECRET).update(h).digest('base64url'); };
function verify(token, pid) {
  const [h, p, sig] = String(token).split('.');
  if (!sig) return null;
  const ok = crypto.createHmac('sha256', JWT_SECRET).update(h + '.' + p).digest('base64url');
  if (!safeEqual(sig, ok)) return null;
  try { const d = JSON.parse(Buffer.from(p, 'base64url')); return d.pid === pid && d.exp > Date.now() / 1000 ? d : null; } catch { return null; }
}
const scrypt = require('node:util').promisify(crypto.scrypt); // async: hashing a password no longer freezes the whole server
const hashPw = async (pw) => { const salt = crypto.randomBytes(16).toString('hex'); return salt + ':' + (await scrypt(pw, salt, 64)).toString('hex'); };
const checkPw = async (pw, stored) => { const [salt, h] = stored.split(':'); return safeEqual((await scrypt(pw, salt, 64)).toString('hex'), h); };
// Behind a host's proxy every request comes from the proxy's address: use the client address the proxy appended (last entry)
const clientIp = (req) => { const x = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean); return x.length ? x[x.length - 1] : req.socket.remoteAddress; };
const fails = new Map(); // simple login throttle: key -> {n, t}
setInterval(() => { const t = Date.now(); for (const [k, f] of fails) if (t - f.t > 15 * 60000) fails.delete(k); for (const [k, a] of hits) if (!a.some((x) => t - x < 3600000)) hits.delete(k); }, 600000).unref();
const throttled = (k) => { const f = fails.get(k); return f && now() - f.t < 15 * 60000 && f.n >= 10; };
const markFail = (k) => { const f = fails.get(k); fails.set(k, f && now() - f.t < 15 * 60000 ? { n: f.n + 1, t: f.t } : { n: 1, t: now() }); };
function readRaw(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > maxBytes) { reject(new Error('File too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
const SAFE_INLINE = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'video/mp4', 'video/webm', 'audio/mpeg', 'audio/wav', 'application/pdf']);
const NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;

// ---------- hosting: unzip an uploaded site and serve it from the database (so cloud sync backs it up too) ----------
const zlib = require('node:zlib');
// Hosting on subdomains: set SITES_DOMAIN=aaron.app and point *.aaron.app at this server, then every site is served at <name>.aaron.app
const SITES_DOMAIN = (process.env.SITES_DOMAIN || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^\*?\./, '').replace(/\/.*$/, '');
function siteOrigin(origin, pid) {
  const m = SITES_DOMAIN && origin ? String(origin).match(/^https?:\/\/([a-z0-9-]{2,40})\.([^/:]+)(:\d+)?$/) : null;
  return !!m && m[2] === SITES_DOMAIN && !!db.prepare('SELECT 1 FROM sites WHERE slug=? AND project_id=?').get(m[1], pid);
}
const SITE_MAX = (Number(process.env.SITE_MAX_MB) || 15) * 1024 * 1024;
function unzip(buf) {
  let e = buf.length - 22; while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--;
  if (e < 0) throw new Error('That is not a zip file');
  const n = buf.readUInt16LE(e + 10); let p = buf.readUInt32LE(e + 16), total = 0; const out = [];
  if (n > 2000) throw new Error('Too many files (max 2000)');
  for (let i = 0; i < n; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('Damaged zip file');
    const method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20), usize = buf.readUInt32LE(p + 24);
    const nl = buf.readUInt16LE(p + 28), xl = buf.readUInt16LE(p + 30), cl = buf.readUInt16LE(p + 32), lo = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nl).replace(/\\/g, '/').replace(/^(\.\/)+/, ''); p += 46 + nl + xl + cl;
    if (name.endsWith('/') || /(^|\/)(__MACOSX|\.git|\.DS_Store|node_modules)(\/|$)/.test(name)) continue;
    if (name.startsWith('/') || name.split('/').includes('..')) throw new Error('Unsafe file name in zip');
    total += usize; if (total > SITE_MAX) throw new Error(`Site is bigger than ${SITE_MAX / 1048576} MB`);
    const st = lo + 30 + buf.readUInt16LE(lo + 26) + buf.readUInt16LE(lo + 28), raw = buf.subarray(st, st + csize);
    if (method !== 0 && method !== 8) throw new Error('Unsupported zip compression');
    out.push([name, method === 0 ? raw : zlib.inflateRawSync(raw, { maxOutputLength: usize + 1 })]);
  }
  const tops = new Set(out.map(([n]) => n.split('/')[0]));
  if (tops.size === 1 && out.every(([n]) => n.includes('/')) && !out.some(([n]) => n === 'index.html')) for (const f of out) f[0] = f[0].slice(f[0].indexOf('/') + 1); // zip of a folder
  if (!out.some(([n]) => n === 'index.html')) throw new Error('No index.html found at the top of the zip');
  return out;
}
const SITE_MIME = { '.html': 'text/html; charset=utf-8', '.htm': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.mjs': 'text/javascript', '.json': 'application/json', '.webmanifest': 'application/manifest+json',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.mp3': 'audio/mpeg', '.mp4': 'video/mp4', '.webm': 'video/webm', '.pdf': 'application/pdf', '.map': 'application/json' };
function serveSite(res, url, parts) {
  const slug = parts[1];
  if (!/^[a-z0-9-]{2,40}$/.test(slug) || !db.prepare('SELECT 1 FROM sites WHERE slug=?').get(slug)) return send(res, 404, { error: 'Site not found' });
  if (parts.length === 2 && !url.pathname.endsWith('/')) { res.writeHead(301, { Location: url.pathname + '/' + url.search }); return res.end(); }
  let rel; try { rel = decodeURIComponent(parts.slice(2).join('/')); } catch { return send(res, 400, { error: 'Bad path' }); }
  const get = (f) => db.prepare('SELECT data FROM site_files WHERE slug=? AND path=?').get(slug, f);
  let f = rel && !url.pathname.endsWith('/') ? get(rel) : null, name = rel;
  if (!f) { name = (rel ? rel.replace(/\/?$/, '/') : '') + 'index.html'; f = get(name); }
  if (!f && !path.extname(rel)) { name = 'index.html'; f = get(name); } // single-page apps
  if (!f) return send(res, 404, { error: 'File not found' });
  res.writeHead(200, { 'Content-Type': SITE_MIME[path.extname(name).toLowerCase()] || 'application/octet-stream', 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff' });
  res.end(f.data);
}

// ---------- realtime (Server-Sent Events) ----------
const listeners = new Map(); // "projectId/collection" -> Set<res>
function broadcast(pid, col, event) {
  const set = listeners.get(`${pid}/${col}`);
  if (!set) return;
  const msg = `data: ${JSON.stringify(event)}\n\n`;
  for (const l of set) if (l.secret || allow(l.lvl, l.uid ? { id: l.uid } : null, event.doc._uid ?? null)) l.res.write(msg);
}

// ---------- helpers ----------
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, x-api-key, x-admin-password, Authorization',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
};
function send(res, code, body) {
  res.writeHead(code, { 'Content-Type': 'application/json', ...CORS });
  res.end(JSON.stringify(body));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > 1_000_000) { reject(new Error('Body too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString())); } catch { reject(new Error('Invalid JSON')); }
    });
  });
}
const row = (r) => ({ id: r.id, ...JSON.parse(r.data), _createdAt: r.created_at, _updatedAt: r.updated_at });
const safeEqual = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

// ---------- backups ----------
// Snapshots use SQLite's VACUUM INTO: a consistent copy taken while the server keeps running.
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
const BACKUP_KEEP = Number(process.env.BACKUP_KEEP) || 7;
const BACKUP_EVERY_H = Number(process.env.BACKUP_EVERY_HOURS) || 24;
fs.mkdirSync(BACKUP_DIR, { recursive: true });
function snapshot(dest) {
  const tmp = dest + '.tmp'; fs.rmSync(tmp, { force: true });
  db.exec(`VACUUM INTO '${tmp.replace(/'/g, "''")}'`);
  fs.renameSync(tmp, dest);
}
function listBackups() {
  return fs.readdirSync(BACKUP_DIR).filter((f) => /^mydb-.*\.sqlite$/.test(f))
    .map((f) => { const st = fs.statSync(path.join(BACKUP_DIR, f)); return { name: f, size: st.size, created: st.mtimeMs }; })
    .sort((a, b) => b.created - a.created);
}
function makeBackup() {
  const name = 'mydb-' + new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19) + '.sqlite';
  snapshot(path.join(BACKUP_DIR, name));
  for (const old of listBackups().slice(BACKUP_KEEP)) fs.rmSync(path.join(BACKUP_DIR, old.name), { force: true });
  return name;
}
function backupTick() {
  try { db.prepare('DELETE FROM usage WHERE day < ?').run(new Date(Date.now() - 90 * 86400000).toISOString().slice(0, 10)); } catch {}
  try { const b = listBackups(); if (!b.length || now() - b[0].created > BACKUP_EVERY_H * 3600000) console.log('Backup created:', makeBackup()); }
  catch (e) { console.error('Backup failed:', e.message); }
}
async function ensureAllFiles() { // with cloud sync, files may live only in the bucket until someone opens them
  if (!sync.enabled) return;
  for (const f of db.prepare('SELECT project_id,id FROM files').all()) if (!fs.existsSync(path.join(FILES_DIR, f.project_id, f.id))) await sync.fetchFile(f.project_id, f.id);
}
// Full backup = database snapshot + uploaded files + signing key, streamed as a .tar.gz (needs the `tar` command)
function streamFullBackup(res) {
  const stage = path.join(DATA_DIR, '.stage-' + uid()); fs.mkdirSync(stage);
  const cleanup = () => fs.rmSync(stage, { recursive: true, force: true });
  try { snapshot(path.join(stage, 'mydb.sqlite')); } catch (e) { cleanup(); return send(res, 500, { error: 'Backup failed: ' + e.message }); }
  const args = ['-czf', '-', '-C', stage, 'mydb.sqlite', '-C', DATA_DIR, 'files'];
  if (fs.existsSync(SECRET_FILE)) args.push('secret.key');
  const tar = spawn('tar', args);
  tar.on('error', () => { cleanup(); if (!res.headersSent) send(res, 500, { error: 'The tar command is not available on this server' }); });
  tar.on('spawn', () => {
    res.writeHead(200, { 'Content-Type': 'application/gzip', 'Content-Disposition': `attachment; filename="mydb-backup-${new Date().toISOString().slice(0, 10)}.tar.gz"`, ...CORS });
    tar.stdout.pipe(res);
  });
  tar.on('close', cleanup);
  res.on('close', () => { tar.kill(); });
}

// Filtering by a field creates an index for it the first time (up to 40 fields), so queries stay fast as collections grow
const indexed = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_g_%'").all().map((x) => x.name));
function ensureIndex(field) {
  const name = 'idx_g_' + field; if (indexed.has(name) || indexed.size >= 40) return;
  db.exec(`CREATE INDEX IF NOT EXISTS "${name}" ON docs (project_id, collection, json_extract(data, '$.${field}'), created_at)`); indexed.add(name);
}

// ---------- sign-in providers (Google, GitHub, phone) ----------
const MASK = '********';
const GITHUB_BASE = process.env.GITHUB_BASE || 'https://github.com';
const GITHUB_API = process.env.GITHUB_API || 'https://api.github.com';
const TWILIO_BASE = process.env.TWILIO_BASE || 'https://api.twilio.com';
const getSettings = (pid) => { const r = db.prepare('SELECT data FROM settings WHERE project_id=?').get(pid); return r ? JSON.parse(r.data) : {}; };
const baseUrl = (req) => (process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || `${req.headers['x-forwarded-proto'] || 'http'}://${req.headers.host}`).replace(/\/$/, '');
const userRow = (u) => ({ id: u.id, email: u.email ?? null, phone: u.phone ?? null, name: u.name ?? null, photo: u.photo ?? null });
const issue = (pid, u) => ({ user: userRow(u), token: sign(pid, u.id, u.tv) });
const stateSig = (p) => crypto.createHmac('sha256', JWT_SECRET).update('state.' + p).digest('base64url');
const signState = (o) => { const p = b64(o); return p + '.' + stateSig(p); };
const verifyState = (s) => { const [p, sig] = String(s).split('.'); if (!sig || !safeEqual(sig, stateSig(p))) return null; try { const o = JSON.parse(Buffer.from(p, 'base64url')); return o.exp > now() ? o : null; } catch { return null; } };
const hits = new Map(); // in-memory rate limiter: key -> [timestamps]
const overLimit = (key, max, windowMs) => { const t = now(), a = (hits.get(key) || []).filter((x) => t - x < windowMs); a.push(t); hits.set(key, a); return a.length > max; };

function maskSettings(s, req, pid) {
  const c = JSON.parse(JSON.stringify(s));
  if (c.github?.client_secret) c.github.client_secret = MASK;
  if (c.phone?.auth_token) c.phone.auth_token = MASK;
  if (c.paystack?.secret_key) c.paystack.secret_key = MASK;
  if (c.stripe?.secret_key) c.stripe.secret_key = MASK;
  if (c.stripe?.webhook_secret) c.stripe.webhook_secret = MASK;
  c._callback_urls = { github: baseUrl(req) + '/v1/auth/github/callback', paystack_webhook: baseUrl(req) + '/hooks/paystack/' + pid, stripe_webhook: baseUrl(req) + '/hooks/stripe/' + pid };
  return c;
}
function cleanSettings(inp, old) {
  if (!inp || typeof inp !== 'object' || Array.isArray(inp)) throw new Error('Settings must be a JSON object');
  const out = {};
  if (inp.allowed_origins !== undefined) {
    if (!Array.isArray(inp.allowed_origins)) throw new Error('allowed_origins must be a list');
    out.allowed_origins = inp.allowed_origins.map((o) => { try { const u = new URL(o); if (!/^https?:$/.test(u.protocol)) throw 0; return u.origin; } catch { throw new Error(`Bad origin: ${o}`); } });
  }
  if (inp.google && String(inp.google.client_id || '').trim()) out.google = { client_id: String(inp.google.client_id).trim() };
  if (inp.github && String(inp.github.client_id || '').trim()) {
    let sec = String(inp.github.client_secret || ''); if (sec === MASK) sec = old.github?.client_secret || '';
    out.github = { client_id: String(inp.github.client_id).trim(), client_secret: sec };
  }
  if (inp.phone && typeof inp.phone === 'object') {
    const p = inp.phone, o = { daily_limit: Math.min(Math.max(parseInt(p.daily_limit) || 100, 1), 100000), dev_mode: !!p.dev_mode };
    if (p.provider) {
      if (p.provider !== 'twilio') throw new Error('phone.provider must be "twilio"');
      if (!/^[A-Za-z0-9]{10,64}$/.test(p.account_sid || '')) throw new Error('Bad Twilio account_sid');
      if (!/^\+[1-9]\d{7,14}$/.test(p.from || '')) throw new Error('phone.from must be your Twilio number like +15551234567');
      o.provider = 'twilio'; o.account_sid = p.account_sid; o.from = p.from;
      o.auth_token = p.auth_token === MASK ? old.phone?.auth_token || '' : String(p.auth_token || '');
    }
    out.phone = o;
  }
  const keep = (x) => (x === MASK ? null : x);
  if (inp.paystack !== undefined) { const k = String(inp.paystack?.secret_key || '').trim(); if (k) out.paystack = { secret_key: k === MASK ? old.paystack?.secret_key || '' : k }; }
  if (inp.stripe !== undefined) {
    const k = String(inp.stripe?.secret_key || '').trim(), w = String(inp.stripe?.webhook_secret || '').trim();
    if (k) out.stripe = { secret_key: k === MASK ? old.stripe?.secret_key || '' : k, webhook_secret: w === MASK ? old.stripe?.webhook_secret || '' : w };
  }
  if (inp.currency !== undefined && String(inp.currency).trim()) { const c = String(inp.currency).trim().toUpperCase(); if (!/^[A-Z]{3}$/.test(c)) throw new Error('currency must be a 3-letter code like NGN or USD'); out.currency = c; }
  if (inp.signup_per_hour !== undefined) out.signup_per_hour = Math.min(Math.max(parseInt(inp.signup_per_hour) || 60, 1), 100000);
  for (const k of ['paystack', 'stripe', 'currency', 'signup_per_hour']) if (inp[k] === undefined && old[k] !== undefined) out[k] = old[k];
  return out;
}

// find the account for a provider login, or create it. Verified emails link to an existing account.
function findOrCreateUser(pid, provider, subject, info) {
  const get = (id) => db.prepare('SELECT * FROM users WHERE project_id=? AND id=?').get(pid, id);
  const idn = db.prepare('SELECT user_id FROM identities WHERE project_id=? AND provider=? AND subject=?').get(pid, provider, subject);
  if (idn && get(idn.user_id)) return get(idn.user_id);
  const email = info.email ? String(info.email).toLowerCase() : null;
  let u = null;
  if (email && info.emailVerified) {
    u = db.prepare('SELECT * FROM users WHERE project_id=? AND email=?').get(pid, email);
    if (u && !u.email_verified) { // someone pre-registered this email with a password but never proved it: drop their password and sign them out
      db.prepare('UPDATE users SET password=NULL, email_verified=1, tv=tv+1 WHERE project_id=? AND id=?').run(pid, u.id);
      u = get(u.id);
    }
  }
  if (!u) {
    const id = uid();
    db.prepare('INSERT INTO users (project_id,id,email,email_verified,phone,name,photo,created_at) VALUES (?,?,?,?,?,?,?,?)')
      .run(pid, id, email && info.emailVerified ? email : null, info.emailVerified ? 1 : 0, info.phone || null, info.name || null, info.photo || null, now());
    u = get(id);
  } else if (!u.name && info.name) { db.prepare('UPDATE users SET name=?, photo=COALESCE(photo,?) WHERE project_id=? AND id=?').run(info.name, info.photo || null, pid, u.id); u = get(u.id); }
  db.prepare('INSERT OR IGNORE INTO identities VALUES (?,?,?,?)').run(pid, provider, subject, u.id);
  return u;
}

// Google: verify the ID token's RS256 signature against Google's public keys
let jwks = { t: 0, keys: [] };
async function googleKeys(force) {
  if (force || now() - jwks.t > 3600000) { const r = await fetch(process.env.GOOGLE_JWKS_URL || 'https://www.googleapis.com/oauth2/v3/certs'); jwks = { t: now(), keys: (await r.json()).keys || [] }; }
  return jwks.keys;
}
async function verifyGoogle(idToken, clientId) {
  const [h, p, sig] = String(idToken).split('.');
  if (!sig) throw new Error('Bad Google token');
  let header, payload; try { header = JSON.parse(Buffer.from(h, 'base64url')); payload = JSON.parse(Buffer.from(p, 'base64url')); } catch { throw new Error('Bad Google token'); }
  if (header.alg !== 'RS256') throw new Error('Bad Google token');
  let jwk = (await googleKeys()).find((k) => k.kid === header.kid) || (await googleKeys(true)).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error('Unknown Google signing key');
  if (!crypto.verify('RSA-SHA256', Buffer.from(h + '.' + p), crypto.createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(sig, 'base64url'))) throw new Error('Bad Google token signature');
  if (!['https://accounts.google.com', 'accounts.google.com'].includes(payload.iss)) throw new Error('Wrong token issuer');
  if (payload.aud !== clientId) throw new Error('Token is for a different app');
  if (!(payload.exp > Date.now() / 1000)) throw new Error('Google token expired');
  return payload;
}

async function sendSms(ph, to, text) {
  if (ph.provider === 'twilio') {
    const r = await fetch(`${TWILIO_BASE}/2010-04-01/Accounts/${ph.account_sid}/Messages.json`, { method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(`${ph.account_sid}:${ph.auth_token}`).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ To: to, From: ph.from, Body: text }) });
    if (!r.ok) throw new Error('SMS provider rejected the message');
    return;
  }
  if (ph.dev_mode) { console.log(`[DEV SMS] to ${to}: ${text}`); return; } // testing only: the code is printed in the server log
  throw new Error('Phone login is not configured');
}
const codeHash = (pid, phone, code) => crypto.createHmac('sha256', JWT_SECRET).update(`${pid}:${phone}:${code}`).digest('hex');

// GitHub callback: GitHub sends the browser here (no API key header), so it is handled before key lookup
async function githubCallback(req, res, url) {
  const st = verifyState(url.searchParams.get('state') || '');
  const cookie = /(?:^|;\s*)mydb_gh=([^;]+)/.exec(req.headers.cookie || '')?.[1];
  if (!st || !cookie || !safeEqual(cookie, st.n)) return send(res, 400, { error: 'Login session expired or invalid. Please try again.' });
  const clear = 'mydb_gh=; Path=/v1/auth/github; Max-Age=0; HttpOnly; SameSite=Lax';
  const back = (frag) => { res.writeHead(302, { Location: st.redirect + '#' + frag, 'Set-Cookie': clear }); res.end(); };
  try {
    const s = getSettings(st.pid);
    if (!s.github?.client_id || !(s.allowed_origins || []).includes(new URL(st.redirect).origin)) throw new Error('GitHub login is not enabled');
    const code = url.searchParams.get('code'); if (!code) throw new Error('GitHub login was cancelled');
    const tr = await (await fetch(`${GITHUB_BASE}/login/oauth/access_token`, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ client_id: s.github.client_id, client_secret: s.github.client_secret, code, redirect_uri: baseUrl(req) + '/v1/auth/github/callback' }) })).json();
    if (!tr.access_token) throw new Error('GitHub did not accept the login');
    const gh = { Authorization: 'Bearer ' + tr.access_token, 'User-Agent': 'mydb', Accept: 'application/json' };
    const prof = await (await fetch(`${GITHUB_API}/user`, { headers: gh })).json();
    if (!prof.id) throw new Error('Could not read GitHub profile');
    let em = null; try { const list = await (await fetch(`${GITHUB_API}/user/emails`, { headers: gh })).json(); em = Array.isArray(list) ? list.find((e) => e.primary && e.verified) : null; } catch {}
    const u = findOrCreateUser(st.pid, 'github', String(prof.id), { email: em?.email, emailVerified: !!em, name: prof.name || prof.login, photo: prof.avatar_url });
    return back('mydb_token=' + encodeURIComponent(sign(st.pid, u.id, u.tv)));
  } catch (e) { return back('mydb_error=' + encodeURIComponent(e.message)); }
}

// ---------- payments (Paystack + Stripe): each project uses its OWN keys, saved in its settings ----------
const PAYSTACK_BASE = process.env.PAYSTACK_BASE || 'https://api.paystack.co';
const STRIPE_BASE = process.env.STRIPE_BASE || 'https://api.stripe.com';
const payRow = (p) => ({ ref: p.ref, provider: p.provider, amount: p.amount / 100, currency: p.currency, status: p.status, order_id: p.order_id, created_at: p.created_at, paid_at: p.paid_at });

function markPaid(pid, ref, provider, amount, currency) {
  const p = db.prepare('SELECT * FROM payments WHERE project_id=? AND ref=?').get(pid, ref);
  if (!p || p.provider !== provider || p.status === 'paid') return false;
  if ((amount != null && Number(amount) !== p.amount) || (currency && String(currency).toUpperCase() !== p.currency)) { console.warn(`Payment ${ref}: amount/currency did not match, ignored`); return false; }
  const t = now();
  db.prepare("UPDATE payments SET status='paid', paid_at=? WHERE project_id=? AND ref=?").run(t, pid, ref);
  if (p.order_id) { // the order the server created for this checkout becomes "paid"; apps listening in realtime see it immediately
    const o = db.prepare("SELECT * FROM docs WHERE project_id=? AND collection='orders' AND id=?").get(pid, p.order_id);
    if (o) {
      const data = { ...JSON.parse(o.data), status: 'paid', paid_at: t };
      db.prepare("UPDATE docs SET data=?, updated_at=? WHERE project_id=? AND collection='orders' AND id=?").run(JSON.stringify(data), t, pid, p.order_id);
      broadcast(pid, 'orders', { type: 'modified', doc: { id: p.order_id, ...data, _createdAt: o.created_at, _updatedAt: t } });
    }
  }
  return true;
}

async function refreshPayment(pid, p) { // asks the provider directly (use it if a webhook is late or not set up yet)
  if (p.status !== 'pending') return;
  const s = getSettings(pid);
  try {
    if (p.provider === 'paystack' && s.paystack?.secret_key) {
      const j = await (await fetch(`${PAYSTACK_BASE}/transaction/verify/${encodeURIComponent(p.ref)}`, { headers: { Authorization: 'Bearer ' + s.paystack.secret_key } })).json();
      if (j.data?.status === 'success') markPaid(pid, p.ref, 'paystack', j.data.amount, j.data.currency);
    } else if (p.provider === 'stripe' && s.stripe?.secret_key && p.provider_ref) {
      const j = await (await fetch(`${STRIPE_BASE}/v1/checkout/sessions/${encodeURIComponent(p.provider_ref)}`, { headers: { Authorization: 'Bearer ' + s.stripe.secret_key } })).json();
      if (j.payment_status === 'paid') markPaid(pid, p.ref, 'stripe', j.amount_total, j.currency);
    }
  } catch (e) { console.error('Payment check failed:', e.message); }
}

async function startCheckout(req, res, pid, user, isSecret) {
  const s = getSettings(pid), b = await readBody(req);
  const provider = String(b.provider || '').toLowerCase();
  if (!['paystack', 'stripe'].includes(provider) || !s[provider]?.secret_key) return send(res, 400, { error: `${provider || 'A payment provider'} is not set up for this project. Add its keys in the console.` });
  const currency = String(b.currency || s.currency || 'NGN').toUpperCase();
  if (!/^[A-Z]{3}$/.test(currency)) return send(res, 400, { error: 'Bad currency' });
  let amount, items = null;
  if (Array.isArray(b.items) && b.items.length) { // the server prices the order from your own documents: customers can't change the price
    if (b.items.length > 100) return send(res, 400, { error: 'Too many items' });
    items = []; let total = 0;
    for (const it of b.items) {
      const colName = String(it.collection || 'products'), qty = Math.floor(Number(it.qty ?? 1));
      if (!NAME_RE.test(colName) || !NAME_RE.test(String(it.id || '')) || !(qty >= 1 && qty <= 1000)) return send(res, 400, { error: 'Each item needs an id and a quantity from 1 to 1000' });
      const d = db.prepare('SELECT data FROM docs WHERE project_id=? AND collection=? AND id=?').get(pid, colName, String(it.id));
      if (!d) return send(res, 400, { error: `Item not found: ${colName}/${it.id}` });
      const doc = JSON.parse(d.data), price = Number(doc.price);
      if (!(price > 0) || !Number.isFinite(price)) return send(res, 400, { error: `Item ${it.id} has no valid "price" field` });
      total += Math.round(price * 100) * qty;
      items.push({ collection: colName, id: String(it.id), name: doc.name ?? String(it.id), price, qty });
    }
    amount = total;
  } else {
    if (!isSecret) return send(res, 403, { error: 'Send items [{id, qty}] so the server can work out the price, or call this with the secret key from your own server.' });
    amount = Math.round(Number(b.amount) * 100);
  }
  if (!Number.isSafeInteger(amount) || amount < 1 || amount > 1e11) return send(res, 400, { error: 'Bad amount' });
  const email = String(b.email || user?.email || '').trim();
  if (provider === 'paystack' && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return send(res, 400, { error: 'Paystack needs the customer email' });
  let callback = ''; if (b.callback_url) {
    try { const u = new URL(String(b.callback_url)); if (!/^https?:$/.test(u.protocol)) throw 0; callback = u.href; } catch { return send(res, 400, { error: 'Bad callback_url' }); }
    const allowed = s.allowed_origins || [];
    if (!isSecret && allowed.length && !allowed.includes(new URL(callback).origin)) return send(res, 400, { error: 'callback_url must be one of your allowed websites' });
  }
  if (provider === 'stripe' && !callback) return send(res, 400, { error: 'Stripe needs callback_url (where to send the customer after paying)' });

  const ref = uid(), t = now(); let orderId = null;
  if (items) {
    orderId = uid();
    const od = { items, total: amount / 100, currency, status: 'pending', payment_ref: ref, provider, ...(user ? { _uid: user.id } : {}) };
    db.prepare('INSERT INTO docs VALUES (?,?,?,?,?,?)').run(pid, 'orders', orderId, JSON.stringify(od), t, t);
    broadcast(pid, 'orders', { type: 'added', doc: { id: orderId, ...od, _createdAt: t, _updatedAt: t } });
  }
  db.prepare('INSERT INTO payments (project_id,ref,provider,amount,currency,status,uid,email,order_id,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
    .run(pid, ref, provider, amount, currency, 'pending', user ? user.id : null, email || null, orderId, t);
  const failIt = (msg) => {
    db.prepare("UPDATE payments SET status='failed' WHERE project_id=? AND ref=?").run(pid, ref);
    if (orderId) { const o = db.prepare("SELECT data FROM docs WHERE project_id=? AND collection='orders' AND id=?").get(pid, orderId); if (o) db.prepare("UPDATE docs SET data=? WHERE project_id=? AND collection='orders' AND id=?").run(JSON.stringify({ ...JSON.parse(o.data), status: 'failed' }), pid, orderId); }
    return send(res, 502, { error: msg });
  };
  try {
    let url, providerRef;
    const meta = b.metadata && typeof b.metadata === 'object' && !Array.isArray(b.metadata) ? b.metadata : {};
    if (provider === 'paystack') {
      const r = await fetch(`${PAYSTACK_BASE}/transaction/initialize`, { method: 'POST', headers: { Authorization: 'Bearer ' + s.paystack.secret_key, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, amount, currency, reference: ref, ...(callback ? { callback_url: callback } : {}), metadata: { ...meta, order_id: orderId } }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || !j.status) return failIt(j.message || 'Paystack rejected the request');
      url = j.data.authorization_url; providerRef = j.data.reference;
    } else {
      const sep = callback.includes('?') ? '&' : '?';
      const form = new URLSearchParams({ mode: 'payment', 'line_items[0][price_data][currency]': currency.toLowerCase(), 'line_items[0][price_data][product_data][name]': String(b.description || 'Order').slice(0, 120),
        'line_items[0][price_data][unit_amount]': String(amount), 'line_items[0][quantity]': '1', success_url: callback + sep + 'mydb_ref=' + ref, cancel_url: String(b.cancel_url || callback),
        client_reference_id: ref, 'metadata[ref]': ref, ...(email ? { customer_email: email } : {}) });
      const r = await fetch(`${STRIPE_BASE}/v1/checkout/sessions`, { method: 'POST', headers: { Authorization: 'Bearer ' + s.stripe.secret_key, 'Content-Type': 'application/x-www-form-urlencoded' }, body: form });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || !j.url) return failIt(j.error?.message || 'Stripe rejected the request');
      url = j.url; providerRef = j.id;
    }
    db.prepare('UPDATE payments SET provider_ref=? WHERE project_id=? AND ref=?').run(providerRef, pid, ref);
    return send(res, 201, { ref, url, order_id: orderId, amount: amount / 100, currency });
  } catch (e) { return failIt('Could not reach ' + provider); }
}

// The provider calls this after a payment. Anyone can post to it, so the signature is checked before anything is believed.
async function paymentWebhook(req, res, provider, pid) {
  if (req.method !== 'POST') return send(res, 405, { error: 'POST only' });
  let raw; try { raw = await readRaw(req, 1_000_000); } catch { return send(res, 413, { error: 'Too large' }); }
  const s = getSettings(pid);
  try {
    let ref = null, amount = null, currency = null;
    if (provider === 'paystack') {
      const sk = s.paystack?.secret_key; if (!sk) return send(res, 400, { error: 'Paystack is not set up for this project' });
      if (!safeEqual(crypto.createHmac('sha512', sk).update(raw).digest('hex'), req.headers['x-paystack-signature'] || '')) return send(res, 401, { error: 'Bad signature' });
      const ev = JSON.parse(raw.toString());
      if (ev.event === 'charge.success') { ref = ev.data?.reference; amount = ev.data?.amount; currency = ev.data?.currency; }
    } else if (provider === 'stripe') {
      const wh = s.stripe?.webhook_secret; if (!wh) return send(res, 400, { error: 'Stripe webhook secret is not set for this project' });
      const hdr = String(req.headers['stripe-signature'] || ''), ts = /t=(\d+)/.exec(hdr)?.[1];
      const sigs = [...hdr.matchAll(/v1=([0-9a-f]+)/g)].map((m) => m[1]);
      if (!ts || Math.abs(now() / 1000 - Number(ts)) > 300) return send(res, 400, { error: 'Bad or old timestamp' });
      const want = crypto.createHmac('sha256', wh).update(ts + '.').update(raw).digest('hex');
      if (!sigs.some((x) => safeEqual(x, want))) return send(res, 401, { error: 'Bad signature' });
      const ev = JSON.parse(raw.toString()), o = ev.data?.object;
      if (['checkout.session.completed', 'checkout.session.async_payment_succeeded'].includes(ev.type) && o?.payment_status === 'paid') { ref = o.client_reference_id; amount = o.amount_total; currency = o.currency; }
    } else return send(res, 404, { error: 'Not found' });
    if (ref) markPaid(pid, String(ref), provider, amount, currency);
    return send(res, 200, { received: true });
  } catch { return send(res, 400, { error: 'Bad webhook' }); }
}

// ---------- request handler ----------
// Web files live in public/, or sit next to server.js if you upload everything into one flat folder
const FLAT = !fs.existsSync(path.join(__dirname, 'public'));
const PUBLIC_DIR = FLAT ? __dirname : path.join(__dirname, 'public');
const PUBLIC_FILES = new Set(['index.html', 'mydb.js', 'sw.js', 'manifest.webmanifest', 'mydb-icon-192.png', 'mydb-icon-512.png']);
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.webmanifest': 'application/manifest+json', '.png': 'image/png' };

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const parts = url.pathname.split('/').filter(Boolean);
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }

  const host = String(req.headers.host || '').split(':')[0].toLowerCase();
  if (SITES_DOMAIN && host.endsWith('.' + SITES_DOMAIN) && (req.method === 'GET' || req.method === 'HEAD')) return serveSite(res, url, ['s', host.slice(0, -SITES_DOMAIN.length - 1), ...parts]);
  if (parts[0] === 's' && parts[1] && (req.method === 'GET' || req.method === 'HEAD')) return serveSite(res, url, parts);

  // static files (dashboard + sdk)
  if (!['admin', 'v1', 'hooks', 's'].includes(parts[0])) {
    const file = url.pathname === '/' ? 'index.html' : parts.join('/');
    const full = path.join(PUBLIC_DIR, file);
    // flat layout (no public/ folder): only the two web files are ever served, never server.js and friends
    if (!full.startsWith(PUBLIC_DIR) || (FLAT && !PUBLIC_FILES.has(file)) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) return send(res, 404, { error: 'Not found' });
    res.writeHead(200, { 'Content-Type': MIME[path.extname(full)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    return res.end(fs.readFileSync(full));
  }

  // ----- admin API (password) -----
  if (parts[0] === 'admin') {
    const ak = 'admin' + clientIp(req);
    if (throttled(ak)) return send(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });
    if (!safeEqual(req.headers['x-admin-password'] || '', ADMIN_PASSWORD)) { markFail(ak); return send(res, 401, { error: 'Bad admin password' }); }
    if (parts[1] === 'config' && req.method === 'GET') return send(res, 200, { sitesDomain: SITES_DOMAIN });
    if (parts[1] === 'sync' && req.method === 'GET') return send(res, 200, sync.status());
    if (parts[1] === 'backups' && req.method === 'GET') return send(res, 200, listBackups());
    if (parts[1] === 'backups' && req.method === 'POST') { try { return send(res, 201, { name: makeBackup() }); } catch (e) { return send(res, 500, { error: e.message }); } }
    if (parts[1] === 'backup' && parts[2] === 'download' && req.method === 'GET') { await ensureAllFiles(); return streamFullBackup(res); }
    if (parts[1] === 'projects' && !parts[2]) {
      if (req.method === 'GET') return send(res, 200, db.prepare('SELECT id,name,api_key,secret_key,created_at FROM projects ORDER BY created_at DESC').all());
      if (req.method === 'POST') {
        const { name } = await readBody(req);
        if (!name) return send(res, 400, { error: 'name required' });
        const p = { id: uid(), name: String(name).slice(0, 100), api_key: 'mydb_' + crypto.randomBytes(24).toString('hex'), secret_key: newSecret(), created_at: now() };
        db.prepare('INSERT INTO projects (id,name,api_key,secret_key,created_at) VALUES (?,?,?,?,?)').run(p.id, p.name, p.api_key, p.secret_key, p.created_at);
        return send(res, 201, p);
      }
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'rules' && parts[4] === 'history' && req.method === 'GET') {
      if (!db.prepare('SELECT 1 FROM rules_history WHERE project_id=?').get(parts[2]))
        db.prepare('INSERT INTO rules_history (project_id,rules,created_at) VALUES (?,?,?)').run(parts[2], JSON.stringify(storedRules(parts[2]) || { '*': DEFAULT_RULES, files: FILE_DEFAULT }), now());
      if (parts[5]) { const h = db.prepare('SELECT rules FROM rules_history WHERE project_id=? AND id=?').get(parts[2], Number(parts[5])); return h ? send(res, 200, JSON.parse(h.rules)) : send(res, 404, { error: 'Not found' }); }
      return send(res, 200, db.prepare('SELECT id,created_at FROM rules_history WHERE project_id=? ORDER BY id DESC LIMIT 30').all(parts[2]));
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'rules' && parts[4] === 'test' && req.method === 'POST') {
      const b = await readBody(req), c = String(b.collection || '').trim();
      if (c !== '*' && !NAME_RE.test(c)) return send(res, 400, { error: 'Enter a collection name (or files)' });
      if (!OPS.includes(b.op)) return send(res, 400, { error: 'Bad operation' });
      const lvl = rulesFor(parts[2], c, b.rules && typeof b.rules === 'object' && !Array.isArray(b.rules) ? b.rules : null)[b.op];
      const ok = allow(lvl, b.who === 'anon' ? null : { id: 'u1' }, b.op === 'create' ? undefined : b.who === 'owner' ? 'u1' : 'u2');
      const why = { public: 'Anyone with your public key can do this.', auth: 'Only signed-in users can do this.', owner: 'Only the signed-in user who created the document can do this.', none: 'Only your secret key (servers) can do this.' }[lvl];
      return send(res, 200, { allowed: ok, level: lvl, why });
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'apps') {
      if (req.method === 'GET') return send(res, 200, db.prepare('SELECT id,name,origin,created_at FROM apps WHERE project_id=? ORDER BY created_at DESC').all(parts[2]));
      if (req.method === 'POST') {
        const b = await readBody(req), name = String(b.name || '').trim().slice(0, 60); let origin = '';
        if (!name) return send(res, 400, { error: 'Give your app a name' });
        if (String(b.url || '').trim()) { try { const u = new URL(/^https?:/.test(b.url.trim()) ? b.url.trim() : 'https://' + b.url.trim()); origin = u.origin; } catch { return send(res, 400, { error: 'That link is not valid' }); } }
        const a = { id: uid(), name, origin, created_at: now() };
        db.prepare('INSERT INTO apps (id,project_id,name,origin,created_at) VALUES (?,?,?,?,?)').run(a.id, parts[2], a.name, a.origin, a.created_at);
        if (origin) { const st = getSettings(parts[2]); st.allowed_origins = [...new Set([...(st.allowed_origins || []), origin])];
          db.prepare('INSERT INTO settings VALUES (?,?) ON CONFLICT(project_id) DO UPDATE SET data=excluded.data').run(parts[2], JSON.stringify(st)); }
        return send(res, 201, a);
      }
      if (req.method === 'DELETE' && parts[4]) {
        const a = db.prepare('SELECT origin FROM apps WHERE project_id=? AND id=?').get(parts[2], parts[4]);
        db.prepare('DELETE FROM apps WHERE project_id=? AND id=?').run(parts[2], parts[4]);
        if (a?.origin && !db.prepare('SELECT 1 FROM apps WHERE project_id=? AND origin=?').get(parts[2], a.origin)) {
          const st = getSettings(parts[2]); st.allowed_origins = (st.allowed_origins || []).filter((o) => o !== a.origin);
          db.prepare('INSERT INTO settings VALUES (?,?) ON CONFLICT(project_id) DO UPDATE SET data=excluded.data').run(parts[2], JSON.stringify(st));
        }
        return send(res, 200, { deleted: true });
      }
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'sites') {
      if (req.method === 'GET') return send(res, 200, db.prepare('SELECT slug,files,bytes,updated_at FROM sites WHERE project_id=? ORDER BY updated_at DESC').all(parts[2]));
      if (req.method === 'POST') {
        const slug = String(url.searchParams.get('slug') || '').toLowerCase();
        if (!/^[a-z0-9][a-z0-9-]{1,38}$/.test(slug)) return send(res, 400, { error: 'Site name: 2 to 39 letters, numbers or dashes' });
        const ex = db.prepare('SELECT project_id FROM sites WHERE slug=?').get(slug);
        if (ex && ex.project_id !== parts[2]) return send(res, 409, { error: 'That site name is taken. Pick another.' });
        let buf, files; try { buf = await readRaw(req, SITE_MAX + 1048576); files = unzip(buf); } catch (e) { return send(res, 400, { error: e.message }); }
        db.exec('BEGIN');
        try {
          db.prepare('DELETE FROM site_files WHERE slug=?').run(slug);
          const ins = db.prepare('INSERT OR REPLACE INTO site_files (slug,path,data) VALUES (?,?,?)'); let bytes = 0;
          for (const [n, d] of files) { ins.run(slug, n, d); bytes += d.length; }
          db.prepare('INSERT INTO sites (slug,project_id,files,bytes,updated_at) VALUES (?,?,?,?,?) ON CONFLICT(slug) DO UPDATE SET files=excluded.files,bytes=excluded.bytes,updated_at=excluded.updated_at').run(slug, parts[2], files.length, bytes, now());
          db.exec('COMMIT');
        } catch (e) { db.exec('ROLLBACK'); return send(res, 500, { error: e.message }); }
        return send(res, 201, { slug, files: files.length });
      }
      if (req.method === 'DELETE' && parts[4]) {
        if (db.prepare('SELECT 1 FROM sites WHERE slug=? AND project_id=?').get(parts[4], parts[2])) { db.prepare('DELETE FROM site_files WHERE slug=?').run(parts[4]); db.prepare('DELETE FROM sites WHERE slug=?').run(parts[4]); }
        return send(res, 200, { deleted: true });
      }
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'users' && req.method === 'POST') {
      const b = await readBody(req), em = String(b.email || '').trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) return send(res, 400, { error: 'Invalid email' });
      if (String(b.password || '').length < 8 || String(b.password).length > 200) return send(res, 400, { error: 'Password must be 8 to 200 characters' });
      if (db.prepare('SELECT 1 FROM users WHERE project_id=? AND email=?').get(parts[2], em)) return send(res, 409, { error: 'Email already registered' });
      const id = uid(); db.prepare('INSERT INTO users (project_id,id,email,password,name,email_verified,created_at) VALUES (?,?,?,?,?,1,?)').run(parts[2], id, em, await hashPw(b.password), String(b.name || '').slice(0, 100) || null, now());
      return send(res, 201, { id, email: em });
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'users' && parts[4] && req.method === 'PATCH') {
      const b = await readBody(req);
      if (!db.prepare('SELECT 1 FROM users WHERE project_id=? AND id=?').get(parts[2], parts[4])) return send(res, 404, { error: 'User not found' });
      if (b.disabled !== undefined) db.prepare('UPDATE users SET disabled=?, tv=tv+1 WHERE project_id=? AND id=?').run(b.disabled ? 1 : 0, parts[2], parts[4]);
      if (b.password !== undefined) {
        if (String(b.password).length < 8 || String(b.password).length > 200) return send(res, 400, { error: 'Password must be 8 to 200 characters' });
        db.prepare('UPDATE users SET password=?, tv=tv+1 WHERE project_id=? AND id=?').run(await hashPw(b.password), parts[2], parts[4]);
      }
      return send(res, 200, { updated: true });
    }
    if (parts[1] === 'projects' && parts[2] && !parts[3] && req.method === 'PATCH') {
      const n = String((await readBody(req)).name || '').trim().slice(0, 100);
      if (!n) return send(res, 400, { error: 'name required' });
      db.prepare('UPDATE projects SET name=? WHERE id=?').run(n, parts[2]); return send(res, 200, { name: n });
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'rules') {
      if (req.method === 'GET') return send(res, 200, storedRules(parts[2]) || { '*': DEFAULT_RULES, files: FILE_DEFAULT });
      if (req.method === 'PUT') {
        const r = await readBody(req);
        if (!r || typeof r !== 'object' || Array.isArray(r)) return send(res, 400, { error: 'Rules must be a JSON object' });
        for (const [c, ops] of Object.entries(r)) {
          if (c !== '*' && !NAME_RE.test(c)) return send(res, 400, { error: `Bad collection name: ${c}` });
          if (!ops || typeof ops !== 'object') return send(res, 400, { error: `Rules for "${c}" must be an object` });
          for (const [op, lvl] of Object.entries(ops)) if (!OPS.includes(op) || !LEVELS.includes(lvl)) return send(res, 400, { error: `Bad rule ${c}.${op}=${lvl}. Operations: ${OPS.join(', ')}. Levels: ${LEVELS.join(', ')}` });
        }
        db.prepare('INSERT INTO rules VALUES (?,?) ON CONFLICT(project_id) DO UPDATE SET rules=excluded.rules').run(parts[2], JSON.stringify(r));
        const lastR = db.prepare('SELECT rules FROM rules_history WHERE project_id=? ORDER BY id DESC LIMIT 1').get(parts[2]);
        if (!lastR || lastR.rules !== JSON.stringify(r)) db.prepare('INSERT INTO rules_history (project_id,rules,created_at) VALUES (?,?,?)').run(parts[2], JSON.stringify(r), now());
        return send(res, 200, r);
      }
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'settings') {
      const old = getSettings(parts[2]);
      if (req.method === 'GET') return send(res, 200, maskSettings(old, req, parts[2]));
      if (req.method === 'PUT') {
        let clean; try { clean = cleanSettings(await readBody(req), old); } catch (e) { return send(res, 400, { error: e.message }); }
        db.prepare('INSERT INTO settings VALUES (?,?) ON CONFLICT(project_id) DO UPDATE SET data=excluded.data').run(parts[2], JSON.stringify(clean));
        return send(res, 200, maskSettings(clean, req, parts[2]));
      }
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'usage' && req.method === 'GET') {
      const since = new Date(Date.now() - 29 * 86400000).toISOString().slice(0, 10), one = (q) => db.prepare(q).get(parts[2]);
      return send(res, 200, { rows: db.prepare('SELECT day,kind,reads,writes,deletes FROM usage WHERE project_id=? AND day>=? ORDER BY day').all(parts[2], since),
        totals: { docs: one('SELECT COUNT(*) c FROM docs WHERE project_id=?').c, dbBytes: one('SELECT COALESCE(SUM(LENGTH(data)),0) c FROM docs WHERE project_id=?').c,
          users: one('SELECT COUNT(*) c FROM users WHERE project_id=?').c, files: one('SELECT COUNT(*) c FROM files WHERE project_id=?').c, bytes: one('SELECT COALESCE(SUM(size),0) c FROM files WHERE project_id=?').c } });
    }
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'users' && req.method === 'GET')
      return send(res, 200, db.prepare('SELECT id,email,phone,name,disabled,created_at FROM users WHERE project_id=? ORDER BY created_at DESC').all(parts[2]));
    if (parts[1] === 'projects' && parts[2] && parts[3] === 'users' && parts[4] && req.method === 'DELETE') {
      db.prepare('DELETE FROM users WHERE project_id=? AND id=?').run(parts[2], parts[4]);
      return send(res, 200, { deleted: true });
    }
    if (parts[1] === 'projects' && parts[2] && req.method === 'DELETE') {
      db.prepare('DELETE FROM site_files WHERE slug IN (SELECT slug FROM sites WHERE project_id=?)').run(parts[2]);
      db.prepare('DELETE FROM docs WHERE project_id=?').run(parts[2]);
      db.prepare('DELETE FROM users WHERE project_id=?').run(parts[2]);
      for (const t of ['rules', 'settings', 'identities', 'phone_codes', 'phone_sends', 'payments', 'usage', 'rules_history', 'apps', 'sites']) db.prepare(`DELETE FROM ${t} WHERE project_id=?`).run(parts[2]);
      db.prepare('DELETE FROM files WHERE project_id=?').run(parts[2]);
      fs.rmSync(path.join(FILES_DIR, parts[2]), { recursive: true, force: true });
      sync.deleteProject(parts[2]);
      db.prepare('DELETE FROM projects WHERE id=?').run(parts[2]);
      return send(res, 200, { deleted: true });
    }
    return send(res, 404, { error: 'Not found' });
  }

  if (parts[0] === 'hooks' && parts[1] && parts[2] && NAME_RE.test(parts[2])) return paymentWebhook(req, res, parts[1], parts[2]);
  if (parts[0] === 'v1' && parts[1] === 'auth' && parts[2] === 'github' && parts[3] === 'callback' && req.method === 'GET') return githubCallback(req, res, url);

  // ----- data API: public API key (rules apply) or secret key (full access, server-side only) -----
  const key = req.headers['x-api-key'] || url.searchParams.get('key');
  let project = key && db.prepare('SELECT id FROM projects WHERE api_key=?').get(key);
  let isSecret = false;
  if (!project && key) { project = db.prepare('SELECT id FROM projects WHERE secret_key=?').get(key); isSecret = !!project; }
  if (!project) return send(res, 401, { error: 'Invalid API key' });
  const pid = project.id;
  const origin = req.headers.origin, allowedOrigins = getSettings(pid).allowed_origins || [];
  if (!isSecret && origin && allowedOrigins.length && !allowedOrigins.includes(origin) && origin !== baseUrl(req) && !siteOrigin(origin, pid)) return send(res, 403, { error: `Origin ${origin} is not allowed for this project. Add it to allowed_origins in the console.` });
  const [, col, id, extra] = parts;
  if (col) res.on('finish', () => { try { track(pid, col === 'auth' ? 'auth' : col === 'files' ? 'files' : 'db', req.method); } catch {} });
  const tokenStr = (req.headers.authorization || '').replace(/^Bearer /, '') || url.searchParams.get('token') || '';
  const tokData = tokenStr && verify(tokenStr, pid);
  const userRec = tokData ? db.prepare('SELECT id,email,phone,name,photo,tv,disabled FROM users WHERE project_id=? AND id=?').get(pid, tokData.sub) : null;
  const user = userRec && !userRec.disabled && (tokData.tv || 0) === userRec.tv ? userRec : null; // revoked tokens stop working
  const rules = col ? rulesFor(pid, col) : null;
  const ok = (op, owner) => isSecret || allow(rules[op], user, owner);
  const deny = () => send(res, user ? 403 : 401, { error: user ? 'Not allowed by security rules' : 'Sign in required' });

  if (!col) { // list collections (secret key only)
    if (!isSecret) return send(res, 403, { error: 'Secret key required' });
    const rows = db.prepare('SELECT collection, COUNT(*) AS count FROM docs WHERE project_id=? GROUP BY collection ORDER BY collection').all(pid);
    return send(res, 200, rows.map((r) => ({ name: r.collection, count: r.count })));
  }
  // ----- user auth -----
  if (col === 'auth') {
    if (id === 'signup' && req.method === 'POST') {
      if (overLimit('signup:' + pid + ':' + clientIp(req), getSettings(pid).signup_per_hour || 60, 3600000)) return send(res, 429, { error: 'Too many sign-ups from this address. Try again later.' });
      const { email, password } = await readBody(req);
      const em = String(email || '').trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) return send(res, 400, { error: 'Invalid email' });
      if (String(password || '').length < 8 || String(password).length > 200) return send(res, 400, { error: 'Password must be 8 to 200 characters' });
      if (db.prepare('SELECT 1 FROM users WHERE project_id=? AND email=?').get(pid, em)) return send(res, 409, { error: 'Email already registered' });
      const u = { id: uid(), email: em };
      db.prepare('INSERT INTO users (project_id,id,email,password,created_at) VALUES (?,?,?,?,?)').run(pid, u.id, em, await hashPw(password), now());
      return send(res, 201, { user: u, token: sign(pid, u.id) });
    }
    if (id === 'login' && req.method === 'POST') {
      const { email, password } = await readBody(req);
      const em = String(email || '').trim().toLowerCase(), tk = pid + em + clientIp(req);
      if (throttled(tk)) return send(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });
      const u = db.prepare('SELECT * FROM users WHERE project_id=? AND email=?').get(pid, em);
      if (!u || !u.password || !(await checkPw(String(password || '').slice(0, 200), u.password))) { markFail(tk); return send(res, 401, { error: 'Wrong email or password' }); }
      if (u.disabled) return send(res, 403, { error: 'This account is disabled' });
      return send(res, 200, issue(pid, u));
    }
    if (id === 'me' && req.method === 'GET') return user ? send(res, 200, userRow(user)) : send(res, 401, { error: 'Not signed in' });
    if (id === 'config' && req.method === 'GET') { // which sign-in methods are on (public info)
      const s = getSettings(pid);
      return send(res, 200, { google: s.google ? { client_id: s.google.client_id } : null, github: !!s.github?.client_id, phone: !!(s.phone?.provider || s.phone?.dev_mode) });
    }
    if (id === 'google' && req.method === 'POST') {
      const s = getSettings(pid); if (!s.google?.client_id) return send(res, 400, { error: 'Google login is not enabled for this project' });
      const { id_token } = await readBody(req);
      let p; try { p = await verifyGoogle(id_token, s.google.client_id); } catch (e) { return send(res, 401, { error: e.message }); }
      const u = findOrCreateUser(pid, 'google', p.sub, { email: p.email, emailVerified: p.email_verified === true || p.email_verified === 'true', name: p.name, photo: p.picture });
      return send(res, 200, issue(pid, u));
    }
    if (id === 'github' && extra === 'start' && req.method === 'GET') { // browser is sent here, then on to GitHub
      const s = getSettings(pid); if (!s.github?.client_id) return send(res, 400, { error: 'GitHub login is not enabled for this project' });
      let redirect; try { redirect = new URL(url.searchParams.get('redirect') || ''); } catch { return send(res, 400, { error: 'Bad redirect URL' }); }
      if (!(s.allowed_origins || []).includes(redirect.origin)) return send(res, 400, { error: `Origin ${redirect.origin} is not allowed. Add it to allowed_origins in the console.` });
      redirect.hash = '';
      const n = crypto.randomBytes(16).toString('hex');
      const state = signState({ pid, redirect: redirect.href, n, exp: now() + 600000 });
      const secure = baseUrl(req).startsWith('https') ? '; Secure' : '';
      res.writeHead(302, { 'Set-Cookie': `mydb_gh=${n}; Path=/v1/auth/github; Max-Age=600; HttpOnly; SameSite=Lax${secure}`,
        Location: `${GITHUB_BASE}/login/oauth/authorize?` + new URLSearchParams({ client_id: s.github.client_id, redirect_uri: baseUrl(req) + '/v1/auth/github/callback', scope: 'read:user user:email', state }) });
      return res.end();
    }
    if (id === 'phone' && req.method === 'POST' && (extra === 'send' || extra === 'verify')) {
      const ph = getSettings(pid).phone; if (!ph || !(ph.provider || ph.dev_mode)) return send(res, 400, { error: 'Phone login is not enabled for this project' });
      const { phone, code } = await readBody(req);
      if (!/^\+[1-9]\d{7,14}$/.test(String(phone || ''))) return send(res, 400, { error: 'Phone must be in international format, like +15551234567' });
      if (extra === 'send') {
        if (overLimit('ip:' + clientIp(req), 20, 3600000)) return send(res, 429, { error: 'Too many requests. Try again later.' });
        db.prepare('DELETE FROM phone_sends WHERE ts < ?').run(now() - 2 * 86400000);
        if (db.prepare('SELECT COUNT(*) c FROM phone_sends WHERE project_id=? AND phone=? AND ts>?').get(pid, phone, now() - 3600000).c >= 5) return send(res, 429, { error: 'Too many codes for this number. Try again in an hour.' });
        if (db.prepare('SELECT COUNT(*) c FROM phone_sends WHERE project_id=? AND ts>?').get(pid, now() - 86400000).c >= (ph.daily_limit || 100)) return send(res, 429, { error: 'Daily SMS limit reached.' });
        const c = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
        try { await sendSms(ph, phone, `Your verification code is ${c}`); } catch (e) { return send(res, 502, { error: e.message }); }
        db.prepare('INSERT INTO phone_sends VALUES (?,?,?)').run(pid, phone, now());
        db.prepare('INSERT OR REPLACE INTO phone_codes VALUES (?,?,?,?,0)').run(pid, phone, codeHash(pid, phone, c), now() + 600000);
        return send(res, 200, { sent: true });
      }
      const row_ = db.prepare('SELECT * FROM phone_codes WHERE project_id=? AND phone=?').get(pid, phone);
      if (!row_ || row_.expires < now()) return send(res, 400, { error: 'Code expired. Request a new one.' });
      if (row_.attempts >= 5) { db.prepare('DELETE FROM phone_codes WHERE project_id=? AND phone=?').run(pid, phone); return send(res, 429, { error: 'Too many wrong attempts. Request a new code.' }); }
      db.prepare('UPDATE phone_codes SET attempts=attempts+1 WHERE project_id=? AND phone=?').run(pid, phone);
      if (!safeEqual(codeHash(pid, phone, String(code || '')), row_.hash)) return send(res, 401, { error: 'Wrong code' });
      db.prepare('DELETE FROM phone_codes WHERE project_id=? AND phone=?').run(pid, phone);
      return send(res, 200, issue(pid, findOrCreateUser(pid, 'phone', phone, { phone })));
    }
    return send(res, 404, { error: 'Not found' });
  }

  // ----- payments -----
  if (col === 'payments') {
    if (!id && req.method === 'GET') {
      if (!isSecret && !user) return deny();
      const q = 'SELECT * FROM payments WHERE project_id=?' + (isSecret ? '' : ' AND uid=?') + ' ORDER BY created_at DESC LIMIT 200';
      return send(res, 200, db.prepare(q).all(...(isSecret ? [pid] : [pid, user.id])).map(payRow));
    }
    if (id === 'initialize' && req.method === 'POST') return ok('create', undefined) ? startCheckout(req, res, pid, user, isSecret) : deny();
    if (id && NAME_RE.test(id)) {
      let p = db.prepare('SELECT * FROM payments WHERE project_id=? AND ref=?').get(pid, id);
      if (!p) return send(res, 404, { error: 'Not found' });
      if (!ok('read', p.uid ?? null)) return deny();
      if (!extra && req.method === 'GET') return send(res, 200, payRow(p));
      if (extra === 'verify' && req.method === 'POST') { await refreshPayment(pid, p); p = db.prepare('SELECT * FROM payments WHERE project_id=? AND ref=?').get(pid, id); return send(res, 200, payRow(p)); }
    }
    return send(res, 404, { error: 'Not found' });
  }

  // ----- file storage -----
  if (col === 'files') {
    const dir = path.join(FILES_DIR, pid);
    if (!id && req.method === 'GET') { // secret key: all files. Signed-in user: their own files.
      if (!isSecret && !user) return deny();
      const q = 'SELECT id,name,type,size,created_at,uid FROM files WHERE project_id=?' + (isSecret ? '' : ' AND uid=?') + ' ORDER BY created_at DESC LIMIT 1000';
      return send(res, 200, db.prepare(q).all(...(isSecret ? [pid] : [pid, user.id])));
    }
    if (!id && req.method === 'POST') { // raw body upload: POST /v1/files?name=photo.png  (Content-Type = file type)
      if (!ok('create', undefined)) return deny();
      const name = path.basename(url.searchParams.get('name') || 'file').slice(0, 200);
      const type = String(req.headers['content-type'] || 'application/octet-stream').split(';')[0].trim().toLowerCase();
      let buf; try { buf = await readRaw(req, MAX_FILE_MB * 1024 * 1024); } catch (e) { return send(res, 413, { error: `File too large (max ${MAX_FILE_MB} MB)` }); }
      if (!buf.length) return send(res, 400, { error: 'Empty file' });
      const f = { id: uid(), name, type, size: buf.length, created_at: now() };
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, f.id), buf);
      sync.putFile(pid, f.id);
      db.prepare('INSERT INTO files (project_id,id,name,type,size,created_at,uid) VALUES (?,?,?,?,?,?,?)').run(pid, f.id, f.name, f.type, f.size, f.created_at, user ? user.id : null);
      return send(res, 201, { ...f, url: `/v1/files/${f.id}` });
    }
    if (id && !NAME_RE.test(id)) return send(res, 400, { error: 'Invalid id' });
    const f = id && db.prepare('SELECT * FROM files WHERE project_id=? AND id=?').get(pid, id);
    if (id && !f) return send(res, 404, { error: 'Not found' });
    if (id && req.method === 'GET') {
      if (!ok('read', f.uid ?? null)) return deny();
      if (!fs.existsSync(path.join(dir, id)) && !(await sync.fetchFile(pid, id))) return send(res, 404, { error: 'File data not found' });
      res.writeHead(200, { 'Content-Type': SAFE_INLINE.has(f.type) ? f.type : 'application/octet-stream', 'Content-Length': f.size,
        'Content-Disposition': `${SAFE_INLINE.has(f.type) ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(f.name)}`,
        'X-Content-Type-Options': 'nosniff', ...CORS });
      return fs.createReadStream(path.join(dir, id)).pipe(res);
    }
    if (id && req.method === 'DELETE') {
      if (!ok('delete', f.uid ?? null)) return deny();
      db.prepare('DELETE FROM files WHERE project_id=? AND id=?').run(pid, id);
      fs.rmSync(path.join(dir, id), { force: true });
      sync.deleteFile(pid, id);
      return send(res, 200, { deleted: true });
    }
    return send(res, 404, { error: 'Not found' });
  }

  if (!NAME_RE.test(col)) return send(res, 400, { error: 'Invalid collection name' });

  if (id === 'stream' && req.method === 'GET') { // realtime (token via ?token= because EventSource can't set headers)
    if (!isSecret && !allow(rules.read, user, undefined)) return deny();
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', ...CORS });
    res.write(': connected\n\n');
    const k = `${pid}/${col}`, l = { res, uid: user ? user.id : null, lvl: rules.read, secret: isSecret };
    if (!listeners.has(k)) listeners.set(k, new Set());
    listeners.get(k).add(l);
    const ping = setInterval(() => res.write(': ping\n\n'), 25000);
    req.on('close', () => { clearInterval(ping); listeners.get(k)?.delete(l); });
    return;
  }

  if (!id) {
    if (req.method === 'GET') { // list + filter: ?limit=&offset=&order=asc|desc&field=value
      if (!ok('read', undefined)) return deny();
      const limit = Math.min(parseInt(url.searchParams.get('limit')) || 100, 1000);
      const offset = parseInt(url.searchParams.get('offset')) || 0;
      const order = url.searchParams.get('order') === 'asc' ? 'ASC' : 'DESC';
      let sql = 'SELECT * FROM docs WHERE project_id=? AND collection=?'; const args = [pid, col];
      if (!isSecret && rules.read === 'owner') { sql += " AND json_extract(data, '$._uid') = ?"; args.push(user.id); }
      for (const [f, v] of url.searchParams) {
        if (['limit', 'offset', 'order', 'key', 'token'].includes(f)) continue;
        if (!NAME_RE.test(f)) return send(res, 400, { error: 'Invalid filter field' });
        ensureIndex(f);
        sql += ` AND json_extract(data, '$.${f}') = ?`; args.push(v === 'true' ? 1 : v === 'false' ? 0 : isNaN(v) || v === '' ? v : Number(v));
      }
      sql += ` ORDER BY created_at ${order} LIMIT ? OFFSET ?`; args.push(limit, offset);
      return send(res, 200, db.prepare(sql).all(...args).map(row));
    }
    if (req.method === 'POST') { // create
      if (!ok('create', undefined)) return deny();
      const body = await readBody(req);
      const docId = body.id ? String(body.id) : uid(); delete body.id;
      if (!isSecret) delete body._uid;
      if (user && body._uid === undefined) body._uid = user.id; // remember who owns it
      if (!NAME_RE.test(docId)) return send(res, 400, { error: 'Invalid id' });
      if (db.prepare('SELECT 1 FROM docs WHERE project_id=? AND collection=? AND id=?').get(pid, col, docId)) return send(res, 409, { error: 'id already exists' });
      const t = now();
      db.prepare('INSERT INTO docs VALUES (?,?,?,?,?,?)').run(pid, col, docId, JSON.stringify(body), t, t);
      const doc = { id: docId, ...body, _createdAt: t, _updatedAt: t };
      broadcast(pid, col, { type: 'added', doc });
      return send(res, 201, doc);
    }
  } else if (!extra) {
    const existing = db.prepare('SELECT * FROM docs WHERE project_id=? AND collection=? AND id=?').get(pid, col, id);
    const prev = existing ? JSON.parse(existing.data) : null;
    const owner = prev ? (prev._uid ?? null) : undefined;
    if (req.method === 'GET') {
      if (!existing) return send(res, 404, { error: 'Not found' });
      return ok('read', owner) ? send(res, 200, row(existing)) : deny();
    }
    if (req.method === 'PUT' || req.method === 'PATCH') { // PUT replaces, PATCH merges, both upsert
      if (!ok(existing ? 'update' : 'create', owner)) return deny();
      const body = await readBody(req); delete body.id;
      if (!isSecret) delete body._uid;
      const t = now();
      const data = req.method === 'PATCH' && prev ? { ...prev, ...body } : body;
      if (prev && !isSecret) { if (prev._uid !== undefined) data._uid = prev._uid; else delete data._uid; }
      if (!prev && user && data._uid === undefined) data._uid = user.id;
      if (existing) db.prepare('UPDATE docs SET data=?, updated_at=? WHERE project_id=? AND collection=? AND id=?').run(JSON.stringify(data), t, pid, col, id);
      else { if (!NAME_RE.test(id)) return send(res, 400, { error: 'Invalid id' }); db.prepare('INSERT INTO docs VALUES (?,?,?,?,?,?)').run(pid, col, id, JSON.stringify(data), t, t); }
      const doc = { id, ...data, _createdAt: existing ? existing.created_at : t, _updatedAt: t };
      broadcast(pid, col, { type: existing ? 'modified' : 'added', doc });
      return send(res, 200, doc);
    }
    if (req.method === 'DELETE') {
      if (!existing) return send(res, 404, { error: 'Not found' });
      if (!ok('delete', owner)) return deny();
      db.prepare('DELETE FROM docs WHERE project_id=? AND collection=? AND id=?').run(pid, col, id);
      broadcast(pid, col, { type: 'removed', doc: { id, _uid: prev._uid } });
      return send(res, 200, { deleted: true });
    }
  }
  return send(res, 404, { error: 'Not found' });
}

http.createServer((req, res) => {
  res.on('finish', () => { if (req.method !== 'GET' && req.method !== 'OPTIONS' && res.statusCode < 400) sync.dirty(); });
  handle(req, res).catch((e) => send(res, e.message === 'Invalid JSON' || e.message === 'Body too large' ? 400 : 500, { error: e.message }));
}).listen(PORT, () => {
  console.log(`MyDB running on http://localhost:${PORT}`);
  sync.start({ snapshot });
  backupTick(); setInterval(backupTick, 3600000); // snapshot on start, then check hourly
});
