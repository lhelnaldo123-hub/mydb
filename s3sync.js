// Cloud sync: keeps a copy of the database, uploaded files and signing key in any S3-compatible storage
// (Cloudflare R2, Backblaze B2, AWS S3, ...). Lets MyDB run on hosts whose disk is wiped on restart (e.g. Render free).
// Zero dependencies: requests are signed with AWS Signature V4 using node:crypto.
//
// Env: S3_ENDPOINT (https://<account>.r2.cloudflarestorage.com), S3_BUCKET, S3_ACCESS_KEY, S3_SECRET_KEY,
//      S3_REGION (default "auto"), S3_PREFIX (default "mydb/"), S3_SYNC_SECONDS (default 10),
//      S3_ENCRYPT_KEY (optional but recommended: everything is encrypted with AES-256-GCM before upload),
//      S3_HISTORY_KEEP (daily history copies to keep, default 14)
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { promisify } = require('node:util');
const gzip = promisify(zlib.gzip), gunzip = promisify(zlib.gunzip);

const env = process.env;
const cfg = {
  endpoint: (env.S3_ENDPOINT || '').replace(/\/$/, ''), bucket: env.S3_BUCKET, key: env.S3_ACCESS_KEY, secret: env.S3_SECRET_KEY,
  region: env.S3_REGION || 'auto', prefix: env.S3_PREFIX === undefined ? 'mydb/' : env.S3_PREFIX,
};
if (cfg.prefix && !cfg.prefix.endsWith('/')) cfg.prefix += '/';
const enabled = !!(cfg.endpoint && cfg.bucket && cfg.key && cfg.secret);
const DATA_DIR = env.DATA_DIR || path.join(__dirname, 'data');
const FILES_DIR = path.join(DATA_DIR, 'files');
const DB_FILE = path.join(DATA_DIR, 'mydb.sqlite');
const SECRET_FILE = path.join(DATA_DIR, 'secret.key');
const SYNC_SEC = Number(env.S3_SYNC_SECONDS) || 10;
const RETRY_MS = Number(env.S3_RETRY_MS) || 1000;
const HISTORY_KEEP = Math.max(1, Number(env.S3_HISTORY_KEEP) || 14);

// ---------- optional client-side encryption: the storage provider only ever sees scrambled bytes ----------
const ENC_PW = env.S3_ENCRYPT_KEY || '';
const MAGIC = Buffer.from('MDB1');
let encKey = null;
const getKey = () => encKey || (encKey = crypto.scryptSync(ENC_PW, 'mydb-sync-v1', 32));
function seal(buf) {
  if (!ENC_PW) return buf;
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', getKey(), iv);
  const ct = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([MAGIC, iv, c.getAuthTag(), ct]);
}
function unseal(buf) {
  const encrypted = buf.length >= 32 && buf.subarray(0, 4).equals(MAGIC);
  if (!encrypted) { if (ENC_PW) throw new Error('Found an unencrypted backup but S3_ENCRYPT_KEY is set'); return buf; }
  if (!ENC_PW) throw new Error('Backup is encrypted: set S3_ENCRYPT_KEY to the same value used when it was saved');
  try { const d = crypto.createDecipheriv('aes-256-gcm', getKey(), buf.subarray(4, 16)); d.setAuthTag(buf.subarray(16, 32)); return Buffer.concat([d.update(buf.subarray(32)), d.final()]); }
  catch { throw new Error('Could not decrypt backup: S3_ENCRYPT_KEY is wrong or the data was altered'); }
}

// ---------- AWS Signature V4 ----------
const sha256 = (d) => crypto.createHash('sha256').update(d).digest('hex');
const hmac = (k, d, enc) => crypto.createHmac('sha256', k).update(d).digest(enc);
const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
function signV4({ method, host, canonicalPath, query = {}, headers = {}, payloadHash, region, service = 's3', accessKey, secretKey, amzDate }) {
  const date = amzDate.slice(0, 8);
  const all = { ...headers, host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amzDate };
  const lower = {}; for (const [k, v] of Object.entries(all)) lower[k.toLowerCase()] = String(v).trim().replace(/\s+/g, ' ');
  const names = Object.keys(lower).sort();
  const canonQuery = Object.keys(query).sort().map((k) => `${enc(k)}=${enc(query[k])}`).join('&');
  const signedHeaders = names.join(';');
  const canonReq = [method, canonicalPath, canonQuery, names.map((n) => `${n}:${lower[n]}\n`).join(''), signedHeaders, payloadHash].join('\n');
  const scope = `${date}/${region}/${service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonReq)].join('\n');
  const k = hmac(hmac(hmac(hmac('AWS4' + secretKey, date), region), service), 'aws4_request');
  return `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${hmac(k, toSign, 'hex')}`;
}

async function s3(method, key, { body, query = {} } = {}) {
  const u = new URL(cfg.endpoint);
  const canonicalPath = u.pathname.replace(/\/$/, '') + '/' + [cfg.bucket, ...(key ? key.split('/') : [])].map(enc).join('/');
  const buf = body ? Buffer.from(body) : Buffer.alloc(0);
  const payloadHash = sha256(buf);
  const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
  const authorization = signV4({ method, host: u.host, canonicalPath, query, payloadHash, region: cfg.region, accessKey: cfg.key, secretKey: cfg.secret, amzDate });
  const qs = Object.keys(query).sort().map((k) => `${enc(k)}=${enc(query[k])}`).join('&');
  const res = await fetch(u.origin + canonicalPath + (qs ? '?' + qs : ''), {
    method, headers: { 'x-amz-date': amzDate, 'x-amz-content-sha256': payloadHash, Authorization: authorization },
    body: method === 'PUT' ? buf : undefined,
  });
  return { status: res.status, buf: Buffer.from(await res.arrayBuffer()) };
}
const fail = (what, r) => new Error(`${what} failed (HTTP ${r.status}): ${r.buf.toString().slice(0, 160)}`);
async function put(key, body) { const r = await s3('PUT', key, { body: seal(Buffer.from(body)) }); if (r.status >= 300) throw fail('Upload', r); }
async function get(key) { const r = await s3('GET', key); if (r.status === 404) return null; if (r.status >= 300) throw fail('Download', r); return unseal(r.buf); }
async function del(key) { const r = await s3('DELETE', key); if (r.status >= 300 && r.status !== 404) throw fail('Delete', r); }
async function list(prefix) {
  const keys = []; let token;
  do {
    const r = await s3('GET', '', { query: { 'list-type': '2', prefix, ...(token ? { 'continuation-token': token } : {}) } });
    if (r.status >= 300) throw fail('List', r);
    const xml = r.buf.toString();
    for (const m of xml.matchAll(/<Key>([^<]*)<\/Key>/g)) keys.push(m[1].replace(/&amp;/g, '&'));
    token = /<IsTruncated>true<\/IsTruncated>/.test(xml) ? /<NextContinuationToken>([^<]*)<\/NextContinuationToken>/.exec(xml)?.[1].replace(/&amp;/g, '&') : null;
  } while (token);
  return keys;
}
async function retry(fn, tries = 4) {
  for (let i = 1; ; i++) { try { return await fn(); } catch (e) { if (i >= tries) throw e; await new Promise((r) => setTimeout(r, RETRY_MS * 2 ** (i - 1))); } }
}
const SAFE = /^[A-Za-z0-9_-]+$/;

// ---------- restore (runs BEFORE the server opens the database) ----------
async function restoreIfEmpty() {
  if (fs.existsSync(DB_FILE)) { console.log('Cloud sync: local data found, not restoring.'); return; }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const sk = await retry(() => get(cfg.prefix + 'secret.key'));
  if (sk && !fs.existsSync(SECRET_FILE)) fs.writeFileSync(SECRET_FILE, sk, { mode: 0o600 });
  const db = await retry(() => get(cfg.prefix + 'mydb.sqlite.gz'));
  if (!db) { console.log('Cloud sync: nothing in the bucket yet, starting fresh.'); return; }
  const tmp = DB_FILE + '.restoring';
  fs.writeFileSync(tmp, await gunzip(db)); fs.renameSync(tmp, DB_FILE);
  console.log('Cloud sync: restored the database. Uploaded files are fetched from the bucket when first requested.');
}

// ---------- fetch one uploaded file from the bucket on demand (after a wake-up the local disk is empty) ----------
const inflight = new Map();
function fetchFile(pid, id) {
  if (!enabled || !SAFE.test(pid || '') || !SAFE.test(id || '')) return Promise.resolve(false);
  const k = pid + '/' + id;
  if (!inflight.has(k)) inflight.set(k, (async () => {
    const data = await retry(() => get(`${cfg.prefix}files/${pid}/${id}`), 3);
    if (!data) return false;
    fs.mkdirSync(path.join(FILES_DIR, pid), { recursive: true });
    const tmp = path.join(FILES_DIR, pid, id + '.part'); fs.writeFileSync(tmp, data); fs.renameSync(tmp, path.join(FILES_DIR, pid, id));
    return true;
  })().finally(() => inflight.delete(k)));
  return inflight.get(k);
}

// ---------- continuous sync ----------
const status = { enabled, lastSync: null, lastError: null };
let snapshotFn, timer = null, running = false, isDirty = false, lastHistoryDay = null;
const fileOps = []; let pumping = false;

let gapSec = 0; // grows with the time a snapshot takes, so a big database is synced less often
const schedule = (sec = Math.max(SYNC_SEC, gapSec)) => { if (!timer) { timer = setTimeout(flush, sec * 1000); timer.unref?.(); } };
function dirty() { if (!enabled || !snapshotFn) return; isDirty = true; schedule(); }
async function flush() {
  timer = null;
  if (running) return schedule(2);
  running = true; isDirty = false;
  try {
    const tmp = path.join(DATA_DIR, '.s3snap.sqlite'); fs.rmSync(tmp, { force: true });
    const t0 = Date.now(); snapshotFn(tmp); gapSec = Math.min(300, Math.ceil((Date.now() - t0) / 1000 * 20));
    const gz = await gzip(fs.readFileSync(tmp)); fs.rmSync(tmp, { force: true });
    await retry(() => put(cfg.prefix + 'mydb.sqlite.gz', gz));
    const day = new Date().toISOString().slice(0, 10);
    if (day !== lastHistoryDay) {
      await retry(() => put(`${cfg.prefix}history/mydb-${day}.sqlite.gz`, gz)); lastHistoryDay = day;
      const old = (await list(cfg.prefix + 'history/')).sort().slice(0, -HISTORY_KEEP);
      for (const k of old) await del(k);
    }
    status.lastSync = Date.now(); status.lastError = null;
  } catch (e) { isDirty = true; status.lastError = e.message; console.error('Cloud sync failed:', e.message); }
  finally { running = false; if (isDirty) schedule(Math.max(SYNC_SEC, 30)); }
}
async function flushNow() {
  if (timer) { clearTimeout(timer); timer = null; }
  for (let i = 0; running && i < 100; i++) await new Promise((r) => setTimeout(r, 200));
  if (isDirty) await flush();
  for (let i = 0; (pumping || fileOps.length) && i < 100; i++) await new Promise((r) => setTimeout(r, 200));
}

async function pump() {
  if (pumping) return; pumping = true;
  while (fileOps.length) {
    const op = fileOps.shift();
    try { await retry(op); } catch (e) { if (e.code !== 'ENOENT') { status.lastError = e.message; console.error('Cloud sync (file) failed:', e.message); } }
  }
  pumping = false;
}
const enqueue = (fn) => { if (enabled && snapshotFn) { fileOps.push(fn); pump(); } };
const putFile = (pid, id) => enqueue(() => put(`${cfg.prefix}files/${pid}/${id}`, fs.readFileSync(path.join(FILES_DIR, pid, id))));
const deleteFile = (pid, id) => enqueue(() => del(`${cfg.prefix}files/${pid}/${id}`));
const deleteProject = (pid) => enqueue(async () => { for (const k of await list(`${cfg.prefix}files/${pid}/`)) await del(k); });

// uploads any local file the bucket doesn't have yet (first-time setup, or earlier failures)
async function syncMissingFiles() {
  try {
    if (!fs.existsSync(FILES_DIR)) return;
    const remote = new Set(await list(cfg.prefix + 'files/'));
    for (const pid of fs.readdirSync(FILES_DIR)) for (const id of fs.readdirSync(path.join(FILES_DIR, pid)))
      if (SAFE.test(pid) && SAFE.test(id) && !remote.has(`${cfg.prefix}files/${pid}/${id}`)) putFile(pid, id);
  } catch (e) { status.lastError = e.message; }
}

function start({ snapshot }) {
  if (!enabled) return;
  snapshotFn = snapshot;
  console.log(`Cloud sync ON -> ${cfg.endpoint}/${cfg.bucket}/${cfg.prefix} (${ENC_PW ? 'encrypted' : 'NOT encrypted: set S3_ENCRYPT_KEY'})`);
  if (fs.existsSync(SECRET_FILE)) enqueue(() => put(cfg.prefix + 'secret.key', fs.readFileSync(SECRET_FILE)));
  dirty(); syncMissingFiles();
  setInterval(syncMissingFiles, 3600000).unref();
  const shutdown = async () => { try { await flushNow(); } catch {} process.exit(0); }; // hosts send SIGTERM before sleeping/redeploying
  process.on('SIGTERM', shutdown); process.on('SIGINT', shutdown);
}

module.exports = { enabled, restoreIfEmpty, fetchFile, start, dirty, putFile, deleteFile, deleteProject, status: () => ({ ...status, pendingFiles: fileOps.length }), _signV4: signV4, _enc: enc };
