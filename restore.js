// Restore a backup. STOP the server first.
//   node restore.js mydb-backup-2026-12-03.tar.gz     (full backup downloaded from the console)
//   node restore.js data/backups/mydb-2026-12-03-10-00-00.sqlite   (database snapshot only)
// Set DATA_DIR if your data lives somewhere else (e.g. DATA_DIR=/data node restore.js backup.tar.gz)
const fs = require('node:fs'), path = require('node:path'), { spawnSync } = require('node:child_process');
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const file = process.argv[2];
if (!file || !fs.existsSync(file)) { console.log('Usage: node restore.js <backup.tar.gz | backup.sqlite>'); process.exit(1); }
fs.mkdirSync(DATA, { recursive: true });
const safety = DATA + '.before-restore-' + Date.now(); // your current data is kept, just in case
fs.cpSync(DATA, safety, { recursive: true, filter: (src) => !src.startsWith(path.join(DATA, 'backups')) });
for (const f of ['mydb.sqlite-wal', 'mydb.sqlite-shm']) fs.rmSync(path.join(DATA, f), { force: true });
if (file.endsWith('.sqlite')) fs.copyFileSync(file, path.join(DATA, 'mydb.sqlite'));
else { const r = spawnSync('tar', ['-xzf', file, '-C', DATA], { stdio: 'inherit' }); if (r.status !== 0) { console.error('Restore failed. Your data is unchanged in', safety); process.exit(1); } }
console.log('Restored. Previous data saved in', safety, '\nNow start the server again.');
