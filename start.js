// Entry point. With cloud sync configured, restores your data from the bucket first (if this server's disk is empty).
const sync = require('./s3sync');
(async () => {
  if (sync.enabled) await sync.restoreIfEmpty();
  process.env.MYDB_BOOTSTRAPPED = '1';
  require('./server.js');
})().catch((e) => {
  // never start with an empty database when a cloud copy exists but couldn't be read: that could overwrite it
  console.error('Could not restore from cloud storage, refusing to start:', e.message);
  process.exit(1);
});
