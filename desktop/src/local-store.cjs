const { DatabaseSync } = require('node:sqlite');

// Keep observations and retry metadata encrypted, including SQLite journal pages.
class LocalStore {
  constructor(filename, secureStorage) {
    this.secureStorage = secureStorage;
    this.db = new DatabaseSync(filename);
    this.db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, account TEXT NOT NULL, saved_at TEXT NOT NULL, payload BLOB NOT NULL)');
  }
  put(account, run) {
    if (!this.secureStorage.isEncryptionAvailable()) throw new Error('Secure storage is unavailable. Results cannot be saved safely.');
    const encrypted = this.secureStorage.encryptString(JSON.stringify(run));
    this.db.prepare('INSERT INTO runs(id, account, saved_at, payload) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload').run(run.id, account, run.collected_at, encrypted);
  }
  list(account) {
    return this.db.prepare('SELECT payload FROM runs WHERE account = ? ORDER BY saved_at DESC, rowid DESC').all(account)
      .map(row => JSON.parse(this.secureStorage.decryptString(Buffer.from(row.payload))));
  }
  close() { this.db.close(); }
}
module.exports = { LocalStore };
