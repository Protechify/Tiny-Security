const { DatabaseSync } = require('node:sqlite');

// Keep observations and retry metadata encrypted, including SQLite journal pages.
class LocalStore {
  constructor(filename, secureStorage) {
    this.secureStorage = secureStorage;
    this.db = new DatabaseSync(filename);
    this.db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, account TEXT NOT NULL, saved_at TEXT NOT NULL, payload BLOB NOT NULL)');
    this.db.exec('PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, payload BLOB NOT NULL)');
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
  getState(key) {
    const row = this.db.prepare('SELECT payload FROM state WHERE key=?').get(key);
    return row ? JSON.parse(this.secureStorage.decryptString(Buffer.from(row.payload))) : null;
  }
  setState(key, value) {
    if (!this.secureStorage.isEncryptionAvailable()) throw new Error('Secure local storage is unavailable.');
    this.db.prepare('INSERT INTO state(key,payload) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET payload=excluded.payload')
      .run(key, this.secureStorage.encryptString(JSON.stringify(value)));
  }
  updateState(key, change) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const value = change(this.getState(key));
      if (value !== undefined) this.setState(key, value);
      this.db.exec('COMMIT');
      return value;
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }
  listState(prefix) {
    return this.db.prepare('SELECT key FROM state WHERE substr(key,1,?)=?').all(prefix.length, prefix).map(row => this.getState(row.key));
  }
  close() { this.db.close(); }
}
module.exports = { LocalStore };
