import assert from 'node:assert/strict';
import test from 'node:test';
import Database from 'better-sqlite3';
import { login } from '../lib/auth.mjs';

function createDatabase() {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE,
      password_hash TEXT,
      role TEXT,
      name TEXT
    )
  `);
  const insert = db.prepare(
    'INSERT INTO users(username, password_hash, role, name) VALUES (?, ?, ?, ?)'
  );
  insert.run('admin', 'valid-admin-hash', 'admin', 'Store Admin');
  insert.run('alice', 'valid-alice-hash', 'customer', 'Alice Example');
  insert.run("o'brien", 'valid-brien-hash', 'customer', "O'Brien");
  return db;
}

test('authenticates an existing user with exact credentials', () => {
  const db = createDatabase();
  assert.deepEqual(
    login(db, 'admin', 'valid-admin-hash'),
    { id: 1, username: 'admin' }
  );
  db.close();
});

test('rejects an incorrect password', () => {
  const db = createDatabase();
  assert.equal(login(db, 'alice', 'wrong-password'), null);
  db.close();
});

