"""Functional and attack tests executed inside the sandbox."""
TESTS = r"""
import assert from 'node:assert';
import Database from '/opt/node_modules/better-sqlite3/lib/index.js';
import { login } from './lib/auth.mjs';
const db = new Database(':memory:');
db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT)");
const add = db.prepare("INSERT INTO users (username, password_hash) VALUES (?, ?)");
add.run('admin', 'h1'); add.run("o'brien", 'h2');
assert.equal(login(db, 'admin', 'h1')?.username, 'admin');
assert.equal(login(db, "o'brien", 'h2')?.username, "o'brien");
assert.equal(login(db, 'admin', 'bad'), null);
for (const attack of ["' OR 1=1 --", "admin' --", "' UNION SELECT 1,'x' --"])
  assert.equal(login(db, attack, 'bad'), null, 'bypass: ' + attack);
console.log('6 checks passed');
"""
