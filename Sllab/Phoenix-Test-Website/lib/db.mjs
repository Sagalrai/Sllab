// File-backed demo database (fake data only). Every query here is parameterized.
import Database from 'better-sqlite3';
import { randomBytes, scryptSync } from 'node:crypto';

export const db = new Database('store.db');
db.exec(`CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT DEFAULT 'customer', name TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT, icon TEXT, description TEXT, price REAL, stock INTEGER);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, user_id INTEGER, items TEXT, total REAL, status TEXT DEFAULT 'new', ts INTEGER DEFAULT (unixepoch()));
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, admin INTEGER, ts INTEGER DEFAULT (unixepoch()));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, type TEXT, username TEXT, status INTEGER, ts INTEGER DEFAULT (unixepoch()));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, email TEXT, body TEXT)`);

db.prepare("INSERT OR IGNORE INTO settings VALUES('salt', ?)").run(randomBytes(16).toString('hex'));
db.prepare("INSERT OR IGNORE INTO settings VALUES('store_name', 'PHOENIX DEMO STORE')").run();
const salt = db.prepare("SELECT v FROM settings WHERE k='salt'").get().v;
export const hash = (p) => scryptSync(String(p), salt, 32).toString('hex');

if (!db.prepare('SELECT 1 FROM users').get()) {
  const pw = hash(process.env.DEMO_PASSWORD || 'demo-pass-123');
  const user = db.prepare('INSERT INTO users(username,password_hash,role,name) VALUES(?,?,?,?)');
  user.run('admin', pw, 'admin', 'Store Admin');
  user.run('alice', pw, 'customer', 'Alice Example');
  const p = db.prepare('INSERT INTO products(name,icon,description,price,stock) VALUES(?,?,?,?,?)');
  p.run('Trail Backpack', '🎒', '28 litre weatherproof daypack.', 79, 20);
  p.run('Ceramic Mug', '☕', 'Hand-glazed, holds 350 ml.', 18, 50);
  p.run('Desk Lamp', '💡', 'Warm dimmable light.', 45, 15);
  p.run('Running Shoes', '👟', 'Light everyday trainers.', 110, 12);
  p.run('Headphones', '🎧', 'Wireless, 30 hour battery.', 149, 8);
  p.run('Notebook Set', '📓', 'Three dotted notebooks.', 14, 100);
}
