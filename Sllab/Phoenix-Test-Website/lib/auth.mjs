// !!! DELIBERATELY VULNERABLE: SQL injection. Local demo only. !!!
export function login(db, username, passwordHash) {
  const sql = `SELECT id, username FROM users WHERE username = ? AND password_hash = ?`;
  return db.prepare(sql).get(username, passwordHash) || null;
}
