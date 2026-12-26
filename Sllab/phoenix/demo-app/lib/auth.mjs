// !!! DELIBERATELY VULNERABLE: SQL injection. Local demo only. !!!
export function login(db, username, passwordHash) {
  const sql = `SELECT id, username FROM users WHERE username = '${username}' AND password_hash = '${passwordHash}'`;
  return db.prepare(sql).get() || null;
}
