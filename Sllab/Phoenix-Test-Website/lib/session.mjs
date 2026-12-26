// Server-side sessions and local event recording.
import { randomBytes } from 'node:crypto';
import { report } from 'phoenix-agent';
import { db } from './db.mjs';

export function startSession(userId, admin) {
  const token = randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions(token,user_id,admin) VALUES(?,?,?)').run(token, userId, admin ? 1 : 0);
  return { 'set-cookie': `sid=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800` };
}
export const token = (req) => /(?:^|; )sid=([a-f0-9]{64})/.exec(req.headers.get('cookie') || '')?.[1] || '';
export const current = (req) => db.prepare(`SELECT u.id,u.username,u.name,u.role,s.admin FROM sessions s JOIN users u ON u.id=s.user_id
  WHERE s.token=? AND s.ts > unixepoch()-28800`).get(token(req));
export function record(type, username, status) {
  db.prepare('INSERT INTO events(type,username,status) VALUES(?,?,?)').run(type, String(username).slice(0, 200), status);
}
export function alertEvent(type, username, status) {
  record(type, username, status);
  report({ type, username: String(username).slice(0, 200), status, ip: 'local' });
}
