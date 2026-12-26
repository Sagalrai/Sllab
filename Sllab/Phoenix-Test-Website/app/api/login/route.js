import { withPhoenix } from 'phoenix-agent';
import { db, hash } from '../../../lib/db.mjs';
import { startSession, record } from '../../../lib/session.mjs';
import { login } from '../../../lib/auth.mjs';

export const runtime = 'nodejs';

async function handler(req) {
  const { username, password } = await req.json().catch(() => ({}));
  if (typeof username !== 'string' || typeof password !== 'string' || username.length > 200 || password.length > 200)
    return Response.json({ error: 'Invalid input' }, { status: 400 });
  try {
    const user = login(db, username, hash(password));
    record('login', username, user ? 200 : 401);
    return user ? Response.json({ user }, { headers: startSession(user.id, false) }) : Response.json({ error: 'Wrong credentials' }, { status: 401 });
  } catch {
    return Response.json({ error: 'Server error' }, { status: 500 });
  }
}
export const POST = withPhoenix(handler);
