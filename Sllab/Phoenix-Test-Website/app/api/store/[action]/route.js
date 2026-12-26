import { db, hash } from '../../../../lib/db.mjs';
import { startSession, current, token, record, alertEvent } from '../../../../lib/session.mjs';
export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
const json = (d, status = 200, headers) => Response.json(d, { status, headers });
const all = (sql, ...a) => db.prepare(sql).all(...a);
const run = (sql, ...a) => db.prepare(sql).run(...a);
const text = (v, max = 200) => String(v ?? '').trim().slice(0, max);

export async function GET(req, { params: { action } }) {
  const me = current(req);
  if (action === 'catalog') {
    const q = `%${text(new URL(req.url).searchParams.get('q'), 50)}%`;
    return json({ products: all('SELECT * FROM products WHERE name LIKE ? OR description LIKE ?', q, q), me: me || null,
      store: all("SELECT v FROM settings WHERE k='store_name'")[0].v });
  }
  if (action === 'orders') return me ? json(all('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC', me.id)) : json({ error: 'Sign in first' }, 401);
  if (action === 'admin') {
    if (!me?.admin || me.role !== 'admin') {
      alertEvent('access_denied', me?.username || 'anonymous', 403);
      return json({ error: 'Admin only' }, 403);
    }
    let phoenix = false;
    try {
      const r = await fetch(`${process.env.PHOENIX_URL}/agent/ping`, { signal: AbortSignal.timeout(2000),
        headers: { authorization: `Bearer ${process.env.PHOENIX_AGENT_TOKEN}` } });
      phoenix = r.ok;
    } catch {}
    return json({ phoenix,
      stats: all(`SELECT (SELECT COUNT(*) FROM users) users, (SELECT COUNT(*) FROM products) products,
        (SELECT COUNT(*) FROM orders) orders, (SELECT COALESCE(SUM(total),0) FROM orders WHERE status!='cancelled') revenue`)[0],
      users: all('SELECT id,username,name,role FROM users'), products: all('SELECT * FROM products'),
      orders: all('SELECT * FROM orders ORDER BY id DESC'), events: all('SELECT * FROM events ORDER BY id DESC LIMIT 50'),
      messages: all('SELECT * FROM messages ORDER BY id DESC') });
  }
  return json({ error: 'Not found' }, 404);
}

export async function POST(req, { params: { action } }) {
  // Reject cross-origin writes. Command-line clients send no Origin header.
  const origin = req.headers.get('origin');
  if (origin && new URL(origin).host !== req.headers.get('host')) return json({ error: 'Bad origin' }, 403);
  const b = (await req.json().catch(() => null)) || {};
  const me = current(req);
  if (action === 'register') {
    const u = text(b.username, 30), p = String(b.password ?? '');
    if (!/^\w{3,30}$/.test(u) || p.length < 8 || p.length > 200) return json({ error: 'Use a 3+ letter username and 8+ character password' }, 400);
    try {
      const id = run('INSERT INTO users(username,password_hash) VALUES(?,?)', u, hash(p)).lastInsertRowid;
      return json({ ok: true }, 200, startSession(id, false));
    } catch { return json({ error: 'Username taken' }, 409); }
  }
  if (action === 'admin-login') {
    const u = text(b.username);
    const row = db.prepare("SELECT id FROM users WHERE username=? AND password_hash=? AND role='admin'").get(u, hash(String(b.password ?? '').slice(0, 200)));
    alertEvent('admin_login', u, row ? 200 : 401);
    return row ? json({ ok: true }, 200, startSession(row.id, true)) : json({ error: 'Wrong credentials' }, 401);
  }
  if (action === 'logout') { run('DELETE FROM sessions WHERE token=?', token(req)); return json({ ok: true }); }
  if (action === 'contact') { run('INSERT INTO messages(email,body) VALUES(?,?)', text(b.email), text(b.body, 1000)); return json({ ok: true }); }
  if (!me) return json({ error: 'Sign in first' }, 401);
  if (action === 'profile') { run('UPDATE users SET name=? WHERE id=?', text(b.name, 60), me.id); return json({ ok: true }); }
  if (action === 'order') {
    try {
      db.transaction(() => {
        let total = 0; const lines = [];
        for (const [id, qty] of Object.entries(b.cart || {})) {
          const p = db.prepare('SELECT * FROM products WHERE id=?').get(Number(id));
          if (!p || !Number.isInteger(qty) || qty < 1 || qty > p.stock) throw new Error('stock');
          run('UPDATE products SET stock=stock-? WHERE id=?', qty, p.id);
          total += p.price * qty; lines.push(`${qty} x ${p.name}`);
        }
        if (!lines.length) throw new Error('empty');
        run('INSERT INTO orders(user_id,items,total) VALUES(?,?,?)', me.id, lines.join(', '), total);
      })();
      return json({ ok: true });
    } catch { return json({ error: 'Cart is empty or exceeds stock' }, 400); }
  }
  if (action === 'admin') {
    if (!me.admin || me.role !== 'admin') { alertEvent('access_denied', me.username, 403); return json({ error: 'Admin only' }, 403); }
    const id = Number(b.id) || 0;
    if (b.op === 'saveProduct') {
      const v = [text(b.name, 80), text(b.icon, 8) || '📦', text(b.description, 300), Number(b.price), Number(b.stock)];
      if (!v[0] || !(v[3] > 0) || !Number.isInteger(v[4]) || v[4] < 0) return json({ error: 'Check name, price and stock' }, 400);
      if (id) run('UPDATE products SET name=?,icon=?,description=?,price=?,stock=? WHERE id=?', ...v, id);
      else run('INSERT INTO products(name,icon,description,price,stock) VALUES(?,?,?,?,?)', ...v);
    } else if (b.op === 'deleteProduct') run('DELETE FROM products WHERE id=?', id);
    else if (b.op === 'deleteUser') run("DELETE FROM users WHERE id=? AND role!='admin'", id);
    else if (b.op === 'orderStatus' && ['new', 'shipped', 'cancelled'].includes(b.status)) run('UPDATE orders SET status=? WHERE id=?', b.status, id);
    else if (b.op === 'settings') run("UPDATE settings SET v=? WHERE k='store_name'", text(b.name, 60));
    else return json({ error: 'Unknown operation' }, 400);
    record('admin_change', `${me.username}: ${b.op}`, 200);
    return json({ ok: true });
  }
  return json({ error: 'Not found' }, 404);
}
