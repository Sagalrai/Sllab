// Wraps a route handler and reports login events. Never sends passwords.
function send(event) {
  const { PHOENIX_URL, PHOENIX_AGENT_TOKEN } = process.env;
  if (!PHOENIX_URL || !PHOENIX_AGENT_TOKEN) return;
  // Fire and forget: monitoring must never break or slow the app.
  fetch(`${PHOENIX_URL}/events`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${PHOENIX_AGENT_TOKEN}` },
    body: JSON.stringify(event),
    signal: AbortSignal.timeout(3000),
  }).catch(() => {});
}

function withPhoenix(handler) {
  return async (req, ctx) => {
    const copy = req.clone();
    const res = await handler(req, ctx);
    const body = await copy.json().catch(() => ({}));
    send({
      type: 'login',
      username: String(body?.username ?? '').slice(0, 200),
      status: res.status,
      ip: (req.headers.get('x-forwarded-for') || 'local').slice(0, 64),
    });
    return res;
  };
}
module.exports = { withPhoenix, report: send };
