export async function api(path, body) {
  const r = await fetch(path, body && { method: 'POST', body: JSON.stringify(body) });
  const d = await r.json();
  if (!r.ok) throw new Error(d.error);
  return d;
}
export const fields = (e) => { e.preventDefault(); return Object.fromEntries(new FormData(e.target)); };
