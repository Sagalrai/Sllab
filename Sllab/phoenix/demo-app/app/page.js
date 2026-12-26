'use client';
import { useEffect, useState } from 'react';
import { api, fields } from '../lib/client';

export default function Store() {
  const [data, setData] = useState({ products: [] }), [view, setView] = useState('Shop'), [q, setQ] = useState('');
  const [cart, setCart] = useState({}), [item, setItem] = useState(null), [orders, setOrders] = useState([]), [msg, setMsg] = useState('');
  const load = () => api(`/api/store/catalog?q=${encodeURIComponent(q)}`).then(setData);
  useEffect(() => { load(); }, [q]);
  const act = async (fn, ok) => { try { await fn(); setMsg(ok); await load(); } catch (e) { setMsg(e.message); } };
  const go = (v) => { setView(v); setMsg(''); setItem(null); if (v === 'Orders') api('/api/store/orders').then(setOrders).catch((e) => setMsg(e.message)); };
  const add = (p) => { setCart({ ...cart, [p.id]: (cart[p.id] || 0) + 1 }); setMsg(`Added ${p.name}`); };
  const lines = data.products.filter((p) => cart[p.id]);
  const me = data.me;

  return (<>
    <header><h2>{data.store}</h2><nav>
      {['Shop', `Cart (${Object.values(cart).reduce((a, b) => a + b, 0)})`, 'Orders', 'Contact', me ? 'Profile' : 'Sign in'].map((v) =>
        <button key={v} onClick={() => go(v.split(' (')[0])}>{v}</button>)}
    </nav></header>
    <main>
      <p role="status">{msg}</p>
      {view === 'Shop' && !item && <>
        <input aria-label="Search" placeholder="Search products" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="grid" style={{ marginTop: 16 }}>{data.products.map((p) => <div className="card" key={p.id}>
          <div className="icon">{p.icon}</div><h3>{p.name}</h3><p>${p.price}</p>
          <button onClick={() => setItem(p)}>Details</button> <button onClick={() => add(p)}>Add to cart</button></div>)}</div></>}
      {item && <div className="card"><div className="icon">{item.icon}</div><h2>{item.name}</h2><p>{item.description}</p>
        <p>${item.price}, {item.stock} in stock</p><button onClick={() => add(item)}>Add to cart</button> <button onClick={() => setItem(null)}>Back to shop</button></div>}
      {view === 'Cart' && <div className="card">{lines.map((p) => <p key={p.id}>{cart[p.id]} x {p.name}: ${p.price * cart[p.id]}</p>)}
        <button onClick={() => act(async () => { await api('/api/store/order', { cart }); setCart({}); }, 'Order placed')}>Place order</button>{' '}
        <button onClick={() => setCart({})}>Empty cart</button></div>}
      {view === 'Orders' && orders.map((o) => <div className="card" key={o.id}>Order {o.id}: {o.items}. ${o.total}, {o.status}</div>)}
      {view === 'Sign in' && !me && <>
        {[['Sign in', '/api/login'], ['Create account', '/api/store/register']].map(([label, url]) =>
          <form key={url} onSubmit={(e) => { const f = fields(e); act(async () => { await api(url, f); setView('Shop'); }, 'Signed in'); }}>
            <input name="username" placeholder="Username" required /><input name="password" type="password" placeholder="Password" required /><button>{label}</button></form>)}</>}
      {view === 'Profile' && me && <div className="card"><p>Signed in as {me.username}</p>
        <form onSubmit={(e) => { const f = fields(e); act(() => api('/api/store/profile', f), 'Profile saved'); }}>
          <input name="name" defaultValue={me.name} placeholder="Display name" /><button>Save profile</button></form>
        <button onClick={() => act(async () => { await api('/api/store/logout', {}); setView('Shop'); }, 'Signed out')}>Sign out</button></div>}
      {view === 'Contact' && <form onSubmit={(e) => { const f = fields(e); e.target.reset(); act(() => api('/api/store/contact', f), 'Message sent'); }}>
        <input name="email" type="email" placeholder="Email" required /><input name="body" placeholder="Message" required /><button>Send message</button></form>}
    </main>
  </>);
}
