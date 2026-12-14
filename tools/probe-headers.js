const BASE = 'https://ltxlib.dpdns.org';
const te = new TextEncoder();
const b64u = (input) => { const bytes = input instanceof Uint8Array ? input : new Uint8Array(input); let s = ''; for (const b of bytes) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const subtle = crypto.subtle;
const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const pub = b64u(await subtle.exportKey('raw', kp.publicKey));
const sres = await fetch(BASE + '/api/crypto/session', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ v: 1, publicKey: pub }) });
const s = await sres.json();
const probe = async (label, body) => {
  const rid = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const res = await fetch(BASE + '/api/items/query', { method: 'POST', headers: { 'x-ltx-session': s.sid, 'x-ltx-request': rid, 'x-ltx-client': '0123456789abcdef0123456789abcdef', 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const buf = new Uint8Array(await res.arrayBuffer());
  const head = Array.from(buf.slice(0, 8)).map((b) => b.toString(16).padStart(2, '0')).join(' ');
  const text = new TextDecoder().decode(buf.slice(0, 120));
  return { label, status: res.status, contentEncoding: res.headers.get('content-encoding'), contentType: res.headers.get('content-type'), bytes: buf.length, head, text: text.replace(/[^\x20-\x7e]/g, '.') };
};
return [
  await probe('limit3 offset0', { limit: 3, offset: 0 }),
  await probe('limit3 sort', { limit: 3, offset: 0, sort: { field: 'code', dir: 'asc' } }),
  await probe('limit500 sort', { limit: 500, offset: 0, sort: { field: 'code', dir: 'asc' } }),
];