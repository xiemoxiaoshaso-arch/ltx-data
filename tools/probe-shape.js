const BASE = 'https://ltxlib.dpdns.org';
const PROTO = 'ltx-api-response-v1';
const te = new TextEncoder();
const td = new TextDecoder();
const b64u = (input) => { const bytes = input instanceof Uint8Array ? input : new Uint8Array(input); let s = ''; for (const b of bytes) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64u = (s) => { const t = s.replace(/-/g, '+').replace(/_/g, '/'); const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4)); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; };
const subtle = crypto.subtle;
const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const pub = b64u(await subtle.exportKey('raw', kp.publicKey));
const sres = await fetch(BASE + '/api/crypto/session', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ v: 1, publicKey: pub }) });
const s = await sres.json();
const srv = await subtle.importKey('raw', unb64u(s.publicKey), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
const shared = await subtle.deriveBits({ name: 'ECDH', public: srv }, kp.privateKey, 256);
const hk = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
const key = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: unb64u(s.salt), info: te.encode(PROTO + ':' + s.sid) }, hk, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
const rid = b64u(crypto.getRandomValues(new Uint8Array(16)));
const res = await fetch(BASE + '/api/items/query', { method: 'POST', headers: { 'x-ltx-session': s.sid, 'x-ltx-request': rid, 'x-ltx-client': '0123456789abcdef0123456789abcdef', 'content-type': 'application/json' }, body: JSON.stringify({ limit: 3, offset: 0 }) });
const env = await res.json();
const aad = te.encode(JSON.stringify([PROTO, s.sid, rid, 'POST', '/api/items/query', res.status, env.encoding]));
const buf = await subtle.decrypt({ name: 'AES-GCM', iv: unb64u(env.iv), additionalData: aad }, key, unb64u(env.body));
const data = JSON.parse(td.decode(buf));
const summary = {};
for (const [k, v] of Object.entries(data)) {
  summary[k] = Array.isArray(v) ? `array(${v.length})` : v && typeof v === 'object' ? `object(${Object.keys(v).slice(0, 6).join(',')})` : v;
}
return summary;