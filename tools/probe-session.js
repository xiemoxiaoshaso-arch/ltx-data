const r = await fetch('/api/crypto/session', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ v: 1, publicKey: 'test' }) });
const j = await r.json().catch(() => null);
return { status: r.status, body: j, cookie: document.cookie, ts: !!document.querySelector('script[src*="turnstile"], .cf-turnstile, #cf-turnstile') };