// Minimal CDP client over the built-in WebSocket: evaluates an expression in the page.
// Usage: node cdp.mjs "<expression>"   (or file:<path> to read the expression from a file)
import fs from 'node:fs';
const PORT = 9234;

async function main() {
  const arg = process.argv[2] || 'document.title';
  const expr = arg.startsWith('file:') ? fs.readFileSync(arg.slice(5), 'utf8') : arg;
  const tabs = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
  const page = tabs.find((t) => t.type === 'page' && t.url.includes('ltxlib.dpdns.org')) || tabs.find((t) => t.type === 'page');
  if (!page) throw new Error('no page tab');
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  const id = 1;
  ws.send(JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression: `(async () => { ${expr} })()`, awaitPromise: true, returnByValue: true } }));
  const msg = await new Promise((res) => { ws.onmessage = (e) => { const m = JSON.parse(e.data); if (m.id === id) res(m); }; });
  ws.close();
  const r = msg.result;
  if (r.exceptionDetails) {
    console.log('EXCEPTION:', r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    process.exit(1);
  }
  console.log(JSON.stringify(r.result?.value ?? r.result, null, 2));
}
main().catch((e) => { console.error(e.message); process.exit(1); });
