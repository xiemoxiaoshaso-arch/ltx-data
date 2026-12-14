// Sync the official catalog through a real Edge browser session (CDP),
// because the official site only serves API sessions to a Turnstile-verified browser.
//
// Prerequisites: Edge running with --remote-debugging-port=9234 opened on https://ltxlib.dpdns.org/
//
// Usage:
//   node sync-via-edge.mjs                      # pull into ./data
//   node sync-via-edge.mjs --push               # pull, then commit & push data to GitHub
//   node sync-via-edge.mjs --out ./data --port 9234 --base https://ltxlib.dpdns.org
//
// Paging mirrors the browser sync extension (D:/Web-Ltx/extension/content.js):
// plain { offset, limit, metadata:false } pages until total is reached.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

const args = process.argv.slice(2);
const arg = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : dflt;
};
const flag = (name) => args.includes(name);
const PORT = parseInt(arg('--port', '9234'), 10);
const BASE = arg('--base', 'https://ltxlib.dpdns.org').replace(/\/+$/, '');
const OUT = path.resolve(arg('--out', './data'));
const PUSH = flag('--push');
const SHARD = 1000;
const PAGE = 500;

let ws = null;
let nextId = 1;
const waiters = new Map();

function send(method, params) {
  const id = nextId++;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => waiters.set(id, { resolve, reject }));
}

async function evaluate(expression, { awaitPromise = true } = {}) {
  const r = await send('Runtime.evaluate', { expression, awaitPromise, returnByValue: true });
  if (r.exceptionDetails) {
    throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'page exception');
  }
  return r.result?.value;
}

// Runs inside the page: negotiate a session, pull every page, park items in window.__ltx.
const PULL_SCRIPT = `
(() => {
  const BASE = ${JSON.stringify(BASE)};
  const PAGE = ${PAGE};
  const PROTO = 'ltx-api-response-v1';
  const te = new TextEncoder();
  const td = new TextDecoder();
  const b64u = (input) => {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    let s = '';
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  };
  const unb64u = (s) => {
    const t = s.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };
  const state = window.__ltx = { items: [], done: false, error: null, total: 0, snapshot: null, catalog: null };
  (async () => {
    try {
      const subtle = crypto.subtle;
      const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
      const pub = b64u(await subtle.exportKey('raw', kp.publicKey));
      let sres = null;
      for (let attempt = 0; ; attempt++) {
        sres = await fetch(BASE + '/api/crypto/session', {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ v: 1, publicKey: pub }),
        });
        if (sres.status !== 429 || attempt >= 3) break;
        let wait = 60;
        try { wait = Number((await sres.clone().json()).retry_after) || 60; } catch { /* ignore */ }
        await new Promise((r) => setTimeout(r, wait * 1000));
      }
      if (!sres.ok) throw new Error('session ' + sres.status + ' ' + (await sres.text()).slice(0, 120));
      const s = await sres.json();
      const srv = await subtle.importKey('raw', unb64u(s.publicKey), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const shared = await subtle.deriveBits({ name: 'ECDH', public: srv }, kp.privateKey, 256);
      const hk = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
      const key = await subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: unb64u(s.salt), info: te.encode(PROTO + ':' + s.sid) },
        hk, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const client = localStorage.getItem('ltx.client') || '0123456789abcdef0123456789abcdef';
      const call = async (pathname, body) => {
        for (let attempt = 0; ; attempt++) {
          const rid = b64u(crypto.getRandomValues(new Uint8Array(16)));
          const res = await fetch(BASE + pathname, {
            method: 'POST',
            headers: { 'x-ltx-session': s.sid, 'x-ltx-request': rid, 'x-ltx-client': client, 'content-type': 'application/json' },
            body: JSON.stringify(body),
          });
          const text = await res.text();
          let env = null;
          try { env = JSON.parse(text); } catch { /* non-JSON */ }
          if (!env || !env.iv) {
            // 限流等非加密错误：按 retry_after 等待后重试（同插件 content.js）
            let wait = 60;
            try { wait = Number(env && env.retry_after) || 60; } catch { /* ignore */ }
            if (attempt >= 5) throw new Error('HTTP ' + res.status + ' ' + text.slice(0, 120));
            await new Promise((r) => setTimeout(r, wait * 1000));
            continue;
          }
          const aad = te.encode(JSON.stringify([PROTO, s.sid, rid, 'POST', pathname, res.status, env.encoding]));
          let plain = await subtle.decrypt({ name: 'AES-GCM', iv: unb64u(env.iv), additionalData: aad }, key, unb64u(env.body));
          if (env.encoding === 'gzip') {
            plain = await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
          }
          const data = JSON.parse(td.decode(plain));
          if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
          return data;
        }
      };
      const seen = new Set();
      const pass = async () => {
        let offset = 0;
        for (;;) {
          // 每页都带同一排序，否则服务端默认顺序与第一页不同，offset 会错位漏行
          const body = { offset, limit: PAGE, sort: { field: 'code', dir: 'asc' } };
          if (offset > 0) body.metadata = false;
          const res = await call('/api/items/query', body);
          if (offset === 0) {
            state.total = res.total;
            if (res.snapshot) state.snapshot = res.snapshot;
            if (!state.catalog) {
              const cat = { ...res };
              delete cat.items;
              state.catalog = cat;
            }
          }
          const got = res.items || [];
          if (!got.length) break;
          for (const it of got) if (!seen.has(it.code)) { seen.add(it.code); state.items.push(it); }
          offset += got.length;
          if (offset >= state.total) break;
        }
      };
      await pass();
      // 目录在爬取中变动时 offset 会漏行：缺数时再扫几遍补齐（并集）
      for (let i = 0; i < 4 && state.items.length < state.total; i++) await pass();
      state.done = true;
    } catch (e) {
      state.error = String(e && e.message || e);
      state.done = true;
    }
  })();
  return 'started';
})()
`;

function openWs(url) {
  ws = new WebSocket(url);
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.id && waiters.has(m.id)) {
      const w = waiters.get(m.id);
      waiters.delete(m.id);
      if (m.error) w.reject(new Error(m.error.message)); else w.resolve(m.result);
    }
  };
  return new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('CDP connect failed')); });
}

function git(gitArgs) {
  const r = spawnSync('git', gitArgs, { cwd: path.dirname(OUT), encoding: 'utf8' });
  const text = ((r.stdout || '') + (r.stderr || '')).trim();
  if (text) console.log(text.split('\n').filter((l) => !l.startsWith('warning:')).join('\n'));
  if (r.status !== 0) throw new Error(`git ${gitArgs.join(' ')} failed`);
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  const tabs = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
  const page = tabs.find((t) => t.type === 'page' && t.url.startsWith(BASE)) || tabs.find((t) => t.type === 'page');
  if (!page) throw new Error('没有可用的 Edge 页面，先用 --remote-debugging-port 打开官网');
  console.log(`Edge page: ${page.url}`);
  await openWs(page.webSocketDebuggerUrl);
  await send('Runtime.enable', {});

  console.log('starting in-page pull…');
  await evaluate(PULL_SCRIPT, { awaitPromise: false });

  let lastLen = -1;
  for (;;) {
    const st = await evaluate('({ n: window.__ltx.items.length, done: window.__ltx.done, total: window.__ltx.total, error: window.__ltx.error })');
    if (st.n !== lastLen) { console.log(`fetched ${st.n}/${st.total}`); lastLen = st.n; }
    if (st.done) { if (st.error) throw new Error(st.error); break; }
    await new Promise((r) => setTimeout(r, 2000));
  }

  const meta = await evaluate('({ total: window.__ltx.total, snapshot: window.__ltx.snapshot, catalog: window.__ltx.catalog })');
  const items = [];
  for (;;) {
    const chunk = await evaluate('window.__ltx.items.splice(0, 500)');
    if (!chunk || !chunk.length) break;
    items.push(...chunk);
  }
  console.log(`pulled ${items.length}/${meta.total} items`);
  if (meta.total > 0 && items.length < meta.total) console.log(`警告：拿到 ${items.length} 条，官网总数 ${meta.total} 条`);

  // 稳定分桶（按番号首字符）：新条目只影响它所在的桶，App 可逐桶增量下载。
  for (const f of fs.readdirSync(OUT)) if (/^items-.*\.json$/.test(f)) fs.unlinkSync(path.join(OUT, f));
  const groups = new Map();
  for (const it of items) {
    const c = (it.code || '_')[0];
    const b = /[A-Za-z0-9]/.test(c) ? c.toUpperCase() : '_';
    if (!groups.has(b)) groups.set(b, []);
    groups.get(b).push(it);
  }
  const shards = [];
  for (const [b, list] of [...groups.entries()].sort((x, y) => (x[0] < y[0] ? -1 : 1))) {
    list.sort((x, y) => (x.code < y.code ? -1 : 1));
    const file = `items-${b}.json`;
    fs.writeFileSync(path.join(OUT, file), JSON.stringify(list));
    shards.push({
      file, first: list[0].code, last: list[list.length - 1].code, count: list.length,
      sha256: crypto.createHash('sha256').update(fs.readFileSync(path.join(OUT, file))).digest('hex'),
    });
  }
  let catalogSha = '';
  if (meta.catalog) {
    const catText = JSON.stringify(meta.catalog);
    catalogSha = crypto.createHash('sha256').update(catText).digest('hex');
    fs.writeFileSync(path.join(OUT, 'catalog.json'), catText);
  }
  fs.writeFileSync(path.join(OUT, 'meta.json'), JSON.stringify({
    v: 2, snapshot: meta.snapshot || '', total: items.length, serverTotal: meta.total,
    generated_at: new Date().toISOString(), source: BASE, shardBy: 'code[0]',
    catalogSha256: catalogSha, shards,
  }, null, 2));
  console.log(`done: ${items.length} items, ${shards.length} shards`);

  if (PUSH) {
    const repo = path.dirname(OUT);
    git(['add', 'data']);
    const changed = spawnSync('git', ['diff', '--cached', '--quiet'], { cwd: repo }).status !== 0;
    if (changed) {
      git(['-c', 'user.name=ltx-sync', '-c', 'user.email=ltx-sync@users.noreply.github.com',
        'commit', '-m', `sync: ${new Date().toISOString()} (${items.length} items)`]);
      git(['pull', '--rebase']);
      git(['push']);
      console.log('pushed to GitHub');
      // 清 jsDelivr 边缘缓存（分支引用最长缓存 12 小时），否则 App 会读到旧数据
      const files = fs.readdirSync(OUT).filter((f) => /\.json$/.test(f));
      for (const f of files) {
        try { await fetch(`https://purge.jsdelivr.net/gh/xiemoxiaoshaso-arch/ltx-data@main/data/${f}`); } catch { /* ignore */ }
      }
      console.log(`purged jsDelivr cache for ${files.length} files`);
    } else {
      console.log('no data changes, nothing to push');
    }
  }
  ws.close();
}

main().catch((e) => { console.error('同步失败:', e.message); try { ws?.close(); } catch {} process.exit(1); });
