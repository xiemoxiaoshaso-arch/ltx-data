// 本地模拟加密 API，端到端验证 sync.mjs 的分页/解密/分片逻辑。
import crypto from 'node:crypto';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';

const PROTO = 'ltx-api-response-v1';
const subtle = crypto.webcrypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder();

const b64u = (b) => Buffer.from(b instanceof Uint8Array ? b : new Uint8Array(b)).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => { const t = s.replace(/-/g, '+').replace(/_/g, '/'); return new Uint8Array(Buffer.from(t + '='.repeat((4 - (t.length % 4)) % 4), 'base64')); };

const TOTAL = 1234;
const items = Array.from({ length: TOTAL }, (_, i) => ({
  code: 'MOCK-' + String(i + 1).padStart(4, '0'),
  title: 'title ' + (i + 1),
  score: TOTAL - i,
}));

let sessions = new Map();
let pageCount = 0;

const server = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString('utf8');
  if (req.url === '/api/crypto/session') {
    const body = JSON.parse(raw);
    const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const pub = b64u(await subtle.exportKey('raw', kp.publicKey));
    const sid = crypto.randomBytes(8).toString('hex');
    const salt = crypto.randomBytes(16);
    sessions.set(sid, { priv: kp.privateKey, salt, clientPub: unb64u(body.publicKey) });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ sid, publicKey: pub, salt: b64u(salt) }));
    return;
  }
  if (req.url === '/api/items/query' && req.method === 'POST') {
    const sid = req.headers['x-ltx-session'];
    const rid = req.headers['x-ltx-request'];
    const s = sessions.get(sid);
    if (!s) { res.writeHead(428); res.end('{}'); return; }
    const body = JSON.parse(raw);
    const limit = body.limit || 60;
    // MUTATE：模拟目录在爬取过程中新增条目（插入到最前面，导致 offset 分页漏行）
    if (process.env.MUTATE && pageCount === 3) {
      items.unshift({ code: 'AAAA-0001', title: 'inserted during crawl', score: 0 });
    }
    pageCount++;
    const after = process.env.IGNORE_AFTER ? '' : (body.after || '');
    const dir = body.sort?.dir === 'desc' ? -1 : 1;
    const sorted = items.filter((i) => dir > 0 ? i.code > after : (after ? i.code < after : true)).sort((a, b) => dir * (a.code < b.code ? -1 : 1));
    const page = sorted.slice(body.offset || 0, (body.offset || 0) + limit);
    const payload = {
      total: (body.count === false && !process.env.IGNORE_AFTER) ? -1 : items.length,
      snapshot: 'snap-test',
      statusCounts: { all: items.length, ok: items.length, pending: 0 },
      genres: { g1: ['题材1', 'g1', 'g1'] },
      items: page,
    };
    const clientPub = await subtle.importKey('raw', s.clientPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const shared = await subtle.deriveBits({ name: 'ECDH', public: clientPub }, s.priv, 256);
    const hk = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    const key = await subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: s.salt, info: te.encode(`${PROTO}:${sid}`) },
      hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const iv = crypto.randomBytes(12);
    const encoding = 'identity';
    const aad = te.encode(JSON.stringify([PROTO, sid, rid, 'POST', '/api/items/query', 200, encoding]));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, te.encode(JSON.stringify(payload)));
    res.writeHead(200, { 'content-type': 'application/vnd.ltx.encrypted' });
    res.end(JSON.stringify({ v: 1, sid, rid, iv: b64u(iv), encoding, body: b64u(ct) }));
    return;
  }
  res.writeHead(404);
  res.end('not found');
});

server.listen(0, '127.0.0.1', async () => {
  const port = server.address().port;
  const out = path.join(process.env.TEMP, 'ltx-sync-test-out');
  fs.rmSync(out, { recursive: true, force: true });
  const logFile = path.join(import.meta.dirname, 'last-run.log');
  const logStream = fs.createWriteStream(logFile);
  const r = await new Promise((resolve) => {
    const child = spawn(process.execPath, [
      path.join(import.meta.dirname, '..', 'sync.mjs'),
      '--base', `http://127.0.0.1:${port}`,
      '--out', out,
      '--page', '200',
      '--shard', '500',
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.pipe(logStream, { end: false });
    child.stderr.pipe(logStream, { end: false });
    child.on('exit', (code) => resolve({ status: code }));
    child.on('error', (e) => { logStream.write(String(e)); resolve({ status: 1 }); });
  });
  logStream.end();
  const logText = fs.readFileSync(logFile, 'utf8');
  fs.writeFileSync(path.join(import.meta.dirname, 'last-result.txt'), `status=${r.status}\n` + logText);
  let failed = r.status !== 0;
  if (!failed) {
    const meta = JSON.parse(fs.readFileSync(path.join(out, 'meta.json'), 'utf8'));
    const shard0 = JSON.parse(fs.readFileSync(path.join(out, meta.shards[0].file), 'utf8'));
    const catalog = JSON.parse(fs.readFileSync(path.join(out, 'catalog.json'), 'utf8'));
    const expected = process.env.MUTATE ? TOTAL + 1 : TOTAL;
    console.log('meta.total =', meta.total, 'shards =', meta.shards.length, 'first shard =', shard0.length,
      'catalog.total =', catalog.total, 'catalog.genres?', !!catalog.genres);
    failed = !(meta.total === expected && meta.shards.length === Math.ceil(expected / 500) && shard0.length === 500 && catalog.total === TOTAL);
  }
  console.log(failed ? 'TEST FAILED' : 'TEST PASSED');
  fs.appendFileSync(path.join(import.meta.dirname, 'last-result.txt'), (failed ? 'TEST FAILED' : 'TEST PASSED') + '\n');
  server.close();
  process.exit(failed ? 1 : 0);
});
