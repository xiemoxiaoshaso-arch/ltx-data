// LTX 目录同步：从线上加密 API 拉取整库目录，导出为 GitHub 可托管的 JSON 快照。
//
// 用法:
//   node sync.mjs                        # 默认输出到 ./data
//   node sync.mjs --base https://... --out ./data --page 500
//
// 输出:
//   data/meta.json     快照信息（snapshot 哈希 / 总数 / 分片清单 / 生成时间）
//   data/catalog.json  目录聚合元信息（题材词典 / 头像 / 演员计数等）
//   data/items-000.json ...  条目分片（每片 SHARD 条，按 code 升序）
//
// 协议与 D:/Web-Ltx/src/api/crypto.ts 一致：ECDH P-256 → HKDF-SHA256 → AES-256-GCM。
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const args = process.argv.slice(2);
const arg = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : dflt;
};
const BASE = arg('--base', 'https://ltxlib.dpdns.org').replace(/\/+$/, '');
const OUT = path.resolve(arg('--out', './data'));
const PAGE = parseInt(arg('--page', '500'), 10);
const SHARD = parseInt(arg('--shard', '1000'), 10);
const MAX_PASSES = parseInt(arg('--passes', '3'), 10);
const PROTO = 'ltx-api-response-v1';
// 官网 nginx 会拦非浏览器 UA，带上常见浏览器 UA。
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36';
const CLIENT_FILE = path.join(OUT, '.client-id');

const subtle = crypto.webcrypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder();

function b64u(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64u(s) {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  return new Uint8Array(Buffer.from(t + '='.repeat((4 - (t.length % 4)) % 4), 'base64'));
}

function clientId() {
  try {
    const saved = fs.readFileSync(CLIENT_FILE, 'utf8').trim();
    if (/^[a-z0-9-]{8,64}$/.test(saved)) return saved;
  } catch { /* 首次运行 */ }
  const id = crypto.randomBytes(16).toString('hex');
  fs.mkdirSync(OUT, { recursive: true });
  fs.writeFileSync(CLIENT_FILE, id);
  return id;
}
const CID = clientId();

let session = null;

async function negotiate() {
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = b64u(await subtle.exportKey('raw', kp.publicKey));
  const res = await fetch(`${BASE}/api/crypto/session`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': UA },
    body: JSON.stringify({ v: 1, publicKey: pub }),
  });
  if (!res.ok) throw new Error(`session ${res.status}`);
  const s = await res.json();
  const srv = await subtle.importKey('raw', unb64u(s.publicKey), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await subtle.deriveBits({ name: 'ECDH', public: srv }, kp.privateKey, 256);
  const hk = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const key = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: unb64u(s.salt), info: te.encode(`${PROTO}:${s.sid}`) },
    hk,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  session = { sid: s.sid, key };
}

async function call(pathname, body) {
  if (!session) await negotiate();
  const rid = b64u(crypto.randomBytes(16));
  const method = body === undefined ? 'GET' : 'POST';
  const headers = { 'x-ltx-session': session.sid, 'x-ltx-request': rid, 'x-ltx-client': CID, 'user-agent': UA };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`${BASE}${pathname}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 428) {
    session = null;
    return call(pathname, body);
  }
  const encrypted = (res.headers.get('content-type') || '').includes('vnd.ltx.encrypted');
  if (!encrypted) {
    const text = await res.text().catch(() => '');
    throw new Error(`HTTP ${res.status} ${text.slice(0, 120)}`);
  }
  const env = await res.json();
  const aad = te.encode(JSON.stringify([PROTO, session.sid, rid, method, pathname, res.status, env.encoding]));
  let plain = await subtle.decrypt({ name: 'AES-GCM', iv: unb64u(env.iv), additionalData: aad }, session.key, unb64u(env.body));
  if (env.encoding === 'gzip') plain = zlib.gunzipSync(new Uint8Array(plain));
  const data = JSON.parse(td.decode(plain));
  if (!res.ok) throw Object.assign(new Error(data?.error || `HTTP ${res.status}`), { status: res.status });
  return data;
}

function log(msg) {
  console.log(new Date().toISOString() + ' ' + msg);
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });

  log(`base=${BASE} out=${OUT}`);
  const items = [];
  const seen = new Set();
  const push = (list) => {
    for (const it of list) if (!seen.has(it.code)) { seen.add(it.code); items.push(it); }
  };
  let meta = null;
  let snapshot = null;
  let total = 0;
  let dirty = false; // 爬取途中服务端总数变化 → 至少再来一遍并集
  // 单遍扫描：cursor=true 时用 after 游标（新服务端）；旧服务端忽略 after 时自动降级为 offset 分页。
  // 旧服务端 offset 在目录变动时会漏行（正序漏、倒序重），多遍并集补齐。
  async function pass(dir) {
    let after = null;
    let first = true;
    let cursor = true;
    let offset = 0;
    let consumed = 0;
    for (;;) {
      const body = { limit: PAGE };
      if (first) {
        body.offset = 0;
        body.sort = { field: 'code', dir };
      } else if (cursor) {
        body.after = after;
        body.metadata = false;
        body.count = false;
        body.statusCounts = false;
      } else {
        body.offset = offset;
        body.sort = { field: 'code', dir };
        body.metadata = false;
        body.count = false;
        body.statusCounts = false;
      }
      const res = await call('/api/items/query', body);
      if (!meta) {
        meta = res;
        total = res.total;
        log(`total=${total} snapshot=${String(res.snapshot).slice(0, 12)}…`);
      }
      // 后续页 snapshot 可能为空，不能覆盖第一页拿到的值
      if (res.snapshot) snapshot = res.snapshot;
      // 旧服务端每页都返回总数；总数变了说明目录在爬取中变动，offset 可能漏行
      if (total > 0 && res.total > 0 && res.total !== total) dirty = true;
      const got = res.items || [];
      if (!got.length) break;
      const last = got.at(-1)?.code;
      if (!first && cursor && last === after) {
        // 服务端没实现 after（返回了同一页）：切到 offset 分页，跳过重复页
        cursor = false;
        offset = consumed;
        log(`after not supported, falling back to offset=${offset}`);
        continue;
      }
      push(got);
      consumed += got.length;
      log(`fetched ${items.length}/${total}`);
      after = last;
      if (!cursor) offset += got.length;
      first = false;
    }
  }
  await pass('asc');
  // 缺行或目录变动时再扫（倒序与正序互补：插入项在倒序中表现为重复，正序中表现为漏行）
  for (let i = 1; i <= MAX_PASSES - 1 && (dirty || (total > 0 && items.length < total)); i++) {
    log(`incomplete ${items.length}/${total}${dirty ? ' (catalog changed)' : ''}, pass ${i + 1}`);
    dirty = false;
    await pass(i % 2 === 1 ? 'desc' : 'asc');
  }
  if (total > 0 && items.length !== total) log(`警告：拿到 ${items.length} 条，服务端总数 ${total} 条`);

  // 分片写盘
  for (const f of fs.readdirSync(OUT)) {
    if (/^items-\d+\.json$/.test(f)) fs.unlinkSync(path.join(OUT, f));
  }
  const shards = [];
  for (let i = 0, n = 0; i < items.length; i += SHARD, n++) {
    const file = `items-${String(n).padStart(3, '0')}.json`;
    const chunk = items.slice(i, i + SHARD);
    fs.writeFileSync(path.join(OUT, file), JSON.stringify(chunk));
    const sha = crypto.createHash('sha256').update(fs.readFileSync(path.join(OUT, file))).digest('hex');
    shards.push({ file, first: chunk[0].code, last: chunk.at(-1).code, count: chunk.length, sha256: sha });
  }

  if (meta) {
    const catalog = { ...meta };
    delete catalog.items;
    delete catalog.snapshot;
    fs.writeFileSync(path.join(OUT, 'catalog.json'), JSON.stringify(catalog));
  }

  const metaOut = {
    v: 1,
    snapshot: snapshot ?? '',
    total: items.length,
    serverTotal: total,
    generated_at: new Date().toISOString(),
    pageSize: PAGE,
    shardSize: SHARD,
    shards,
  };
  fs.writeFileSync(path.join(OUT, 'meta.json'), JSON.stringify(metaOut, null, 2));
  log(`done: ${items.length} items, ${shards.length} shards, snapshot=${String(snapshot).slice(0, 12)}…`);
}

main().catch((e) => {
  console.error('同步失败:', e?.message || e);
  process.exit(1);
});
