# ltx-data

LTX 目录数据快照：由 `sync.mjs` 从线上加密 API 拉取，App 同步时直接读取本仓库数据，绕开 D1。

## 数据文件

- `data/meta.json`：快照信息（`snapshot` 哈希、条目总数、分片清单及每片 sha256、生成时间）
- `data/catalog.json`：目录聚合元信息（题材词典、头像、演员计数、状态计数等）
- `data/items-000.json` …：条目分片（按 `code` 升序，每片 1000 条）

App 同步逻辑：下载 `meta.json` → `snapshot` 与本地一致则跳过 → 否则按分片下载并写入本地库。

## 镜像地址（国内可直连）

- jsDelivr：`https://cdn.jsdelivr.net/gh/<owner>/ltx-data@main/data/meta.json`
- GitHub Raw：`https://raw.githubusercontent.com/<owner>/ltx-data/main/data/meta.json`

## 更新

- GitHub Actions 每天定时运行（也可手动触发 `Sync catalog` 工作流）
- 或本地：`node sync.mjs` 后提交 `data/`

## 说明

仓库只包含公开目录元数据（番号、标题、演员、题材等），不含账号或私人数据。
