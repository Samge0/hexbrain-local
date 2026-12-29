# HexBrain 离线复刻站

hexbrainai.com 的 1:1 本地离线镜像：全站 19,133 个页面原样静态直出 + 7 个 API 用 SQLite 复刻，断网可用。

## 快速启动（Docker）

```bash
docker compose up -d --build
```

打开 http://localhost:8846

## 数据构成

| 内容 | 数量 | 来源 |
|---|---|---|
| 报告页 HTML | 12,594 | hexbrainai.com/report/* 原样抓取 |
| 报告详情 JSON | 15,316 | /report/<id>.json 开放接口 |
| CVE 页 HTML | 6,000 | /cve/* 原样抓取 |
| 程序页（含子域树） | 430 | /program/* 原样抓取 |
| Class/Payload/Bypass 文库 | 18+64+18 | 原样抓取 |
| 子域主机列表 | 452,650 | /api/subdomains 全量 |
| JS/CSS/字体/图标/Logo | 全部 | vendor 到 site/_next 与 site/logos |

## API 复刻对照

| 端点 | 语义 | 实现口径 |
|---|---|---|
| /api/reports | q/program/weakness/class/sort/status/limit/offset | status→substate 映射、votes/bounty/new 排序 |
| /api/leaves | [id,title,sev,bounty,votes,program] votes 降序 | weakness/program/class 三维过滤 |
| /api/program-dots | 程序×弱点 → 地图点位索引 | 按弱点 votes 全序取局部索引 |
| /api/subdomains | program/suffix/q/limit/offset | host 全序、suffix 前缀匹配 |
| /api/cve-core | [id,title,year,flag,band,prob] | 全量 1,867 |
| /api/cve-band | year/band/q/limit/offset | band=CVSS 概率档(95/70/40 阈值) |
| /api/cve-find | q → 前 20 条 | 标题/ID LIKE |

## 数据更新

重新抓取并重建：

```bash
python ../build_site.py   # 在 scratch 目录执行，重跑抓取脚本后重建 db 与 site/
```

## 非容器运行

```bash
python server.py          # 默认 8846，读 ./site 与 ./data/hexbrain.db
```

已知差异：CVE 的月份粒度过滤与 account/login 等需鉴权页面不在离线范围内；地图 canvas 交互依赖的实时数据点位为近似口径（视觉一致）。
