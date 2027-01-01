# njit-hub

方块次元通用长连接中控：节点网关、本机管理 API，以及 YSM（是，史蒂夫模型）模型库/授权/预览渲染模块。

## 功能

- **长连接网关**：TCP/TLS 24443 按行 JSON 协议，节点注册（`nodeId + token + capabilities`）、心跳、频道推送。
- **本机管理 API**：`127.0.0.1:18290`，请求头 `X-Hub-Admin` 鉴权（`NJIT_HUB_ADMIN_TOKEN`）。
- **YSM 模块**：模型库（`.zip` / `.ysm` 上传与校验、YSMParser 解密提取元数据、AI 违法审核、公开模型库、按需下发节点、衣柜与授权）。
- **模型库检索（宫殿化）**：P1 = 作者简介原文（剥离系统拼接的「来源：」「作者联系方式：」），P0.5 = 服务器内置 AI（DeepSeek，复用审核配置）根据 P1 生成的触发词与多级标签（失败自动回退 n-gram），P2 = 模型本体与预览只留指针、不进索引；上传自动建索引、删除自动清索引、启动自动回填缺失索引。
- **真实 3D 效果预览**：上传时自动渲染 4 个视角（3/4 正面、正面、左侧、背面）的 480×640 PNG，渲染失败自动回退到 `avatar/` 或贴图预览。
- **启动器社交长连接**：`role=launcher` 设备令牌校验（本机 `/api/launcher/me`），推送徽章/私信等事件。

## 文件说明

| 文件 | 说明 |
|---|---|
| `hub.py` | 中控主程序（节点网关、管理 API、YSM 模块与渲染集成） |
| `ysm_render.py` | 3D 软渲染器（来自 `chenx5452321/ysm-ai-engine`，Beerware，见 `YSM_RENDER_LICENSE.txt`） |
| `render_previews.py` | 存量模型 3D 预览回填脚本（`--only/--force/--limit/--dry-run`） |
| `import_elaina.py` | Elaina69/Yes-Steve-Model-Repo 公开模型库批量导入脚本 |
| `imports/elaina_uncategorized.json` | 公开模型库导入报告 |
| `YSM_RENDER_LICENSE.txt` | 渲染器 Beerware 许可 |

## 运行环境与依赖

- Python 3.9+
- 额外 Python 包：`numpy`、`Pillow`
  - Debian / Ubuntu：`apt-get install -y python3-numpy python3-pil`
- 可选：YSMParser 0.4.1 二进制，默认路径 `/opt/njit-hub/bin/ysmp`（从 [OpenYSM/YSMParser](https://github.com/OpenYSM/YSMParser) 源码编译；用于解密 `.ysm` 并提取元数据与模型文件）
- 可选：DeepSeek API 配置（AI 违法审核，`NJIT_HUB_DEEPSEEK_CONFIG` 指向 JSON 文件）

## 环境变量（`/opt/njit-hub/hub.env`）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `NJIT_HUB_HOST` | `0.0.0.0` | 节点长连接监听地址 |
| `NJIT_HUB_PORT` | `24443` | 节点长连接端口（TLS） |
| `NJIT_HUB_ADMIN_HOST` | `127.0.0.1` | 本机管理 API 监听地址 |
| `NJIT_HUB_ADMIN_PORT` | `18290` | 本机管理 API 端口 |
| `NJIT_HUB_TLS_CERT` / `NJIT_HUB_TLS_KEY` | Let's Encrypt 证书路径 | TLS 证书与私钥 |
| `NJIT_HUB_DB` | `/opt/njit-hub/hub.sqlite3` | SQLite 数据库 |
| `NJIT_HUB_FILES` | `/opt/njit-hub/files` | 模型与预览文件目录 |
| `NJIT_HUB_ADMIN_TOKEN` | （必填） | 管理 API 与皮肤站插件通信令牌 |
| `NJIT_HUB_HEARTBEAT_SEC` | `25` | 心跳间隔（秒） |
| `NJIT_HUB_DEEPSEEK_CONFIG` | `/var/lib/blockdimension/data/student_verify.json` | AI 审核配置 |
| `NJIT_HUB_LAUNCHER_VERIFY_URL` | `http://127.0.0.1:8080/api/launcher/me` | 启动器设备令牌校验地址 |
| `NJIT_HUB_YSMP_BIN` | `/opt/njit-hub/bin/ysmp` | YSMParser 二进制路径 |
| `NJIT_HUB_YSM_RENDER` | `1` | 设为 `0` 可关闭 3D 渲染预览（仅用于调试） |
| `NJIT_HUB_MAX_MODEL_BYTES` | `104857600` | 模型文件大小上限（100MB） |

> 仓库内不保存任何令牌、密钥或数据库文件，请通过服务器环境变量/`hub.env` 提供。

## 部署示例

`/etc/systemd/system/njit-hub.service`：

```ini
[Unit]
Description=方块次元通用中控 (njit-hub)
After=network.target

[Service]
EnvironmentFile=/opt/njit-hub/hub.env
ExecStart=/usr/bin/python3 -u /opt/njit-hub/hub.py
Restart=always

[Install]
WantedBy=multi-user.target
```

安装文件到 `/opt/njit-hub/`（`hub.py`、`ysm_render.py`、`render_previews.py`、`YSM_RENDER_LICENSE.txt` 等），创建 `hub.env` 后：

```bash
systemctl daemon-reload
systemctl enable --now njit-hub
systemctl restart njit-hub
```

nginx 将 `/njit-hub/download/`、`/njit-hub/preview/` 反代到 `http://127.0.0.1:18290`（`/download/<id>`、`/preview/<id>/<n>`）。

## 模型库检索（宫殿化 P1 / P0.5 / P2）

- 索引文件落在 `FILES_DIR/palace/engrams/<modelId>/`（`L0.md` 路标、`L1.json` 触发词/标签/切片、`L2.md` P1 原文、`meta.json`），全局 `palace/cues.json`、`palace/ESSENCE.md`、`palace/trails.log`。
- 数据库新增 `ysm_cues` / `ysm_tags` / `ysm_docs` / `ysm_fts`（FTS5 `tokenize='trigram'`；FTS5 不可用时自动回退 `LIKE`）。
- 管理 API（均需 `X-Hub-Admin`）：
  - `GET /admin/ysm/search?q=&depth=0|1|2&limit=12&offset=0&sort=&tag=&include_private=0`：默认 `depth=0` 返回路标，`depth=1` 加 P0.5 切片，`depth=2` 加 P1 原文；P2 只返回 `preview(s)` 与 `download` 指针；公开结果只含 `visibility='public'` 且 `status='active'`。`offset` 分页（响应带 `total/offset/limit`）；`sort` 支持 `relevance`（默认）/`newest`/`popular`（选用人数）；`tag` 支持逗号分隔多标签（AND，如 `tag=风格/可爱,服装/和服`，父级前缀仍可用）。
  - `GET /admin/ysm/suggest?q=&limit=8`：搜索联想，返回 `models`（公开模型 `id/name`）、`tags`（匹配标签与数量）、`terms`（匹配触发词），前缀优先，不返回 private 模型。
  - `GET /admin/ysm/tags?limit=18`：热门标签（公开且现行模型）。
  - `GET /admin/ysm/models/<id>/index`：查看该模型的 L0/L1/L2/meta。
  - `POST /admin/ysm/models/<id>/ai-profile`（body `{"description": "...", "tags": [...], "triggers": [...]}`）：写入 AI 看图说明（`ysm_models.ai_description`，不覆盖作者原文）、AI 标签与触发词（来源 `ai`，重抽不丢），并重建索引。
  - `POST /admin/ysm/models/<id>/reindex`（body `{"ai": true|false}`）：单模型重抽。
  - `POST /admin/ysm/reindex-all`（body `{"ai": true|false, "limit": 0}`）：全库重建；`ai=true` 会逐模型调用 DeepSeek 生成触发词（花额度，建议先跑 `limit=10` 看效果）。
- 上传成功后立即用 n-gram 建索引，再在后台用 DeepSeek 补写 P0.5（有 `api_key` 时）；删除模型时同步清理索引与 engram 目录。
- **免费网关与安全索引（可选）**：`free_gateway.py` 的 `FreeModelGateway` 实现「自动选模 + 强制免费 + 主机白名单 + 最小载荷 + 严格信封校验 + 原文用完即删」；`local_chunk_model.py` 的 `LocalChunkModel` 是本地规则式语块模型，只从 `触发词:` / `标签:` 信封里抽取词表内标签与合法触发词（过滤注入词、限长限量）。把 `YsmModule._ai_generate_index` 接到 `FreeModelGateway.generate_with_extractor(...)` 即可替换原有单模型 AI 通道，不改变索引表结构。

## 预览回填

新上传模型会自动生成 3D 预览；如需为已有模型补渲染：

```bash
cd /opt/njit-hub
python3 tools/render_previews.py --dry-run
python3 tools/render_previews.py --only njit_xxx --force
```

## 许可

- `ysm_render.py`：来源 [chenx5452321/ysm-ai-engine](https://github.com/chenx5452321/ysm-ai-engine)，遵循 Beerware 许可（见 `YSM_RENDER_LICENSE.txt`），保留原作者署名。
- 其余代码：方块次元社团 / NJIT MCL 内部项目。

> 线上部署：2027-01-01 已部署到 `skin.njit-fkcy.top`（当前为免费 n-gram 兜底、存量确定性回填，详见工作区 `方块次元网络技术社相关/模型库检索上线说明-2027-01-01.md`，含备份与回滚步骤）。
