#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""njit-hub 统一授权与游玩动态平台模块（多组织 / 服务器 / RBAC / 注册码 / DST 统计）。

本模块挂在 Hub 上，复用 njit-hub 已有：
- 节点 TCP/TLS 长连接网关（24443）；
- 本机管理 HTTP API（127.0.0.1:18290，X-Hub-Admin 鉴权）；
- SQLite 数据库（hub.sqlite3）与 audit 审计表。
"""
import hashlib
import hmac
import json
import re
import secrets
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256(value):
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def _json_load(raw, default):
    if isinstance(raw, type(default)):
        return raw
    try:
        value = json.loads(raw or "")
        return value if isinstance(value, type(default)) else default
    except Exception:
        return default


BEIJING_OFFSET = 8 * 3600
DAY_SECONDS = 86400


def _dst_spans(sessions, server_id, online, now):
    """把某服务器的会话记录还原为在线区间 [start, end)。"""
    spans = []
    for s in sessions:
        if s["server_id"] != server_id:
            continue
        start = float(s["started_at"] or 0)
        if s["active"] and online:
            end = now
        else:
            end = float(s["ended_at"] or s["last_seen"] or 0)
        if end < start:
            end = start
        if end > start:
            spans.append((start, end))
    return spans


def _dst_bucket(span, days):
    # 24 小时视图固定按整点（3600 秒）聚合，桶起点 idx*3600 即整点
    if days == 1:
        return 3600
    if days == 0 or days > 31:
        return max(3600, ((int(span) // 500 + 3599) // 3600) * 3600 or 3600)
    if span <= 21600:
        return 60
    if span <= 86400:
        return 300
    if span <= 604800:
        return 1800
    return 7200


def _dst_series(spans, since, now, days):
    """按会话区间统计在线人数时间序列（与 MC 采样图表结构一致）。"""
    visible = []
    for a, b in spans:
        start = max(a, since) if since > 0 else max(a, 0.0)
        end = min(b, now)
        if end > start:
            visible.append((start, end))
    if not visible:
        return [], _dst_bucket(now - since if since > 0 else 0, days)
    first = min(a for a, _ in visible)
    window_start = max(since, first) if since > 0 else first
    bucket = _dst_bucket(max(0.0, now - window_start), days)
    covered = {}
    events = {}
    for a, b in visible:
        cursor = a
        while cursor < b:
            idx = int(cursor // bucket)
            tick = idx * bucket
            seg_end = min(b, tick + bucket)
            if seg_end > cursor:
                covered[idx] = covered.get(idx, 0) + (seg_end - cursor)
                events.setdefault(idx, []).append((cursor, 1))
                events[idx].append((seg_end, -1))
            cursor = seg_end
    series = []
    for idx in sorted(covered):
        tick = idx * bucket
        effective = max(1.0, min(tick + bucket, now) - max(tick, window_start))
        current = peak = 0
        for _, delta in sorted(events[idx], key=lambda item: (item[0], item[1])):
            current += delta
            if current > peak:
                peak = current
        series.append({
            "t": int(tick), "value": round(covered[idx] / effective, 3),
            "peak": peak, "known": 1, "attempts": 1,
        })
    return series, bucket


def _dst_weekday_hours(spans, since, now, days):
    """按北京时间的星期与小时统计平均同时在线人数（用于「大家常来的时间」）。"""
    if not spans:
        return []
    if since > 0:
        window_start = since
    else:
        window_start = max(0.0, min(a for a, _ in spans))
    start_day = int((window_start + BEIJING_OFFSET) // DAY_SECONDS)
    end_day = int((now + BEIJING_OFFSET) // DAY_SECONDS)
    occurrences = {}
    for day in range(start_day, end_day + 1):
        weekday = (day + 3) % 7
        occurrences[weekday] = occurrences.get(weekday, 0) + 1
    # 窗口内每个 (星期, 小时) 实际覆盖的秒数（窗口首尾未必是完整一天）
    bucket_span = {}
    scan = max(window_start, 0.0)
    while scan < now:
        local = scan + BEIJING_OFFSET
        day = int(local // DAY_SECONDS)
        hour_start = int(local // 3600) * 3600 - BEIJING_OFFSET
        seg_end = min(now, hour_start + 3600)
        if seg_end <= scan:
            break
        key = ((day + 3) % 7, int((local // 3600) % 24))
        bucket_span[key] = bucket_span.get(key, 0) + (seg_end - scan)
        scan = seg_end
    totals = {}
    for a, b in spans:
        cursor = max(a, window_start)
        end = min(b, now)
        while cursor < end:
            local = cursor + BEIJING_OFFSET
            day = int(local // DAY_SECONDS)
            hour_start = int(local // 3600) * 3600 - BEIJING_OFFSET
            seg_end = min(end, hour_start + 3600)
            if seg_end <= cursor:
                break
            weekday = (day + 3) % 7
            hour = int((local // 3600) % 24)
            totals[(weekday, hour)] = totals.get((weekday, hour), 0) + (seg_end - cursor)
            cursor = seg_end
    rows = []
    for (weekday, hour), seconds in sorted(totals.items()):
        span_seconds = bucket_span.get((weekday, hour), 0) or 3600
        rows.append({
            "weekday": weekday, "hour": hour,
            "average": round(seconds / float(span_seconds), 3),
            "samples": occurrences.get(weekday, 1) or 1,
        })
    return rows


def _dst_beijing_days(start, end):
    if end <= start:
        return set()
    first = int((start + BEIJING_OFFSET) // DAY_SECONDS)
    last = int((end - 1 + BEIJING_OFFSET) // DAY_SECONDS)
    last = min(last, first + 366)
    return set(range(first, last + 1))


class Platform:
    ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,64}$")
    SERVER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{2,40}$")
    KU_RE = re.compile(r"^KU_[A-Za-z0-9_-]{2,64}$")
    ROLES = ("owner", "admin", "operator", "viewer")
    COMMAND_ACTIONS = ("status", "start", "stop", "restart", "backup", "logs", "ping")
    GAMES = ("mc", "dst")

    def __init__(self, hub):
        self.hub = hub
        self.init_schema()

    # ---------------- schema / migration ----------------

    def connect(self):
        return self.hub.db.connect()

    def init_schema(self):
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS platform_admins (
                    account_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS orgs (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS org_members (
                    org_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (org_id, account_id)
                );
                CREATE TABLE IF NOT EXISTS servers (
                    id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL DEFAULT '',
                    name TEXT NOT NULL DEFAULT '',
                    game TEXT NOT NULL DEFAULT 'dst',
                    owner_account TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending_enroll',
                    public_visibility TEXT NOT NULL DEFAULT 'public',
                    allowed_capabilities TEXT NOT NULL DEFAULT '[]',
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS server_members (
                    server_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (server_id, account_id)
                );
                CREATE TABLE IF NOT EXISTS enrollment_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id TEXT NOT NULL,
                    code_hash TEXT NOT NULL UNIQUE,
                    created_by TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    used_at TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS server_commands (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT '',
                    action TEXT NOT NULL,
                    params TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'pending',
                    result TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dst_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    server_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    player_id TEXT NOT NULL DEFAULT '',
                    player_name TEXT NOT NULL DEFAULT '',
                    shard TEXT NOT NULL DEFAULT '',
                    ts REAL NOT NULL,
                    duration_seconds INTEGER NOT NULL DEFAULT 0,
                    raw TEXT NOT NULL DEFAULT '{}',
                    received_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dst_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    server_id TEXT NOT NULL,
                    player_id TEXT NOT NULL,
                    player_name TEXT NOT NULL DEFAULT '',
                    shard TEXT NOT NULL DEFAULT '',
                    started_at REAL NOT NULL,
                    ended_at REAL,
                    duration_seconds INTEGER NOT NULL DEFAULT 0,
                    last_seen REAL NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                );
                CREATE INDEX IF NOT EXISTS idx_dst_sessions_server_player
                    ON dst_sessions(server_id, player_id, active);
                CREATE TABLE IF NOT EXISTS game_identities (
                    account_id TEXT NOT NULL,
                    game TEXT NOT NULL,
                    external_id TEXT NOT NULL,
                    display_name TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (account_id, game),
                    UNIQUE (game, external_id)
                );
                CREATE TABLE IF NOT EXISTS server_applications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id TEXT NOT NULL,
                    org_name TEXT NOT NULL DEFAULT '',
                    game TEXT NOT NULL DEFAULT 'dst',
                    server_name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL,
                    reviewed_by TEXT NOT NULL DEFAULT '',
                    reviewed_at TEXT NOT NULL DEFAULT '',
                    result_server_id TEXT NOT NULL DEFAULT ''
                );
                """
            )
            server_cols = {r[1] for r in conn.execute("PRAGMA table_info(servers)").fetchall()}
            if "connect_address" not in server_cols:
                conn.execute("ALTER TABLE servers ADD COLUMN connect_address TEXT NOT NULL DEFAULT ''")
            # 初始平台管理员（可通过 NJIT_HUB_PLATFORM_ADMINS 逗号分隔追加）
            for account in [x.strip() for x in str(getattr(self.hub, "platform_admins_env", "") or "").split(",") if x.strip()]:
                self._ensure_admin(conn, account)
            # 默认组织 + 既有 farmingtales 节点纳入统一服务器表
            official = "njitmcl"
            if not conn.execute("SELECT 1 FROM orgs WHERE id=?", (official,)).fetchone():
                conn.execute(
                    "INSERT INTO orgs(id,name,created_at) VALUES (?,?,?)",
                    (official, "方块次元", _now_iso()),
                )
            row = conn.execute("SELECT id, token, capabilities FROM nodes ORDER BY rowid LIMIT 1").fetchone()
            admin_account = self._first_admin(conn)
            if admin_account and not conn.execute(
                "SELECT 1 FROM org_members WHERE org_id=? AND account_id=?", (official, admin_account)
            ).fetchone():
                conn.execute(
                    "INSERT INTO org_members(org_id,account_id,role,created_at) VALUES (?,?,?,?)",
                    (official, admin_account, "owner", _now_iso()),
                )
            for node in conn.execute("SELECT id, name, capabilities, created_at FROM nodes ORDER BY rowid").fetchall():
                if conn.execute("SELECT 1 FROM servers WHERE id=?", (node["id"],)).fetchone():
                    continue
                caps = _json_load(node["capabilities"], [])
                game = "mc" if "ysm" in caps else "dst"
                conn.execute(
                    "INSERT INTO servers(id,org_id,name,game,owner_account,status,public_visibility,"
                    "allowed_capabilities,note,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        node["id"], official, node["name"] or node["id"], game,
                        admin_account or "", "active", "public",
                        json.dumps(caps, ensure_ascii=False),
                        "迁移自既有节点", node["created_at"] or _now_iso(), _now_iso(),
                    ),
                )

    def _ensure_admin(self, conn, account):
        if not account or not self.ACCOUNT_RE.fullmatch(account):
            return
        if not conn.execute("SELECT 1 FROM platform_admins WHERE account_id=?", (account,)).fetchone():
            conn.execute(
                "INSERT INTO platform_admins(account_id,created_at) VALUES (?,?)",
                (account, _now_iso()),
            )

    def _first_admin(self, conn):
        row = conn.execute("SELECT account_id FROM platform_admins ORDER BY created_at LIMIT 1").fetchone()
        return row["account_id"] if row else ""

    def is_platform_admin(self, account):
        if not account or not self.ACCOUNT_RE.fullmatch(account):
            return False
        with self.connect() as conn:
            return bool(conn.execute("SELECT 1 FROM platform_admins WHERE account_id=?", (account,)).fetchone())

    def audit(self, actor, action, detail=""):
        self.hub.db.audit(actor or "platform", action, detail)

    # ---------------- lookups / permissions ----------------

    def get_server(self, server_id):
        if not server_id or not self.SERVER_ID_RE.fullmatch(server_id):
            return None
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
            return dict(row) if row else None

    def _server_row(self, conn, server_id):
        row = conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
        return dict(row) if row else None

    def _member_role(self, conn, server_id, account):
        row = conn.execute("SELECT role FROM server_members WHERE server_id=? AND account_id=?", (server_id, account)).fetchone()
        return row["role"] if row else ""

    def server_role(self, server, account):
        if not server or not account:
            return ""
        if self.is_platform_admin(account):
            return "owner"
        if server.get("owner_account") == account:
            return "owner"
        with self.connect() as conn:
            return self._member_role(conn, server["id"], account)

    def can_view(self, server, account):
        return self.server_role(server, account) in self.ROLES

    def can_manage(self, server, account):
        return self.server_role(server, account) in ("owner", "admin")

    def can_command(self, server, account):
        return self.server_role(server, account) in ("owner", "admin", "operator")

    # ---------------- node view / enrollment / commands ----------------

    def _node_map(self):
        return {n["id"]: n for n in self.hub.list_nodes()}

    def server_view(self, server, account=""):
        nodes = self._node_map()
        node = nodes.get(server["id"]) or {}
        conns = self.hub.conns.get(server["id"])
        online = bool(conns and not conns.closed)
        caps = _json_load(node.get("capabilities"), [])
        meta = node.get("meta") or {}
        role = self.server_role(server, account) if account else ""
        members = []
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT account_id, role, created_at FROM server_members WHERE server_id=? ORDER BY created_at",
                (server["id"],),
            ).fetchall()
            members = [dict(r) for r in rows]
        return {
            "id": server["id"],
            "name": server["name"],
            "orgId": server["org_id"],
            "game": server["game"],
            "ownerAccount": server["owner_account"],
            "status": server["status"],
            "publicVisibility": server["public_visibility"],
            "allowedCapabilities": _json_load(server["allowed_capabilities"], []),
            "note": server["note"],
            "connect": server.get("connect_address") or "",
            "createdAt": server["created_at"],
            "updatedAt": server["updated_at"],
            "online": online,
            "enabled": bool(node.get("enabled", False)),
            "capabilities": caps,
            "liveCapabilities": sorted(conns.capabilities) if online and conns else [],
            "agent": node.get("agent", ""),
            "meta": meta,
            "lastSeen": node.get("lastSeen", ""),
            "lastRemote": node.get("lastRemote", ""),
            "role": role,
            "members": members,
        }

    def _create_enrollment_code(self, conn, server_id, created_by):
        code = "enr_" + secrets.token_urlsafe(24)
        now = time.time()
        conn.execute(
            "INSERT INTO enrollment_tokens(server_id,code_hash,created_by,created_at,expires_at) VALUES (?,?,?,?,?)",
            (server_id, _sha256(code), created_by or "", _now_iso(), now + 24 * 3600),
        )
        return code

    def validate_enrollment(self, node_id, code):
        if not node_id or not code:
            return False
        now = time.time()
        digest = _sha256(code.strip())
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM enrollment_tokens WHERE server_id=? AND code_hash=?", (node_id, digest)
            ).fetchone()
            if not row or row["used_at"] or float(row["expires_at"] or 0) < now:
                return False
            server = self._server_row(conn, node_id)
            if server and server["status"] == "disabled":
                return False
            conn.execute("UPDATE enrollment_tokens SET used_at=? WHERE id=?", (_now_iso(), row["id"]))
            node = conn.execute("SELECT id FROM nodes WHERE id=?", (node_id,)).fetchone()
            if not node:
                return False
            conn.execute("UPDATE nodes SET enabled=1 WHERE id=?", (node_id,))
            if server and server["status"] == "pending_enroll":
                conn.execute("UPDATE servers SET status='active', updated_at=? WHERE id=?", (_now_iso(), node_id))
        self.audit(node_id, "node.enroll", "enrollment token accepted")
        return True

    async def send_command(self, server_id, account, action, params):
        if action not in self.COMMAND_ACTIONS:
            return 400, {"error": "unsupported_action", "message": "unsupported action"}
        server = self.get_server(server_id)
        if not server:
            return 404, {"error": "server_not_found"}
        if not self.can_command(server, account):
            return 403, {"error": "forbidden"}
        conn = self.hub.conns.get(server_id)
        if conn is None or conn.closed:
            return 409, {"error": "node_offline", "message": "服务器 Agent 当前离线"}
        params = params if isinstance(params, dict) else {}
        now = _now_iso()
        with self.connect() as d:
            cur = d.execute(
                "INSERT INTO server_commands(server_id,actor,action,params,status,created_at,updated_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (server_id, account or "", action, json.dumps(params, ensure_ascii=False), "pending", now, now),
            )
            command_id = cur.lastrowid
        ok = await conn.send({
            "v": 1, "type": "command", "id": command_id, "action": action,
            "params": params, "ts": int(time.time() * 1000),
        })
        if not ok:
            with self.connect() as d:
                d.execute("UPDATE server_commands SET status='send_failed', updated_at=? WHERE id=?", (_now_iso(), command_id))
            return 502, {"error": "send_failed"}
        self.audit(account or "system", "server.command", "%s %s" % (server_id, action))
        return 200, {"ok": True, "commandId": command_id, "action": action}

    def record_command_result(self, node_id, msg):
        try:
            command_id = int(msg.get("id"))
        except Exception:
            return
        ok = bool(msg.get("ok", True))
        result = msg.get("result")
        if not isinstance(result, (dict, list, str, int, float, bool, type(None))):
            result = str(result)
        text = json.dumps(result, ensure_ascii=False) if not isinstance(result, str) else result
        with self.connect() as conn:
            conn.execute(
                "UPDATE server_commands SET status=?, result=?, updated_at=? WHERE id=? AND server_id=?",
                ("done" if ok else "failed", (text or "")[:8000], _now_iso(), command_id, node_id),
            )

    def update_status(self, node_id, msg):
        """节点上报的状态写入 nodes.meta（保留已有 meta 字段并合并）。"""
        status = msg.get("status")
        if not isinstance(status, dict):
            return
        with self.connect() as conn:
            row = conn.execute("SELECT meta FROM nodes WHERE id=?", (node_id,)).fetchone()
            if not row:
                return
            meta = _json_load(row["meta"], {})
            meta["status"] = status
            meta["statusUpdatedAt"] = _now_iso()
            conn.execute("UPDATE nodes SET meta=?, last_seen=? WHERE id=?", (json.dumps(meta, ensure_ascii=False), _now_iso(), node_id))

    def touch_node(self, node_id):
        with self.connect() as conn:
            conn.execute("UPDATE nodes SET last_seen=? WHERE id=?", (_now_iso(), node_id))

    # ---------------- 游戏内登录（饥荒 Mod 弹窗）账号校验与 KU 绑定 ----------------

    def dst_authorized_ids(self):
        """已绑定官网账号的 DST Klei ID 名单（供 Agent 同步给 Mod 放行）。"""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT external_id FROM game_identities WHERE game='dst' ORDER BY external_id"
            ).fetchall()
        return [r["external_id"] for r in rows]

    def _game_login_verify(self, account, password, totp):
        """调用官网本机内部账号校验接口；密码只用于本次 HTTP 请求，不落盘、不进日志。"""
        url = str(getattr(self.hub, "game_auth_url", "") or "").strip()
        token = str(getattr(self.hub, "game_auth_token", "") or "").strip()
        if not url or not token:
            return {"ok": False, "error": "auth_not_configured", "message": "官网账号校验服务未配置"}
        body = json.dumps({"account": account, "password": password, "totp": totp},
                          ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json", "Accept": "application/json",
            "X-Njit-Game-Auth": token, "User-Agent": "NJIT-Hub/1.0",
        })
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=12) as resp:
                raw = resp.read(65536)
            data = json.loads(raw.decode("utf-8", "replace")) if raw else {}
        except urllib.error.HTTPError as exc:
            if exc.code == 403:
                return {"ok": False, "error": "auth_forbidden", "message": "官网账号校验未授权（内部令牌不匹配）"}
            return {"ok": False, "error": "auth_http_%d" % exc.code, "message": "官网账号校验失败，请稍后重试"}
        except Exception:
            return {"ok": False, "error": "auth_unavailable", "message": "官网账号校验服务暂不可用，请稍后重试"}
        if not isinstance(data, dict):
            return {"ok": False, "error": "auth_bad_response", "message": "官网账号校验返回异常"}
        if data.get("success") is not True:
            return {"ok": False, "error": str(data.get("code") or "bad_credentials"),
                    "message": str(data.get("message") or "账号或密码不正确")}
        account_id = str(data.get("accountId") or "").strip()
        if not account_id:
            return {"ok": False, "error": "auth_bad_response", "message": "官网账号校验返回异常"}
        return {"ok": True, "accountId": account_id, "accountName": str(data.get("displayName") or "")}

    def handle_game_auth(self, node_id, payload):
        """处理游戏内登录：校验官网账号 → 绑定/校验 KU → 返回给 Agent 写回 Mod。"""
        payload = payload if isinstance(payload, dict) else {}
        ku = str(payload.get("ku") or payload.get("userid") or "").strip()
        player_name = str(payload.get("name") or "").strip()[:100]
        account = str(payload.get("account") or "").strip()[:128]
        password = payload.get("password")
        totp = str(payload.get("totp") or "").strip()[:16]
        if not self.KU_RE.fullmatch(ku):
            return {"ok": False, "error": "bad_ku", "message": "游戏身份格式无效"}
        if not account or not isinstance(password, str) or not 1 <= len(password) <= 128:
            return {"ok": False, "error": "bad_credentials", "message": "请输入官网账号和密码"}
        server = self.get_server(node_id)
        if not server or server["status"] == "disabled":
            return {"ok": False, "error": "server_disabled", "message": "服务器未纳入统一中控或已停用"}
        verified = self._game_login_verify(account, password, totp)
        if not verified.get("ok"):
            self.audit("dst:" + ku, "identity.game_auth_failed",
                       "%s node=%s" % (verified.get("error"), node_id))
            return {"ok": False, "error": verified.get("error"), "message": verified.get("message")}
        account_id = verified["accountId"]
        with self.connect() as conn:
            row = conn.execute(
                "SELECT account_id FROM game_identities WHERE game='dst' AND external_id=?", (ku,)
            ).fetchone()
            if row and row["account_id"] != account_id:
                self.audit(account_id, "identity.game_auth_conflict",
                           "dst=%s already bound to another account node=%s" % (ku, node_id))
                return {"ok": False, "error": "ku_bound_other",
                        "message": "该饥荒游戏账号已绑定其他官网账号，请先在官网个人中心解除绑定后再试"}
            conn.execute(
                "INSERT INTO game_identities(account_id,game,external_id,display_name,created_at) VALUES (?,?,?,?,?) "
                "ON CONFLICT(account_id,game) DO UPDATE SET external_id=excluded.external_id, "
                "display_name=excluded.display_name",
                (account_id, "dst", ku, player_name, _now_iso()),
            )
        self.audit(account_id, "identity.bind", "dst=%s via ingame-login node=%s" % (ku, node_id))
        return {
            "ok": True, "accountId": account_id, "displayName": verified.get("accountName", ""),
            "externalId": ku, "playerName": player_name,
            "identities": self.dst_authorized_ids(), "ts": int(time.time() * 1000),
            "message": "登录成功，已绑定官网账号",
        }

    # ---------------- DST events / sessions ----------------

    def ingest_events(self, node_id, events):
        ack_ids = []
        if not isinstance(events, list):
            return ack_ids
        now = time.time()
        server = self.get_server(node_id)
        if not server or server["status"] == "disabled":
            return ack_ids
        with self.connect() as conn:
            for ev in events[:500]:
                if not isinstance(ev, dict):
                    continue
                event_id = str(ev.get("event_id") or "").strip()[:128] or secrets.token_hex(16)
                event_type = str(ev.get("event") or ev.get("event_type") or "").strip()[:64]
                player_id = str(ev.get("userid") or ev.get("player_id") or "").strip()[:128]
                player_name = str(ev.get("name") or ev.get("player_name") or "").strip()[:100]
                shard = str(ev.get("shard") or "").strip()[:32]
                try:
                    ts = float(ev.get("ts") or now)
                except Exception:
                    ts = now
                # 允许边界：避免客户端伪造极端未来时间
                if ts > now + 3600 or ts < now - 30 * 86400:
                    ts = now
                duration = 0
                if event_type in ("server_started", "server_restarted"):
                    q = "SELECT id, started_at FROM dst_sessions WHERE server_id=? AND active=1"
                    args = [node_id]
                    if shard:
                        q += " AND shard=?"
                        args.append(shard)
                    for sess in conn.execute(q, args).fetchall():
                        dur = max(0, int(round(ts - float(sess["started_at"] or ts))))
                        conn.execute(
                            "UPDATE dst_sessions SET ended_at=?, duration_seconds=?, active=0, last_seen=? WHERE id=?",
                            (ts, dur, ts, sess["id"]),
                        )
                if event_type in ("player_left", "leave") and player_id:
                    row = conn.execute(
                        "SELECT id, started_at, player_name FROM dst_sessions "
                        "WHERE server_id=? AND player_id=? AND active=1 ORDER BY id DESC LIMIT 1",
                        (node_id, player_id),
                    ).fetchone()
                    if row:
                        duration = max(0, int(round(ts - float(row["started_at"] or ts))))
                        conn.execute(
                            "UPDATE dst_sessions SET ended_at=?, duration_seconds=?, active=0, last_seen=?, "
                            "player_name=CASE WHEN ?<>'' THEN ? ELSE player_name END WHERE id=?",
                            (ts, duration, ts, player_name, player_name, row["id"]),
                        )
                cur = conn.execute(
                    "INSERT OR IGNORE INTO dst_events(event_id,server_id,event_type,player_id,player_name,shard,ts,duration_seconds,raw,received_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (event_id, node_id, event_type, player_id, player_name, shard, ts, duration,
                     json.dumps(ev, ensure_ascii=False)[:8000], _now_iso()),
                )
                if cur.rowcount:
                    ack_ids.append(event_id)
                    if event_type in ("player_joined", "join") and player_id:
                        active = conn.execute(
                            "SELECT id FROM dst_sessions WHERE server_id=? AND player_id=? AND active=1 ORDER BY id DESC LIMIT 1",
                            (node_id, player_id),
                        ).fetchone()
                        if active:
                            conn.execute(
                                "UPDATE dst_sessions SET last_seen=?, shard=?, "
                                "player_name=CASE WHEN ?<>'' THEN ? ELSE player_name END WHERE id=?",
                                (ts, shard, player_name, player_name, active["id"]),
                            )
                        else:
                            conn.execute(
                                "INSERT INTO dst_sessions(server_id,player_id,player_name,shard,started_at,last_seen,active) "
                                "VALUES (?,?,?,?,?,?,1)",
                                (node_id, player_id, player_name, shard, ts, ts),
                            )
                else:
                    ack_ids.append(event_id)
        return ack_ids

    def _dst_servers_public(self):
        with self.connect() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT * FROM servers WHERE game='dst' AND public_visibility='public' ORDER BY created_at"
            ).fetchall()]
        out = []
        for srv in rows:
            view = self.server_view(srv)
            if view["status"] == "disabled":
                continue
            out.append(view)
        return out

    def public_activity(self, days=7):
        days = max(0, int(days or 0))
        now = time.time()
        since = now - days * 86400 if days > 0 else 0
        servers = self._dst_servers_public()
        ids = [s["id"] for s in servers]
        online_map = {s["id"]: s["online"] for s in servers}
        name_map = {s["id"]: s["name"] for s in servers}
        sessions = []
        events = []
        identities = {}
        if ids:
            marks = ",".join("?" for _ in ids)
            with self.connect() as conn:
                sessions = [dict(r) for r in conn.execute(
                    "SELECT * FROM dst_sessions WHERE server_id IN (%s)" % marks, ids
                ).fetchall()]
                events = [dict(r) for r in conn.execute(
                    "SELECT * FROM dst_events WHERE server_id IN (%s) ORDER BY ts DESC LIMIT 80" % marks, ids
                ).fetchall()]
                identities = {
                    str(r["external_id"]): str(r["account_id"])
                    for r in conn.execute("SELECT account_id, external_id FROM game_identities WHERE game='dst'")
                    if r["external_id"]
                }
        online_players = []
        for s in sessions:
            if s["active"] and online_map.get(s["server_id"]):
                online_players.append({
                    "serverId": s["server_id"], "serverName": name_map.get(s["server_id"], ""),
                    "playerId": s["player_id"], "name": s["player_name"],
                    "shard": s["shard"], "startedAt": s["started_at"],
                    "seconds": max(0, int(now - float(s["started_at"] or now))),
                    "accountId": identities.get(str(s["player_id"]), ""),
                })
        first_seen = {}
        for s in sessions:
            key = (s["server_id"], s["player_id"])
            started = float(s["started_at"] or 0)
            if key not in first_seen or started < first_seen[key]:
                first_seen[key] = started
        totals = {}
        for s in sessions:
            if s["ended_at"] is not None and float(s["ended_at"] or 0) < since:
                continue
            if not s["active"] and float(s["started_at"] or 0) < since:
                continue
            key = (s["server_id"], s["player_id"])
            bucket = totals.setdefault(key, {
                "serverId": s["server_id"], "serverName": name_map.get(s["server_id"], ""),
                "playerId": s["player_id"], "name": s["player_name"] or s["player_id"],
                "seconds": 0, "sessions": 0, "lastSeen": 0,
                "firstSeen": first_seen.get(key, float(s["started_at"] or 0)),
                "activeDays": 0, "accountId": identities.get(str(s["player_id"]), ""),
                "_days": set(),
            })
            if s["player_name"]:
                bucket["name"] = s["player_name"]
            duration = int(s["duration_seconds"] or 0)
            started = float(s["started_at"] or 0)
            if s["active"] and online_map.get(s["server_id"]):
                duration = max(0, int(now - started))
            ended = now if (s["active"] and online_map.get(s["server_id"])) else float(s["ended_at"] or s["last_seen"] or started)
            if ended < started:
                ended = started
            days_start = max(started, since) if since > 0 else max(started, 0.0)
            days_end = min(ended, now)
            if days_end > days_start:
                bucket["_days"].update(_dst_beijing_days(days_start, days_end))
            bucket["seconds"] += duration
            bucket["sessions"] += 1
            bucket["lastSeen"] = max(bucket["lastSeen"], float(s["last_seen"] or 0))
        for bucket in totals.values():
            bucket["activeDays"] = len(bucket.pop("_days"))
        leaderboard = sorted(totals.values(), key=lambda x: (-x["seconds"], x["name"]))[:100]
        recent = []
        for ev in events:
            if ev["ts"] < since:
                continue
            recent.append({
                "eventId": ev["event_id"], "type": ev["event_type"],
                "serverId": ev["server_id"], "serverName": name_map.get(ev["server_id"], ""),
                "playerId": ev["player_id"], "name": ev["player_name"],
                "shard": ev["shard"], "ts": ev["ts"], "duration": ev["duration_seconds"],
            })
        server_cards = []
        for s in servers:
            online_count = sum(1 for p in online_players if p["serverId"] == s["id"])
            spans = _dst_spans(sessions, s["id"], s["online"], now)
            series, bucket = _dst_series(spans, since, now, days)
            first = None
            for item in sessions:
                if item["server_id"] == s["id"]:
                    started = float(item["started_at"] or 0)
                    first = started if first is None or started < first else first
            server_cards.append({
                "id": s["id"], "name": s["name"], "game": s["game"], "online": s["online"],
                "status": s["status"], "lastSeen": s["lastSeen"], "meta": s["meta"],
                "connect": s.get("connect") or "",
                "onlinePlayers": online_count, "capabilities": s["liveCapabilities"] or s["capabilities"],
                "series": series, "bucket_seconds": bucket, "firstSeen": first,
                "weekday_hours": _dst_weekday_hours(spans, since, now, days),
            })
        return {
            "generatedAt": now, "days": days, "servers": server_cards,
            "onlinePlayers": online_players, "leaderboard": leaderboard, "recent": recent,
        }

    def _playtime_for_account(self, account):
        with self.connect() as conn:
            identities = [dict(r) for r in conn.execute(
                "SELECT game, external_id, display_name, created_at FROM game_identities WHERE account_id=? ORDER BY game",
                (account,),
            ).fetchall()]
        now = time.time()
        dst_ids = [i["external_id"] for i in identities if i["game"] == "dst"]
        sessions = []
        servers = {s["id"]: s for s in self._dst_servers_public()}
        if dst_ids:
            marks = ",".join("?" for _ in dst_ids)
            with self.connect() as conn:
                sessions = [dict(r) for r in conn.execute(
                    "SELECT * FROM dst_sessions WHERE player_id IN (%s)" % marks, dst_ids
                ).fetchall()]
        totals = {}
        recent = []
        for s in sessions:
            od = s["duration_seconds"] or 0
            if s["active"] and s["server_id"] in servers and servers[s["server_id"]]["online"]:
                od = max(0, int(now - float(s["started_at"] or now)))
            totals[s["player_id"]] = totals.get(s["player_id"], 0) + int(od)
            recent.append({
                "serverId": s["server_id"], "serverName": servers.get(s["server_id"], {}).get("name", ""),
                "playerId": s["player_id"], "name": s["player_name"],
                "startedAt": s["started_at"], "endedAt": s["ended_at"],
                "seconds": int(od), "active": bool(s["active"]),
            })
        recent.sort(key=lambda x: x["startedAt"] or 0, reverse=True)
        for item in identities:
            if item["game"] == "dst":
                item["totalSeconds"] = int(totals.get(item["external_id"], 0))
                item["active"] = any(
                    s["active"] and s["player_id"] == item["external_id"] and servers.get(s["server_id"], {}).get("online")
                    for s in sessions
                )
        return {"identities": identities, "recentSessions": recent[:30]}

    # ---------------- HTTP admin API ----------------

    async def handle_admin_http(self, method, path, query, headers, reader, writer):
        try:
            return await self._handle(method, path, query, headers, reader, writer)
        except Exception as exc:
            await self.hub.http_json(writer, 500, {"error": "internal_error", "message": str(exc)})
            return True

    async def _body_json(self, reader, headers, writer):
        body = await self.hub.read_body_bytes(reader, headers, 512 * 1024)
        if body is False:
            await self.hub.http_json(writer, 413, {"error": "too_large"})
            return None
        if body is None:
            return {}
        try:
            data = json.loads(body.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            await self.hub.http_json(writer, 400, {"error": "bad_json"})
            return None

    def _account(self, query, data=None):
        if isinstance(data, dict) and data.get("account"):
            return str(data.get("account")).strip()
        return str(query.get("account") or "").strip()

    async def _handle(self, method, path, query, headers, reader, writer):
        # GET /admin/platform/context?account=
        if path == "/admin/platform/context" and method == "GET":
            account = self._account(query)
            if not self.ACCOUNT_RE.fullmatch(account or ""):
                await self.hub.http_json(writer, 400, {"error": "account_required"})
                return True
            admin = self.is_platform_admin(account)
            with self.connect() as conn:
                orgs = []
                for r in conn.execute(
                    "SELECT o.id,o.name,o.created_at,COALESCE(m.role,'') role FROM orgs o "
                    "LEFT JOIN org_members m ON m.org_id=o.id AND m.account_id=? ORDER BY o.id",
                    (account,),
                ).fetchall():
                    if admin or r["role"]:
                        orgs.append(dict(r))
                server_rows = [dict(r) for r in conn.execute("SELECT * FROM servers ORDER BY created_at").fetchall()]
                applications = [dict(r) for r in conn.execute(
                    "SELECT * FROM server_applications ORDER BY id DESC LIMIT 100"
                ).fetchall()] if admin else [dict(r) for r in conn.execute(
                    "SELECT * FROM server_applications WHERE account_id=? ORDER BY id DESC LIMIT 50", (account,)
                ).fetchall()]
                audit = [dict(r) for r in conn.execute(
                    "SELECT * FROM audit ORDER BY id DESC LIMIT 50"
                ).fetchall()] if admin else []
                ysm_public = conn.execute(
                    "SELECT COUNT(*) FROM ysm_models WHERE status='active' AND visibility='public'"
                ).fetchone()[0]
                ysm_private = conn.execute(
                    "SELECT COUNT(*) FROM ysm_models WHERE status='active' AND visibility='private'"
                ).fetchone()[0]
                ysm_total = conn.execute("SELECT COUNT(*) FROM ysm_models WHERE status='active'").fetchone()[0]
            servers = []
            for s in server_rows:
                if admin or self.can_view(s, account):
                    view = self.server_view(s, account)
                    servers.append(view)
            playtime = self._playtime_for_account(account)
            await self.hub.http_json(writer, 200, {
                "account": account, "platformAdmin": admin, "orgs": orgs,
                "servers": servers, "applications": applications, "audit": audit,
                "identities": playtime["identities"], "recentSessions": playtime["recentSessions"],
                "ysm": {"publicModels": ysm_public, "privateModels": ysm_private, "activeModels": ysm_total},
                "hub": {"host": "www.njit-fkcy.top", "port": 24443},
            })
            return True

        # POST /admin/platform/servers
        if path == "/admin/platform/servers" and method == "POST":
            data = await self._body_json(reader, headers, writer)
            if data is None:
                return True
            account = self._account(query, data)
            if not self.is_platform_admin(account):
                await self.hub.http_json(writer, 403, {"error": "platform_admin_required"})
                return True
            name = str(data.get("name") or "").strip()[:100]
            game = str(data.get("game") or "dst").strip().lower()
            if not name or game not in self.GAMES:
                await self.hub.http_json(writer, 400, {"error": "bad_name_or_game"})
                return True
            org_id = str(data.get("orgId") or "njitmcl").strip()[:64] or "njitmcl"
            owner = str(data.get("ownerAccount") or account).strip()
            if not self.ACCOUNT_RE.fullmatch(owner):
                await self.hub.http_json(writer, 400, {"error": "bad_owner"})
                return True
            caps = data.get("allowedCapabilities")
            if not isinstance(caps, list):
                caps = ["ysm"] if game == "mc" else ["activity", "command", "status"]
            caps = [str(x).strip() for x in caps if str(x).strip()][:10]
            visibility = "public" if str(data.get("publicVisibility") or "public") == "public" else "private"
            server_id = str(data.get("id") or "").strip()
            if not server_id:
                server_id = "%s-%s" % (game, secrets.token_hex(3))
            if not self.SERVER_ID_RE.fullmatch(server_id):
                await self.hub.http_json(writer, 400, {"error": "bad_server_id"})
                return True
            with self.connect() as conn:
                if conn.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone():
                    await self.hub.http_json(writer, 409, {"error": "server_exists"})
                    return True
                if not conn.execute("SELECT 1 FROM orgs WHERE id=?", (org_id,)).fetchone():
                    conn.execute("INSERT INTO orgs(id,name,created_at) VALUES (?,?,?)", (org_id, org_id, _now_iso()))
                token = secrets.token_urlsafe(32)
                if conn.execute("SELECT 1 FROM nodes WHERE id=?", (server_id,)).fetchone():
                    conn.execute("UPDATE nodes SET token=?, enabled=0, name=?, note=? WHERE id=?",
                                 (token, name, str(data.get("note") or "")[:500], server_id))
                else:
                    conn.execute(
                        "INSERT INTO nodes(id,name,token,enabled,capabilities,agent,meta,note,created_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (server_id, name, token, 0, json.dumps(caps, ensure_ascii=False), "",
                         "{}", str(data.get("note") or "")[:500], _now_iso()),
                    )
                conn.execute(
                    "INSERT INTO servers(id,org_id,name,game,owner_account,status,public_visibility,"
                    "allowed_capabilities,note,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (server_id, org_id, name, game, owner, "pending_enroll", visibility,
                     json.dumps(caps, ensure_ascii=False), str(data.get("note") or "")[:500], _now_iso(), _now_iso()),
                )
                if not conn.execute(
                    "SELECT 1 FROM server_members WHERE server_id=? AND account_id=?", (server_id, owner)
                ).fetchone():
                    conn.execute(
                        "INSERT INTO server_members(server_id,account_id,role,created_at) VALUES (?,?,?,?)",
                        (server_id, owner, "owner", _now_iso()),
                    )
                code = self._create_enrollment_code(conn, server_id, account)
            self.audit(account, "platform.server.create", "%s (%s)" % (server_id, game))
            server = self.get_server(server_id)
            await self.hub.http_json(writer, 200, {
                "server": self.server_view(server, account), "enrollmentCode": code,
                "nodeToken": token, "expiresIn": 86400,
            })
            return True

        # /admin/platform/servers/<id>...
        m = re.fullmatch(r"/admin/platform/servers/([A-Za-z0-9_-]{2,40})(?:/([a-z]+))?", path)
        if m:
            server_id, sub = m.group(1), m.group(2)
            server = self.get_server(server_id)
            if not server:
                await self.hub.http_json(writer, 404, {"error": "server_not_found"})
                return True
            if method == "PATCH" and sub is None:
                data = await self._body_json(reader, headers, writer)
                if data is None:
                    return True
                account = self._account(query, data)
                if not self.can_manage(server, account):
                    await self.hub.http_json(writer, 403, {"error": "forbidden"})
                    return True
                admin = self.is_platform_admin(account)
                updates = {}
                if isinstance(data.get("name"), str) and data["name"].strip():
                    updates["name"] = data["name"].strip()[:100]
                if isinstance(data.get("note"), str):
                    updates["note"] = data["note"][:500]
                if isinstance(data.get("connect"), str):
                    updates["connect_address"] = data["connect"].strip()[:120]
                if isinstance(data.get("publicVisibility"), str):
                    updates["public_visibility"] = "public" if data["publicVisibility"] == "public" else "private"
                if isinstance(data.get("status"), str) and data["status"] in ("active", "disabled"):
                    updates["status"] = data["status"]
                if isinstance(data.get("allowedCapabilities"), list) and admin:
                    updates["allowed_capabilities"] = json.dumps(
                        [str(x).strip() for x in data["allowedCapabilities"] if str(x).strip()][:10],
                        ensure_ascii=False,
                    )
                if updates:
                    updates["updated_at"] = _now_iso()
                    with self.connect() as conn:
                        conn.execute(
                            "UPDATE servers SET " + ", ".join("%s=?" % k for k in updates) + " WHERE id=?",
                            list(updates.values()) + [server_id],
                        )
                        if updates.get("status") == "disabled":
                            conn.execute("UPDATE nodes SET enabled=0 WHERE id=?", (server_id,))
                            conn.execute("UPDATE nodes SET name=? WHERE id=? AND ?<>''", (updates.get("name", ""), server_id, updates.get("name", "")))
                        elif updates.get("status") == "active":
                            conn.execute("UPDATE nodes SET enabled=1 WHERE id=?", (server_id,))
                        if updates.get("name"):
                            conn.execute("UPDATE nodes SET name=? WHERE id=?", (updates["name"], server_id))
                    conn = self.hub.conns.get(server_id)
                    if conn and (updates.get("status") == "disabled" or "allowed_capabilities" in updates):
                        await conn.close()
                    self.audit(account, "platform.server.update", server_id)
                server = self.get_server(server_id)
                await self.hub.http_json(writer, 200, {"server": self.server_view(server, account)})
                return True

            if method == "POST" and sub == "enrollment":
                data = await self._body_json(reader, headers, writer) or {}
                account = self._account(query, data)
                if not self.can_manage(server, account):
                    await self.hub.http_json(writer, 403, {"error": "forbidden"})
                    return True
                with self.connect() as conn:
                    code = self._create_enrollment_code(conn, server_id, account)
                self.audit(account, "platform.server.enrollment", server_id)
                await self.hub.http_json(writer, 200, {"ok": True, "serverId": server_id, "enrollmentCode": code, "expiresIn": 86400})
                return True

            if method == "POST" and sub == "rotate":
                data = await self._body_json(reader, headers, writer) or {}
                account = self._account(query, data)
                if not self.can_manage(server, account):
                    await self.hub.http_json(writer, 403, {"error": "forbidden"})
                    return True
                token = secrets.token_urlsafe(32)
                with self.connect() as conn:
                    conn.execute("UPDATE nodes SET token=? WHERE id=?", (token, server_id))
                conn = self.hub.conns.get(server_id)
                if conn:
                    await conn.close()
                self.audit(account, "platform.server.rotate", server_id)
                await self.hub.http_json(writer, 200, {"ok": True, "serverId": server_id, "nodeToken": token})
                return True

            if method == "POST" and sub == "members":
                data = await self._body_json(reader, headers, writer)
                if data is None:
                    return True
                account = self._account(query, data)
                if not self.can_manage(server, account):
                    await self.hub.http_json(writer, 403, {"error": "forbidden"})
                    return True
                action = str(data.get("action") or "add")
                target = str(data.get("targetAccount") or "").strip()
                role = str(data.get("role") or "viewer").strip()
                if not self.ACCOUNT_RE.fullmatch(target) or role not in self.ROLES:
                    await self.hub.http_json(writer, 400, {"error": "bad_member"})
                    return True
                if target == server["owner_account"] and action == "remove":
                    await self.hub.http_json(writer, 400, {"error": "cannot_remove_owner"})
                    return True
                with self.connect() as conn:
                    if action == "remove":
                        conn.execute("DELETE FROM server_members WHERE server_id=? AND account_id=?", (server_id, target))
                    elif action == "add":
                        conn.execute(
                            "INSERT INTO server_members(server_id,account_id,role,created_at) VALUES (?,?,?,?) "
                            "ON CONFLICT(server_id,account_id) DO UPDATE SET role=excluded.role",
                            (server_id, target, role, _now_iso()),
                        )
                    else:
                        await self.hub.http_json(writer, 400, {"error": "bad_action"})
                        return True
                self.audit(account, "platform.server.member", "%s %s %s %s" % (server_id, action, target, role))
                await self.hub.http_json(writer, 200, {"ok": True, "server": self.server_view(self.get_server(server_id), account)})
                return True

            if method == "POST" and sub == "command":
                data = await self._body_json(reader, headers, writer)
                if data is None:
                    return True
                account = self._account(query, data)
                status, payload = await self.send_command(
                    server_id, account, str(data.get("action") or "").strip(),
                    data.get("params") if isinstance(data.get("params"), dict) else {},
                )
                await self.hub.http_json(writer, status, payload)
                return True

            if method == "GET" and sub == "commands":
                account = self._account(query)
                if not self.can_view(server, account):
                    await self.hub.http_json(writer, 403, {"error": "forbidden"})
                    return True
                with self.connect() as conn:
                    rows = [dict(r) for r in conn.execute(
                        "SELECT * FROM server_commands WHERE server_id=? ORDER BY id DESC LIMIT 30", (server_id,)
                    ).fetchall()]
                for r in rows:
                    try:
                        r["params"] = json.loads(r["params"] or "{}")
                    except Exception:
                        r["params"] = {}
                await self.hub.http_json(writer, 200, {"commands": rows})
                return True

            if method == "GET" and sub == "activity":
                account = self._account(query)
                if not self.can_view(server, account):
                    await self.hub.http_json(writer, 403, {"error": "forbidden"})
                    return True
                data = self.public_activity(int(query.get("days") or 7))
                data["servers"] = [x for x in data["servers"] if x["id"] == server_id]
                for key in ("onlinePlayers", "leaderboard", "recent"):
                    data[key] = [x for x in data[key] if x.get("serverId") == server_id]
                await self.hub.http_json(writer, 200, data)
                return True

        # identities
        if path == "/admin/platform/identities" and method == "POST":
            data = await self._body_json(reader, headers, writer)
            if data is None:
                return True
            account = self._account(query, data)
            if not self.ACCOUNT_RE.fullmatch(account or ""):
                await self.hub.http_json(writer, 400, {"error": "account_required"})
                return True
            game = str(data.get("game") or "").strip().lower()
            external_id = str(data.get("externalId") or data.get("external_id") or "").strip()
            display_name = str(data.get("displayName") or data.get("display_name") or "").strip()[:100]
            if game == "dst":
                if not self.KU_RE.fullmatch(external_id):
                    await self.hub.http_json(writer, 400, {"error": "bad_ku_id", "message": "DST 身份需填写 KU_ 开头的 Klei ID"})
                    return True
            elif game == "mc":
                if not re.fullmatch(r"[0-9a-f]{32}", external_id.lower()):
                    await self.hub.http_json(writer, 400, {"error": "bad_mc_uuid"})
                    return True
                external_id = external_id.lower()
            else:
                await self.hub.http_json(writer, 400, {"error": "bad_game"})
                return True
            try:
                with self.connect() as conn:
                    conn.execute(
                        "INSERT INTO game_identities(account_id,game,external_id,display_name,created_at) VALUES (?,?,?,?,?) "
                        "ON CONFLICT(account_id,game) DO UPDATE SET external_id=excluded.external_id, "
                        "display_name=excluded.display_name",
                        (account, game, external_id, display_name, _now_iso()),
                    )
            except Exception:
                await self.hub.http_json(writer, 409, {"error": "identity_already_bound", "message": "该游戏身份已被其他账号绑定"})
                return True
            self.audit(account, "identity.bind", "%s=%s" % (game, external_id))
            await self.hub.http_json(writer, 200, {"ok": True, "playtime": self._playtime_for_account(account)})
            return True

        if path == "/admin/platform/identities" and method == "DELETE":
            data = await self._body_json(reader, headers, writer) or {}
            account = self._account(query, data)
            game = str(data.get("game") or query.get("game") or "").strip().lower()
            if not self.ACCOUNT_RE.fullmatch(account or "") or game not in self.GAMES:
                await self.hub.http_json(writer, 400, {"error": "bad_request"})
                return True
            with self.connect() as conn:
                conn.execute("DELETE FROM game_identities WHERE account_id=? AND game=?", (account, game))
            self.audit(account, "identity.unbind", game)
            await self.hub.http_json(writer, 200, {"ok": True, "playtime": self._playtime_for_account(account)})
            return True

        if path == "/admin/platform/public_activity" and method == "GET":
            try:
                days = int(query.get("days") or 7)
            except ValueError:
                days = 7
            await self.hub.http_json(writer, 200, self.public_activity(days))
            return True

        # applications
        if path == "/admin/platform/applications" and method == "POST":
            data = await self._body_json(reader, headers, writer)
            if data is None:
                return True
            account = self._account(query, data)
            if not self.ACCOUNT_RE.fullmatch(account or ""):
                await self.hub.http_json(writer, 400, {"error": "account_required"})
                return True
            server_name = str(data.get("serverName") or data.get("server_name") or "").strip()[:100]
            game = str(data.get("game") or "dst").strip().lower()
            org_name = str(data.get("orgName") or data.get("org_name") or "").strip()[:100]
            description = str(data.get("description") or "").strip()[:1000]
            if not server_name or game not in self.GAMES:
                await self.hub.http_json(writer, 400, {"error": "bad_application"})
                return True
            with self.connect() as conn:
                cur = conn.execute(
                    "INSERT INTO server_applications(account_id,org_name,game,server_name,description,status,created_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (account, org_name, game, server_name, description, "pending", _now_iso()),
                )
                app_id = cur.lastrowid
            self.audit(account, "application.submit", str(app_id))
            await self.hub.http_json(writer, 200, {"ok": True, "id": app_id, "status": "pending"})
            return True

        if path == "/admin/platform/applications" and method == "GET":
            account = self._account(query)
            admin = self.is_platform_admin(account)
            with self.connect() as conn:
                if admin:
                    rows = [dict(r) for r in conn.execute("SELECT * FROM server_applications ORDER BY id DESC LIMIT 100").fetchall()]
                else:
                    rows = [dict(r) for r in conn.execute(
                        "SELECT * FROM server_applications WHERE account_id=? ORDER BY id DESC LIMIT 50", (account,)
                    ).fetchall()]
            await self.hub.http_json(writer, 200, {"applications": rows})
            return True

        m = re.fullmatch(r"/admin/platform/applications/(\d+)/review", path)
        if m and method == "POST":
            data = await self._body_json(reader, headers, writer)
            if data is None:
                return True
            account = self._account(query, data)
            if not self.is_platform_admin(account):
                await self.hub.http_json(writer, 403, {"error": "platform_admin_required"})
                return True
            app_id = int(m.group(1))
            action = str(data.get("action") or "").strip()
            with self.connect() as conn:
                app = conn.execute("SELECT * FROM server_applications WHERE id=?", (app_id,)).fetchone()
                if not app:
                    await self.hub.http_json(writer, 404, {"error": "application_not_found"})
                    return True
                if app["status"] != "pending":
                    await self.hub.http_json(writer, 409, {"error": "already_reviewed"})
                    return True
                if action == "reject":
                    conn.execute(
                        "UPDATE server_applications SET status='rejected', reviewed_by=?, reviewed_at=? WHERE id=?",
                        (account, _now_iso(), app_id),
                    )
                    self.audit(account, "application.reject", str(app_id))
                    await self.hub.http_json(writer, 200, {"ok": True, "status": "rejected"})
                    return True
                if action != "approve":
                    await self.hub.http_json(writer, 400, {"error": "bad_action"})
                    return True
                org_id = str(data.get("orgId") or ("org-" + secrets.token_hex(3))).strip()[:64]
                server_id = str(data.get("serverId") or "").strip() or (
                    "dst-" if app["game"] == "dst" else "mc-"
                ) + secrets.token_hex(3)
                if not self.SERVER_ID_RE.fullmatch(server_id):
                    await self.hub.http_json(writer, 400, {"error": "bad_server_id"})
                    return True
                owner = app["account_id"]
                caps = data.get("allowedCapabilities") if isinstance(data.get("allowedCapabilities"), list) else (
                    ["activity", "command", "status"] if app["game"] == "dst" else ["ysm"]
                )
                caps = [str(x).strip() for x in caps if str(x).strip()][:10]
                now = _now_iso()
                if not conn.execute("SELECT 1 FROM orgs WHERE id=?", (org_id,)).fetchone():
                    conn.execute("INSERT INTO orgs(id,name,created_at) VALUES (?,?,?)",
                                 (org_id, app["org_name"] or org_id, now))
                if conn.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone():
                    await self.hub.http_json(writer, 409, {"error": "server_exists"})
                    return True
                token = secrets.token_urlsafe(32)
                conn.execute(
                    "INSERT INTO nodes(id,name,token,enabled,capabilities,agent,meta,note,created_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (server_id, app["server_name"], token, 0, json.dumps(caps, ensure_ascii=False), "",
                     "{}", app["description"], now),
                )
                conn.execute(
                    "INSERT INTO servers(id,org_id,name,game,owner_account,status,public_visibility,"
                    "allowed_capabilities,note,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (server_id, org_id, app["server_name"], app["game"], owner, "pending_enroll",
                     "public", json.dumps(caps, ensure_ascii=False), app["description"], now, now),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO server_members(server_id,account_id,role,created_at) VALUES (?,?,?,?)",
                    (server_id, owner, "owner", now),
                )
                code = self._create_enrollment_code(conn, server_id, account)
                conn.execute(
                    "UPDATE server_applications SET status='approved', reviewed_by=?, reviewed_at=?, result_server_id=? WHERE id=?",
                    (account, now, server_id, app_id),
                )
            self.audit(account, "application.approve", "%s -> %s" % (app_id, server_id))
            await self.hub.http_json(writer, 200, {
                "ok": True, "status": "approved", "serverId": server_id, "orgId": org_id,
                "enrollmentCode": code, "nodeToken": token,
            })
            return True

        if path == "/admin/platform/audit" and method == "GET":
            account = self._account(query)
            if not self.is_platform_admin(account):
                await self.hub.http_json(writer, 403, {"error": "platform_admin_required"})
                return True
            with self.connect() as conn:
                rows = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall()]
            await self.hub.http_json(writer, 200, {"audit": rows})
            return True

        await self.hub.http_json(writer, 404, {"error": "not_found"})
        return True
