#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 GitHub 公开模型库（默认 Elaina69/Yes-Steve-Model-Repo）批量导入 YSM 模型到中控公开模型库。

特点：
- 支持 .ysm 与 .zip；中控会用 YSMParser 解密 .ysm / 读取 zip 内 ysm.json，自动提取作者署名、许可协议、简介与预览图；
- 模型 ID 由仓库内路径哈希确定性生成（njit_e<10hex>），重复运行自动跳过已存在模型；
- 默认以「库内展示、暂不下发节点」方式导入（nodes=none）；玩家在模型库/衣柜选用时才自动挂到对应服务器并下发，
  避免几百个模型一次性同步到官服占用空间；
- 在简介末尾追加来源链接，作者/许可缺失时写入明确的回退说明，完整保留原作者署名与授权信息。

用法（在 www 服务器上）：
  /opt/blockdimension/venv/bin/python /opt/njit-hub/tools/import_elaina.py \
      --paths-file /tmp/elaina-batch.txt --limit 24
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_REPO = 'Elaina69/Yes-Steve-Model-Repo'
DEFAULT_BRANCH = 'main'
DEFAULT_HUB = 'http://127.0.0.1:18290'
DEFAULT_ENV = '/opt/njit-hub/hub.env'
DEFAULT_CACHE = '/tmp/elaina-cache'
UPLOADER = 'Elaina69/Yes-Steve-Model-Repo（公开模型库导入）'
AUTHOR_FALLBACK = '原作者未在 ysm.json 中注明（见来源仓库）'
LICENSE_FALLBACK = '未在 ysm.json 中声明（来源仓库标注免费分享）'


def load_admin_token(env_file):
    token = os.environ.get('NJIT_HUB_ADMIN_TOKEN', '').strip()
    if token:
        return token
    try:
        with open(env_file, encoding='utf-8') as handle:
            for line in handle:
                line = line.strip()
                if line.startswith('NJIT_HUB_ADMIN_TOKEN='):
                    return line.split('=', 1)[1].strip()
    except OSError:
        pass
    return ''


def model_id_for(repo_path):
    digest = hashlib.sha1(repo_path.encode('utf-8')).hexdigest()[:10]
    return 'njit_e' + digest


def http_json(url, method='GET', headers=None, timeout=60):
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8', 'replace'))
    except urllib.error.HTTPError as error:
        body = error.read().decode('utf-8', 'replace')
        try:
            data = json.loads(body)
        except ValueError:
            data = {'raw': body[:500]}
        return error.code, data


def download_one(repo, branch, repo_path, cache_dir, max_bytes):
    """下载单个模型到缓存目录；返回 (cache_path, size) 或 (None, error)。"""
    safe = hashlib.sha1(repo_path.encode('utf-8')).hexdigest()
    ext = os.path.splitext(repo_path)[1].lower()
    cache_path = os.path.join(cache_dir, safe + ext)
    if os.path.isfile(cache_path) and os.path.getsize(cache_path) > 0:
        size = os.path.getsize(cache_path)
        if size > max_bytes:
            return None, 'too_large_cached:%d' % size
        return cache_path, size
    quoted = '/'.join(urllib.parse.quote(seg) for seg in repo_path.split('/'))
    url = 'https://raw.githubusercontent.com/%s/%s/%s' % (repo, branch, quoted)
    req = urllib.request.Request(url, headers={
        'User-Agent': 'njit-hub-importer/1.0',
        'Accept': 'application/octet-stream',
    })
    last_error = ''
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=120) as resp, open(cache_path + '.part', 'wb') as out:
                total = 0
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        out.close()
                        os.remove(cache_path + '.part')
                        return None, 'too_large:%d' % total
                    out.write(chunk)
            os.replace(cache_path + '.part', cache_path)
            return cache_path, total
        except Exception as exc:
            last_error = str(exc)
            time.sleep(1.5 * (attempt + 1))
    return None, last_error


def upload_one(hub, admin_token, model_path, repo_path, repo, branch, fmt, size, dry_run=False):
    model_id = model_id_for(repo_path)
    stem = os.path.splitext(os.path.basename(repo_path))[0]
    quoted = '/'.join(urllib.parse.quote(seg) for seg in repo_path.split('/'))
    source = 'https://github.com/%s/blob/%s/%s' % (repo, branch, quoted)
    params = urllib.parse.urlencode({
        'id': model_id,
        'visibility': 'public',
        'uploader': UPLOADER,
        'format': fmt,
        'nodes': 'none',
        'name_hint': stem[:200],
        'author_fallback': AUTHOR_FALLBACK,
        'license_fallback': LICENSE_FALLBACK,
        'source': source,
    })
    url = hub.rstrip('/') + '/admin/ysm/models?' + params
    if dry_run:
        return {'id': model_id, 'path': repo_path, 'status': 'dry_run', 'size': size}
    with open(model_path, 'rb') as handle:
        body = handle.read()
    headers = {
        'X-Hub-Admin': admin_token,
        'X-Hub-Skip-Review': '1',
        'X-Hub-Skip-Push': '1',
        'Content-Type': 'application/octet-stream' if fmt == 'ysm' else 'application/zip',
        'Content-Length': str(len(body)),
    }
    req = urllib.request.Request(url, data=body, method='POST', headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            data = json.loads(resp.read().decode('utf-8', 'replace'))
            model = data.get('model') or {}
            return {
                'id': model_id,
                'path': repo_path,
                'status': 'ok',
                'name': model.get('name', ''),
                'author': model.get('author', ''),
                'license': model.get('license', ''),
                'format': model.get('format', fmt),
                'size': model.get('size', size),
                'previews': len(model.get('previews') or model.get('preview_urls') or []),
            }
    except urllib.error.HTTPError as error:
        body = error.read().decode('utf-8', 'replace')
        try:
            data = json.loads(body)
        except ValueError:
            data = {'raw': body[:300]}
        if error.code == 409:
            return {'id': model_id, 'path': repo_path, 'status': 'exists'}
        return {'id': model_id, 'path': repo_path, 'status': 'error', 'http': error.code,
                'error': str(data.get('message') or data.get('error') or body[:200])}
    except Exception as exc:
        return {'id': model_id, 'path': repo_path, 'status': 'error', 'error': str(exc)}


def main():
    parser = argparse.ArgumentParser(description='Import YSM models from a public GitHub repo into njit-hub')
    parser.add_argument('--repo', default=DEFAULT_REPO)
    parser.add_argument('--branch', default=DEFAULT_BRANCH)
    parser.add_argument('--paths-file', required=True, help='每行一个仓库内相对路径（.ysm/.zip）')
    parser.add_argument('--local-dir', default='', help='若已 clone 仓库，可直接指定本地根目录，免下载')
    parser.add_argument('--hub', default=DEFAULT_HUB)
    parser.add_argument('--env-file', default=DEFAULT_ENV)
    parser.add_argument('--cache-dir', default=DEFAULT_CACHE)
    parser.add_argument('--max-size-mb', type=float, default=25.0)
    parser.add_argument('--limit', type=int, default=0)
    parser.add_argument('--concurrency', type=int, default=4)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--report', default='')
    args = parser.parse_args()

    admin_token = load_admin_token(args.env_file)
    if not admin_token and not args.dry_run:
        print('ERROR: missing NJIT_HUB_ADMIN_TOKEN', file=sys.stderr)
        return 1
    paths = []
    with open(args.paths_file, encoding='utf-8') as handle:
        for line in handle:
            value = line.strip()
            if not value or value.startswith('#'):
                continue
            ext = os.path.splitext(value)[1].lower()
            if ext not in ('.ysm', '.zip'):
                continue
            paths.append((value, ext[1:]))
            if args.limit and len(paths) >= args.limit:
                break
    if not paths:
        print('ERROR: no model paths', file=sys.stderr)
        return 1

    # 已有模型 ID 快速跳过
    existing = set()
    if not args.dry_run:
        status, data = http_json(args.hub.rstrip('/') + '/admin/ysm/models', headers={'X-Hub-Admin': admin_token})
        if status == 200:
            existing = {m.get('id') for m in (data.get('models') or []) if m.get('id')}
    pending = [(p, fmt) for p, fmt in paths if model_id_for(p) not in existing]
    print('total=%d existing_skip=%d pending=%d' % (len(paths), len(paths) - len(pending), len(pending)), flush=True)

    max_bytes = int(args.max_size_mb * 1024 * 1024)
    os.makedirs(args.cache_dir, exist_ok=True)
    downloaded = {}
    if args.local_dir:
        for p, fmt in pending:
            local = os.path.join(args.local_dir, p)
            if not os.path.isfile(local):
                downloaded[p] = (None, 'missing_local')
            elif os.path.getsize(local) > max_bytes:
                downloaded[p] = (None, 'too_large:%d' % os.path.getsize(local))
            else:
                downloaded[p] = (local, os.path.getsize(local))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
            futures = {
                pool.submit(download_one, args.repo, args.branch, p, args.cache_dir, max_bytes): p
                for p, _fmt in pending
            }
            for future in concurrent.futures.as_completed(futures):
                p = futures[future]
                try:
                    downloaded[p] = future.result()
                except Exception as exc:
                    downloaded[p] = (None, str(exc))
                print('downloaded %s -> %s' % (p, downloaded[p][1] if downloaded[p][0] is None else downloaded[p][1]), flush=True)

    results = []
    ok = 0
    for index, (p, fmt) in enumerate(pending, 1):
        model_path, info = downloaded.get(p, (None, 'not_downloaded'))
        if model_path is None:
            results.append({'id': model_id_for(p), 'path': p, 'status': 'skipped', 'reason': str(info)})
            print('[%d/%d] SKIP %s (%s)' % (index, len(pending), p, info), flush=True)
            continue
        result = upload_one(args.hub, admin_token, model_path, p, args.repo, args.branch, fmt, info, args.dry_run)
        results.append(result)
        if result.get('status') in ('ok', 'exists'):
            ok += 1
        print('[%d/%d] %s %s -> %s | name=%s author=%s license=%s previews=%s' % (
            index, len(pending), result.get('status', '?').upper(), p, result.get('id'),
            result.get('name', ''), result.get('author', ''), result.get('license', ''),
            result.get('previews', '')), flush=True)

    report_path = args.report or os.path.join('/tmp', 'elaina_import_%s.json' % time.strftime('%Y%m%d-%H%M%S'))
    try:
        with open(report_path, 'w', encoding='utf-8') as handle:
            json.dump(results, handle, ensure_ascii=False, indent=2)
        print('report saved:', report_path)
    except OSError as exc:
        print('report save failed:', exc, file=sys.stderr)
    print('done: ok=%d total=%d' % (ok, len(pending)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
