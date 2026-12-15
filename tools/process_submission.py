#!/usr/bin/env python3
"""Mod 投稿の処理(GitHub Actions から呼ばれる)。

  validate  : Issue 本文から Mod を取り出して検証する(コードは「文字列として読む」だけで、実行しない)
  vt        : VirusTotal で照会する(VT_API_KEY が無ければスキップ)
  finalize  : 結果をまとめて、却下(Issue にコメントして閉じる)か、レビュー用 PR を作る

標準ライブラリだけで動く。投稿者の文字列は、必ず環境変数かファイル経由で受け取る(シェルに埋め込まない)。
"""
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import zlib

WORK = 'work'
SCAN = os.path.join(WORK, 'scan')
MAX_CODE_BYTES = 40000        # Issue 本文の上限(65,536 文字)に収まる大きさ
MAX_JSON_BYTES = 120000       # 展開後の JSON の上限(圧縮爆弾対策)
PERM_KEYS = ['shell', 'network', 'storage', 'dynamic']

# settings.html の PERM_SCAN と同じ判定(目安であり、すり抜けは可能)
PERM_SCAN = {
    'shell': re.compile(r'''\bbar\s*\.\s*(shell|spawn)\b|\bshell(Exec|Spawn)\b|\[\s*['"`](shell|spawn|shellExec|shellSpawn)['"`]\s*\]'''),
    'network': re.compile(r'''\bfetch\b|XMLHttpRequest|WebSocket|EventSource|sendBeacon|\bimport\s*\(|createElement\(\s*['"`](script|iframe)|\.src\s*=|new\s+Image'''),
    'storage': re.compile(r'''\b(localStorage|sessionStorage|indexedDB|cookie)\b'''),
    'dynamic': re.compile(r'''\beval\b|\bFunction\b|AsyncFunction|\bconstructor\b|\batob\b|fromCharCode|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\bwindow\s*\[|globalThis\s*\[|\bthis\s*\[''', re.I),
}

# 見つかったら自動で却下するもの(読める形で投稿してもらうための条件)
HARD = [
    (re.compile(r'''\beval\s*\(|\bnew\s+Function\b|\bAsyncFunction\b'''), 'Dynamic code execution such as eval or new Function is not allowed'),
    (re.compile(r'''fromCharCode|\batob\s*\('''), 'Hiding code via character-code conversion (fromCharCode / atob) is not allowed'),
    (re.compile(r'[A-Za-z0-9+/=]{200,}'), 'The code contains a long encoded string (e.g. Base64). Please submit readable code'),
    (re.compile(r'(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u[0-9a-fA-F]{4}){6,}'), 'The code is hidden behind long runs of escape sequences'),
    (re.compile(r'(?:Add|Set)-MpPreference|DisableRealtimeMonitoring', re.I), 'Code that changes Windows Defender settings is not allowed'),
    (re.compile('[\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\ufeff]'), 'The code contains invisible control characters (bidi / zero-width)'),
]

# 自動では却下しないが、PR で赤く知らせるもの(人が読んで判断する)
HIGH = [
    (re.compile(r'-EncodedCommand|-enc\b|FromBase64String', re.I), 'PowerShell のエンコード実行 / Base64 デコード'),
    (re.compile(r'Invoke-Expression|\biex\b', re.I), 'Invoke-Expression (iex)'),
    (re.compile(r'DownloadString|DownloadFile|DownloadData|Start-BitsTransfer|bitsadmin|certutil', re.I), 'ファイルのダウンロード'),
    (re.compile(r'Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|curl(?:\.exe)?\s|wget\s', re.I), 'PowerShell からの通信'),
    (re.compile(r'mshta|rundll32|regsvr32|wscript|cscript|schtasks|New-Service|Register-ScheduledTask|reg(?:\.exe)?\s+add', re.I), '永続化 / 正規ツール悪用系のコマンド'),
    (re.compile(r'-ExecutionPolicy\s+Bypass|-WindowStyle\s+Hidden', re.I), '実行ポリシーの回避 / 非表示での実行'),
    (re.compile(r'Remove-Item|Format-Volume|\bdel\s+/|\brd\s+/s|\brmdir\s+/s', re.I), 'ファイルの削除'),
    (re.compile(r'-Verb\s+RunAs|\brunas\b', re.I), '管理者権限での実行'),
]


# ---------------------------------------------------------------- 共通
def read_text(path, default=''):
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except OSError:
        return default


def read_json(path, default=None):
    try:
        return json.loads(read_text(path))
    except ValueError:
        return default


def write_json(path, obj):
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write('\n')


def safe(s, n=80):
    """コメントや PR に出す投稿者由来の文字列を無害化する(メンション・改行・記法を潰す)。"""
    s = re.sub(r'[\x00-\x1f\x7f`]', ' ', str(s))[:n]
    return s.replace('@', '@\u200b')


def set_output(key, value):
    path = os.environ.get('GITHUB_OUTPUT')
    if path:
        with open(path, 'a', encoding='utf-8') as f:
            f.write(f'{key}={value}\n')


# ---------------------------------------------------------------- validate
def extract_payload(body):
    m = re.search(r'###\s*Mod data\s*\r?\n(.*?)(?=\r?\n###\s|\Z)', body or '', re.S)
    text = m.group(1).strip() if m else ''
    text = re.sub(r'^```[a-zA-Z]*\s*|\s*```$', '', text).strip()
    if text.startswith('zb1:'):  # バーが圧縮して URL に入れた形式(raw deflate + base64url)
        raw = re.sub(r'\s+', '', text[4:])
        raw += '=' * (-len(raw) % 4)
        dec = zlib.decompressobj(-15)
        out = dec.decompress(base64.urlsafe_b64decode(raw), MAX_JSON_BYTES + 1)
        if dec.unconsumed_tail or len(out) > MAX_JSON_BYTES:
            raise ValueError('too large')
        text = out.decode('utf-8')
    if len(text.encode('utf-8')) > MAX_JSON_BYTES:
        raise ValueError('too large')
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError('not an object')
    return obj


def validate():
    os.makedirs(SCAN, exist_ok=True)
    reasons, flags = [], []
    submitter = os.environ.get('ISSUE_AUTHOR', '')

    def finish(extra=None):
        res = {'ok': not reasons, 'reasons': reasons, 'flags': flags}
        res.update(extra or {})
        write_json(os.path.join(WORK, 'validate.json'), res)
        set_output('ok', 'true' if res['ok'] else 'false')

    try:
        pkg = extract_payload(os.environ.get('ISSUE_BODY', ''))
    except Exception:
        reasons.append('Could not read the "Mod data" section. Please submit again from the bar.')
        return finish()

    def text_field(key, label, lo, hi):
        v = pkg.get(key)
        if not isinstance(v, str) or not (lo <= len(v.strip()) <= hi) or re.search(r'[\x00-\x1f\x7f]', v):
            reasons.append(f'{label} is invalid ({lo}-{hi} characters, no line breaks)')
            return ''
        return v.strip()

    mid = pkg.get('id')
    if not isinstance(mid, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{1,40}', mid):
        reasons.append('Invalid ID (2-41 characters: lowercase letters, digits and hyphens)')
        mid = ''
    name = text_field('name', 'Name', 1, 60)
    author = text_field('author', 'Author', 1, 40)
    ver = pkg.get('modVersion')
    if not isinstance(ver, str) or not re.fullmatch(r'\d{1,4}\.\d{1,4}\.\d{1,4}', ver):
        reasons.append('Invalid version (example: 1.0.0)')
        ver = ''
    desc = pkg.get('description', '')
    if not isinstance(desc, str) or len(desc) > 300 or re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', desc):
        reasons.append('Invalid description (300 characters max)')
        desc = ''
    desc = desc.strip()

    code = pkg.get('code')
    if not isinstance(code, str) or not code.strip():
        reasons.append('The code is empty')
        code = ''
    else:
        try:
            size = len(code.encode('utf-8'))
        except UnicodeEncodeError:
            reasons.append('The code contains invalid characters')
            size = 0
            code = ''
        if size > MAX_CODE_BYTES:
            reasons.append(f'The code is too large ({size:,} bytes; the limit is {MAX_CODE_BYTES:,} bytes)')
        if '\x00' in code:
            reasons.append('The code contains NUL characters')

    if code:
        for rx, msg in HARD:
            if rx.search(code):
                reasons.append(msg)
        if max(len(line) for line in code.split('\n')) > 2000:
            reasons.append('The code has a very long line (e.g. minified). Please submit readable code')
        for rx, msg in HIGH:
            if rx.search(code):
                flags.append(msg)

    perms = [k for k in PERM_KEYS if code and PERM_SCAN[k].search(code)]

    # 既存の ID との関係(他人の Mod を上書きさせない)
    update = False
    if mid and not reasons:
        index = read_json('index.json', {'format': 'zevar-bar-mod-index', 'version': 1, 'mods': []})
        old = next((m for m in index.get('mods', []) if m.get('id') == mid), None)
        if old:
            update = True
            if str(old.get('submitter', '')).lower() != submitter.lower():
                reasons.append('This ID is already used by another submitter. Please change the ID and submit again.')
            else:
                sha_new = hashlib.sha256(code.encode('utf-8')).hexdigest()
                if old.get('sha256') == sha_new:
                    reasons.append('This is identical to the content already published.')
                elif old.get('version') == ver:
                    reasons.append('The content changed but the version is the same. Please bump the version.')

    if reasons:
        return finish()

    sha = hashlib.sha256(code.encode('utf-8')).hexdigest()
    pkg_out = {'format': 'zevar-bar-mod', 'version': 1, 'id': mid, 'name': name, 'author': author, 'modVersion': ver,
               'description': desc, 'perms': perms, 'submitter': submitter, 'code': code}
    entry = {'id': mid, 'name': name, 'author': author, 'version': ver, 'description': desc, 'perms': perms,
             'sha256': sha, 'file': f'mods/{mid}.json', 'reviewed': False,
             'updated': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d'), 'submitter': submitter}
    write_json(os.path.join(WORK, 'pkg.json'), pkg_out)
    write_json(os.path.join(SCAN, 'pkg.json'), pkg_out)
    with open(os.path.join(SCAN, 'code.js'), 'w', encoding='utf-8', newline='\n') as f:
        f.write(code)
    finish({'entry': entry, 'update': update})


# ---------------------------------------------------------------- VirusTotal
def vt():
    out = {'status': 'skipped'}
    path = os.path.join(SCAN, 'code.js')
    key = os.environ.get('VT_API_KEY', '').strip()
    if key and os.path.exists(path):
        try:
            out = vt_scan(key, path)
        except Exception as e:  # 通信失敗・上限など。「安全」とは扱わず、未完了として人に知らせる
            out = {'status': 'inconclusive', 'reason': type(e).__name__}
    write_json(os.path.join(WORK, 'vt.json'), out)


def vt_scan(key, path):
    data = open(path, 'rb').read()
    sha = hashlib.sha256(data).hexdigest()
    link = f'https://www.virustotal.com/gui/file/{sha}'

    def call(method, api, body=None, ctype=None):
        req = urllib.request.Request('https://www.virustotal.com/api/v3' + api, data=body, method=method)
        req.add_header('x-apikey', key)
        req.add_header('accept', 'application/json')
        if ctype:
            req.add_header('Content-Type', ctype)
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)

    stats = None
    try:  # すでに解析済みならそれを使う
        st = call('GET', f'/files/{sha}')['data']['attributes'].get('last_analysis_stats')
        if st and sum(st.values()) > 0:
            stats = st
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    if stats is None:
        b = uuid.uuid4().hex
        head = (f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="code.js"\r\n'
                'Content-Type: application/javascript\r\n\r\n').encode()
        body = head + data + f'\r\n--{b}--\r\n'.encode()
        aid = call('POST', '/files', body, f'multipart/form-data; boundary={b}')['data']['id']
        for _ in range(12):
            time.sleep(15)
            at = call('GET', f'/analyses/{aid}')['data']['attributes']
            if at.get('status') == 'completed':
                stats = at.get('stats')
                break
    if not stats:
        return {'status': 'inconclusive', 'reason': 'timeout', 'link': link}
    bad = int(stats.get('malicious', 0)) + int(stats.get('suspicious', 0))
    total = bad + int(stats.get('harmless', 0)) + int(stats.get('undetected', 0))
    if total == 0:
        return {'status': 'inconclusive', 'reason': 'no engines', 'link': link}
    limit = int(os.environ.get('VT_MAX_DETECTIONS', '0') or 0)
    return {'status': 'flagged' if bad > limit else 'clean', 'detections': bad, 'total': total, 'link': link}


# ---------------------------------------------------------------- finalize
def run(*cmd, capture=False):
    if os.environ.get('DRY_RUN'):
        print('[dry-run]', ' '.join(cmd))
        return 'https://example.invalid/pull/0' if capture else None
    r = subprocess.run(cmd, check=True, capture_output=capture, text=True)
    return r.stdout.strip() if capture else None


def comment_and_close(issue, text, reason):
    path = os.path.join(WORK, 'comment.md')
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    run('gh', 'issue', 'comment', issue, '--body-file', path)
    if reason:
        run('gh', 'issue', 'close', issue, '--reason', reason)


def finalize():
    issue = os.environ['ISSUE_NUMBER']
    v = read_json(os.path.join(WORK, 'validate.json'), {'ok': False, 'reasons': ['Internal error: no validation result. Please contact the maintainer.'], 'flags': []})
    clam = read_text(os.path.join(WORK, 'clamav.status'), 'skipped').strip()
    vtr = read_json(os.path.join(WORK, 'vt.json'), {'status': 'skipped'})
    reject, hold = list(v.get('reasons', [])), []

    if v.get('ok'):
        if clam == 'infected':
            found = sorted(set(re.findall(r': ([\w.\-/]+) FOUND', read_text(os.path.join(WORK, 'clamav.log')))))
            reject.append('ClamAV flagged suspicious code: ' + (', '.join(safe(x, 60) for x in found[:5]) or '(no details)'))
        elif clam != 'clean':
            hold.append('ClamAV could not be run')
        if vtr['status'] == 'flagged':
            reject.append(f"VirusTotal reported {vtr['detections']}/{vtr['total']} detections: {vtr['link']}")

    if reject:
        lines = ['## ❌ Submission rejected', ''] + [f'- {r}' for r in reject] + [
            '', 'Please fix the issues and submit again from the bar. If you think this is a false positive, leave a comment on this issue (the maintainer is notified even when it is closed).']
        return comment_and_close(issue, '\n'.join(lines), 'not planned')
    if hold:
        run('gh', 'label', 'create', 'needs-maintainer', '--force', '--color', 'd93f0b')
        run('gh', 'issue', 'edit', issue, '--add-label', 'needs-maintainer')
        msg = ['## ⏸ Waiting for the maintainer', '', *[f'- {h}' for h in hold], '',
               f"Some automated checks could not be run, so the maintainer will review this. ({os.environ.get('RUN_URL', '')})"]
        return comment_and_close(issue, '\n'.join(msg), None)

    entry, update = v['entry'], v.get('update', False)
    mid = entry['id']
    pkg = read_json(os.path.join(WORK, 'pkg.json'))
    write_json(os.path.join('mods', f'{mid}.json'), pkg)
    index = read_json('index.json', {'format': 'zevar-bar-mod-index', 'version': 1, 'mods': []})
    index['mods'] = sorted([m for m in index.get('mods', []) if m.get('id') != mid] + [entry], key=lambda m: m['id'])
    write_json('index.json', index)

    if vtr['status'] == 'clean':
        vt_line = f"✅ {vtr['detections']}/{vtr['total']} 件の検知 ([結果]({vtr['link']}))"
    elif vtr['status'] == 'skipped':
        vt_line = '⚠ 未実行(VT_API_KEY が未設定)'
    else:
        vt_line = '⚠ 未完了(自分で確認してください)' + (f" ([結果]({vtr['link']}))" if vtr.get('link') else '')
    perms = ', '.join(entry['perms']) or 'なし'
    pr = [f"## Mod 投稿 #{issue}: {'更新' if update else '新規'}", '',
          '| 項目 | 内容 |', '|---|---|',
          f"| 名前 | `{safe(entry['name'], 60)}` |", f"| ID | `{mid}` |", f"| 作者(申告) | `{safe(entry['author'], 40)}` |",
          f"| 投稿者 | `{safe(entry['submitter'], 40)}` |", f"| バージョン | `{entry['version']}` |", f'| 検出された権限 | `{perms}` |', '',
          '### 自動チェック', '',
          '- ✅ 形式・サイズ・難読化チェック', '- ✅ ClamAV: 検知なし', f'- VirusTotal: {vt_line}', '']
    if v.get('flags'):
        pr += ['### ⚠ 特に注意して読む点', ''] + [f'- {f}' for f in v['flags']] + ['']
    pr += ['### 管理者の作業', '',
           f'1. **Files changed** で `mods/{mid}.json` の `code` を最後まで読む(スキャンは目安です。読むことが本当の確認です)',
           '2. 問題なければ、`index.json` の該当エントリの `"reviewed": false` を `true` に書き換えてコミット',
           '3. Merge(公開はマージ後。raw.githubusercontent.com への反映には数分かかることがあります)',
           '4. 問題があれば、理由をコメントして Close', '', f'Refs #{issue}']
    with open(os.path.join(WORK, 'pr.md'), 'w', encoding='utf-8') as f:
        f.write('\n'.join(pr) + '\n')

    branch = f'mod/{mid}-{issue}'
    base = os.environ.get('DEFAULT_BRANCH', 'main')
    run('git', 'config', 'user.name', 'github-actions[bot]')
    run('git', 'config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com')
    run('git', 'checkout', '-b', branch)
    run('git', 'add', f'mods/{mid}.json', 'index.json')
    run('git', 'commit', '-m', f"Mod: {safe(entry['name'], 60)} {entry['version']} (#{issue})")
    run('git', 'push', '--force', 'origin', branch)
    run('gh', 'label', 'create', 'mod-review', '--force', '--color', '0e8a16')
    url = run('gh', 'pr', 'create', '--base', base, '--head', branch, '--label', 'mod-review',
              '--title', f"[Mod] {safe(entry['name'], 60)} {entry['version']}", '--body-file', os.path.join(WORK, 'pr.md'), capture=True)
    comment_and_close(issue, f'## ✅ Automated checks passed\n\nWaiting for maintainer review: {url}\n\nOnce approved, it will be published to the marketplace.', 'completed')


if __name__ == '__main__':
    {'validate': validate, 'vt': vt, 'finalize': finalize}[sys.argv[1]]()
