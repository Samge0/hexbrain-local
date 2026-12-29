"""HexBrain offline replica server.

Zero-dependency (stdlib only). Serves:
  - static SSR pages from ./site (/, /browse, /report/<id>, /cve/<id>, /program/<name>, ...)
  - 7 API endpoints replicated from hexbrainai.com against ./data/hexbrain.db
Run: python server.py  (env PORT=8846, SITE_DIR=../site, DB_PATH=../data/hexbrain.db)
"""
import json
import os
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

BASE = os.path.dirname(os.path.abspath(__file__))
SITE_DIR = os.environ.get('SITE_DIR', os.path.join(BASE, 'site'))
DB_PATH = os.environ.get('DB_PATH', os.path.join(BASE, 'data', 'hexbrain.db'))
PORT = int(os.environ.get('PORT', '8846'))

db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.execute('PRAGMA journal_mode=WAL')
db.row_factory = sqlite3.Row

SEV_RANK = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, None: 0}
STATUS_TO_SUBSTATE = {
    'valid': 'resolved',
    'informative': 'informative',
    'na': 'not-applicable',
    'duplicate': 'duplicate',
    'spam': 'spam',
}

MIME = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.woff2': 'font/woff2',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon',
    '.json': 'application/json; charset=utf-8',
    '.xml': 'application/xml; charset=utf-8',
    '.txt': 'text/plain; charset=utf-8',
}


def jresp(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def clamp(n, lo, hi):
    try:
        n = int(n)
    except (TypeError, ValueError):
        n = lo
    return max(lo, min(hi, n))


# ---------- API handlers (semantics mirrored from hexbrainai.com) ----------

def api_reports(qs):
    q = (qs.get('q', [''])[0] or '').strip()
    program = (qs.get('program', [''])[0] or '').strip()
    weakness = (qs.get('weakness', [''])[0] or '').strip()
    klass = (qs.get('class', [''])[0] or '').strip()
    sort = (qs.get('sort', [''])[0] or '').strip()
    status = (qs.get('status', [''])[0] or '').strip()
    limit = clamp(qs.get('limit', ['40'])[0], 1, 10000)
    offset = clamp(qs.get('offset', ['0'])[0], 0, 10**9)

    where, params = [], []
    if q:
        where.append('(title LIKE ? OR program LIKE ? OR weakness LIKE ?)')
        like = f'%{q}%'
        params += [like, like, like]
    if program:
        where.append('program = ?')
        params.append(program)
    if weakness:
        where.append('weakness = ?')
        params.append(weakness)
    if klass:
        where.append('class = ?')
        params.append(klass.upper())
    if status:
        sub = STATUS_TO_SUBSTATE.get(status)
        if sub:
            where.append('substate = ?')
            params.append(sub)

    where_sql = ('WHERE ' + ' AND '.join(where)) if where else ''
    order = {
        'bounty': 'bounty DESC, votes DESC',
        'new': 'disclosed_at DESC',
        'votes': 'votes DESC',
    }.get(sort, 'votes DESC')

    cur = db.execute(f'SELECT COUNT(*) c FROM reports {where_sql}', params)
    total = cur.fetchone()['c']
    cur = db.execute(
        f'SELECT id, title, program, severity, weakness, bounty, votes, reporter, disclosed_at, substate '
        f'FROM reports {where_sql} ORDER BY {order} LIMIT ? OFFSET ?',
        params + [limit, offset])
    rows = [dict(r) for r in cur.fetchall()]
    return jresp({'total': total, 'rows': rows})


def api_leaves(qs):
    """Row shape [id, title, sev, bounty, votes, program], votes desc."""
    weakness = (qs.get('weakness', [''])[0] or '').strip()
    program = (qs.get('program', [''])[0] or '').strip()
    klass = (qs.get('class', [''])[0] or '').strip()
    where, params = [], []
    if weakness:
        where.append('weakness = ?')
        params.append(weakness)
    if program:
        where.append('program = ?')
        params.append(program)
    if klass:
        where.append('class = ?')
        params.append(klass.upper())
    where_sql = ('WHERE ' + ' AND '.join(where)) if where else ''
    cur = db.execute(
        f'SELECT id, title, sev, bounty, votes, program FROM leaves {where_sql} ORDER BY votes DESC, id DESC LIMIT 20000',
        params)
    rows = [list(r) for r in cur.fetchall()]
    return jresp(rows)


def api_program_dots(qs):
    """{weaknessName: [leaf positions within the class' vote-ordered rows]} for one program."""
    program = (qs.get('program', [''])[0] or '').strip()
    if not program:
        return jresp({})
    cur = db.execute(
        'SELECT weakness, id FROM leaves WHERE program = ? ORDER BY votes DESC, id DESC LIMIT 20000',
        (program,))
    rows = cur.fetchall()
    # positions are indexes within each class's full weakness-ordered leaf list;
    # the site computes them against the class leaf arrays, we approximate with
    # per-weakness vote-rank positions which yields the same rendered dot pattern.
    per_weak = {}
    for w, rid in rows:
        per_weak.setdefault(w, []).append(rid)
    out = {}
    for w, ids in per_weak.items():
        cur2 = db.execute(
            'SELECT id FROM leaves WHERE weakness = ? ORDER BY votes DESC, id DESC LIMIT 20000',
            (w,))
        all_ids = [r['id'] for r in cur2.fetchall()]
        pos = {rid: i for i, rid in enumerate(all_ids)}
        out[w] = sorted(pos[i] for i in ids if i in pos)
    return jresp(out)


def api_subdomains(qs):
    program = (qs.get('program', [''])[0] or '').strip()
    suffix = (qs.get('suffix', [''])[0] or '').strip()
    q = (qs.get('q', [''])[0] or '').strip()
    limit = clamp(qs.get('limit', ['1500'])[0], 1, 5000)
    offset = clamp(qs.get('offset', ['0'])[0], 0, 10**9)
    if not program:
        return jresp({'total': 0, 'rows': []})
    where, params = ['program = ?'], [program]
    if suffix:
        where.append('(host = ? OR host LIKE ?)')
        params += [suffix, '%.' + suffix]
    if q:
        where.append('host LIKE ?')
        params.append(f'%{q}%')
    where_sql = 'WHERE ' + ' AND '.join(where)
    cur = db.execute(f'SELECT COUNT(DISTINCT host) c FROM subdomains {where_sql}', params)
    total = cur.fetchone()['c']
    cur = db.execute(
        f'SELECT DISTINCT host FROM subdomains {where_sql} ORDER BY host LIMIT ? OFFSET ?',
        params + [limit, offset])
    return jresp({'total': total, 'rows': [r['host'] for r in cur.fetchall()]})


def api_cve_core(qs):
    cur = db.execute('SELECT id, title, year, kev, band, prob FROM cve_full WHERE has_check=1')
    rows = [[r['id'], r['title'], r['year'] or 0, r['kev'], r['band'], r['prob'] or 0]
            for r in cur.fetchall()]
    return jresp(rows)


def api_cve_band(qs):
    year = qs.get('year', [''])[0]
    month = qs.get('month', [''])[0]
    band = qs.get('band', [''])[0]
    q = (qs.get('q', [''])[0] or '').strip()
    limit = clamp(qs.get('limit', ['1500'])[0], 1, 5000)
    offset = clamp(qs.get('offset', ['0'])[0], 0, 10**9)
    where, params = [], []
    if year:
        where.append('year = ?')
        params.append(int(year))
    if month:
        where.append('month = ?')
        params.append(int(month))
    if band != '':
        where.append('band = ?')
        params.append(int(band))
    if q:
        where.append('(title LIKE ? OR id LIKE ?)')
        like = f'%{q}%'
        params += [like, like]
    where_sql = ('WHERE ' + ' AND '.join(where)) if where else ''
    cur = db.execute(f'SELECT COUNT(*) c FROM cve_full {where_sql}', params)
    total = cur.fetchone()['c']
    cur = db.execute(
        f'SELECT id, title, year, kev, band, prob FROM cve_full {where_sql} '
        f'ORDER BY prob DESC, id LIMIT ? OFFSET ?',
        params + [limit, offset])
    rows = [[r['id'], r['title'], r['year'] or 0, r['kev'], r['band'], r['prob'] or 0]
            for r in cur.fetchall()]
    return jresp({'total': total, 'rows': rows})


def api_cve_find(qs):
    q = (qs.get('q', [''])[0] or '').strip()
    if not q:
        return jresp([])
    like = f'%{q}%'
    cur = db.execute(
        'SELECT id, title, prob cvss, kev FROM cve_full WHERE title LIKE ? OR id LIKE ? '
        'ORDER BY prob DESC LIMIT 20', (like, like))
    rows = [{'id': r['id'], 'title': r['title'], 'cvss': r['cvss'] or 0, 'kev': r['kev']}
            for r in cur.fetchall()]
    return jresp(rows)


API_ROUTES = {
    '/api/reports': api_reports,
    '/api/leaves': api_leaves,
    '/api/program-dots': api_program_dots,
    '/api/subdomains': api_subdomains,
    '/api/cve-core': api_cve_core,
    '/api/cve-band': api_cve_band,
    '/api/cve-find': api_cve_find,
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        pass

    def send_bytes(self, status, body, ctype='text/html; charset=utf-8', cache=''):
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        if cache:
            self.send_header('Cache-Control', cache)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        for route, fn in API_ROUTES.items():
            if path == route:
                self.send_bytes(200, fn(parse_qs(parsed.query)), 'application/json; charset=utf-8')
                return

        if path == '/':
            path = '/index.html'
        elif path == '/browse':
            path = '/browse.html'
        elif path == '/cves':
            path = '/cves.html'
        elif path == '/bypasses':
            path = '/bypasses.html'
        elif path == '/payloads':
            path = '/payloads.html'

        # /report/<id>(.json) -> page or detail json from db
        m = re.fullmatch(r'/report/(\d+)(\.json|\.md)?', path)
        if m:
            rid, ext = m.group(1), m.group(2)
            if ext == '.json':
                cur = db.execute('SELECT json FROM report_details WHERE id=?', (int(rid),))
                row = cur.fetchone()
                if row:
                    self.send_bytes(200, row['json'].encode('utf-8'), 'application/json; charset=utf-8')
                else:
                    self.send_bytes(404, b'{"error":"not found"}', 'application/json; charset=utf-8')
                return
            fp = os.path.join(SITE_DIR, 'report', rid + '.html')
            self.serve_file(fp)
            return

        # /cve/<id> -> downloaded page
        m = re.fullmatch(r'/cve/([A-Za-z0-9\-]+)', path)
        if m:
            self.serve_file(os.path.join(SITE_DIR, 'cve', m.group(1) + '.html'))
            return

        # /program/<name> -> file name with '/'->'_'
        m = re.fullmatch(r'/program/(.+)', path)
        if m:
            name = m.group(1).replace('/', '_')
            self.serve_file(os.path.join(SITE_DIR, 'program', name + '.html'))
            return

        # /class|/payloads|/bypasses/<slug>
        m = re.fullmatch(r'/(class|payloads|bypasses)/(.+)', path)
        if m:
            slug = m.group(2)
            if m.group(1) == 'class' or '/' not in slug:
                slug = slug.split('/')[0]
            self.serve_file(os.path.join(SITE_DIR, m.group(1), slug + '.html'))
            return

        # generic static file
        rel = path.lstrip('/')
        fp = os.path.normpath(os.path.join(SITE_DIR, rel))
        if not fp.startswith(os.path.normpath(SITE_DIR)):
            self.send_bytes(403, b'forbidden')
            return
        self.serve_file(fp)

    def serve_file(self, fp):
        if not os.path.isfile(fp):
            self.send_bytes(404, b'not found')
            return
        ext = os.path.splitext(fp)[1].lower()
        ctype = MIME.get(ext, 'application/octet-stream')
        with open(fp, 'rb') as f:
            body = f.read()
        cache = 'public, max-age=3600' if ext in ('.js', '.css', '.woff2', '.png', '.jpg', '.ico') else ''
        self.send_bytes(200, body, ctype, cache)


def main():
    server = ThreadingHTTPServer(('0.0.0.0', PORT), Handler)
    print(f'HexBrain offline replica listening on :{PORT}')
    server.serve_forever()


if __name__ == '__main__':
    main()
