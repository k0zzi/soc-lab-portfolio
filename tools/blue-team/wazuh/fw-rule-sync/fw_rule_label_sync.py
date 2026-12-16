#!/usr/bin/env python3
"""fw_rule_label_sync.py 1.0.0

Keeps the Painless scripted field `fw_rule_description` of the Wazuh
Dashboards index pattern `wazuh-archives-*` in step with the rule list of
OPNsense, so that a new rule with a description shows up in the dashboards
by name without editing the script by hand.

Flow (one run):
  1. Read the index pattern from the Dashboards saved objects API and take
     the previous id -> description map out of the saved script.
  2. Read the current rule list from the OPNsense API
     (GET api/diagnostics/firewall/list_rule_ids).
  3. Merge: current rules win; rules that are no longer on OPNsense keep
     their last known description in a "retired" section (cumulative).
  4. Refuse implausible input, build the script, and write it back only if
     it changed (optimistic lock through the saved object version).
  5. Read the object again and check that only the script changed.

Python 3 standard library only. Without --write nothing is written.

Exit codes: 0 ok / unchanged, 2 OPNsense read or validation failed,
3 Dashboards read or write failed, 4 guard refused the new list,
5 read-back check after the write failed, 6 configuration error.
"""
import argparse
import base64
import configparser
import copy
import glob
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time

VERSION = '1.0.0'
FIELD_NAME = 'fw_rule_description'
LINE_HEAD1 = "if (doc['data.id'].size() == 0) { return null; }"
LINE_HEAD2 = "String id = doc['data.id'].value;"
LINE_NAT = "if (id == '0') { return 'NAT'; }"
LINE_TAIL = 'return id;'
RETIRED_MARK = '// --- Rules no longer on OPNsense (last known description) ---'
ENTRY_RE = re.compile(r"^if \(id == '([^'\\]*)'\) \{ return '((?:[^'\\]|\\.)*)'; \}$")
ID_RE = re.compile(r'^[0-9A-Za-z_-]{1,64}$')
BACKUPS_KEPT = 10


class Fail(Exception):
    def __init__(self, code, stage, detail):
        Exception.__init__(self, detail)
        self.code = code
        self.stage = stage
        self.detail = detail


# ---------------------------------------------------------------- script text

def esc(text):
    """Escape for a single-quoted Painless string literal."""
    return text.replace('\\', '\\\\').replace("'", "\\'")


def unesc(text):
    return re.sub(r'\\(.)', r'\1', text)


def clean_descr(value):
    """One line, no control characters, trimmed."""
    if not isinstance(value, str):
        return ''
    out = ''.join(' ' if (ord(c) < 32 or ord(c) == 127) else c for c in value)
    return re.sub(r' {2,}', ' ', out).strip()


def parse_script(script):
    """Return (active, retired) as lists of (id, description)."""
    lines = script.replace('\r\n', '\n').replace('\r', '\n').split('\n')
    while lines and lines[-1] == '':
        lines.pop()
    if len(lines) < 4 or lines[0] != LINE_HEAD1 or lines[1] != LINE_HEAD2 \
            or lines[-1] != LINE_TAIL:
        raise Fail(3, 'parse', 'saved script has an unexpected structure')
    active, retired = [], []
    seen = set()
    region = active
    for line in lines[2:-1]:
        if line == LINE_NAT:
            continue
        if line == RETIRED_MARK:
            region = retired
            continue
        if line.strip() == '' or line.startswith('//'):
            continue
        m = ENTRY_RE.match(line)
        if not m:
            raise Fail(3, 'parse', 'saved script has an unexpected line')
        rid = m.group(1)
        if rid in seen:
            raise Fail(3, 'parse', 'saved script repeats a rule id')
        seen.add(rid)
        region.append((rid, unesc(m.group(2))))
    return active, retired


def build_script(active, retired):
    lines = [LINE_HEAD1, LINE_HEAD2, LINE_NAT]
    for rid, descr in active:
        lines.append("if (id == '%s') { return '%s'; }" % (rid, esc(descr)))
    if retired:
        lines.append(RETIRED_MARK)
        for rid, descr in retired:
            lines.append("if (id == '%s') { return '%s'; }" % (rid, esc(descr)))
    lines.append(LINE_TAIL)
    return '\n'.join(lines)


def merge(prev_active, prev_retired, items):
    """items: validated [(id, descr)] from OPNsense, in API order."""
    new_active = []
    ids = set()
    for rid, descr in items:
        if rid in ids:
            continue
        ids.add(rid)
        new_active.append((rid, descr))
    # Already retired rules keep their place; newly retired rules go to the end,
    # so a run that retires one rule changes one line.
    new_retired = [(rid, d) for rid, d in prev_retired if rid not in ids]
    new_retired += [(rid, d) for rid, d in prev_active if rid not in ids]
    return new_active, new_retired


# ------------------------------------------------------------------ transport

class PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to an IP address but verify the certificate against a name.

    The OPNsense web certificate carries only a DNS name, so the connection
    goes to the configured address while the name is used for the Host
    header, the SNI and the hostname check.
    """

    def __init__(self, ip, port, server_name, context, timeout):
        http.client.HTTPSConnection.__init__(
            self, server_name, port, context=context, timeout=timeout)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def basic(user, secret):
    raw = ('%s:%s' % (user, secret)).encode('utf-8')
    return 'Basic ' + base64.b64encode(raw).decode('ascii')


def read_text(path):
    with open(path, 'r', encoding='utf-8') as fh:
        return fh.read()


def read_api_key(path):
    key = secret = None
    for line in read_text(path).splitlines():
        if line.startswith('key='):
            key = line[4:].strip()
        elif line.startswith('secret='):
            secret = line[7:].strip()
    if not key or not secret:
        raise ValueError('key file lacks key= or secret=')
    return key, secret


def http_json(conn, method, path, headers, body=None):
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise Fail(0, 'transport', '%s: %s' % (type(exc).__name__, str(exc)[:200]))
    finally:
        conn.close()
    return resp.status, raw


def parse_json(raw):
    try:
        return json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeDecodeError):
        return None


# ------------------------------------------------------------------- OPNsense

def fetch_opnsense(cfg):
    sec = cfg['opnsense']
    try:
        key, secret = read_api_key(sec['key_file'])
        ctx = ssl.create_default_context(cafile=sec['ca_file'])
    except (OSError, ValueError, ssl.SSLError, KeyError) as exc:
        raise Fail(6, 'config', 'OPNsense credentials or certificate: %s' % type(exc).__name__)
    conn = PinnedHTTPS(sec['connect_ip'], int(sec.get('port', '443')),
                       sec['server_name'], ctx, float(cfg['output'].get('timeout', '20')))
    try:
        status, raw = http_json(conn, 'GET', '/api/diagnostics/firewall/list_rule_ids',
                                {'Authorization': basic(key, secret), 'Accept': 'application/json'})
    except Fail as exc:
        raise Fail(2, 'opnsense', exc.detail)
    if status != 200:
        raise Fail(2, 'opnsense', 'HTTP %d' % status)
    data = parse_json(raw)
    if not isinstance(data, dict) or not isinstance(data.get('items'), list):
        raise Fail(2, 'opnsense', 'response is not {"items": [...]}')
    items, bad_id, unnamed, dupes = [], 0, 0, 0
    seen = set()
    for it in data['items']:
        if not isinstance(it, dict) or not isinstance(it.get('id'), str):
            bad_id += 1
            continue
        rid = it['id']
        if not ID_RE.match(rid) or rid == '0':
            bad_id += 1
            continue
        if rid in seen:
            dupes += 1
            continue
        seen.add(rid)
        descr = clean_descr(it.get('descr'))
        if not descr:
            unnamed += 1
            continue
        items.append((rid, descr))
    return items, {'bad_id': bad_id, 'unnamed': unnamed, 'duplicate_ids': dupes,
                   'api_items': len(data['items'])}


# ------------------------------------------------------------------ Dashboards

class Dashboards:
    def __init__(self, cfg):
        sec = cfg['dashboards']
        try:
            self.auth = basic(sec['user'], read_text(sec['password_file']).strip())
            self.ctx = ssl.create_default_context(cafile=sec['ca_file'])
        except (OSError, ssl.SSLError, KeyError) as exc:
            raise Fail(6, 'config', 'Dashboards credentials or certificate: %s' % type(exc).__name__)
        base = sec['base_url']
        m = re.match(r'^https://([^/:]+)(?::(\d+))?$', base)
        if not m:
            raise Fail(6, 'config', 'dashboards.base_url must be https://host[:port]')
        self.host, self.port = m.group(1), int(m.group(2) or 443)
        self.path = '/api/saved_objects/index-pattern/' + sec['index_pattern_id']
        self.timeout = float(cfg['output'].get('timeout', '20'))

    def _conn(self):
        return http.client.HTTPSConnection(self.host, self.port, context=self.ctx,
                                           timeout=self.timeout)

    def get(self):
        try:
            status, raw = http_json(self._conn(), 'GET', self.path,
                                    {'Authorization': self.auth, 'Accept': 'application/json'})
        except Fail as exc:
            raise Fail(3, 'dashboards', exc.detail)
        if status != 200:
            raise Fail(3, 'dashboards', 'GET HTTP %d' % status)
        obj = parse_json(raw)
        if not isinstance(obj, dict) or not isinstance(obj.get('attributes'), dict) \
                or not isinstance(obj['attributes'].get('fields'), str) \
                or not isinstance(obj.get('version'), str):
            raise Fail(3, 'dashboards', 'saved object has an unexpected shape')
        try:
            fields = json.loads(obj['attributes']['fields'])
        except ValueError:
            raise Fail(3, 'dashboards', 'fields attribute is not JSON')
        if not isinstance(fields, list):
            raise Fail(3, 'dashboards', 'fields attribute is not a list')
        hits = [f for f in fields if isinstance(f, dict) and f.get('scripted')
                and f.get('name') == FIELD_NAME]
        if len(hits) != 1 or not isinstance(hits[0].get('script'), str):
            raise Fail(3, 'dashboards', 'scripted field %s not found exactly once' % FIELD_NAME)
        return obj, fields, raw

    def put(self, fields, version):
        body = json.dumps({'attributes': {'fields': json.dumps(
            fields, separators=(',', ':'), ensure_ascii=False)}, 'version': version},
            ensure_ascii=False).encode('utf-8')
        try:
            status, raw = http_json(self._conn(), 'PUT', self.path,
                                    {'Authorization': self.auth, 'osd-xsrf': 'true',
                                     'Content-Type': 'application/json'}, body)
        except Fail as exc:
            raise Fail(3, 'dashboards', exc.detail)
        return status, raw


def new_fields(fields, script):
    out = copy.deepcopy(fields)
    for f in out:
        if isinstance(f, dict) and f.get('scripted') and f.get('name') == FIELD_NAME:
            f['script'] = script
    return out


# --------------------------------------------------------------------- one run

def save_backup(state_dir, raw):
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    name = os.path.join(state_dir, 'index-pattern-%s.json' % time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()))
    n = 0
    path = name
    while os.path.exists(path):
        n += 1
        path = name[:-5] + '-%d.json' % n
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(raw)
    old = sorted(glob.glob(os.path.join(state_dir, 'index-pattern-*.json')))
    for extra in old[:-BACKUPS_KEPT]:
        try:
            os.remove(extra)
        except OSError:
            pass
    return path


def run(cfg, write):
    items, api_stats = fetch_opnsense(cfg)
    dash = Dashboards(cfg)
    min_ratio = float(cfg['output'].get('min_ratio', '0.5'))
    for attempt in (1, 2):
        obj, fields, raw = dash.get()
        script = [f for f in fields if f.get('scripted') and f.get('name') == FIELD_NAME][0]['script']
        prev_active, prev_retired = parse_script(script)
        if not items:
            raise Fail(4, 'guard', 'OPNsense returned no usable rules; saved map left as it is')
        if len(prev_active) >= 10 and len(items) < min_ratio * len(prev_active):
            raise Fail(4, 'guard', 'OPNsense returned %d rules, saved map has %d; saved map left as it is'
                       % (len(items), len(prev_active)))
        active, retired = merge(prev_active, prev_retired, items)
        text = build_script(active, retired)
        prev_map = dict(prev_active)
        cur_ids = set(r for r, _ in active)
        counts = {}
        for _, d in active:
            counts[d] = counts.get(d, 0) + 1
        summary = {
            'rules': len(active), 'retired': len(retired),
            'added': sum(1 for r, _ in active if r not in prev_map and r not in dict(prev_retired)),
            'revived': sum(1 for r, _ in active if r in dict(prev_retired)),
            'renamed': sum(1 for r, d in active if r in prev_map and prev_map[r] != d),
            'retired_now': sum(1 for r, _ in prev_active if r not in cur_ids),
            'shared_descriptions': sum(1 for c in counts.values() if c > 1),
            'unnamed': api_stats['unnamed'], 'bad_id': api_stats['bad_id'],
            'duplicate_ids': api_stats['duplicate_ids'],
        }
        old_norm = script.replace('\r\n', '\n').replace('\r', '\n').rstrip('\n')
        if text == old_norm:
            summary['status'] = 'unchanged' if write else 'dry-run-unchanged'
            return summary
        if not write:
            summary['status'] = 'dry-run-would-update'
            return summary
        out_fields = new_fields(fields, text)
        backup = save_backup(cfg['output'].get('state_dir', '/var/lib/fw-rule-sync'), raw)
        status, put_raw = dash.put(out_fields, obj['version'])
        if status == 409 and attempt == 1:
            continue
        if status != 200:
            msg = parse_json(put_raw)
            detail = 'PUT HTTP %d' % status
            if isinstance(msg, dict) and isinstance(msg.get('message'), str):
                detail += ': ' + msg['message'][:160]
            raise Fail(3, 'dashboards', detail)
        # read back
        obj2, fields2, _ = dash.get()
        want = new_fields(fields, text)
        if fields2 != want or obj2['version'] == obj['version']:
            raise Fail(5, 'verify', 'read-back differs from what was written (backup %s)' % backup)
        summary['status'] = 'updated'
        return summary
    raise Fail(3, 'dashboards', 'version conflict twice')


def load_config(path):
    cp = configparser.ConfigParser(interpolation=None)
    try:
        with open(path, 'r', encoding='utf-8') as fh:
            cp.read_file(fh)
    except (OSError, configparser.Error) as exc:
        raise Fail(6, 'config', 'cannot read %s: %s' % (path, type(exc).__name__))
    cfg = {s: dict(cp.items(s)) for s in cp.sections()}
    for sect, keys in (('opnsense', ('connect_ip', 'server_name', 'ca_file', 'key_file')),
                       ('dashboards', ('base_url', 'ca_file', 'user', 'password_file', 'index_pattern_id'))):
        for k in keys:
            if k not in cfg.get(sect, {}):
                raise Fail(6, 'config', 'missing [%s] %s' % (sect, k))
    cfg.setdefault('output', {})
    return cfg


def emit(cfg, line):
    print(line)
    path = (cfg or {}).get('output', {}).get('log_file')
    if path:
        try:
            with open(path, 'a', encoding='utf-8') as fh:
                fh.write(line + '\n')
        except OSError:
            pass


def main(argv=None):
    ap = argparse.ArgumentParser(description='Sync OPNsense rule descriptions into the Dashboards scripted field.')
    ap.add_argument('--config', default='/etc/fw-rule-sync/fw-rule-sync.conf')
    ap.add_argument('--write', action='store_true', help='write the change (default: dry run)')
    args = ap.parse_args(argv)
    cfg = None
    ts = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    try:
        cfg = load_config(args.config)
        res = run(cfg, args.write)
        res.update({'event': 'fw-rule-sync', 'version': VERSION, 'time': ts})
        emit(cfg, json.dumps(res, sort_keys=True))
        return 0
    except Fail as exc:
        res = {'event': 'fw-rule-sync', 'version': VERSION, 'time': ts, 'status': 'error',
               'stage': exc.stage, 'exit': exc.code, 'detail': exc.detail}
        emit(cfg, json.dumps(res, sort_keys=True))
        return exc.code


if __name__ == '__main__':
    sys.exit(main())
