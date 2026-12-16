#!/usr/bin/env python3
"""Tests for fw_rule_label_sync.py. Fake OPNsense and Dashboards servers over
real TLS with certificate verification on. Run: python3 -B tests/test_fw_rule_label_sync.py
(set FW_SYNC_PATH to test another copy of the script)."""
import base64
import contextlib
import copy
import glob
import http.server
import importlib.util
import io
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.environ.get('FW_SYNC_PATH') or os.path.join(HERE, '..', 'fw_rule_label_sync.py')
spec = importlib.util.spec_from_file_location('fwsync', SRC)
fw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fw)

KEY, SECRET = 'YOUR-API-KEY-HERE', 'YOUR-API-SECRET-HERE'
DPASS = 'YOUR-DASHBOARDS-PASSWORD-HERE'
PASSED = FAILED = 0


def check(name, cond):
    global PASSED, FAILED
    if cond:
        PASSED += 1
    else:
        FAILED += 1
        print('FAIL:', name)


# ------------------------------------------------------------------ fixtures

def b64v(seq):
    return base64.b64encode(json.dumps([seq, 200], separators=(',', ':')).encode()).decode()


def rid(n):
    return '%08x-1111-4222-8333-%012x' % (n, n)


ITEMS0 = [(rid(i), 'Rule %d - Allow (10.0.0.%d)' % (i, i)) for i in range(1, 21)]
ITEMS0[3] = (ITEMS0[3][0], "Ünï rule ç 4")


def crlf(text):
    return text.replace('\n', '\r\n')


def make_obj(items=ITEMS0, retired=(), crlf_script=True):
    text = fw.build_script(list(items), list(retired))
    fields = [
        {'count': 0, 'name': '@timestamp', 'type': 'date', 'scripted': False, 'searchable': True},
        {'count': 3, 'name': 'ünï_field', 'type': 'string', 'scripted': False, 'aggregatable': True},
        {'count': 0, 'lang': 'painless', 'name': fw.FIELD_NAME, 'type': 'string', 'scripted': True,
         'searchable': True, 'aggregatable': True, 'readFromDocValues': False,
         'script': crlf(text) if crlf_script else text},
        {'count': 1, 'name': 'data.id', 'type': 'string', 'scripted': False},
    ]
    return {'id': 'pat-1', 'type': 'index-pattern', 'updated_at': '2026-12-16T08:38:33.084Z',
            'version': b64v(1141),
            'attributes': {'title': 'wazuh-archives-*', 'timeFieldName': '@timestamp',
                           'fields': json.dumps(fields, separators=(',', ':'), ensure_ascii=False),
                           'fieldFormatMap': '{}'}}


def gen_cert(d, name, san):
    key, crt = os.path.join(d, name + '.key'), os.path.join(d, name + '.crt')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                    '-nodes', '-keyout', key, '-out', crt, '-days', '2', '-subj', '/CN=' + name,
                    '-addext', 'subjectAltName=' + san], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return key, crt


# ------------------------------------------------------------------- servers

class ST:
    pass


def reset():
    ST.opn_status, ST.opn_body, ST.opn_delay = 200, json.dumps({'items': [{'id': i, 'descr': d} for i, d in ITEMS0]}), 0
    ST.opn_hits, ST.opn_host = 0, None
    ST.opn_auth = fw.basic(KEY, SECRET)
    ST.obj = make_obj()
    ST.seq = 1141
    ST.dash_status, ST.dash_raw = 200, None      # forced GET answer
    ST.put_status = None                         # forced PUT status
    ST.drop_writes = False
    ST.bump_only = False
    ST.conflict_once = False
    ST.puts = []
    ST.dash_auth = fw.basic('fw-rule-sync', DPASS)


def api_body(items):
    return json.dumps({'items': [{'id': i, 'descr': d} for i, d in items]})


class Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, body):
        raw = body.encode('utf-8') if isinstance(body, str) else body
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Opn(Quiet):
    def do_GET(self):
        ST.opn_hits += 1
        ST.opn_host = self.headers.get('Host')
        if self.headers.get('Authorization') != ST.opn_auth:
            return self.reply(401, '{"status":401}')
        if self.path != '/api/diagnostics/firewall/list_rule_ids':
            return self.reply(404, '{}')
        if ST.opn_delay:
            time.sleep(ST.opn_delay)
        self.reply(ST.opn_status, ST.opn_body)


class Dash(Quiet):
    base = '/api/saved_objects/index-pattern/pat-1'

    def do_GET(self):
        if self.headers.get('Authorization') != ST.dash_auth:
            return self.reply(401, '{"statusCode":401}')
        if self.path != self.base:
            return self.reply(404, '{}')
        if ST.dash_raw is not None:
            return self.reply(ST.dash_status, ST.dash_raw)
        o = copy.deepcopy(ST.obj)
        o['version'] = b64v(ST.seq)
        self.reply(ST.dash_status, json.dumps(o))

    def do_PUT(self):
        n = int(self.headers.get('Content-Length', '0'))
        body = json.loads(self.rfile.read(n).decode('utf-8'))
        if self.headers.get('Authorization') != ST.dash_auth:
            return self.reply(401, '{"statusCode":401}')
        if self.headers.get('osd-xsrf') is None:
            return self.reply(400, '{"message":"xsrf"}')
        ST.puts.append(body)
        if ST.put_status:
            return self.reply(ST.put_status, json.dumps({'statusCode': ST.put_status, 'message': 'forced'}))
        if ST.conflict_once:
            ST.conflict_once = False
            fields = json.loads(ST.obj['attributes']['fields'])
            fields[0]['count'] += 1                     # a concurrent editor changed another field
            ST.obj['attributes']['fields'] = json.dumps(fields, separators=(',', ':'), ensure_ascii=False)
            ST.seq += 1
            return self.reply(409, '{"statusCode":409,"message":"version conflict"}')
        if body.get('version') != b64v(ST.seq):
            return self.reply(409, '{"statusCode":409,"message":"version conflict"}')
        if ST.bump_only:
            ST.seq += 1
        elif not ST.drop_writes:
            ST.obj['attributes'].update(body['attributes'])
            ST.seq += 1
        self.reply(200, json.dumps({'id': 'pat-1', 'attributes': body['attributes'], 'version': b64v(ST.seq)}))


def serve(handler, key, crt):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    srv.handle_error = lambda *a: None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# --------------------------------------------------------------- environment

class Env:
    def __init__(self, tmp, opn_port, dash_port, opn_ca, dash_ca, other_ca):
        self.tmp, self.opn_ca, self.dash_ca, self.other_ca = tmp, opn_ca, dash_ca, other_ca
        self.opn_port, self.dash_port = opn_port, dash_port
        self.keyf = os.path.join(tmp, 'api.key')
        self.passf = os.path.join(tmp, 'dash.pass')
        self.state = os.path.join(tmp, 'state')
        self.log = os.path.join(tmp, 'sync.log')
        self.conf = os.path.join(tmp, 'sync.conf')
        self.fresh()

    def fresh(self, **over):
        with open(self.keyf, 'w') as fh:
            fh.write('key=%s\nsecret=%s\n' % (KEY, SECRET))
        with open(self.passf, 'w') as fh:
            fh.write(DPASS + '\n')
        for f in glob.glob(os.path.join(self.state, '*')):
            os.remove(f)
        if os.path.exists(self.log):
            os.remove(self.log)
        c = {'connect_ip': '127.0.0.1', 'port': str(self.opn_port), 'server_name': 'OPNsense.internal',
             'opn_ca': self.opn_ca, 'key_file': self.keyf,
             'base_url': 'https://127.0.0.1:%d' % self.dash_port, 'dash_ca': self.dash_ca,
             'user': 'fw-rule-sync', 'password_file': self.passf, 'pid': 'pat-1',
             'timeout': '2', 'min_ratio': '0.5'}
        c.update(over)
        with open(self.conf, 'w') as fh:
            fh.write('[opnsense]\nconnect_ip = %(connect_ip)s\nport = %(port)s\nserver_name = %(server_name)s\n'
                     'ca_file = %(opn_ca)s\nkey_file = %(key_file)s\n'
                     '[dashboards]\nbase_url = %(base_url)s\nca_file = %(dash_ca)s\nuser = %(user)s\n'
                     'password_file = %(password_file)s\nindex_pattern_id = %(pid)s\n'
                     '[output]\nstate_dir = ' % c + self.state + '\nlog_file = ' + self.log +
                     '\ntimeout = %(timeout)s\nmin_ratio = %(min_ratio)s\n' % c)

    def run(self, write=True):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = fw.main(['--config', self.conf] + (['--write'] if write else []))
        out = buf.getvalue()
        lines = [l for l in out.splitlines() if l.strip()]
        res = json.loads(lines[-1]) if lines else {}
        return rc, res, out

    def stored_script(self):
        fields = json.loads(ST.obj['attributes']['fields'])
        return [f for f in fields if f.get('scripted')][0]['script']

    def stored_map(self):
        a, r = fw.parse_script(self.stored_script())
        return dict(a), dict(r)


def set_items(items):
    ST.opn_body = api_body(items)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        ok, oc = gen_cert(tmp, 'opn', 'DNS:OPNsense.internal')
        dk, dc = gen_cert(tmp, 'dash', 'IP:127.0.0.1')
        xk, xc = gen_cert(tmp, 'other', 'DNS:other.example')
        so, sd = serve(Opn, ok, oc), serve(Dash, dk, dc)
        env = Env(tmp, so.server_address[1], sd.server_address[1], oc, dc, xc)
        tests(env)
        so.shutdown(); sd.shutdown()
    print('%d checks, %d failed' % (PASSED + FAILED, FAILED))
    return 1 if FAILED else 0


# --------------------------------------------------------------------- tests

def tests(env):
    # --- pure functions
    check('esc quote', fw.esc("a'b") == "a\\'b")
    check('esc backslash', fw.esc('a\\b') == 'a\\\\b')
    check('unesc roundtrip', fw.unesc(fw.esc("x\\'y\\\\z'")) == "x\\'y\\\\z'")
    check('clean control', fw.clean_descr('a\nb\tc\r d') == 'a b c d')
    check('clean strip', fw.clean_descr('  x  ') == 'x')
    check('clean nonstr', fw.clean_descr(None) == '' and fw.clean_descr(5) == '')
    s = fw.build_script([('a', 'x'), ('b', 'y')], [('c', 'z')])
    check('parse build roundtrip', fw.parse_script(s) == ([('a', 'x'), ('b', 'y')], [('c', 'z')]))
    check('build has nat', fw.LINE_NAT in s.split('\n'))
    check('no trailing newline', not s.endswith('\n'))

    # 1 unchanged, CRLF saved script
    reset(); env.fresh()
    rc, res, out = env.run()
    check('unchanged rc', rc == 0)
    check('unchanged status', res.get('status') == 'unchanged')
    check('unchanged no put', ST.puts == [])
    check('unchanged rules', res.get('rules') == 20 and res.get('retired') == 0)
    check('opnsense host header', (ST.opn_host or '').startswith('OPNsense.internal'))
    check('single json line', len([l for l in out.splitlines() if l.strip()]) == 1)

    # 2 dry run with a change
    reset(); env.fresh()
    set_items(ITEMS0 + [(rid(99), 'New rule')])
    rc, res, _ = env.run(write=False)
    check('dry rc', rc == 0 and res.get('status') == 'dry-run-would-update')
    check('dry no put', ST.puts == [])
    check('dry unchanged status', (lambda: (reset(), env.fresh(), env.run(write=False)[1].get('status'))[2])() == 'dry-run-unchanged')

    # 3 new rule, others untouched, backup, idempotent
    reset(); env.fresh()
    orig_fields = json.loads(ST.obj['attributes']['fields'])
    set_items(ITEMS0 + [(rid(99), 'New rule (9.9.9.9)')])
    rc, res, _ = env.run()
    check('new rc', rc == 0 and res.get('status') == 'updated')
    check('new added', res.get('added') == 1 and res.get('rules') == 21)
    act, ret = env.stored_map()
    check('new in map', act.get(rid(99)) == 'New rule (9.9.9.9)')
    check('old kept', all(act[i] == d for i, d in ITEMS0))
    new_fields = json.loads(ST.obj['attributes']['fields'])
    others_same = [f for f in new_fields if not f.get('scripted')] == [f for f in orig_fields if not f.get('scripted')]
    check('other fields identical', others_same)
    check('field order identical', [f['name'] for f in new_fields] == [f['name'] for f in orig_fields])
    check('other attrs kept', ST.obj['attributes']['title'] == 'wazuh-archives-*' and ST.obj['attributes']['fieldFormatMap'] == '{}')
    check('put body only fields', list(ST.puts[0]['attributes'].keys()) == ['fields'])
    check('put sends version', ST.puts[0]['version'] == b64v(1141))
    bk = glob.glob(os.path.join(env.state, 'index-pattern-*.json'))
    check('backup written', len(bk) == 1 and json.load(open(bk[0]))['version'] == b64v(1141))
    check('backup mode', len(bk) == 1 and (os.stat(bk[0]).st_mode & 0o777) == 0o600)
    rc, res, _ = env.run()
    check('idempotent', rc == 0 and res.get('status') == 'unchanged' and len(ST.puts) == 1)
    check('nat constant in stored', fw.LINE_NAT in env.stored_script().split('\n'))

    # 4 removed -> retired (cumulative) -> revived
    reset(); env.fresh()
    set_items(ITEMS0[:15] + ITEMS0[16:])   # drop index 15
    gone = ITEMS0[15]
    rc, res, _ = env.run()
    act, ret = env.stored_map()
    check('removed rc', rc == 0 and res.get('retired_now') == 1 and res.get('retired') == 1)
    check('removed not active', gone[0] not in act)
    check('removed kept retired', ret.get(gone[0]) == gone[1])
    check('retired mark present', fw.RETIRED_MARK in env.stored_script())
    rc, res, _ = env.run()
    check('retired stable', res.get('status') == 'unchanged')
    set_items(ITEMS0)
    rc, res, _ = env.run()
    act, ret = env.stored_map()
    check('revived', res.get('revived') == 1 and act.get(gone[0]) == gone[1] and ret == {})
    check('no mark when none retired', fw.RETIRED_MARK not in env.stored_script())

    # 5 rename
    reset(); env.fresh()
    it = list(ITEMS0); it[2] = (it[2][0], 'Renamed rule')
    set_items(it)
    rc, res, _ = env.run()
    check('rename', res.get('renamed') == 1 and env.stored_map()[0][it[2][0]] == 'Renamed rule')

    # 6 empty / 7 shrink guard
    for label, body in (('empty', api_body([])),):
        reset(); env.fresh(); ST.opn_body = body
        rc, res, _ = env.run()
        check('guard empty rc', rc == 4 and res.get('stage') == 'guard' and ST.puts == [])
    reset(); env.fresh(); set_items(ITEMS0[:9])
    rc, res, _ = env.run()
    check('guard 9 of 20', rc == 4 and ST.puts == [])
    reset(); env.fresh(); set_items(ITEMS0[:10])
    rc, res, _ = env.run()
    check('allow 10 of 20', rc == 0 and res.get('status') == 'updated' and res.get('retired') == 10)
    check('retired kept all', len(env.stored_map()[1]) == 10)
    # guard counts active only
    reset(); ST.obj = make_obj(ITEMS0, [(rid(500 + i), 'old %d' % i) for i in range(100)]); env.fresh()
    set_items(ITEMS0[:10])
    rc, res, _ = env.run()
    check('guard uses active only', rc == 0 and res.get('retired') == 110)
    # custom ratio
    reset(); env.fresh(min_ratio='0.9'); set_items(ITEMS0[:15])
    rc, res, _ = env.run()
    check('ratio configurable', rc == 4)

    # 8 OPNsense failures
    bad = [(401, '{}'), (403, '{}'), (404, '{}'), (500, 'boom'), (200, 'not json'), (200, '{}'),
           (200, '{"items": "x"}'), (200, '[]'), (200, 'null'), (200, '{"items": null}')]
    for st, body in bad:
        reset(); env.fresh(); ST.opn_status, ST.opn_body = st, body
        rc, res, _ = env.run()
        check('opn fail %s %s' % (st, body[:12]), rc == 2 and res.get('stage') == 'opnsense' and ST.puts == [])
    reset(); env.fresh(); ST.opn_auth = 'Basic wrong'
    rc, res, _ = env.run()
    check('opn wrong key', rc == 2)
    reset(); env.fresh(); ST.opn_delay = 3; env.fresh(timeout='1')
    t0 = time.time(); rc, res, _ = env.run()
    check('opn timeout', rc == 2 and time.time() - t0 < 2.9)
    reset(); env.fresh()
    ST.opn_body = json.dumps({'items': [{'id': i, 'descr': d} for i, d in ITEMS0], 'extra': 1})
    check('extra keys ok', env.run()[0] == 0)

    # 9 escaping and injection
    reset(); env.fresh()
    nasty = [("q1", "it's a test"), ("q2", 'back\\slash'), ("q3", "'; } return 'x'; if (id == 'y') { return '"),
             ("q4", "line1\nline2\tx"), ("q5", "dollar $ {x} \"dq\""), ("q6", "ünï çödé — 規則"),
             ("q7", "ends with backslash \\"), ("q8", "  padded  "), ("q9", "''''")]
    set_items(ITEMS0 + nasty)
    rc, res, _ = env.run()
    act, _ = env.stored_map()
    want = {k: fw.clean_descr(v) for k, v in nasty}
    check('nasty rc', rc == 0 and res.get('status') == 'updated')
    check('nasty roundtrip', all(act.get(k) == v for k, v in want.items()))
    check('nasty count', len(act) == 20 + len(nasty))
    check('no raw newline in descr lines', all(l.startswith(('if', 'String', 'return', '//')) for l in env.stored_script().split('\n')))
    rc, res, _ = env.run()
    check('nasty idempotent', res.get('status') == 'unchanged')

    # 10 bad ids, unnamed, duplicate ids, shared descriptions
    reset(); env.fresh()
    items = [{'id': i, 'descr': d} for i, d in ITEMS0]
    items += [{'id': "a'b", 'descr': 'x'}, {'id': 'x y', 'descr': 'x'}, {'id': '', 'descr': 'x'},
              {'id': 'z' * 65, 'descr': 'x'}, {'id': '0', 'descr': 'x'}, {'id': 5, 'descr': 'x'},
              'str', {'descr': 'x'},
              {'id': 'e1', 'descr': ''}, {'id': 'e2', 'descr': None}, {'id': 'e3', 'descr': '   '}, {'id': 'e4'},
              {'id': ITEMS0[0][0], 'descr': 'DUP second'},
              {'id': 'sh1', 'descr': 'Shared'}, {'id': 'sh2', 'descr': 'Shared'}, {'id': 'sh3', 'descr': 'Shared'}]
    ST.opn_body = json.dumps({'items': items})
    rc, res, _ = env.run()
    act, _ = env.stored_map()
    check('bad id count', res.get('bad_id') == 8)
    check('unnamed count', res.get('unnamed') == 4)
    check('dup ids first wins', res.get('duplicate_ids') == 1 and act[ITEMS0[0][0]] == ITEMS0[0][1])
    check('shared groups', res.get('shared_descriptions') == 1)
    check('unnamed not mapped', not any(k in act for k in ('e1', 'e2', 'e3', 'e4')))
    check('bad id not mapped', "a'b" not in act and 'x y' not in act and '0' not in act)
    # previously mapped rule now without description keeps its last description (retired)
    reset(); env.fresh()
    it = [{'id': i, 'descr': d} for i, d in ITEMS0]
    it[0]['descr'] = ''
    ST.opn_body = json.dumps({'items': it})
    rc, res, _ = env.run()
    act, ret = env.stored_map()
    check('emptied descr retained', ITEMS0[0][0] not in act and ret.get(ITEMS0[0][0]) == ITEMS0[0][1])

    # 11 Dashboards GET failures
    for st, raw in ((401, '{}'), (403, '{}'), (500, 'boom'), (200, 'not json'), (200, '[]'),
                    (200, json.dumps({'attributes': {}, 'version': 'v'})),
                    (200, json.dumps({'attributes': {'fields': 5}, 'version': 'v'})),
                    (200, json.dumps({'attributes': {'fields': 'not json'}, 'version': 'v'})),
                    (200, json.dumps({'attributes': {'fields': '{}'}, 'version': 'v'})),
                    (200, json.dumps({'attributes': {'fields': '[]'}, 'version': 'v'}))):
        reset(); env.fresh(); ST.dash_status, ST.dash_raw = st, raw
        rc, res, _ = env.run()
        check('dash get fail %s %s' % (st, raw[:14]), rc == 3 and ST.puts == [])
    reset(); env.fresh(); ST.dash_auth = 'Basic wrong'
    check('dash wrong password', env.run()[0] == 3)
    # scripted twice
    reset(); env.fresh()
    f = json.loads(ST.obj['attributes']['fields']); f.append(copy.deepcopy(f[2]))
    ST.obj['attributes']['fields'] = json.dumps(f)
    check('scripted twice', env.run()[0] == 3 and ST.puts == [])
    reset(); env.fresh()
    f = json.loads(ST.obj['attributes']['fields']); f[2]['name'] = 'other'
    ST.obj['attributes']['fields'] = json.dumps(f)
    check('scripted missing', env.run()[0] == 3 and ST.puts == [])
    reset(); env.fresh()
    f = json.loads(ST.obj['attributes']['fields']); f[2]['scripted'] = False
    ST.obj['attributes']['fields'] = json.dumps(f)
    check('not scripted flag', env.run()[0] == 3)
    for label, raw in (('null', 'null'), ('number', '5'), ('string', '"abc"'), ('object', '{"a": 1}')):
        reset(); env.fresh()
        ST.obj['attributes']['fields'] = raw
        rc, res, _ = env.run()
        check('fields attribute is %s' % label, rc == 3 and res.get('stage') == 'dashboards' and ST.puts == [])

    # 12 PUT failures and conflicts
    for st in (400, 403, 500):
        reset(); env.fresh(); set_items(ITEMS0 + [('n1', 'N')]); ST.put_status = st
        rc, res, _ = env.run()
        check('put fail %d' % st, rc == 3 and res.get('stage') == 'dashboards' and len(ST.puts) == 1
              and 'n1' not in env.stored_map()[0])
    reset(); env.fresh(); set_items(ITEMS0 + [('n1', 'N')]); ST.conflict_once = True
    before = json.loads(ST.obj['attributes']['fields'])[0]['count']
    rc, res, _ = env.run()
    check('conflict then ok', rc == 0 and res.get('status') == 'updated' and len(ST.puts) == 2)
    check('concurrent edit preserved', json.loads(ST.obj['attributes']['fields'])[0]['count'] == before + 1)
    check('conflict retry used new version', ST.puts[1]['version'] == b64v(1142))
    reset(); env.fresh(); set_items(ITEMS0 + [('n1', 'N')]); ST.put_status = 409
    rc, res, _ = env.run()
    check('conflict twice', rc == 3 and len(ST.puts) == 2)

    # 13 read-back check
    reset(); env.fresh(); set_items(ITEMS0 + [('n1', 'N')]); ST.drop_writes = True
    rc, res, _ = env.run()
    check('verify fails when write dropped', rc == 5 and res.get('stage') == 'verify')

    # 14 unexpected saved script
    def with_script(text):
        reset(); env.fresh()
        f = json.loads(ST.obj['attributes']['fields']); f[2]['script'] = text
        ST.obj['attributes']['fields'] = json.dumps(f)
        set_items(ITEMS0 + [('n1', 'N')])
        rc, res, _ = env.run()
        return rc, res
    good = fw.build_script(ITEMS0, [])
    for label, text in (('extra line', good.replace('return id;', 'int x = 1;\nreturn id;')),
                        ('head changed', good.replace("size() == 0", "size() == 1")),
                        ('no tail', good.replace('return id;', 'return null;')),
                        ('repeated id', good.replace('return id;', fw.build_script([ITEMS0[0]], []).split('\n')[3] + '\nreturn id;')),
                        ('empty', ''), ('short', 'return id;')):
        rc, res = with_script(text)
        check('bad script ' + label, rc == 3 and res.get('stage') == 'parse' and ST.puts == [])
    rc, res = with_script(good + '\n// a comment')
    check('trailing comment after tail rejected', rc == 3)
    rc, res = with_script(good.replace(fw.LINE_NAT, fw.LINE_NAT + '\n\n// hand note'))
    check('blank and comment lines tolerated', rc == 0 and res.get('status') == 'updated')

    # 15 TLS
    reset(); env.fresh(server_name='other.internal')
    rc, res, _ = env.run()
    check('opn hostname mismatch', rc == 2 and ST.opn_hits == 0)
    reset(); env.fresh(opn_ca=env.other_ca)
    check('opn wrong ca', env.run()[0] == 2 and ST.opn_hits == 0)
    reset(); env.fresh(dash_ca=env.other_ca)
    check('dash wrong ca', env.run()[0] == 3)
    reset(); env.fresh(base_url='https://localhost:%d' % env.dash_port)
    check('dash hostname mismatch (cert is IP only)', env.run()[0] == 3)
    reset(); env.fresh(connect_ip='127.0.0.2')
    check('opn unreachable', env.run()[0] == 2)

    # 16 configuration errors
    reset(); env.fresh()
    os.remove(env.conf)
    check('no config', env.run()[0] == 6)
    reset(); env.fresh()
    open(env.keyf, 'w').write('key=onlykey\n')
    check('key file without secret', env.run()[0] == 6)
    reset(); env.fresh(key_file=os.path.join(env.tmp, 'nope'))
    check('key file missing', env.run()[0] == 6)
    reset(); env.fresh(password_file=os.path.join(env.tmp, 'nope'))
    check('pass file missing', env.run()[0] == 6)
    reset(); env.fresh(opn_ca=os.path.join(env.tmp, 'nope'))
    check('ca missing', env.run()[0] == 6)
    reset(); env.fresh(base_url='http://127.0.0.1:1')
    check('http url refused', env.run()[0] == 6)
    reset(); env.fresh()
    open(env.conf, 'w').write('[opnsense]\nconnect_ip = 1\n')
    check('config missing keys', env.run()[0] == 6)
    for label, drop in (('index pattern id', 'index_pattern_id'), ('dashboards user', 'user'),
                        ('dashboards section', '[dashboards]')):
        reset(); env.fresh()
        text = open(env.conf).read()
        if drop == '[dashboards]':
            head, rest = text.split('[dashboards]\n')
            text = head + '[output]' + rest.split('[output]', 1)[1]
        else:
            text = ''.join(l for l in text.splitlines(True) if not l.startswith(drop))
        open(env.conf, 'w').write(text)
        rc, res, out = env.run()
        check('config without %s' % label, rc == 6 and res.get('stage') == 'config' and ST.puts == [])


    # 17 secrets never printed or logged
    for mode in ('ok', 'opn401', 'dash403'):
        reset(); env.fresh(); set_items(ITEMS0 + [('n1', 'N')])
        if mode == 'opn401':
            ST.opn_auth = 'Basic x'
        if mode == 'dash403':
            ST.put_status = 403
        rc, res, out = env.run()
        logtxt = open(env.log).read() if os.path.exists(env.log) else ''
        blob = out + logtxt
        check('no secrets in output (%s)' % mode, KEY not in blob and SECRET not in blob and DPASS not in blob
              and fw.basic(KEY, SECRET) not in blob and fw.basic('fw-rule-sync', DPASS) not in blob)
        check('log line written (%s)' % mode, logtxt.strip().endswith(out.strip().splitlines()[-1]))

    # 18 backup rotation
    reset(); env.fresh()
    for n in range(13):
        set_items(ITEMS0 + [('rot%d' % n, 'Rot %d' % n)])
        check('rotation run %d' % n, env.run()[0] == 0)
    check('backups kept 10', len(glob.glob(os.path.join(env.state, 'index-pattern-*.json'))) == 10)

    # 19 large list and script size
    reset(); env.fresh()
    big = [(rid(1000 + i), 'Big rule number %d (192.168.%d.%d)' % (i, i // 250, i % 250)) for i in range(600)]
    set_items(big)
    rc, res, _ = env.run()
    check('large ok', rc == 0 and res.get('rules') == 600)
    check('large size below 65535', len(env.stored_script().encode()) < 65535)

    # 20 retired order stability across runs
    reset(); env.fresh()
    set_items(ITEMS0[:10] + ITEMS0[12:])
    env.run()
    first = env.stored_script()
    set_items(ITEMS0[:10] + ITEMS0[13:])
    env.run()
    second = env.stored_script()
    a1, r1 = fw.parse_script(first); a2, r2 = fw.parse_script(second)
    check('retired order keeps old first', [x for x, _ in r2][:len(r1)] == [x for x, _ in r1] and len(r2) == len(r1) + 1)

    # 21 write flag off never calls PUT even with changes
    reset(); env.fresh(); set_items(ITEMS0[:12])
    env.run(write=False)
    check('no write without flag', ST.puts == [] and glob.glob(os.path.join(env.state, '*')) == [])


    # 23 extra cases found by the mutation round
    reset(); env.fresh(); ST.obj = make_obj(ITEMS0[:3]); env.fresh(); set_items([])
    check('empty refused with small previous map', env.run()[0] == 4 and ST.puts == [])
    reset(); env.fresh(); ST.obj = make_obj(ITEMS0[:3]); env.fresh(); set_items([])
    ST.obj = make_obj([]); set_items([])
    check('empty refused with empty previous map', env.run()[0] == 4)
    reset(); env.fresh()
    set_items(ITEMS0 + [('p1', 'Pair'), ('p2', 'Pair')])
    check('shared pair counted', env.run()[1].get('shared_descriptions') == 1)
    reset(); env.fresh(); ST.opn_status = 500
    ST.opn_body = api_body(ITEMS0 + [('n1', 'N')])
    rc, res, _ = env.run()
    check('opn 500 with valid body refused', rc == 2 and ST.puts == [])
    reset(); env.fresh(); ST.dash_status = 500; ST.dash_raw = json.dumps(make_obj())
    set_items(ITEMS0 + [('n1', 'N')])
    rc, res, _ = env.run()
    check('dash 500 with valid body refused', rc == 3 and ST.puts == [])
    reset(); env.fresh(); set_items(ITEMS0 + [('n1', 'N')]); ST.bump_only = True
    rc, res, _ = env.run()
    check('verify catches version bump without content', rc == 5)
    reset(); env.fresh()
    good = fw.build_script(ITEMS0, [])
    q = good.replace(fw.LINE_NAT, fw.LINE_NAT + "\nif (id == 'a'b') { return 'x'; }")
    f = json.loads(ST.obj['attributes']['fields']); f[2]['script'] = q
    ST.obj['attributes']['fields'] = json.dumps(f)
    check('quote in saved id rejected', env.run()[0] == 3)
    reset(); env.fresh(); open(env.keyf, 'w').write('secret=only\n')
    check('key line missing', env.run()[0] == 6)

    # 22 unchanged run takes no backup
    reset(); env.fresh()
    env.run()
    check('no backup when unchanged', glob.glob(os.path.join(env.state, '*')) == [])


if __name__ == '__main__':
    sys.exit(main())
