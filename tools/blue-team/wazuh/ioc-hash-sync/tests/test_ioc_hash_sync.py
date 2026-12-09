#!/usr/bin/env python3
"""Tests for ioc_hash_sync.py. They run the script as a real process against a
fake threat-intelligence server (MISP, TAXII 2.1 and a flat list on one port)
and a fake OpenSearch server. They do NOT talk to a real MISP, TAXII server or
OpenSearch cluster."""
import base64
import fcntl
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.environ.get("IOC_HASH_SYNC", os.path.join(HERE, "..", "ioc_hash_sync.py"))
KEY = "YOUR-MISP-KEY-HERE"
TAXII_SECRET = "YOUR-TAXII-TOKEN-HERE"
LIST_HEADER_VALUE = "YOUR-LIST-TOKEN-HERE"
PASSWORD = "YOUR-INDEXER-PASSWORD-HERE"
USER = "ioc_hash_writer"
INDEX = "ioc-hash-slots"
LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
DAY = 86400
TAXII_PATH = "/taxii2/root/collections/c1/objects/"
SLOT_IDS = ["sha256-%d" % n for n in range(1, 5)] + ["md5-%d" % n for n in range(1, 5)] + ["sha1-1", "sha1-2"]


def h(number, kind):
    return format(number, "x").zfill(LENGTHS[kind])


def attr(atype, value):
    return {"type": atype, "value": value}


def now():
    return int(time.time())


def stix_time(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(ts))


def indicator(iid, pattern, modified="2026-12-01T00:00:00.000Z", **extra):
    obj = {"type": "indicator", "spec_version": "2.1", "id": "indicator--%s" % iid, "created": "2026-11-01T00:00:00.000Z",
           "modified": modified, "pattern": pattern, "pattern_type": "stix", "valid_from": "2026-11-01T00:00:00.000Z"}
    obj.update(extra)
    return obj


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, code, obj, raw=None):
        data = raw if raw is not None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class SourceHandler(Base):
    """MISP (POST), TAXII 2.1 and a flat list (GET) on one fake server."""

    def do_POST(self):
        state = self.server.state
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        state["requests"].append({"path": self.path, "headers": dict(self.headers), "body": body})
        if state.get("status", 200) != 200:
            return self.send_json(state["status"], {"message": "boom"})
        if self.path == "/events/restSearch":
            if state.get("events_status", 200) != 200:
                return self.send_json(state["events_status"], {"message": "boom"})
            if "events_reply" in state:
                return self.send_json(200, state["events_reply"])
            events = [{"Event": {"id": "1"}}] if state.get("fresh", True) else []
            return self.send_json(200, {"response": events})
        data = state["windowed"]
        page, limit = body["page"], body["limit"]
        self.send_json(200, {"response": {"Attribute": data[(page - 1) * limit:page * limit]}})

    def do_GET(self):
        state = self.server.state
        parts = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parts.query))
        state["requests"].append({"path": parts.path, "headers": dict(self.headers), "query": query})
        if state.get("status", 200) != 200:
            return self.send_json(state["status"], {"message": "boom"})
        if parts.path == TAXII_PATH:
            pages = state.get("taxii_pages", [{"objects": []}])
            index = int(query.get("next", "0"))
            return self.send_json(200, pages[index])
        if parts.path == "/list.txt":
            raw = state.get("list_text", "").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_json(404, {})


class IndexHandler(Base):
    def authorized(self):
        expected = "Basic " + base64.b64encode(("%s:%s" % (USER, PASSWORD)).encode()).decode()
        return self.headers.get("Authorization") == expected

    def doc_id(self):
        return urllib.parse.unquote(self.path.split("/_doc/")[1].split("?")[0])

    def do_PUT(self):
        state = self.server.state
        doc = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        state["requests"].append(("PUT", self.path))
        if not self.authorized():
            return self.send_json(401, {"error": "unauthorized"})
        doc_id = self.doc_id()
        if state.get("put_status", 200) not in (200, 201) and doc_id.startswith(state.get("put_fail_prefix", "")):
            return self.send_json(state["put_status"], {"error": "denied"})
        existed = doc_id in state["docs"]
        if state.get("drop_writes"):
            return self.send_json(201, {"result": "created", "_shards": {"failed": 0}})
        if state.get("corrupt_count"):
            doc = dict(doc, count=doc["count"] + 1)
        if state.get("corrupt_slot"):
            doc = dict(doc, slot=doc["slot"] + 100)
        if state.get("corrupt_source") and "source" in doc:
            doc = dict(doc, source="other")
        state["docs"][doc_id] = doc
        if state.get("put_reply_failed"):
            return self.send_json(200, {"result": "noop", "_shards": {"failed": 1}})
        self.send_json(200 if existed else 201, {"result": "updated" if existed else "created", "_shards": {"failed": 0}})

    def do_GET(self):
        state = self.server.state
        state["requests"].append(("GET", self.path))
        if not self.authorized():
            return self.send_json(401, {"error": "unauthorized"})
        if "/_doc/" in self.path:
            doc_id = self.doc_id()
            if doc_id not in state["docs"]:
                return self.send_json(404, {"found": False})
            doc = state["docs"][doc_id]
            src = {k: doc[k] for k in ("type", "slot", "count", "source") if k in doc}
            return self.send_json(200, {"found": True, "_source": src})
        self.send_json(404, {})

    def do_DELETE(self):
        state = self.server.state
        state["requests"].append(("DELETE", self.path))
        if not self.authorized():
            return self.send_json(401, {"error": "unauthorized"})
        if state.get("delete_status", 200) != 200:
            return self.send_json(state["delete_status"], {"error": "denied"})
        doc_id = self.doc_id()
        if doc_id in state["docs"]:
            del state["docs"][doc_id]
            return self.send_json(200, {"result": "deleted"})
        self.send_json(404, {"result": "not_found"})


def serve(handler, state):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.state = state
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class HashSyncTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.src_state = {"requests": [], "windowed": []}
        self.idx_state = {"requests": [], "docs": {}}
        self.srv = serve(SourceHandler, self.src_state)
        self.idx = serve(IndexHandler, self.idx_state)
        for server in (self.srv, self.idx):
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        self.addCleanup(self.tmp.cleanup)
        self.key_file = self.secret("misp.key", KEY)
        self.pw_file = self.secret("idx.pass", PASSWORD)
        self.taxii_file = self.secret("taxii.token", TAXII_SECRET)
        self.header_file = self.secret("list.header", "X-Api-Key: " + LIST_HEADER_VALUE)
        self.log_file = os.path.join(self.tmp.name, "run.log")
        self.store_dir = os.path.join(self.tmp.name, "store")
        self.store_file = os.path.join(self.store_dir, "store.json")
        self.base_url = "http://127.0.0.1:%d" % self.srv.server_port

    def secret(self, name, value):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w") as fh:
            fh.write(value)
        return path

    # ---- configuration helpers ----------------------------------------
    def misp_source(self, **extra):
        cfg = {"type": "misp", "url": self.base_url, "key_file": self.key_file}
        cfg.update(extra)
        return cfg

    def list_source(self, **extra):
        cfg = {"type": "url-list", "url": self.base_url + "/list.txt"}
        cfg.update(extra)
        return cfg

    def taxii_source(self, **extra):
        cfg = {"type": "taxii21", "url": self.base_url + TAXII_PATH, "auth": "bearer", "secret_file": self.taxii_file}
        cfg.update(extra)
        return cfg

    def conf(self, sources=None, slots=None, store=None, indexer=None, extra_sections=None):
        sources = {"misp": self.misp_source()} if sources is None else sources
        ix = {"url": "http://127.0.0.1:%d" % self.idx.server_port, "user": USER, "password_file": self.pw_file,
              "index": INDEX}
        ix.update(indexer or {})
        lines = ["[indexer]"] + ["%s = %s" % kv for kv in ix.items()]
        st = {"store_file": self.store_file, "log_file": self.log_file, "lock_wait_seconds": "5"}
        st.update(store or {})
        lines += ["[store]"] + ["%s = %s" % kv for kv in st.items()]
        lines += ["[slots]"] + ["%s = %s" % kv for kv in (slots or {}).items()]
        for name, cfg in sources.items():
            lines += ["[source:%s]" % name] + ["%s = %s" % kv for kv in cfg.items()]
        for section, values in (extra_sections or {}).items():
            lines += ["[%s]" % section] + ["%s = %s" % kv for kv in values.items()]
        path = os.path.join(self.tmp.name, "test.conf")
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        return path

    def run_script(self, *args, **conf_kw):
        conf = self.conf(**conf_kw)
        proc = subprocess.run([sys.executable, SCRIPT, "--config", conf] + list(args),
                              capture_output=True, text=True, timeout=120)
        summary = None
        if proc.stdout.strip():
            summary = json.loads(proc.stdout.strip().splitlines()[-1])
        return proc.returncode, summary, proc

    # ---- inspection helpers --------------------------------------------
    def values(self, doc_id):
        return self.idx_state["docs"][doc_id]["values"]

    def slot_values(self, htype):
        out = []
        for doc_id in sorted(d for d in self.idx_state["docs"] if d.startswith(htype + "-")):
            out += self.idx_state["docs"][doc_id]["values"]
        return sorted(out)

    def members(self, source, htype):
        out = []
        prefix = "src-%s-%s-" % (source, htype)
        for doc_id in sorted(d for d in self.idx_state["docs"] if d.startswith(prefix)):
            out += self.idx_state["docs"][doc_id]["members"]
        return sorted(out)

    def put_store(self, sources=None, fmt=1, raw=None, mode=0o600):
        os.makedirs(self.store_dir, mode=0o700, exist_ok=True)
        os.chmod(self.store_dir, 0o700)
        if raw is None:
            raw = json.dumps({"format": fmt, "updated_at": 0, "sources": sources or {}})
        with open(self.store_file, "w") as fh:
            fh.write(raw)
        os.chmod(self.store_file, mode)

    def read_store(self, source="misp"):
        with open(self.store_file) as fh:
            return json.load(fh)["sources"].get(source)

    def store_bytes(self):
        with open(self.store_file, "rb") as fh:
            return fh.read()

    def reqs(self, path):
        return [r for r in self.src_state["requests"] if r["path"] == path]

    # =====================================================================
    # basics
    # =====================================================================
    def test_version(self):
        proc = subprocess.run([sys.executable, SCRIPT, "--version"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "ioc_hash_sync.py 1.0.0")

    def test_dry_run_writes_nothing(self):
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256")), attr("md5", h(2, "md5"))]
        code, summary, _ = self.run_script()
        self.assertEqual(code, 0, summary)
        self.assertTrue(summary["dry_run"])
        self.assertEqual(summary["types"]["sha256"]["stored"], 1)
        self.assertEqual(self.idx_state["requests"], [])
        self.assertFalse(os.path.exists(self.store_dir))
        self.assertFalse(os.path.exists(self.log_file))

    def test_dry_run_leaves_an_existing_store_untouched(self):
        old = now() - 20 * DAY
        self.put_store({"misp": {"sha256": {h(9, "sha256"): [old, old, None]}}})
        before = self.store_bytes()
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script()
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["types"]["sha256"]["expired"], 1)
        self.assertEqual(self.store_bytes(), before)

    def test_write_creates_slots_attribution_and_a_private_store(self):
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256")), attr("md5", h(2, "md5")), attr("sha1", h(3, "sha1"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        self.assertEqual(sorted(d for d in self.idx_state["docs"] if not d.startswith("src-")), sorted(SLOT_IDS))
        self.assertEqual(sorted(d for d in self.idx_state["docs"] if d.startswith("src-")),
                         ["src-misp-md5-1", "src-misp-sha1-1", "src-misp-sha256-1"])
        self.assertEqual(self.values("sha256-1"), [h(1, "sha256")])
        self.assertEqual(self.idx_state["docs"]["sha1-2"]["values"], [])
        self.assertNotIn("source", self.idx_state["docs"]["sha256-1"])
        src_doc = self.idx_state["docs"]["src-misp-sha256-1"]
        self.assertEqual((src_doc["source"], src_doc["type"], src_doc["members"]), ("misp", "sha256", [h(1, "sha256")]))
        self.assertNotIn("values", src_doc)
        self.assertTrue(summary["store_seeded"])
        self.assertEqual(oct(os.stat(self.store_dir).st_mode & 0o777), oct(0o700))
        self.assertEqual(oct(os.stat(self.store_file).st_mode & 0o777), oct(0o600))
        first, last, until = self.read_store()["sha256"][h(1, "sha256")]
        self.assertEqual((first == last, until), (True, None))
        self.assertLessEqual(abs(last - now()), 60)
        self.assertEqual([n for n in os.listdir(self.store_dir) if n not in ("store.json", "store.json.lock")], [])
        self.assertTrue(os.path.exists(self.log_file))

    def test_default_configuration(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("hs_mod", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        st = mod.load_config(None)
        self.assertEqual(sorted(st["sources"]), ["misp"])
        misp = st["sources"]["misp"]
        self.assertEqual((misp["window_days"], misp["retention_days"], misp["freshness_days"], misp["verify_tls"]),
                         (60, 15, 14, False))
        self.assertEqual(misp["key_file"], "/etc/ioc-feed-sync/misp.key")
        self.assertEqual((st["slots_sha256"], st["slots_md5"], st["slots_sha1"], st["warn_percent"]), (4, 4, 2, 90))
        self.assertEqual(st["store_file"], "/var/lib/ioc-hash-sync/store.json")
        self.assertEqual(st["log_file"], "/var/log/ioc-hash-sync.log")
        self.assertEqual(st["idx_password_file"], "/etc/ioc-feed-sync/indexer-writer.pass")
        with open(SCRIPT) as handle:
            text = handle.read()
        self.assertNotIn("/etc/misp-ioc-sync", text)
        self.assertNotIn('"program"', text)

    def test_tls_verification_defaults_per_source_type(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("hs_tls", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        st = mod.load_config(self.conf(sources={"m": self.misp_source(), "l": self.list_source(), "t": self.taxii_source()}))
        self.assertEqual({n: s["verify_tls"] for n, s in st["sources"].items()}, {"m": False, "l": True, "t": True})
        st = mod.load_config(self.conf(sources={"m": self.misp_source(verify_tls="true"), "l": self.list_source(verify_tls="false")}))
        self.assertEqual({n: s["verify_tls"] for n, s in st["sources"].items()}, {"m": True, "l": False})

    def test_config_file_sources_replace_the_builtin_misp_source(self):
        self.src_state["list_text"] = h(1, "sha256") + "\n"
        code, summary, _ = self.run_script("--source", "lst", sources={"lst": self.list_source()})
        self.assertEqual(code, 0, summary)
        code, summary, _ = self.run_script(sources={"lst": self.list_source()})
        self.assertEqual(code, 1)
        self.assertIn("misp is not configured", summary["error"])

    # =====================================================================
    # MISP source
    # =====================================================================
    def test_misp_queries_carry_window_filters_and_types(self):
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        self.run_script()
        bodies = [r["body"] for r in self.reqs("/attributes/restSearch")]
        self.assertTrue(bodies)
        for body in bodies:
            self.assertEqual(body["publish_timestamp"], "60d")
            self.assertEqual(sorted(body["type"]),
                             sorted(["md5", "sha1", "sha256", "filename|md5", "filename|sha1", "filename|sha256"]))
            self.assertEqual((body["to_ids"], body["published"], body["enforceWarninglist"]), (1, 1, 1))
        self.assertTrue(all(r["headers"].get("Authorization") == KEY for r in self.src_state["requests"]))

    def test_misp_freshness_query_and_options(self):
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        self.run_script(sources={"misp": self.misp_source(window_days="7", freshness_days="3")})
        ev = self.reqs("/events/restSearch")
        self.assertEqual(len(ev), 1)
        b = ev[0]["body"]
        self.assertEqual((b["published"], b["publish_timestamp"], b["metadata"], b["limit"]), (1, "3d", True, 1))
        self.assertEqual(self.reqs("/attributes/restSearch")[0]["body"]["publish_timestamp"], "7d")

    def test_misp_unexpected_freshness_reply(self):
        self.src_state["events_reply"] = {"response": {"Event": []}}
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 2)
        self.assertEqual(summary["stage"], "source")
        self.assertIn("freshness", summary["error"])
        self.assertEqual(self.idx_state["docs"], {})

    def test_misp_paging_and_max_pages(self):
        self.src_state["windowed"] = [attr("sha256", h(n, "sha256")) for n in range(1, 6)]
        code, summary, _ = self.run_script("--write", sources={"misp": self.misp_source(page_size="2")})
        self.assertEqual(code, 0, summary)
        self.assertEqual(len(self.values("sha256-1")), 5)
        self.assertEqual([r["body"]["page"] for r in self.reqs("/attributes/restSearch")], [1, 2, 3, 4])
        self.idx_state["docs"].clear()
        os.remove(self.store_file)
        code, summary, _ = self.run_script("--write", sources={"misp": self.misp_source(page_size="1", max_pages="2")})
        self.assertEqual(code, 2)
        self.assertIn("max_pages", summary["error"])
        self.assertEqual(self.idx_state["docs"], {})

    def test_misp_error_changes_nothing(self):
        old = now() - DAY
        self.put_store({"misp": {"sha256": {h(9, "sha256"): [old, old, None]}}})
        before = self.store_bytes()
        self.src_state["status"] = 500
        code, summary, proc = self.run_script("--write")
        self.assertEqual(code, 2)
        self.assertEqual(summary["stage"], "source")
        self.assertEqual(self.idx_state["docs"], {})
        self.assertEqual(self.store_bytes(), before)
        self.assertNotIn(KEY, proc.stdout + proc.stderr)

    def test_misp_normalization(self):
        self.src_state["windowed"] = [
            attr("sha256", h(0xABCDEF, "sha256").upper()), attr("sha256", "  " + h(0xABCDEF, "sha256") + "  "),
            attr("filename|sha256", "evil.exe|" + h(7, "sha256").upper()),
            attr("filename|sha256", "we|ird|name|" + h(8, "sha256")), attr("filename|sha256", h(9, "sha256")),
            attr("sha256", "abc"), attr("sha256", "z" * 64), attr("filename|md5", "a.dll|" + h(5, "md5")),
            attr("ip-dst", "1.2.3.4"), attr("imphash", "f" * 32)]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.values("sha256-1"), sorted([h(0xABCDEF, "sha256"), h(7, "sha256"), h(8, "sha256")]))
        self.assertEqual(self.values("md5-1"), [h(5, "md5")])
        stats = summary["fetched"]["per_type"]["sha256"]
        self.assertEqual((stats["raw"], stats["composite"], stats["invalid"]), (7, 3, 3))
        self.assertEqual(summary["fetched"]["unexpected_types"], 2)
        for request in self.reqs("/attributes/restSearch"):
            self.assertFalse([t for t in request["body"]["type"] if "imphash" in t])

    def test_misp_fresh_feed_with_empty_window_is_refused(self):
        old = now() - 30 * DAY
        self.put_store({"misp": {"md5": {h(9, "md5"): [old, old, None]}}})
        before = self.store_bytes()
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 3)
        self.assertIn("no hash", summary["error"])
        self.assertEqual(self.idx_state["docs"], {})
        self.assertEqual(self.store_bytes(), before)

    def test_misp_stale_feed_with_empty_window_keeps_everything(self):
        old = now() - 30 * DAY
        self.put_store({"misp": {"md5": {h(9, "md5"): [old, old, None]}}})
        self.src_state["fresh"] = False
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        self.assertTrue(summary["feed_stale"])
        self.assertEqual(self.read_store()["md5"], {h(9, "md5"): [old, old, None]})
        self.assertEqual(self.slot_values("md5"), [h(9, "md5")])

    def test_no_store_and_empty_result_does_not_start_an_empty_store(self):
        self.src_state["fresh"] = False
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 3)
        self.assertIn("not started empty", summary["error"])
        self.assertEqual(self.idx_state["docs"], {})
        self.assertFalse(os.path.exists(self.store_file))

    # =====================================================================
    # store: last seen and expiry
    # =====================================================================
    def test_seen_value_is_refreshed_and_keeps_first_seen(self):
        first, last = now() - 40 * DAY, now() - 10 * DAY
        self.put_store({"misp": {"sha256": {h(1, "sha256"): [first, last, None]}}})
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        got_first, got_last, _ = self.read_store()["sha256"][h(1, "sha256")]
        self.assertEqual(got_first, first)
        self.assertLessEqual(abs(got_last - now()), 60)
        self.assertEqual((summary["types"]["sha256"]["refreshed"], summary["types"]["sha256"]["added"]), (1, 0))

    def test_expiry_after_retention_and_retention_is_configurable(self):
        t16, t14, t4 = now() - 16 * DAY, now() - 14 * DAY, now() - 4 * DAY
        self.put_store({"misp": {"sha256": {h(9, "sha256"): [t16, t16, None], h(8, "sha256"): [t14, t14, None],
                                            h(7, "sha256"): [t4, t4, None]}}})
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["types"]["sha256"]["expired"], 1)
        self.assertEqual(self.slot_values("sha256"), sorted([h(1, "sha256"), h(8, "sha256"), h(7, "sha256")]))
        code, summary, _ = self.run_script("--write", sources={"misp": self.misp_source(retention_days="3")})
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["types"]["sha256"]["expired"], 2)
        self.assertEqual(self.slot_values("sha256"), [h(1, "sha256")])

    def test_stale_feed_removes_nothing(self):
        old = now() - 60 * DAY
        self.put_store({"misp": {"md5": {h(9, "md5"): [old, old, None]}}})
        self.src_state["fresh"] = False
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["types"]["md5"]["expired"], 0)
        self.assertEqual(self.slot_values("md5"), [h(9, "md5")])

    def test_removed_value_comes_back_and_two_runs_are_stable(self):
        self.put_store({"misp": {"sha256": {}}})
        self.src_state["windowed"] = [attr("sha256", h(n, "sha256")) for n in range(1, 4)]
        code, summary, _ = self.run_script("--write")
        self.assertEqual((code, summary["types"]["sha256"]["added"]), (0, 3))
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        self.assertEqual((summary["types"]["sha256"]["refreshed"], summary["types"]["sha256"]["added"]), (3, 0))
        self.assertEqual(self.slot_values("sha256"), sorted(h(n, "sha256") for n in range(1, 4)))

    def test_large_drop_in_the_window_is_not_refused(self):
        t = now() - DAY
        self.put_store({"misp": {"md5": {h(n, "md5"): [t, t, None] for n in range(1, 2001)}}})
        self.src_state["windowed"] = [attr("md5", h(n, "md5")) for n in range(1, 11)]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        self.assertEqual((summary["types"]["md5"]["window"], summary["types"]["md5"]["stored"]), (10, 2000))

    # =====================================================================
    # capacity: eviction and warning
    # =====================================================================
    def test_overflow_evicts_the_values_seen_least_recently(self):
        t30, t20 = now() - 10 * DAY, now() - 2 * DAY
        self.put_store({"misp": {"sha256": {h(9, "sha256"): [t30, t30, None], h(8, "sha256"): [t30, t20, None]}}})
        self.src_state["windowed"] = [attr("sha256", h(n, "sha256")) for n in (1, 2)]
        code, summary, _ = self.run_script("--write", slots={"slot_capacity": "3", "slots_sha256": "1"})
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["capacity"]["sha256"]["evicted"], 1)
        self.assertTrue(summary["capacity_warning"])
        self.assertEqual(self.slot_values("sha256"), sorted([h(1, "sha256"), h(2, "sha256"), h(8, "sha256")]))
        self.assertNotIn(h(9, "sha256"), self.read_store()["sha256"])

    def test_values_of_this_run_are_evicted_last(self):
        old = now() - 3 * DAY
        self.put_store({"misp": {"sha256": {h(9, "sha256"): [old, old, None]}}})
        self.src_state["windowed"] = [attr("sha256", h(n, "sha256")) for n in (1, 2, 3)]
        code, summary, _ = self.run_script("--write", slots={"slot_capacity": "2", "slots_sha256": "1"})
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["capacity"]["sha256"]["evicted"], 2)
        kept = self.slot_values("sha256")
        self.assertEqual(len(kept), 2)
        self.assertNotIn(h(9, "sha256"), kept)
        self.assertEqual(kept, sorted(kept))

    def test_eviction_removes_the_value_from_every_source(self):
        old = now() - 40 * DAY
        self.put_store({"misp": {"sha256": {h(9, "sha256"): [old, old, None]}},
                        "lst": {"sha256": {h(9, "sha256"): [old, old, None]}}})
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256")), attr("sha256", h(2, "sha256"))]
        self.src_state["fresh"] = False
        code, summary, _ = self.run_script("--write", sources={"misp": self.misp_source(), "lst": self.list_source()},
                                           slots={"slot_capacity": "2", "slots_sha256": "1"})
        self.assertEqual(code, 0, summary)
        self.assertNotIn(h(9, "sha256"), self.read_store("lst")["sha256"])
        self.assertEqual(self.members("lst", "sha256"), [])

    def test_capacity_warning_threshold_without_eviction(self):
        self.src_state["windowed"] = [attr("sha256", h(n, "sha256")) for n in range(1, 10)]
        code, summary, proc = self.run_script("--write", slots={"slot_capacity": "10", "slots_sha256": "1",
                                                                 "capacity_warning_percent": "90"})
        self.assertEqual(code, 0, summary)
        self.assertEqual((summary["capacity"]["sha256"]["capacity_used_pct"], summary["capacity"]["sha256"]["evicted"]), (90.0, 0))
        self.assertTrue(summary["capacity_warning"])
        self.assertIn('"capacity_warning": true', proc.stdout)
        self.src_state["windowed"] = self.src_state["windowed"][:8]
        os.remove(self.store_file)
        code, summary, proc = self.run_script("--write", slots={"slot_capacity": "10", "slots_sha256": "1"})
        self.assertFalse(summary["capacity_warning"])
        self.assertIn('"capacity_warning": false', proc.stdout)

    # =====================================================================
    # several sources
    # =====================================================================
    def two_sources(self):
        return {"misp": self.misp_source(), "lst": self.list_source()}

    def test_slots_hold_the_union_and_attribution_names_every_source(self):
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256")), attr("sha256", h(2, "sha256"))]
        self.src_state["list_text"] = "%s\n%s\n" % (h(2, "sha256"), h(3, "sha256"))
        self.assertEqual(self.run_script("--write", "--source", "misp", sources=self.two_sources())[0], 0)
        code, summary, _ = self.run_script("--write", "--source", "lst", sources=self.two_sources())
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.slot_values("sha256"), sorted(h(n, "sha256") for n in (1, 2, 3)))
        self.assertEqual(self.members("misp", "sha256"), sorted([h(1, "sha256"), h(2, "sha256")]))
        self.assertEqual(self.members("lst", "sha256"), sorted([h(2, "sha256"), h(3, "sha256")]))
        self.assertEqual(summary["sources_in_store"], ["lst", "misp"])
        self.assertEqual(summary["source"], "lst")

    def test_a_source_run_changes_only_its_own_part(self):
        old = now() - 90 * DAY
        self.put_store({"misp": {"md5": {h(5, "md5"): [old, old, None]}}})
        self.src_state["list_text"] = h(3, "sha256") + "\n"
        code, summary, _ = self.run_script("--write", "--source", "lst", sources=self.two_sources())
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.read_store("misp")["md5"], {h(5, "md5"): [old, old, None]})
        self.assertEqual(self.slot_values("md5"), [h(5, "md5")])

    def test_a_failing_source_does_not_stop_another(self):
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        self.assertEqual(self.run_script("--write", "--source", "misp", sources=self.two_sources())[0], 0)
        before = self.store_bytes()
        self.src_state["list_text"] = "# only a comment\n"
        code, summary, _ = self.run_script("--write", "--source", "lst", sources=self.two_sources())
        self.assertEqual(code, 3)
        self.assertEqual(self.store_bytes(), before)
        code, summary, _ = self.run_script("--write", "--source", "misp", sources=self.two_sources())
        self.assertEqual(code, 0, summary)

    def test_attribution_documents_that_are_no_longer_needed_are_deleted(self):
        self.src_state["windowed"] = [attr("sha256", h(n, "sha256")) for n in range(1, 6)]
        self.assertEqual(self.run_script("--write", slots={"slot_capacity": "2"})[0], 0)
        self.assertEqual(sorted(d for d in self.idx_state["docs"] if d.startswith("src-misp-sha256")),
                         ["src-misp-sha256-1", "src-misp-sha256-2", "src-misp-sha256-3"])
        t = now() - 30 * DAY
        self.put_store({"misp": {"sha256": {h(1, "sha256"): [t, t, None]}}})
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write", slots={"slot_capacity": "2"})
        self.assertEqual(code, 0, summary)
        self.assertEqual(sorted(d for d in self.idx_state["docs"] if d.startswith("src-misp-sha256")), ["src-misp-sha256-1"])
        self.assertEqual(summary["indexer_documents_removed"], 2)

    def test_delete_error_is_an_indexer_error_and_keeps_the_store(self):
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        self.put_store({"misp": {}})
        before = self.store_bytes()
        self.idx_state["delete_status"] = 500
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 4)
        self.assertIn("deleting", summary["error"])
        self.assertEqual(self.store_bytes(), before)

    def test_store_source_missing_from_the_configuration_stops_the_run(self):
        t = now() - DAY
        self.put_store({"misp": {}, "gone": {"md5": {h(1, "md5"): [t, t, None]}}})
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 5)
        self.assertIn("gone", summary["error"])
        self.assertIn("--drop-source", summary["error"])
        self.assertEqual(self.idx_state["docs"], {})

    def test_drop_source(self):
        t = now() - DAY
        self.put_store({"misp": {"md5": {h(5, "md5"): [t, t, None]}}, "gone": {"md5": {h(1, "md5"): [t, t, None]}}})
        self.idx_state["docs"]["src-gone-md5-1"] = {"type": "md5", "slot": 1, "count": 1, "source": "gone", "members": [h(1, "md5")]}
        code, summary, _ = self.run_script("--drop-source", "gone")
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["dropped"]["md5"], 1)
        self.assertIn("src-gone-md5-1", self.idx_state["docs"])
        code, summary, _ = self.run_script("--drop-source", "gone", "--write")
        self.assertEqual(code, 0, summary)
        self.assertNotIn("src-gone-md5-1", self.idx_state["docs"])
        self.assertEqual(self.slot_values("md5"), [h(5, "md5")])
        self.assertIsNone(self.read_store("gone"))
        self.assertEqual(self.src_state["requests"], [])

    def test_drop_source_refusals(self):
        code, summary, _ = self.run_script("--drop-source", "misp", "--write")
        self.assertEqual(code, 1)
        self.assertIn("still configured", summary["error"])
        code, summary, _ = self.run_script("--drop-source", "x", "--source", "misp")
        self.assertEqual(code, 1)
        self.put_store({"misp": {}})
        code, summary, _ = self.run_script("--drop-source", "nothere", "--write")
        self.assertEqual(code, 5)
        self.assertIn("not in the store", summary["error"])
        code, summary, _ = self.run_script("--drop-source", "Bad/Name")
        self.assertEqual(code, 1)

    def test_unconfigured_source_and_bad_source_sections(self):
        code, summary, _ = self.run_script("--source", "nope")
        self.assertEqual(code, 1)
        self.assertIn("not configured", summary["error"])
        code, summary, _ = self.run_script(sources={"Bad Name": self.misp_source()})
        self.assertEqual(code, 1)
        code, summary, _ = self.run_script(sources={"misp": self.misp_source(nope="1")})
        self.assertIn("unknown option [source:misp] nope", summary["error"])
        code, summary, _ = self.run_script(sources={"misp": {"type": "misp", "key_file": self.key_file}})
        self.assertIn("url is required", summary["error"])
        code, summary, _ = self.run_script(sources={"misp": self.misp_source(type="stix")})
        self.assertIn("type must be one of", summary["error"])
        code, summary, _ = self.run_script(sources={"misp": self.misp_source(url="ftp://x")})
        self.assertIn("http(s) URL", summary["error"])

    # =====================================================================
    # url-list source
    # =====================================================================
    def test_url_list_plain(self):
        self.src_state["list_text"] = "﻿# header\n\n%s  sha256 sample\n%s\n%s\nnot-a-hash\n%s\n" % (
            h(1, "sha256").upper(), h(2, "md5"), h(3, "sha1"), "z" * 32)
        code, summary, _ = self.run_script("--write", "--source", "lst", sources={"lst": self.list_source()})
        self.assertEqual(code, 0, summary)
        self.assertEqual((self.slot_values("sha256"), self.slot_values("md5"), self.slot_values("sha1")),
                         ([h(1, "sha256")], [h(2, "md5")], [h(3, "sha1")]))
        self.assertEqual(summary["fetched"], {"lines": 5, "comments": 1, "invalid": 2})
        self.assertNotIn("window_days", summary)

    def test_url_list_csv_column_and_fixed_type(self):
        self.src_state["list_text"] = 'name,hash\nx,"%s"\ny,%s\nz\n' % (h(1, "sha256"), h(2, "md5"))
        code, summary, _ = self.run_script("--write", "--source", "lst",
                                           sources={"lst": self.list_source(format="csv", csv_column="2", hash_type="sha256")})
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.slot_values("sha256"), [h(1, "sha256")])
        self.assertEqual(self.slot_values("md5"), [])
        self.assertEqual(summary["fetched"]["invalid"], 3)

    def test_url_list_auth_header(self):
        self.src_state["list_text"] = h(1, "sha256") + "\n"
        code, summary, proc = self.run_script("--write", "--source", "lst",
                                              sources={"lst": self.list_source(auth_header_file=self.header_file)})
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.reqs("/list.txt")[0]["headers"].get("X-Api-Key"), LIST_HEADER_VALUE)
        with open(self.log_file) as fh:
            self.assertNotIn(LIST_HEADER_VALUE, proc.stdout + proc.stderr + fh.read())
        bad = self.secret("bad.header", "no colon here")
        code, summary, _ = self.run_script("--source", "lst", sources={"lst": self.list_source(auth_header_file=bad)})
        self.assertEqual(code, 1)
        self.assertIn("Name: value", summary["error"])

    def test_url_list_errors(self):
        self.src_state["list_text"] = "\n".join(h(n, "sha256") for n in range(1, 50))
        code, summary, _ = self.run_script("--write", "--source", "lst", sources={"lst": self.list_source(max_bytes="100")})
        self.assertEqual(code, 2)
        self.assertIn("max_bytes", summary["error"])
        self.src_state["status"] = 403
        code, summary, _ = self.run_script("--write", "--source", "lst", sources={"lst": self.list_source()})
        self.assertEqual(code, 2)
        self.assertIn("403", summary["error"])
        self.assertEqual(self.idx_state["docs"], {})

    def test_url_list_bad_options(self):
        for opt, val, text in (("format", "xml", "plain or csv"), ("hash_type", "sha512", "hash_type"),
                               ("csv_column", "0", "csv_column"), ("window_days", "5", "unknown option")):
            code, summary, _ = self.run_script("--source", "lst", sources={"lst": self.list_source(**{opt: val})})
            self.assertEqual(code, 1, opt)
            self.assertIn(text, summary["error"])

    # =====================================================================
    # TAXII 2.1 source
    # =====================================================================
    def taxii(self, *pages, **src_kw):
        self.src_state["taxii_pages"] = list(pages)
        return self.run_script("--write", "--source", "tx", sources={"tx": self.taxii_source(**src_kw)})

    def test_taxii_patterns(self):
        objs = [indicator("a", "[file:hashes.'SHA-256' = '%s']" % h(1, "sha256").upper()),
                indicator("b", "[file:hashes.MD5 = '%s'] OR [file:hashes.\"SHA-1\" = '%s']" % (h(2, "md5"), h(3, "sha1"))),
                indicator("c", "[file:hashes.SHA256 = '%s' OR file:hashes.sha1 = '%s']" % (h(4, "sha256"), h(5, "sha1"))),
                indicator("d", "[file:hashes.MD5 = '%s' AND file:name = 'x.exe']" % h(6, "md5")),
                indicator("e", "[file:name = 'x.exe']"),
                indicator("f", "[file:hashes.'SHA-512' = '%s']" % ("a" * 128)),
                indicator("g", "[file:hashes.MD5 = 'nothex']"),
                indicator("h", "title: x", pattern_type="sigma"),
                indicator("i", "[ipv4-addr:value = '1.2.3.4']"),
                {"type": "malware", "id": "malware--1", "name": "x"}]
        code, summary, _ = self.taxii({"objects": objs})
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.slot_values("sha256"), sorted([h(1, "sha256"), h(4, "sha256")]))
        self.assertEqual(self.slot_values("md5"), [h(2, "md5")])
        self.assertEqual(self.slot_values("sha1"), sorted([h(3, "sha1"), h(5, "sha1")]))
        self.assertEqual((summary["fetched"]["indicators"], summary["fetched"]["unsupported_pattern"], summary["fetched"]["objects"]),
                         (9, 6, 10))

    def test_taxii_request_shape_and_auth(self):
        code, summary, proc = self.taxii({"objects": [indicator("a", "[file:hashes.MD5 = '%s']" % h(1, "md5"))]})
        self.assertEqual(code, 0, summary)
        req = self.reqs(TAXII_PATH)[0]
        self.assertEqual(req["headers"].get("Accept"), "application/taxii+json;version=2.1")
        self.assertEqual(req["headers"].get("Authorization"), "Bearer " + TAXII_SECRET)
        self.assertEqual(req["query"]["match[type]"], "indicator")
        added = time.mktime(time.strptime(req["query"]["added_after"], "%Y-%m-%dT%H:%M:%S.000Z")) - time.timezone
        self.assertLessEqual(abs(added - (now() - 60 * DAY)), 120)
        with open(self.log_file) as fh:
            self.assertNotIn(TAXII_SECRET, proc.stdout + proc.stderr + fh.read())
        os.remove(self.store_file)
        code, summary, _ = self.taxii({"objects": [indicator("a", "[file:hashes.MD5 = '%s']" % h(1, "md5"))]},
                                      auth="basic", user="reader")
        self.assertEqual(code, 0, summary)
        expected = "Basic " + base64.b64encode(("reader:" + TAXII_SECRET).encode()).decode()
        self.assertEqual(self.reqs(TAXII_PATH)[-1]["headers"].get("Authorization"), expected)
        code, summary, _ = self.run_script("--source", "tx", sources={"tx": self.taxii_source(auth="none", secret_file="")})
        self.assertNotIn("Authorization", self.reqs(TAXII_PATH)[-1]["headers"])

    def test_taxii_pagination(self):
        p1 = {"more": True, "next": "1", "objects": [indicator("a", "[file:hashes.MD5 = '%s']" % h(1, "md5"))]}
        p2 = {"more": False, "objects": [indicator("b", "[file:hashes.MD5 = '%s']" % h(2, "md5"))]}
        code, summary, _ = self.taxii(p1, p2)
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.slot_values("md5"), sorted([h(1, "md5"), h(2, "md5")]))
        self.assertEqual([r["query"].get("next") for r in self.reqs(TAXII_PATH)], [None, "1"])
        code, summary, _ = self.taxii({"more": True, "objects": []})
        self.assertEqual(code, 2)
        self.assertIn("no next", summary["error"])
        code, summary, _ = self.taxii(p1, {"more": True, "next": "0", "objects": []}, max_pages="3")
        self.assertEqual(code, 2)
        self.assertIn("max_pages", summary["error"])

    def test_taxii_valid_until(self):
        future, past = now() + 30 * DAY, now() - DAY
        code, summary, _ = self.taxii({"objects": [
            indicator("a", "[file:hashes.MD5 = '%s']" % h(1, "md5"), valid_until=stix_time(future)),
            indicator("b", "[file:hashes.MD5 = '%s']" % h(2, "md5"), valid_until=stix_time(past)),
            indicator("c", "[file:hashes.MD5 = '%s']" % h(3, "md5"), valid_until="tomorrow")]})
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.read_store("tx")["md5"][h(1, "md5")][2], future)
        self.assertEqual(self.slot_values("md5"), [h(1, "md5")])
        self.assertEqual((summary["fetched"]["expired_on_arrival"], summary["fetched"]["invalid_valid_until"]), (1, 1))

    def test_taxii_valid_until_governs_expiry(self):
        old, future, passed = now() - 40 * DAY, now() + 10 * DAY, now() - 3600
        self.put_store({"tx": {"md5": {h(1, "md5"): [old, old, future], h(2, "md5"): [old, now() - DAY, passed]}}})
        code, summary, _ = self.taxii({"objects": []})
        self.assertEqual(code, 0, summary)
        self.assertTrue(summary["feed_stale"])
        self.assertEqual(self.slot_values("md5"), [h(1, "md5")])
        self.assertEqual(summary["types"]["md5"]["expired"], 1)

    def test_taxii_refresh_updates_valid_until(self):
        old, before, later = now() - 5 * DAY, now() + 2 * DAY, now() + 40 * DAY
        self.put_store({"tx": {"md5": {h(1, "md5"): [old, old, before]}}})
        code, summary, _ = self.taxii({"objects": [indicator("a", "[file:hashes.MD5 = '%s']" % h(1, "md5"),
                                                             valid_until=stix_time(later))]})
        self.assertEqual(code, 0, summary)
        first, last, until = self.read_store("tx")["md5"][h(1, "md5")]
        self.assertEqual((first, until), (old, later))
        self.assertLessEqual(abs(last - now()), 60)

    def test_taxii_valid_until_outlives_retention_on_a_fresh_feed(self):
        old, future = now() - 40 * DAY, now() + 10 * DAY
        self.put_store({"tx": {"md5": {h(1, "md5"): [old, old, future], h(3, "md5"): [old, old, None]}}})
        code, summary, _ = self.taxii({"objects": [indicator("z", "[file:hashes.MD5 = '%s']" % h(2, "md5"))]})
        self.assertEqual(code, 0, summary)
        self.assertFalse(summary["feed_stale"])
        self.assertEqual(self.slot_values("md5"), sorted([h(1, "md5"), h(2, "md5")]))

    def test_taxii_without_valid_until_falls_back_to_last_seen(self):
        old = now() - 20 * DAY
        self.put_store({"tx": {"md5": {h(1, "md5"): [old, old, None]}}})
        code, summary, _ = self.taxii({"objects": [indicator("z", "[file:hashes.MD5 = '%s']" % h(2, "md5"))]})
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.slot_values("md5"), [h(2, "md5")])
        self.assertIsNone(self.read_store("tx")["md5"][h(2, "md5")][2])

    def test_taxii_empty_collection_is_stale_and_removes_nothing_by_age(self):
        old = now() - 40 * DAY
        self.put_store({"tx": {"md5": {h(1, "md5"): [old, old, None]}}})
        code, summary, _ = self.taxii({"objects": []})
        self.assertEqual(code, 0, summary)
        self.assertTrue(summary["feed_stale"])
        self.assertEqual(self.slot_values("md5"), [h(1, "md5")])

    def test_taxii_revoked(self):
        t = now() - DAY
        self.put_store({"tx": {"md5": {h(1, "md5"): [t, t, None], h(2, "md5"): [t, t, None]}}})
        code, summary, _ = self.taxii({"objects": [
            indicator("a", "[file:hashes.MD5 = '%s']" % h(1, "md5"), revoked=True),
            indicator("b", "[file:hashes.MD5 = '%s']" % h(2, "md5"), revoked=True),
            indicator("c", "[file:hashes.MD5 = '%s']" % h(2, "md5"))]})
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.slot_values("md5"), [h(2, "md5")])
        self.assertEqual(summary["types"]["md5"]["revoked"], 1)

    def test_taxii_latest_version_wins(self):
        pat = "[file:hashes.MD5 = '%s']" % h(1, "md5")
        code, summary, _ = self.taxii({"objects": [
            indicator("a", pat, modified="2026-12-02T00:00:00.000Z", revoked=True),
            indicator("a", pat, modified="2026-12-01T00:00:00.000Z")]})
        self.assertEqual(code, 3)  # the only indicator is revoked, so a new store would start empty
        code, summary, _ = self.taxii({"objects": [
            indicator("a", pat, modified="2026-12-01T00:00:00.000Z", revoked=True),
            indicator("a", pat, modified="2026-12-02T00:00:00.000Z")]})
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.slot_values("md5"), [h(1, "md5")])

    def test_taxii_expiry_last_seen_mode_ignores_valid_until(self):
        code, summary, _ = self.taxii({"objects": [indicator("a", "[file:hashes.MD5 = '%s']" % h(1, "md5"),
                                                             valid_until=stix_time(now() - DAY))]}, expiry="last_seen")
        self.assertEqual(code, 0, summary)
        self.assertEqual(self.read_store("tx")["md5"][h(1, "md5")][2], None)

    def test_taxii_errors_and_options(self):
        self.src_state["status"] = 401
        code, summary, _ = self.taxii({"objects": []})
        self.assertEqual(code, 2)
        self.src_state["status"] = 200
        code, summary, _ = self.run_script("--source", "tx", sources={"tx": self.taxii_source(url=self.base_url + "/taxii2/root/")})
        self.assertIn("objects URL", summary["error"])
        code, summary, _ = self.run_script("--source", "tx", sources={"tx": self.taxii_source(secret_file="")})
        self.assertIn("secret_file is required", summary["error"])
        code, summary, _ = self.run_script("--source", "tx", sources={"tx": self.taxii_source(auth="basic")})
        self.assertIn("user is required", summary["error"])
        code, summary, _ = self.run_script("--source", "tx", sources={"tx": self.taxii_source(expiry="never")})
        self.assertIn("expiry must be", summary["error"])

    # =====================================================================
    # store validation (tampering and corruption)
    # =====================================================================
    def assert_store_refused(self, fragment, **put_kw):
        self.put_store(**put_kw)
        before = None if os.path.islink(self.store_file) else self.store_bytes()
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 5, summary)
        self.assertEqual(summary["stage"], "store")
        self.assertIn(fragment, summary["error"])
        self.assertEqual(self.idx_state["docs"], {})
        self.assertFalse(self.src_state["requests"])
        if before is not None:
            self.assertEqual(self.store_bytes(), before)
        return summary

    def entry(self, value, stamps, htype="sha256", source="misp"):
        return {source: {htype: {value: stamps}}}

    def test_future_last_seen_is_refused_but_small_skew_is_accepted(self):
        future = now() + 2 * DAY
        self.assert_store_refused("future", sources=self.entry(h(9, "sha256"), [future, future, None]))
        skew = now() + 60
        self.put_store(self.entry(h(9, "sha256"), [skew, skew, None]))
        self.src_state["requests"].clear()
        self.assertEqual(self.run_script("--write")[0], 0)

    def test_impossible_time_stamps_are_refused(self):
        t = now() - DAY
        for stamps in ([t, t - DAY, None], [0, t, None], [t, t, 5]):
            self.idx_state["docs"].clear()
            self.src_state["requests"].clear()
            self.assert_store_refused("impossible", sources=self.entry(h(9, "sha256"), stamps))

    def test_invalid_values_are_refused(self):
        t = now() - DAY
        for value, htype in (("z" * 64, "sha256"), (h(0xABC, "sha256").upper(), "sha256"), (h(1, "sha256"), "md5")):
            self.src_state["requests"].clear()
            self.assert_store_refused("invalid value", sources=self.entry(value, [t, t, None], htype))

    def test_invalid_time_stamp_entries_are_refused(self):
        t = now() - DAY
        for bad in ([float(t), t, None], [True, t, None], [str(t), t, None], [t, t], [t, t, None, None],
                    {"a": 1}, [t, t, float(t)], [t, t, "x"], [t, t, False]):
            self.src_state["requests"].clear()
            self.assert_store_refused("time stamp entry", sources=self.entry(h(9, "sha256"), bad))

    def test_structural_problems_are_refused(self):
        cases = (("unknown hash type", json.dumps({"format": 1, "sources": {"misp": {"imphash": {}}}})),
                 ("invalid source name", json.dumps({"format": 1, "sources": {"Bad Name": {}}})),
                 ("unknown format", json.dumps({"format": 2, "sources": {}})),
                 ("no sources", json.dumps({"format": 1})),
                 ("not valid JSON", "{truncated"))
        for fragment, raw in cases:
            self.src_state["requests"].clear()
            self.assert_store_refused(fragment, raw=raw)
        with open(self.store_file) as fh:
            self.assertEqual(fh.read(), "{truncated")

    def test_store_above_capacity_is_refused(self):
        t = now() - DAY
        self.put_store({"misp": {"sha1": {h(n, "sha1"): [t, t, None] for n in range(1, 4)}}})
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write", slots={"slot_capacity": "1"})
        self.assertEqual(code, 5)
        self.assertIn("more than the slot capacity", summary["error"])

    def test_permissions_and_links(self):
        self.assert_store_refused("too broad", sources={}, mode=0o640)
        os.remove(self.store_file)
        os.chmod(self.store_dir, 0o777)
        self.addCleanup(os.chmod, self.store_dir, 0o700)
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 5)
        self.assertIn("too broad", summary["error"])
        os.chmod(self.store_dir, 0o700)
        target = os.path.join(self.tmp.name, "planted.json")
        with open(target, "w") as fh:
            json.dump({"format": 1, "sources": {"misp": {"md5": {h(0xBAD, "md5"): [now() - DAY, now() - DAY, None]}}}}, fh)
        os.chmod(target, 0o600)
        os.symlink(target, self.store_file)
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual((code, summary["stage"]), (5, "store"), summary)
        self.assertTrue(os.path.islink(self.store_file))
        self.assertEqual(self.idx_state["docs"], {})

    def test_symlinked_directory_and_directory_store_path(self):
        real = os.path.join(self.tmp.name, "real")
        os.makedirs(real, mode=0o700)
        os.symlink(real, self.store_dir)
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 5)
        self.assertIn("not a plain directory", summary["error"])
        self.assertEqual(os.listdir(real), [])
        os.remove(self.store_dir)
        os.makedirs(self.store_file, mode=0o700)
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 5, summary)

    def hold_lock(self, seconds):
        os.makedirs(self.store_dir, mode=0o700, exist_ok=True)
        fd = os.open(self.store_file + ".lock", os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        timer = threading.Timer(seconds, lambda: os.close(fd))
        timer.start()
        self.addCleanup(timer.cancel)
        return fd

    def test_lock_wait_then_success(self):
        self.hold_lock(2)
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        started = time.time()
        code, summary, _ = self.run_script("--write", store={"lock_wait_seconds": "20"})
        self.assertEqual(code, 0, summary)
        self.assertGreaterEqual(time.time() - started, 1.5)

    def test_lock_wait_timeout(self):
        self.hold_lock(10)
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write", store={"lock_wait_seconds": "1"})
        self.assertEqual(code, 5)
        self.assertIn("lock", summary["error"])
        self.assertEqual(self.idx_state["docs"], {})

    def test_dry_run_ignores_the_lock(self):
        self.hold_lock(10)
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        self.assertEqual(self.run_script(store={"lock_wait_seconds": "0"})[0], 0)

    # =====================================================================
    # indexer behaviour
    # =====================================================================
    def test_indexer_write_error_leaves_the_store_unchanged(self):
        self.put_store({"misp": {"sha256": {h(9, "sha256"): [now() - DAY, now() - DAY, None]}}})
        before = self.store_bytes()
        self.idx_state["put_status"] = 403
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 4)
        self.assertIn("403", summary["error"])
        self.assertEqual(self.store_bytes(), before)

    def test_attribution_write_error_leaves_the_store_unchanged(self):
        self.put_store({"misp": {}})
        before = self.store_bytes()
        self.idx_state.update(put_status=500, put_fail_prefix="src-")
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 4)
        self.assertIn("src-misp-sha256-1", summary["error"])
        self.assertEqual(self.store_bytes(), before)

    def test_wrong_indexer_password_fails(self):
        with open(self.pw_file, "w") as fh:
            fh.write("not-the-password")
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 4)
        self.assertIn("401", summary["error"])
        self.assertFalse(os.path.exists(self.store_file))

    def test_nothing_secret_and_no_indicator_is_printed_or_logged(self):
        self.src_state["windowed"] = [attr("sha256", h(0xDEADBEEF, "sha256")), attr("md5", h(0xC0FFEE, "md5"))]
        code, summary, proc = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        with open(self.log_file) as handle:
            output = proc.stdout + proc.stderr + handle.read()
        for secret in (KEY, PASSWORD, base64.b64encode(("%s:%s" % (USER, PASSWORD)).encode()).decode(),
                       h(0xDEADBEEF, "sha256"), h(0xC0FFEE, "md5")):
            self.assertNotIn(secret, output)

    def test_error_output_does_not_leak(self):
        self.idx_state["put_status"] = 500
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        _, _, proc = self.run_script("--write")
        self.assertNotIn(KEY, proc.stdout + proc.stderr)
        self.assertNotIn(PASSWORD, proc.stdout + proc.stderr)
        future = now() + 5 * DAY
        self.idx_state["put_status"] = 200
        self.src_state["requests"].clear()
        self.idx_state["docs"].clear()
        summary = self.assert_store_refused("future", sources=self.entry(h(0xC0FFEE, "md5"), [future, future, None], "md5"))
        self.assertNotIn(h(0xC0FFEE, "md5"), json.dumps(summary))

    def test_verification_reads_back_every_document(self):
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        code, summary, _ = self.run_script("--write")
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["indexer_documents"], 11)
        reqs = self.idx_state["requests"]
        self.assertFalse([p for _, p in reqs if "/_count" in p or "/_search" in p])
        self.assertEqual(len([1 for m, p in reqs if m == "GET"]), 11)
        self.assertEqual(len([1 for m, p in reqs if m == "PUT"]), 11)

    def test_read_back_problems_are_detected(self):
        for flag, text in (("drop_writes", "404"), ("corrupt_count", "does not match"), ("corrupt_slot", "does not match"),
                           ("corrupt_source", "does not match"), ("put_reply_failed", "did not confirm")):
            self.idx_state["docs"].clear()
            for f in ("drop_writes", "corrupt_count", "corrupt_slot", "corrupt_source", "put_reply_failed"):
                self.idx_state[f] = f == flag
            self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
            code, summary, _ = self.run_script("--write")
            self.assertEqual(code, 4, flag)
            self.assertIn(text, summary["error"], flag)
            self.assertFalse(os.path.exists(self.store_file), flag)

    def test_output_is_one_line_in_the_format_the_wazuh_rules_match(self):
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        _, _, proc = self.run_script("--write")
        self.assertIn('"result": "ok"', proc.stdout)
        self.assertIn('"source": "misp"', proc.stdout)
        self.assertEqual(len(proc.stdout.strip().splitlines()), 1)
        self.src_state["status"] = 500
        _, _, proc = self.run_script("--write")
        self.assertIn('"result": "error"', proc.stdout)
        self.assertEqual(len(proc.stdout.strip().splitlines()), 1)

    # =====================================================================
    # configuration
    # =====================================================================
    def test_general_configuration_checks(self):
        for kw, text in (({"extra_sections": {"hash_slots": {"window_days": "60"}}}, "unknown section [hash_slots]"),
                         ({"slots": {"no_such": "1"}}, "unknown option [slots] no_such"),
                         ({"slots": {"slot_capacity": "70000"}}, "slots.slot_capacity"),
                         ({"slots": {"slots_sha1": "0"}}, "slots.slots_sha1"),
                         ({"store": {"store_file": "store.json"}}, "absolute"),
                         ({"indexer": {"index": "Bad Index"}}, "invalid name")):
            code, summary, _ = self.run_script(**kw)
            self.assertEqual(code, 1, kw)
            self.assertIn(text, summary["error"], kw)

    def test_broken_config_file_gives_one_json_error_line(self):
        # Regression (4 Dec 2026): a duplicate option printed a Python traceback instead of the JSON line rule 100342 needs.
        for text in ("[indexer]\nindex = a\nindex = b\n", "no section header\n", "[store\n"):
            path = os.path.join(self.tmp.name, "broken.conf")
            with open(path, "w") as fh:
                fh.write(text)
            proc = subprocess.run([sys.executable, SCRIPT, "--config", path], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 1, text)
            self.assertEqual(len(proc.stdout.strip().splitlines()), 1, text)
            self.assertIn('"result": "error"', proc.stdout, text)
            self.assertIn("cannot be parsed", proc.stdout, text)
            self.assertEqual(proc.stderr, "", text)

    def test_unexpected_exception_gives_one_json_error_line(self):
        # in-process: replace fetch with a function that raises, run main(), check the single JSON line
        import contextlib
        import importlib.util
        import io
        spec = importlib.util.spec_from_file_location("hs_crash", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        class UnforeseenProblem(Exception):
            pass

        def boom(src, ts):
            raise UnforeseenProblem("forced")
        mod.fetch = boom
        self.src_state["windowed"] = [attr("sha256", h(1, "sha256"))]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = mod.main(["--config", self.conf(), "--write"])
        self.assertEqual(code, 6)
        lines = out.getvalue().strip().splitlines()
        self.assertEqual(len(lines), 1)
        summary = json.loads(lines[0])
        self.assertEqual((summary["result"], summary["stage"], summary["error"]), ("error", "internal", "unexpected UnforeseenProblem"))
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(self.idx_state["docs"], {})
        with open(self.log_file) as fh:
            self.assertIn('"stage": "internal"', fh.read())

    def test_bad_urls_are_config_errors(self):
        # Regression (4 Dec 2026): a malformed URL raised ValueError while the configuration was read.
        for url in ("http://[", "https://host:notaport", "ftp://x", ""):
            code, summary, proc = self.run_script(sources={"misp": self.misp_source(url=url)})
            self.assertEqual(code, 1, url)
            self.assertIn("URL", summary["error"], url)
            self.assertEqual(proc.stderr, "", url)

    def test_zero_days_are_rejected(self):
        for option in ("window_days", "retention_days", "freshness_days"):
            code, summary, _ = self.run_script(sources={"misp": self.misp_source(**{option: "0"})})
            self.assertEqual(code, 1, option)

    def test_removed_accept_shrink_flag(self):
        code, summary, _ = self.run_script("--write", "--accept-shrink")
        self.assertEqual(code, 1)
        self.assertIn("removed", summary["error"])
        self.assertFalse(self.src_state["requests"])

    def test_missing_key_file_is_a_config_error(self):
        os.remove(self.key_file)
        code, summary, _ = self.run_script()
        self.assertEqual(code, 1)
        self.assertIn("MISP key", summary["error"])
        self.assertFalse(self.src_state["requests"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
