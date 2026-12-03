#!/usr/bin/env python3
"""Tests for the sgb-feed source type of ioc_feed_sync.py. The script runs as a
real process against a fake feed server (plain HTTP on 127.0.0.1). Nothing here
talks to a real feed, MISP or Wazuh."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.environ.get("IOC_FEED_SYNC", os.path.join(HERE, "..", "ioc_feed_sync.py"))

fails = []


def lsl(d):
    """List files of a list directory, without the source catalog subdirectory."""
    return sorted(x for x in os.listdir(d) if x != "ioc-feed-sync.d")


class D(dict):
    """Parsed JSON where a missing key yields an empty D: a missing field makes a
    check FAIL cleanly instead of crashing the test run."""
    def __missing__(self, key):
        return D()


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else " :: " + str(detail)[:300]))
    if not cond:
        fails.append(name)


def domains(n, start=0):
    return ["d%05d.example-ioc.com" % i for i in range(start, start + n)]


def ips(n, start=0):
    return ["45.%d.%d.%d" % ((i >> 16) & 255, (i >> 8) & 255, i & 255) for i in range(start + 1, start + n + 1)]


class S:
    files = {}
    meta = {}
    extra_index = []
    fail_plan = {}      # path -> list of HTTP codes to return before serving normally
    mutate_on_get = {}  # file name -> how many times to bump "updated" when it is served
    log = []
    lock = threading.Lock()


def index_doc():
    feeds = []
    for name, body in S.files.items():
        m = S.meta.setdefault(name, {"kind": "domain", "scope": "tam", "updated": "2026-12-03T09:00:00"})
        lines = len(body.decode("utf-8", "replace").splitlines())
        feeds.append({"name": name, "kind": m["kind"], "scope": m["scope"], "days": None,
                      "lines": m.get("lines", lines), "bytes": len(body), "updated": m["updated"]})
    feeds += S.extra_index
    return {"generated": "2026-12-03T09:00:00", "last_success": "2026-12-03T09:00:00",
            "part_size": 128000, "feeds": feeds}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        with S.lock:
            S.log.append(self.path)
            plan = S.fail_plan.get(self.path)
            if plan:
                code = plan.pop(0)
                self.send_response(code)
                self.end_headers()
                return
            if self.path == "/feed/index.json":
                body = json.dumps(index_doc()).encode()
            elif self.path.startswith("/feed/") and self.path[6:] in S.files:
                name = self.path[6:]
                body = S.files[name]
                if S.mutate_on_get.get(name):
                    S.mutate_on_get[name] -= 1
                    m = S.meta[name]
                    m["updated"] = m["updated"][:-2] + "%02d" % (int(m["updated"][-2:]) + 1)
            else:
                self.send_response(404)
                self.end_headers()
                return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d/feed" % srv.server_address[1]


def reset(parts=None):
    S.files, S.meta, S.extra_index, S.fail_plan, S.mutate_on_get, S.log = {}, {}, [], {}, {}, []
    for name, (kind, body) in (parts or {}).items():
        S.files[name] = body
        S.meta[name] = {"kind": kind, "scope": "tam", "updated": "2026-12-03T09:00:00"}


def body(lines):
    return ("\n".join(lines) + "\n").encode()


def env(extra_common="", extra_sources="", reload="none"):
    t = tempfile.mkdtemp()
    os.makedirs(os.path.join(t, "lists"))
    fake_py = os.path.join(t, "fakepy")
    with open(fake_py, "w") as fh:
        fh.write("#!/bin/sh\necho '{\"ok\": true, \"message\": \"ok\", \"warnings\": [], \"errors\": []}'\n"
                 "echo reload >> %s/reloads\n" % t)
    os.chmod(fake_py, 0o755)
    conf = os.path.join(t, "c.conf")
    with open(conf, "w") as fh:
        fh.write("[output]\nlist_dir = %s/lists\nstatus_log = %s/status.log\nreload = %s\n"
                 "reload_python = %s\n" % (t, t, reload, fake_py))
        fh.write("[sgb-feed]\nbase_url = %s\nretry_interval = 0\ntimeout = 5\n%s" % (BASE, extra_common))
        for name, f, kind in (("sgb-feed-domain-part1", "domain-part1.txt", "domain"),
                              ("sgb-feed-domain-part2", "domain-part2.txt", "domain"),
                              ("sgb-feed-ip-part1", "ip-part1.txt", "ip")):
            fh.write("[source:%s]\ntype = sgb-feed\nfile = %s\nkind = %s\n" % (name, f, kind))
        fh.write(extra_sources)
    return t, conf


def run(conf, source, *extra):
    p = subprocess.run([sys.executable, SCRIPT, "--config", conf, "--source", source] + list(extra),
                       capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


def wz(conf, source, *extra):
    rc, out, err = run(conf, source, "--wazuh", *extra)
    return rc, (json.loads(out.strip().splitlines()[-1], object_hook=D) if out.strip() else D()), err


def listfile(t, name):
    p = os.path.join(t, "lists", name)
    return open(p, "rb").read() if os.path.exists(p) else None


def last_status(t):
    p = os.path.join(t, "status.log")
    return json.loads(open(p).read().splitlines()[-1], object_hook=D) if os.path.exists(p) else D()


STD = {"domain-part1.txt": ("domain", body(domains(1500))),
       "domain-part2.txt": ("domain", body(domains(1200, 5000))),
       "ip-part1.txt": ("ip", body(ips(1100)))}

# ---- 1 normal run: one source = one file = one list, full replace, CDB format
reset(STD)
t, c = env()
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("1 rc 0, result ok, program/source/version", rc == 0 and j["result"] == "ok" and j["program"] == "ioc-feed-sync"
      and j["source"] == "sgb-feed-domain-part1" and j["version"] == "1.2.0", (rc, j, err))
lf = listfile(t, "sgb-feed-domain-part1")
check("1 list written with value 'domain', sorted, one line per name",
      lf is not None and lf.decode().splitlines() == sorted("%s:domain" % d for d in domains(1500)), (lf or b"")[:120])
check("1 only its own list was written", sorted(lsl(os.path.join(t, "lists"))) == ["sgb-feed-domain-part1"],
      lsl(os.path.join(t, "lists")))
check("1 compact line carries list and feed blocks",
      j["list"] == {"written": 1500, "previous": None, "changed": True}
      and j["feed"]["file"] == "domain-part1.txt" and j["feed"]["lines_index"] == 1500
      and j["feed"]["lines_downloaded"] == 1500 and j["feed"]["rounds"] == 1, j)
check("1 no unconfigured warning when every full file has a source", "unconfigured_feeds" not in j, j)
catdir = os.path.join(t, "lists", "ioc-feed-sync.d")
cat1 = json.load(open(os.path.join(catdir, "sgb-feed-domain-part1.json"))) if os.path.isdir(catdir) else {}
check("1 catalog file for the source: one domain list, rank 2 (default), no tier",
      cat1 == {"source": "sgb-feed-domain-part1",
               "lists": [{"list": "sgb-feed-domain-part1", "kind": "domain", "tier": "", "rank": 2}]}, cat1)
check("1 compact line says catalog written", j["catalog"] == "written", j)
mt = os.path.getmtime(os.path.join(catdir, "sgb-feed-domain-part1.json"))
rc, j2, err = wz(c, "sgb-feed-domain-part1")
check("1 second run: catalog unchanged, not rewritten", j2["catalog"] == "unchanged"
      and os.path.getmtime(os.path.join(catdir, "sgb-feed-domain-part1.json")) == mt, j2)
rc, j, err = wz(c, "sgb-feed-ip-part1")
lf = listfile(t, "sgb-feed-ip-part1")
check("1 ip list: 'ip:' with empty value, numeric order",
      rc == 0 and lf.decode().splitlines() == ["%s:" % x for x in ips(1100)], (rc, err, (lf or b"")[:80]))

# ---- 2 rerun without change: no write, no reload
reset(STD)
t, c = env(reload="hot")
wz(c, "sgb-feed-domain-part1")
mtime = lambda: os.stat(os.path.join(t, "lists", "sgb-feed-domain-part1")).st_mtime_ns if listfile(t, "sgb-feed-domain-part1") is not None else None  # noqa: E731
m1 = mtime()
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("2 unchanged rerun: changed false, reload skipped, file untouched",
      rc == 0 and j["changed"] is False and j["reload"] == "skipped: no list changed"
      and m1 is not None and mtime() == m1, j)
check("2 exactly one reload in two runs", os.path.exists(os.path.join(t, "reloads")) and open(os.path.join(t, "reloads")).read().count("reload") == 1)

# ---- 3 invalid lines are dropped and counted, duplicates folded, case/trailing dot normalized
reset({"domain-part1.txt": ("domain", body(domains(1200) + ["*.wild.example.com", "1.2.3.4", "localhost",
                                                         "UPPER.Example-IOC.com.", "d00001.example-ioc.com",
                                                         "bad..name.com"])),
       "domain-part2.txt": STD["domain-part2.txt"], "ip-part1.txt": STD["ip-part1.txt"]})
t, c = env()
rc, out, err = run(c, "sgb-feed-domain-part1")
st = last_status(t)
p = st["feed"]["parsed"]
names = (listfile(t, "sgb-feed-domain-part1") or b"").decode().splitlines()
check("3 invalid lines counted, not fatal", rc == 0 and p["wildcard"] == 1 and p["ip_literal"] == 1
      and p["single_label"] == 1 and p["invalid"] == 1 and p["raw"] == 1206, p)
check("3 duplicate folded, uppercase and trailing dot normalized",
      len(names) == 1201 and "upper.example-ioc.com:domain" in names and p["kept_with_uppercase"] == 1
      and p["kept_with_trailing_dot"] == 1, (len(names), p))
check("3 readable summary shows the feed and parse counts", "feed domain-part1.txt (domain)" in out and "wildcard=1" in out, out[:400])

# ---- 4 line count mismatch -> error, nothing written
reset(STD)
S.meta["domain-part1.txt"]["lines"] = 1501
t, c = env()
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("4 line count mismatch: rc 2, error, no list", rc == 2 and j["result"] == "error"
      and "1500 lines downloaded, index.json says 1501" in j["error"]
      and listfile(t, "sgb-feed-domain-part1") is None, j)

# ---- 5 file changed while it was downloaded: one more round, then ok
reset(STD)
S.mutate_on_get["domain-part1.txt"] = 1
t, c = env()
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("5 changed once: second round succeeds", rc == 0 and j["feed"]["rounds"] == 2, j)
reset(STD)
S.mutate_on_get["domain-part1.txt"] = 2
t, c = env()
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("5 changed twice: error, nothing written", rc == 2 and "changed twice" in j["error"]
      and listfile(t, "sgb-feed-domain-part1") is None, j)

# ---- 6 retries: transient 5xx retried, 404 not retried, retries exhausted -> error
reset(STD)
S.fail_plan["/feed/domain-part1.txt"] = [503, 502]
t, c = env()
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("6 two 5xx then ok: success, 3 requests for the file",
      rc == 0 and S.log.count("/feed/domain-part1.txt") == 3 and j["feed"]["requests"] == 5, (j, S.log))
reset(STD)
S.fail_plan["/feed/domain-part1.txt"] = [503, 503, 503, 503, 503]
t, c = env()
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("6 retries exhausted (1 + 3): error with attempt count",
      rc == 2 and "failed after 4 attempts: HTTP 503" in j["error"] and S.log.count("/feed/domain-part1.txt") == 4, j)
reset(STD)
S.fail_plan["/feed/domain-part1.txt"] = [404]
t, c = env()
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("6 404 fails at once, no retry", rc == 2 and "HTTP 404" in j["error"] and S.log.count("/feed/domain-part1.txt") == 1, j)
reset(STD)
t, c = env(extra_common="retries = 0\n")
S.fail_plan["/feed/index.json"] = [500]
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("6 retries = 0: a single failed index request is an error", rc == 2 and "failed after 1 attempts" in j["error"], j)

# ---- 7 file missing from index.json / wrong kind
reset(STD)
t, c = env(extra_sources="[source:sgb-feed-domain-part9]\ntype = sgb-feed\nfile = domain-part9.txt\nkind = domain\n")
rc, j, err = wz(c, "sgb-feed-domain-part9")
check("7 file not in index.json: error", rc == 2 and "domain-part9.txt is not listed in index.json" in j["error"], j)
reset({"domain-part1.txt": ("ip", body(ips(1200)))})
t, c = env()
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("7 kind mismatch between index and config: error", rc == 2 and "is kind 'ip' in index.json" in j["error"], j)

# ---- 8 shrink guard (90 %) and empty list
reset(STD)
t, c = env()
wz(c, "sgb-feed-domain-part1")
before = listfile(t, "sgb-feed-domain-part1")
S.files["domain-part1.txt"] = body(domains(1300))
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("8 drop to 86.7 %: refused, last good list kept", rc == 2 and "shrink guard, 1500 -> 1300" in j["error"]
      and listfile(t, "sgb-feed-domain-part1") == before, j)
S.files["domain-part1.txt"] = body(domains(1360))
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("8 drop to 90.7 %: accepted", rc == 0 and j["list"]["written"] == 1360, j)
S.files["domain-part1.txt"] = body(["*.only.wildcards.com"])
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("8 nothing usable: refused as empty", rc == 2 and "export is empty" in j["error"], j)

# ---- 9 unconfigured full-scope part of a watched kind -> warning field (rule 100313 later)
reset(STD)
S.extra_index = [{"name": "domain-part3.txt", "kind": "domain", "scope": "tam", "lines": 10, "updated": "x"},
                 {"name": "domain-46d.txt", "kind": "domain", "scope": "lite", "lines": 10, "updated": "x"},
                 {"name": "url-part1.txt", "kind": "url", "scope": "tam", "lines": 10, "updated": "x"}]
t, c = env()
rc, j, err = wz(c, "sgb-feed-ip-part1")
check("9 new full part is reported, lite and unwatched kinds are not",
      rc == 0 and j["result"] == "ok" and j["unconfigured_feeds"] == ["domain-part3.txt"]
      and any("domain-part3.txt" in w for w in j["warnings"]), j)

# ---- 10 TLS: an https URL against a plain HTTP server fails as a connection error, after retries
reset(STD)
t, c = env(extra_common="retries = 1\n")
s = open(c).read().replace("base_url = http://", "base_url = https://")
open(c, "w").write(s)
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("10 TLS failure: error after 2 attempts, nothing written", rc == 2 and "failed after 2 attempts" in j["error"]
      and listfile(t, "sgb-feed-domain-part1") is None, j)

# ---- 11 sources are independent; MISP lists untouched
reset(STD)
t, c = env()
for f in ("misp-ip-t1", "misp-domain-t1"):
    open(os.path.join(t, "lists", f), "w").write("keep:\n")
S.fail_plan["/feed/domain-part2.txt"] = [404]
r1 = wz(c, "sgb-feed-domain-part1")
r2 = wz(c, "sgb-feed-domain-part2")
check("11 part2 fails, part1 succeeds on its own", r1[0] == 0 and r2[0] == 2
      and listfile(t, "sgb-feed-domain-part1") is not None and listfile(t, "sgb-feed-domain-part2") is None)
check("11 misp lists not touched by sgb runs",
      all(open(os.path.join(t, "lists", f)).read() == "keep:\n" for f in ("misp-ip-t1", "misp-domain-t1")))

# ---- 12 source selection and configuration errors
reset(STD)
t, c = env()
rc, out, err = run(c, "sgb-feed-nope")
check("12 unknown source: rc 2, argparse-style message listing the configured sources",
      rc == 2 and "invalid choice" in err and "sgb-feed-domain-part1" in err, err[-200:])
for bad, msg in (("[source:sgb-x]\ntype = sgb-feed\nfile = a.txt\nkind = url\n", "kind = domain|ip"),
                 ("[source:sgb-y]\ntype = other\nfile = a.txt\nkind = ip\n", "type must be sgb-feed"),
                 ("[source:sgb-z]\ntype = sgb-feed\nfile = a.txt\nkind = ip\nretries = x\n", "config error"),
                 ("[source:sgb-w]\ntype = sgb-feed\nfile = a.txt\nkind = ip\nfoo = 1\n", "unknown option"),
                 ("[source:MISP]\ntype = sgb-feed\nfile = a.txt\nkind = ip\n", "invalid source name")):
    t2, c2 = env(extra_sources=bad)
    rc, j, err = wz(c2, "sgb-feed-domain-part1")
    check("12 config error: %s" % msg, rc == 2 and j["result"] == "error" and msg in j["error"], j)
    shutil.rmtree(t2, ignore_errors=True)

# ---- 13 dry run writes nothing
reset(STD)
t, c = env()
rc, j, err = wz(c, "sgb-feed-domain-part1", "--dry-run")
check("13 dry run: ok, nothing written", rc == 0 and j["dry_run"] is True and listfile(t, "sgb-feed-domain-part1") is None, j)
check("13 dry run: no catalog", not os.path.exists(os.path.join(t, "lists", "ioc-feed-sync.d")), j)

# ---- 14 status log carries the full feed block
st = last_status(t)
check("14 status log has source, feed and parsed stats", st["source"] == "sgb-feed-domain-part1"
      and st["feed"]["parsed"]["raw"] == 1500 and "updated" in st["feed"], st)

# ---- 15 rank option and catalog per source
reset(STD)
t, c = env(extra_sources="[source:sgb-feed-domain-part9]\ntype = sgb-feed\nfile = domain-part1.txt\nkind = domain\nrank = 4\n")
rc, j, err = wz(c, "sgb-feed-domain-part9")
cj = json.load(open(os.path.join(t, "lists", "ioc-feed-sync.d", "sgb-feed-domain-part9.json")))
check("15 rank option goes to the catalog", rc == 0 and cj["lists"][0]["rank"] == 4, (j, cj))
rc, j, err = wz(c, "sgb-feed-ip-part1")
cj = json.load(open(os.path.join(t, "lists", "ioc-feed-sync.d", "sgb-feed-ip-part1.json")))
check("15 ip source catalog says kind ip", cj["lists"][0]["kind"] == "ip", cj)
t2, c2 = env(extra_sources="[source:sgb-r]\ntype = sgb-feed\nfile = a.txt\nkind = ip\nrank = 0\n")
rc, j, err = wz(c2, "sgb-feed-domain-part1")
check("15 rank out of range is a config error", rc == 2 and "rank" in j["error"], j)
reset(STD)
t, c = env()
S.fail_plan["/feed/domain-part1.txt"] = [404]
rc, j, err = wz(c, "sgb-feed-domain-part1")
check("15 failed run writes no catalog", rc == 2 and not os.path.exists(os.path.join(t, "lists", "ioc-feed-sync.d")), j)

srv.shutdown()
print("\nFAILED:" if fails else "\nALL PASSED", fails)
raise SystemExit(1 if fails else 0)
