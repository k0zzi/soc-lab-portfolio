#!/usr/bin/env python3
"""Tests for the custom-ioc-domain integration. The script runs as a real process in a
fake /var/ossec tree: .cdb lists built here (standard cdb format), the source catalog
in etc/lists/ioc-feed-sync.d/, and a datagram socket standing in for the manager
queue. Nothing here talks to a real Wazuh."""
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.environ.get("CUSTOM_IOC_DOMAIN", os.path.join(HERE, "..", "custom-ioc-domain"))
fails = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else " :: " + str(detail)[:300]))
    if not cond:
        fails.append(name)


def cdb_hash(k):
    h = 5381
    for c in k:
        h = (((h << 5) + h) ^ c) & 0xffffffff
    return h


def write_cdb(path, items):
    """Standard cdb writer (same format as the .cdb files Wazuh compiles)."""
    tables = [[] for _ in range(256)]
    out = bytearray(b"\0" * 2048)
    for k, v in items:
        k, v = k.encode(), v.encode()
        p = len(out)
        out += struct.pack("<II", len(k), len(v)) + k + v
        h = cdb_hash(k)
        tables[h & 255].append((h, p))
    hdr = []
    for t in tables:
        n = len(t) * 2
        slots = [(0, 0)] * n
        for h, p in t:
            i = (h >> 8) % n if n else 0
            while slots[i][1]:
                i = (i + 1) % n
            slots[i] = (h, p)
        hdr.append((len(out), n))
        for h, p in slots:
            out += struct.pack("<II", h, p)
    out[0:2048] = b"".join(struct.pack("<II", a, b) for a, b in hdr)
    with open(path, "wb") as fh:
        fh.write(out)


root = tempfile.mkdtemp()
for d in ("integrations", "etc/lists/ioc-feed-sync.d", "queue/sockets", "logs"):
    os.makedirs(os.path.join(root, d))
inst = os.path.join(root, "integrations", "custom-ioc-domain")
shutil.copy(SCRIPT, inst)
L = os.path.join(root, "etc", "lists")
CAT = os.path.join(L, "ioc-feed-sync.d")

LISTS = {
    "misp-domain-t1": [("evil.com", "domain"), ("c2.badhost.net", "hostname"), ("xn--bcher-kva.de", "domain"),
                       ("ioc-test-a5-d.example", "domain"), ("shared.example.org", "domain"),
                       ("legacy.example", ""), ("both.example", "domain")],
    "misp-domain-t2": [("raw.example.org", "domain"), ("shared.example.org", "hostname"), ("t2sgb.example", "domain")],
    "sgb-feed-domain-part1": [("sgbonly.example", "domain"), ("both.example", "domain"), ("t2sgb.example", "domain")],
    "sgb-feed-domain-part2": [("other.example", "domain")],
}
for name, items in LISTS.items():
    write_cdb(os.path.join(L, name + ".cdb"), items)


def catalog(source, entries):
    with open(os.path.join(CAT, source + ".json"), "w") as fh:
        json.dump({"source": source, "lists": [dict(zip(("list", "kind", "tier", "rank"), e)) for e in entries]}, fh)


catalog("misp", [("misp-ip-t1", "ip", "t1", 1), ("misp-ip-t2", "ip", "t2", 3),
                 ("misp-domain-t1", "domain", "t1", 1), ("misp-domain-t2", "domain", "t2", 3)])
catalog("sgb-feed-domain-part1", [("sgb-feed-domain-part1", "domain", "", 2)])
catalog("sgb-feed-domain-part2", [("sgb-feed-domain-part2", "domain", "", 2)])
catalog("sgb-feed-ip-part1", [("sgb-feed-ip-part1", "ip", "", 2)])

rx = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
rx.bind(os.path.join(root, "queue", "sockets", "queue"))
rx.settimeout(0.3)


def alert(query, agent=("007", "CLT601", "any")):
    return {"id": "1791300000.1", "rule": {"id": "100160", "level": 3},
            "agent": {"id": agent[0], "name": agent[1], "ip": agent[2]},
            "data": {"win": {"eventdata": {"queryName": query}}}}


def fire(a, raw=None):
    f = tempfile.mktemp(suffix=".json")
    with open(f, "w", encoding="utf-8") as fh:
        fh.write(raw if raw is not None else json.dumps(a))
    p = subprocess.run([sys.executable, inst, f, "key", "url"], capture_output=True, text=True)
    msgs = []
    try:
        while True:
            msgs.append(rx.recv(65536).decode("utf-8"))
    except socket.timeout:
        pass
    return p.returncode, msgs


def body_of(msg):
    return json.loads(msg.split("ioc-domain:", 1)[1])


def expect(query, lst=None, matched=None, kind=None, typ=None, lists=None):
    rc, msgs = fire(alert(query))
    if lst is None:
        return rc == 0 and msgs == [], (rc, msgs)
    if rc != 0 or len(msgs) != 1:
        return False, (rc, msgs)
    m = body_of(msgs[0])["ioc_domain"]
    ok = (m["list"] == lst and m["matched"] == matched and m["match_kind"] == kind
          and (typ is None or m["entry_type"] == typ) and m["query"] == query
          and (lists is None or m["lists"] == lists))
    return ok, m


cases = [
    ("S1 upper case exact", "EVIL.COM", ("misp-domain-t1", "evil.com", "exact", "domain")),
    ("S2 trailing dot", "evil.com.", ("misp-domain-t1", "evil.com", "exact", "domain")),
    ("S3 www. subdomain", "www.evil.com", ("misp-domain-t1", "evil.com", "suffix", "domain")),
    ("S4 deep subdomain", "a.b.deneme.evil.com", ("misp-domain-t1", "evil.com", "suffix", "domain")),
    ("S5 label boundary: notevil.com", "notevil.com", None),
    ("S5 name continues: evil.com.attacker.net", "evil.com.attacker.net", None),
    ("S5 other TLD: evil.org", "evil.org", None),
    ("S5 bare TLD never a parent", "com", None),
    ("S6 hostname entry, exact", "c2.badhost.net", ("misp-domain-t1", "c2.badhost.net", "exact", "hostname")),
    ("S6 hostname entry, subdomain = no match", "sub.c2.badhost.net", None),
    ("S6 hostname entry, parent = no match", "badhost.net", None),
    ("S7 IDN upper case", "BÜCHER.DE", ("misp-domain-t1", "xn--bcher-kva.de", "exact", "domain")),
    ("S7 IDN subdomain", "www.bücher.de", ("misp-domain-t1", "xn--bcher-kva.de", "suffix", "domain")),
    ("S8 Turkish dotted I is a different name", "İOC-TEST-A5-D.EXAMPLE", None),
    ("S8 Turkish dotless i is a different name", "ıoc-test-a5-d.example", None),
    ("S8 ASCII upper case matches", "IOC-TEST-A5-D.EXAMPLE", ("misp-domain-t1", "ioc-test-a5-d.example", "exact", "domain")),
    ("S8 Cyrillic homograph does not match", "еvil.com", None),
    ("S9 t1 primary, t2 hostname entry also exact", "SHARED.example.org",
     ("misp-domain-t1", "shared.example.org", "exact", "domain", "misp-domain-t1,misp-domain-t2")),
    ("S9 suffix: t1 domain entry matches, t2 hostname entry does not", "www.shared.example.org",
     ("misp-domain-t1", "shared.example.org", "suffix", "domain", "misp-domain-t1")),
    ("S10 t2 suffix", "www.raw.example.org", ("misp-domain-t2", "raw.example.org", "suffix", "domain")),
    ("S11 entry without a known type = exact only: exact", "LEGACY.example", ("misp-domain-t1", "legacy.example", "exact", "hostname")),
    ("S11 entry without a known type = exact only: subdomain", "www.legacy.example", None),
    ("S12 empty name does nothing", "", None),
    ("M1 sgb only, subdomain", "cdn.sgbonly.example", ("sgb-feed-domain-part1", "sgbonly.example", "suffix", "domain", "sgb-feed-domain-part1")),
    ("M2 MISP t1 and sgb: t1 primary, both listed", "WWW.both.example",
     ("misp-domain-t1", "both.example", "suffix", "domain", "misp-domain-t1,sgb-feed-domain-part1")),
    ("M3 sgb and MISP t2: sgb primary (rank 2 before 3), both listed", "x.t2sgb.example",
     ("sgb-feed-domain-part1", "t2sgb.example", "suffix", "domain", "sgb-feed-domain-part1,misp-domain-t2")),
    ("M4 second sgb part found through its own catalog file", "Other.example.", ("sgb-feed-domain-part2", "other.example", "exact", "domain")),
]
for label, q, exp in cases:
    ok, info = expect(q, *(exp or (None,)))
    check(label, ok, info)

rc, msgs = fire(alert("www.evil.com", agent=("007", "CLT601", "10.1.60.10")))
check("S13 agent attribution: 1:[id] (name) ip->ioc-domain:{json}", msgs and msgs[0].startswith("1:[007] (CLT601) 10.1.60.10->ioc-domain:{"), msgs)
rc, msgs = fire(alert("www.evil.com", agent=("000", "ubuntu", "127.0.0.1")))
check("S13 manager events: 1:ioc-domain:{json}", msgs and msgs[0].startswith("1:ioc-domain:{"), msgs)
b = body_of(fire(alert("www.both.example"))[1][0])
check("S13 payload fields the rules key on", b["integration"] == "custom-ioc-domain"
      and set(b["ioc_domain"]) == {"query", "normalized", "matched", "match_kind", "entry_type", "list", "source", "tier",
                                   "lists", "match_count", "source_rule", "source_alert"}
      and b["ioc_domain"]["match_count"] == "2" and b["ioc_domain"]["source"] == "misp" and b["ioc_domain"]["tier"] == "t1"
      and b["ioc_domain"]["source_rule"] == "100160", b)
rc, msgs = fire(None, raw=json.dumps({"id": "1", "rule": {"id": "100160"}, "agent": {"id": "007", "name": "CLT601"}, "data": {}}))
check("S14 alert without queryName: nothing sent, rc 0", rc == 0 and msgs == [], (rc, msgs))
rc, msgs = fire(None, raw="this is not json")
check("S14 broken alert file: failure reported as an event, rc 0", rc == 0 and len(msgs) == 1 and "ioc_domain_error" in msgs[0], (rc, msgs))
check("S14 failure logged to integrations.log", "FAILED" in open(os.path.join(root, "logs", "integrations.log")).read())

# a list in the catalog without a compiled .cdb is skipped and logged, the others still answer
os.rename(os.path.join(L, "sgb-feed-domain-part2.cdb"), os.path.join(L, "_p2"))
rc, msgs = fire(alert("www.evil.com"))
check("C1 missing .cdb: other lists still answer", rc == 0 and len(msgs) == 1 and body_of(msgs[0]).get("ioc_domain", {}).get("list") == "misp-domain-t1", msgs)
check("C1 missing .cdb is logged", "without a compiled .cdb" in open(os.path.join(root, "logs", "integrations.log")).read())
os.rename(os.path.join(L, "_p2"), os.path.join(L, "sgb-feed-domain-part2.cdb"))
# a new source appears in the catalog: searched with no change to the script
write_cdb(os.path.join(L, "opencti-domain.cdb"), [("newsource.example", "domain")])
catalog("opencti", [("opencti-domain", "domain", "", 2)])
ok, info = expect("a.newsource.example", "opencti-domain", "newsource.example", "suffix", "domain")
check("C2 a new source in the catalog is searched without a code change", ok, info)
b = body_of(fire(alert("a.newsource.example"))[1][0])["ioc_domain"]
check("C2 its source name comes from the catalog file", b["source"] == "opencti", b)
# ip lists in the catalog are ignored
check("C3 ip lists in the catalog are ignored (no .cdb lookup, no error)", "misp-ip-t1" not in open(os.path.join(root, "logs", "integrations.log")).read())
# empty catalog: failure is visible
tmp = CAT + "_bak"
os.rename(CAT, tmp)
os.makedirs(CAT)
rc, msgs = fire(alert("www.evil.com"))
check("C4 empty catalog: reported as an error event", rc == 0 and len(msgs) == 1 and "no domain list" in msgs[0], msgs)
shutil.rmtree(CAT)
os.rename(tmp, CAT)

# speed: lookups do not grow with the list size
big = [("b%07d.example-big.com" % i, "domain") for i in range(500000)]
write_cdb(os.path.join(L, "big-domain.cdb"), big)
catalog("big", [("big-domain", "domain", "", 2)])
t0 = time.time()
ok, info = expect("x.y.b0499999.example-big.com", "big-domain", "b0499999.example-big.com", "suffix", "domain")
dt = time.time() - t0
check("P1 500 000-entry list: suffix match found", ok, info)
check("P1 one run (process start included) under 1.5 s: %.3f s" % dt, dt < 1.5, dt)

rx.close()
shutil.rmtree(root, ignore_errors=True)
print("\nFAILED:" if fails else "\nALL PASSED", fails)
raise SystemExit(1 if fails else 0)
