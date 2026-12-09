import base64, contextlib, http.server, io, json, os, re, sys, threading, time
from datetime import datetime, timezone

SCRIPT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ioc_alert_reader.py")
BASE = 1791000000000
SRC = open(SCRIPT, encoding="utf-8").read()
fails = []
count = [0]


def check(name, cond, info=""):
    count[0] += 1
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(info)[:300]) if (info and not cond) else ""))
    if not cond:
        fails.append(name)


class World:
    def __init__(self):
        self.engine, self.engine_status, self.engine_total = [], 200, None
        self.state_status, self.ignore_state_param = {}, False
        self.misp_fn, self.misp_status, self.misp_requests = None, 200, []
        self.alerts, self.comments, self.cases = {}, [], {}
        self.patches, self.patch_fail, self.gets = [], False, []
        self.hb, self.hb_status, self.hb_drop, self.hb_auth, self.events = [], 201, False, None, []
        self.query_status, self.create_fail = 200, False
        self.hash_sources, self.hash_status, self.hash_requests, self.hash_bad_hit = {}, 200, [], False


W = World()


def iso(ms):  # independent of the node under test
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (ms % 1000)


def mattr(aid, typ, ev_id, info, org="soc.dev", date="2026-06-22", analysis="2", cat="Network activity", tags=(),
          decayed=False, score=34.2, model_id="1", comment="", first_seen=None, last_seen=None):
    return {"id": aid, "type": typ, "category": cat, "to_ids": True, "event_id": ev_id, "comment": comment,
            "timestamp": "1782109706", "first_seen": first_seen, "last_seen": last_seen,
            "Event": {"id": ev_id, "info": info, "Orgc": {"name": org}, "date": date, "analysis": analysis, "uuid": "u" + ev_id},
            "Tag": [{"name": n} for n in tags],
            "decay_score": [{"DecayingModel": {"id": model_id, "name": "NIDS Simple Decaying Model"},
                             "base_score": 80, "decayed": decayed, "score": score}]}


def default_misp(value):
    return [mattr("1390401", "ip-dst", "2258", "TheHive Test"), mattr("1390402", "ip-src", "2258", "TheHive Test"),
            mattr("5984752", "ip-dst", "4935", "Other event", tags=("tlp:white",), decayed=True, score=0.3)]


def lst(items):
    return {"doc_count_error_upper_bound": 0, "sum_other_doc_count": 0,
            "buckets": [{"doc_count": n, "key": k} for k, n in items]}


def eng(aid, monitor, key, count, first, last, agent=(("OPNsense", 1),), state="ACTIVE", start=BASE, **lists):
    bucket = {"doc_count": count, "first": {"value": float(first)}, "last": {"value": float(last)}, "agent": lst(agent)}
    for k, v in lists.items():
        bucket[k] = lst(v)
    return {"id": aid, "monitor_name": monitor, "state": state, "start_time": start,
            "agg_alert_content": {"parent_bucket_path": "g", "bucket_keys": [key], "bucket": bucket}}


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj=None):
        raw = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        if raw:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        W.gets.append(self.path)
        if not self.path.startswith("/_plugins/_alerting/monitors/alerts"):
            return self.reply(404, {})
        m = re.search(r"alertState=([A-Z]+)", self.path)
        state = m.group(1) if m else "ALL"
        if W.engine_status != 200:
            return self.reply(W.engine_status, {"error": "no permissions"})
        if W.state_status.get(state, 200) != 200:
            return self.reply(W.state_status[state], {"error": "bad request"})
        rows = W.engine if (W.ignore_state_param or state == "ALL") else [a for a in W.engine if a["state"] == state]
        total = W.engine_total if W.engine_total is not None else len(rows)
        return self.reply(200, {"alerts": rows, "totalAlerts": total})

    def do_POST(self):
        b = self.body()
        p = self.path
        if p == "/ioc-hash-slots/_search":
            W.hash_requests.append((b, self.headers.get("Authorization")))
            if W.hash_status != 200:
                return self.reply(W.hash_status, {"error": "no permissions"})
            flt = {list(x["term"])[0]: list(x["term"].values())[0] for x in b["query"]["bool"]["filter"]}
            names = W.hash_sources.get(flt.get("members"), ["misp"])
            hits = [{"_source": {"source": n}} for n in names]
            if W.hash_bad_hit:
                hits = [{"_source": {"source": "<b>x</b>"}}, {"_source": {}}, "junk"]
            return self.reply(200, {"hits": {"hits": hits}})
        if p == "/attributes/restSearch":
            W.misp_requests.append((b, self.headers.get("Authorization")))
            if W.misp_status != 200:
                return self.reply(W.misp_status, {"name": "Authentication failed. Please make sure you pass the API key of an API enabled user along in the Authorization header."})
            fn = W.misp_fn or default_misp
            return self.reply(200, {"response": {"Attribute": fn(b["value"])}})
        if p == "/api/v1/query":
            if W.query_status != 200:
                return self.reply(W.query_status, {})
            name = b["query"][0]["_name"]
            if name == "getCase":
                c = W.cases.get(b["query"][0]["idOrName"])
                return self.reply(200, [c] if c else [])
            flt = {x["_eq"]["_field"]: x["_eq"]["_value"] for x in b["query"][1]["_and"]}
            found = [a for a in W.alerts.values() if a["source"] == flt["source"] and flt["tags"] in a["tags"]]
            found.sort(key=lambda a: -a["_createdAt"])
            return self.reply(200, found[:1])
        if p == "/api/v1/alert":
            if W.create_fail:
                return self.reply(500, {})
            for a in W.alerts.values():
                if (a["type"], a["source"], a["sourceRef"]) == (b["type"], b["source"], b["sourceRef"]):
                    return self.reply(400, {"type": "CreateError"})
            aid = "~A%d" % (len(W.alerts) + 1)
            a = dict(b)
            a.update({"_id": aid, "stage": "New", "_createdAt": len(W.alerts) + 1})
            W.alerts[aid] = a
            W.events.append(("create", aid))
            return self.reply(201, {"_id": aid})
        if re.match(r"/api/v1/alert/([^/]+)/comment", p):
            W.comments.append(p)
            return self.reply(201, {"_id": "c"})
        self.reply(404, {})

    def do_PUT(self):
        b = self.body()
        W.events.append(("hb", self.path))
        W.hb_auth = self.headers.get("Authorization")
        if W.hb_drop:
            self.close_connection = True
            return
        if W.hb_status not in (200, 201):
            return self.reply(W.hb_status, {"error": "x"})
        W.hb.append((self.path, b))
        self.reply(W.hb_status, {"result": "created"})

    def do_PATCH(self):
        b = self.body()
        aid = self.path.rsplit("/", 1)[1]
        if W.patch_fail:
            return self.reply(500, {"error": "x"})
        W.patches.append((aid, sorted(b)))
        W.events.append(("patch", aid))
        W.alerts[aid].update(b)
        self.reply(204)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d" % srv.server_address[1]


class Sdk:
    def __init__(self):
        self.full_execution = {"workflow": {"actions": [
            {"label": "http_1", "parameters": [{"name": "username", "value": "u"}, {"name": "password", "value": "p"}]},
            {"label": "http_2", "parameters": [{"name": "headers", "value": "Authorization: Bearer test"}]},
            {"label": "misp_key", "parameters": [{"name": "headers", "value": "Authorization: MISPKEY"}]}]}}


def run(dry=False, src=None, misp_url=None):
    src = src or SRC
    for old, new in (('INDEXER_URL = "https://10.1.30.10:9200"', 'INDEXER_URL = "%s"' % URL),
                     ('MISP_URL = "https://10.1.30.15"', 'MISP_URL = "%s"' % (misp_url or URL)),
                     ('THEHIVE_URL = "http://10.1.30.12:9000"', 'THEHIVE_URL = "%s"' % URL),
                     ("DRY_RUN = True", "DRY_RUN = %s" % dry)):
        assert src.count(old) == 1, old
        src = src.replace(old, new)
    ns = {"self": Sdk(), "__name__": "node"}
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        exec(compile(src, "node", "exec"), ns)
    return json.loads(buf.getvalue().strip().splitlines()[-1])


def reset():
    global W
    W = World()


def alerts_for(indicator):
    return sorted((a for a in W.alerts.values() if "ioc:" + indicator in a["tags"]), key=lambda a: a["_createdAt"])


def fw_alert(aid="E1", count=44, last=BASE + 5000, agent=(("OPNsense", 44),), key="1.2.3.4", monitor="ti-match-ip-firewall-destination", state="ACTIVE"):
    return eng(aid, monitor, key, count, BASE, last, agent=agent, state=state,
               action=[("pass", 29), ("block", 15)], proto=[("tcp", 24), ("icmp", 20)],
               port=[("4444", 15), ("443", 9)], src=[("10.1.60.10", 28), ("192.168.1.2", 16)],
               rule=[("100330", 44)], ids=[("1792390197.4433242", 1), ("1792390197.4432785", 1)])


# T1 create from a real-shaped engine alert
reset()
W.engine = [fw_alert()]
r = run()
check("T1 one alert created, no errors", len(r["created"]) == 1 and r["errors"] == [], r)
a = alerts_for("1.2.3.4")[0] if alerts_for("1.2.3.4") else {}
check("T1 title follows the Splunk notable pattern with the host",
      a.get("title") == "Threat Activity Detected (1.2.3.4, misp-ip-t1, OPNsense)", a.get("title"))
check("T1 sourceRef is the engine alert id, date is the first seen", a.get("sourceRef") == "E1" and a.get("date") == BASE, a)
check("T1 tags carry indicator, engine alert and monitor",
      {"ioc:1.2.3.4", "engine-alert:E1", "monitor:ti-match-ip-firewall-destination"} <= set(a.get("tags", [])), a.get("tags"))
check("T1 observable is the indicator as ip", [(o["dataType"], o["data"]) for o in a.get("observables", [])] == [("ip", "1.2.3.4")])
d = a.get("description", "")
for line in ("- Action: pass (29), block (15)", "- Protocol: tcp (24), icmp (20)", "- Port: 4444 (15), 443 (9)",
             "- Source IP: 10.1.60.10 (28), 192.168.1.2 (16)", "- Reported by: OPNsense (44)", "- Rules: 100330 (44)",
             "- Alarm IDs (latest 2): 1792390197.4433242, 1792390197.4432785", "- Match side: destination"):
    check("T1 description line: " + line, line in d.splitlines(), d)
check("T1 summary", a.get("summary") == "count=44 first=%s last=%s" % (iso(BASE), iso(BASE + 5000)), a.get("summary"))
check("T1 nothing written to comments", W.comments == [])
check("T1 label says the ENGINE alert opened", "- Engine alert opened (UTC): " in d and "- Alert opened" not in d, d)

# T2 domain alert (two rules in one bucket)
reset()
W.engine = [eng("E2", "ti-match-domain-dns-query", "ioc-test.example", 3, BASE, BASE + 1000, agent=(("CLT601", 3),),
                rule=[("100322", 2), ("100320", 1)], query=[("www.ioc-test.example", 1)], kind=[("suffix", 2)])]
r = run()
a = alerts_for("ioc-test.example")[0]
check("T2 domain title", a["title"] == "Threat Activity Detected (ioc-test.example, misp-domain-t1, CLT601)", a["title"])
check("T2 domain observable", [(o["dataType"], o["data"]) for o in a["observables"]] == [("domain", "ioc-test.example")])
for line in ("- DNS query: www.ioc-test.example (1)", "- Match kind: suffix (2)", "- Rules: 100322 (2), 100320 (1)", "- Match side: DNS query"):
    check("T2 description line: " + line, line in a["description"].splitlines(), a["description"])

# T3 Sysmon alert, two hosts
reset()
W.engine = [eng("E3", "ti-match-ip-endpoint-network", "8.8.8.8", 5, BASE, BASE + 10, agent=(("CLT601", 3), ("SRV202", 2)),
                image=[("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", 5)], port=[("443", 5)])]
run()
a = alerts_for("8.8.8.8")[0]
check("T3 title lists both hosts", a["title"] == "Threat Activity Detected (8.8.8.8, misp-ip-t1, CLT601, SRV202)", a["title"])
check("T3 process line", any(l.startswith("- Process: C:\\Windows") for l in a["description"].splitlines()))

# T4 only ACTIVE alerts of known monitors
reset()
W.engine = [fw_alert("E1"), fw_alert("E9", state="COMPLETED"), fw_alert("E8", state="DELETED"),
            eng("Z1", "zz-grouptest-monitor", "H1", 5, BASE, BASE + 1), eng("Z2", "ioc-domain-host-group", "CLT601", 4, BASE, BASE + 1)]
W.ignore_state_param = True      # the client-side state filter must hold even if the server returns every state
r = run()
check("T4 only the ACTIVE alert of a known monitor is written", len(W.alerts) == 1 and r["ignored_state"] == 2 and r["ignored_monitor"] == 2, r)

# T5 idempotent rerun
reset()
W.engine = [fw_alert()]
run()
r = run()
check("T5 rerun without change writes nothing", r["created"] == [] and r["updated"] == [] and W.patches == [] and len(W.alerts) == 1, r)

# T6 content change -> description and summary; title only when hosts change
W.engine = [fw_alert(count=46, last=BASE + 65000)]
r = run()
check("T6 count/last change patches description and summary only", W.patches[-1][1] == ["description", "summary"], W.patches)
check("T6 updated values", W.alerts[W.patches[-1][0]]["summary"].startswith("count=46") and "last=%s" % iso(BASE + 65000) in W.alerts[W.patches[-1][0]]["summary"])
W.engine = [fw_alert(count=47, last=BASE + 66000, agent=(("OPNsense", 40), ("SRV202", 7)))]
run()
check("T6 a new reporting host also patches the title", W.patches[-1][1] == ["description", "summary", "title"], W.patches)
check("T6 new title", W.alerts[W.patches[-1][0]]["title"] == "Threat Activity Detected (1.2.3.4, misp-ip-t1, OPNsense, SRV202)")

# T7 one alert per engine alert
reset()
W.engine = [fw_alert("E1", key="1.2.3.4"), fw_alert("E2", key="5.6.7.8"),
            fw_alert("E3", key="9.9.9.9", monitor="ti-match-ip-firewall-destination"),
            eng("E4", "ti-match-ip-endpoint-network", "9.9.9.9", 2, BASE, BASE + 5, agent=(("CLT601", 2),))]
run()
check("T7 different indicators and families each get their own alert", len(W.alerts) == 4, len(W.alerts))
check("T7 same indicator in two monitors stays two alerts with their own titles",
      sorted(a["title"] for a in alerts_for("9.9.9.9")) == ["Threat Activity Detected (9.9.9.9, misp-ip-t1, CLT601)", "Threat Activity Detected (9.9.9.9, misp-ip-t1, OPNsense)"])

# T8 closed handling: a closed alert is never reopened, new activity opens a new alert
reset()
W.engine = [fw_alert()]
run()
first = alerts_for("1.2.3.4")[0]
first["stage"] = "Closed"
r = run()
check("T8 closed alert without new activity: skipped", r["skipped_closed"] == ["E1"] and len(W.alerts) == 1 and W.patches == [], r)
W.engine = [fw_alert(count=45, last=BASE + 90000)]
r = run()
al = alerts_for("1.2.3.4")
check("T8 new activity after closure opens a NEW alert", len(al) == 2 and len(r["recreated"]) == 1 and al[1]["sourceRef"] == "E1|%d" % (BASE + 90000), [a["sourceRef"] for a in al])
check("T8 closed alert untouched", al[0]["stage"] == "Closed" and al[0]["summary"].startswith("count=44"))
W.engine = [fw_alert(count=46, last=BASE + 91000)]
run()
al = alerts_for("1.2.3.4")
check("T8 the new open alert is updated, no third alert", len(al) == 2 and al[1]["summary"].startswith("count=46"), [a["summary"] for a in al])
reset()
W.engine = [fw_alert()]
run()
x = alerts_for("1.2.3.4")[0]
x["stage"], x["caseId"] = "Imported", "C1"
W.cases["C1"] = {"stage": "Open"}
W.engine = [fw_alert(count=50, last=BASE + 70000)]
r = run()
check("T8 imported alert with an open case is updated", len(r["updated"]) == 1 and x["summary"].startswith("count=50"), r)
W.cases["C1"] = {"stage": "Closed"}
W.engine = [fw_alert(count=51, last=BASE + 80000)]
r = run()
check("T8 imported alert with a closed case counts as closed", len(r["recreated"]) == 1, r)
x2 = alerts_for("1.2.3.4")[-1]
x2["stage"] = "Imported"
r = run()
check("T8 imported alert without a case id is a visible error, nothing written",
      any("cannot determine alert state" in e for e in r["errors"]) and len(alerts_for("1.2.3.4")) == 2, r)

# T9 title bound
reset()
agents = tuple(("HOST-%03d" % i, 100 - i) for i in range(60))
W.engine = [fw_alert(agent=agents)]
run()
t = alerts_for("1.2.3.4")[0]["title"]
check("T9 title stays within 256 bytes, keeps the first host, shows how many were cut",
      len(t.encode()) <= 256 and "HOST-000" in t and re.search(r" \+\d+\)$", t), t)

# T10 details bound (2 KB combined), newest alarm ids and most frequent values survive
reset()
many = lambda p, n: [("%s-%03d-" % (p, i) + "x" * 40, 1) for i in range(n)]
W.engine = [eng("E1", "ti-match-domain-dns-query", "big.example", 500, BASE, BASE + 9, agent=(("CLT601", 500),),
                rule=[("100322", 500)], query=many("q", 50), kind=[("suffix", 400), ("exact", 100)],
                ids=[("17921%05d.1" % (99999 - i), 1) for i in range(50)])]
run()
desc = alerts_for("big.example")[0]["description"]
block = desc.split("**Details**\n\n", 1)[1].split("\n\n**MISP context**")[0]
check("T10 details block within 2 KB", len(block.encode()) <= 2048, len(block.encode()))
check("T10 newest alarm id kept, oldest dropped", "1792199999.1" in block and "1792150000.1" not in block)
check("T10 short important lists kept whole", "- Match kind: suffix (400), exact (100)" in block and "- Reported by: CLT601 (500)" in block)

# T11 indexer errors are visible
reset()
W.engine, W.engine_status = [fw_alert()], 403
r = run()
check("T11 403 from the alerting API is a visible error, nothing written",
      sum("alerting query failed" in e for e in r["errors"]) == 2 and W.alerts == {}, r)
reset()
W.engine, W.engine_total = [fw_alert()], 700
r = run()
check("T11 truncated alert list is a visible error, the readable part is still processed",
      any("truncated" in e for e in r["errors"]) and len(W.alerts) == 1, r)
reset()
W.engine = [eng("E1", "ti-match-ip-firewall-destination", "1.2.3.4", 1, BASE, BASE)]
W.engine[0]["agg_alert_content"]["bucket_keys"] = []
r = run()
check("T11 engine alert without bucket key is a visible error", any("without bucket key" in e for e in r["errors"]) and W.alerts == {}, r)
reset()
r = run()
check("T11 no active alerts: no errors, nothing written", r["errors"] == [] and W.alerts == {} and r["alerts_seen"] == 0, r)

# T12 dry run
reset()
W.engine = [fw_alert()]
r = run(dry=True)
check("T12 dry run writes nothing but plans the alert", W.alerts == {} and r["plan"]["E1"]["action"] == "create" and r["plan"]["E1"]["title"].startswith("Threat Activity Detected (1.2.3.4"), r)
run()
W.engine = [fw_alert(count=99, last=BASE + 99000)]
r = run(dry=True)
check("T12 dry run on an existing alert plans an update and patches nothing", r["plan"]["E1"]["action"] == "update" and W.patches == [], r)

# T13 failed update is retried on the next run without any stored state
reset()
W.engine = [fw_alert()]
run()
W.engine = [fw_alert(count=60, last=BASE + 70000)]
W.patch_fail = True
r = run()
check("T13 failed update is a visible error", any("alert update failed" in e for e in r["errors"]), r)
W.patch_fail = False
r = run()
check("T13 next run applies it", len(r["updated"]) == 1 and alerts_for("1.2.3.4")[0]["summary"].startswith("count=60"), r)

# T15 acknowledged alerts keep being mirrored (analyst working on it does not stop the updates)
reset()
W.engine = [fw_alert("E1")]
run()
W.engine = [fw_alert("E1", count=47, last=BASE + 80000, state="ACKNOWLEDGED")]
r = run()
a = alerts_for("1.2.3.4")[0]
check("T15 acknowledged engine alert is still read and the TheHive alert updated",
      len(r["updated"]) == 1 and a["summary"].startswith("count=47") and "state ACKNOWLEDGED" in a["description"] and len(W.alerts) == 1, r)
check("T15 no new alert for the same engine alert after acknowledgement", len(alerts_for("1.2.3.4")) == 1)
reset()
W.engine = [fw_alert("E5", state="ACKNOWLEDGED")]
r = run()
check("T15 an acknowledged alert that has no TheHive alert yet is created", len(r["created"]) == 1, r)

# T16 the ACKNOWLEDGED query failing must not stop the ACTIVE work
reset()
W.engine = [fw_alert("E1")]
W.state_status = {"ACKNOWLEDGED": 400}
r = run()
check("T16 failed ACKNOWLEDGED query is a visible error, ACTIVE alerts are still written",
      any("ACKNOWLEDGED" in e and "alerting query failed" in e for e in r["errors"]) and len(W.alerts) == 1, r)
reset()
W.engine = [fw_alert("E1")]
W.state_status = {"ACTIVE": 403}
r = run()
check("T16 failed ACTIVE query is a visible error with the role hint", any("ACTIVE" in e and "alerting_read_access" in e for e in r["errors"]), r)

# T17 a server that ignores the state filter must not double the work or leak other states
reset()
W.engine = [fw_alert("E1"), fw_alert("E9", state="COMPLETED"), fw_alert("E8", state="DELETED"), fw_alert("E7", key="5.6.7.8", state="ACKNOWLEDGED")]
W.ignore_state_param = True
r = run()
check("T17 each engine alert is processed once, COMPLETED/DELETED ignored", len(W.alerts) == 2 and r["alerts_seen"] == 4 and r["ignored_state"] == 2, r)


# M1 MISP context is added to the alert description, queried like the list sync does
reset()
W.engine = [fw_alert("E1")]
r = run()
d = alerts_for("1.2.3.4")[0]["description"]
body, auth = W.misp_requests[0]
check("M1 query: indicator, IDS flag, published, decay overrides and score requested",
      body.get("value") == "1.2.3.4" and body.get("to_ids") == 1 and body.get("published") == 1 and body.get("includeDecayScore") == 1
      and body.get("modelOverrides") == {"threshold": 10, "lifetime": 365} and body.get("includeEventTags") == 1 and body.get("returnFormat") == "json", body)
check("M1 MISP key sent as the Authorization header", auth == "MISPKEY", auth)
ctxlines = d.split("\n\n**MISP context**", 1)[1].splitlines() if "**MISP context**" in d else []
check("M1 context section present and last in the description", "**MISP context** (live MISP query: published events, IDS flag)" in d and d.rstrip().endswith(ctxlines[-1] if ctxlines else "?"), d[-300:])
for line in ("- Events: #4935 Other event (soc.dev, 2026-06-22, analysis completed); #2258 TheHive Test (soc.dev, 2026-06-22, analysis completed)",
             "- Attributes: ip-dst (2), ip-src (1) | Category: Network activity",
             "- Tags: tlp:white",
             "- Decay (NIDS Simple Decaying Model, lifetime 365, threshold 10): best score 34.20; not decayed in 2 of 3 attributes"):
    check("M1 line: " + line[:60], line in d.splitlines(), d)
check("M1 event links", "/events/view/4935" in d and "/events/view/2258" in d, d)
check("M1 plan reports the MISP result", r["plan"]["E1"]["misp"] == {"status": "ok", "attributes": 3}, r["plan"])
check("M1 no secrets in the output", "MISPKEY" not in json.dumps(r))

# M2 context text is untrusted: markup, links and control characters are neutralised
reset()
W.engine = [fw_alert("E1")]
W.misp_fn = lambda v: [mattr("1", "ip-dst", "7", "<b>x</b> [click](http://evil.example)\nsecond `line` www.bad.example ftp://f.example",
                             org="o<rg>", comment="see [this](HTTPS://e.example)", tags=("a[b]",))]
run()
d = alerts_for("1.2.3.4")[0]["description"]
sec = d.split("**MISP context**", 1)[1]
check("M2 no HTML, backticks or Markdown link syntax from MISP text",
      "<" not in sec and ">" not in sec and "`" not in sec and "](" not in sec and sec.count("[") == sec.count("[.]"), sec)
check("M2 links are defanged, nothing clickable comes from MISP text",
      "http://evil" not in sec and "ftp://" not in sec and "HTTPS://" not in sec and "www.bad" not in sec
      and "hxxp://evil.example" in sec and "hxxpS://e.example" in sec and "www[.]bad.example" in sec, sec)
check("M2 the text itself survives, on one line",
      "#7 bx/b (click)(hxxp://evil.example) second line www[.]bad.example fxp://f.example (org, 2026-06-22, analysis completed)" in sec, sec)

# M3 no current MISP record
reset()
W.engine = [fw_alert("E1")]
W.misp_fn = lambda v: []
r = run()
d = alerts_for("1.2.3.4")[0]["description"]
check("M3 empty result is stated, not hidden", "- No current MISP record matches this value" in d and r["plan"]["E1"]["misp"]["attributes"] == 0, d[-200:])

# M4 MISP failing: a new alert is still written; an existing context section is never erased
reset()
W.engine = [fw_alert("E1")]
W.misp_status = 500
r = run()
a = alerts_for("1.2.3.4")[0]
check("M4 create while MISP is down: alert written without the section, error visible",
      len(r["created"]) == 1 and "**MISP context**" not in a["description"] and any("misp query failed (status 500" in e for e in r["errors"]) and r["plan"]["E1"]["misp"]["status"] == "unavailable", r)
W.misp_status = 200
r = run()
check("M4 MISP back: the section is added on the next run", "**MISP context**" in alerts_for("1.2.3.4")[0]["description"] and r["errors"] == [], r)
good = alerts_for("1.2.3.4")[0]["description"].split("\n\n**MISP context**", 1)[1]
W.misp_status = 500
W.engine = [fw_alert("E1", count=60, last=BASE + 90000)]
r = run()
d = alerts_for("1.2.3.4")[0]["description"]
check("M4 update while MISP is down: engine fields refresh, the old context section is kept verbatim",
      "Alarms in the monitor window: 60" in d and d.endswith(good) and any("misp query failed" in e for e in r["errors"]), d[-200:])

# M5 network failure (nothing listening) is an error entry, not a crash
reset()
W.engine = [fw_alert("E1")]
r = run(misp_url="http://127.0.0.1:9")
check("M5 MISP unreachable: alert still written, error names the failure type",
      len(r["created"]) == 1 and any("misp query failed (" in e and "status" not in e for e in r["errors"]), r)

# M6 MISP credentials missing: one visible error, alerts still written
reset()
W.engine = [fw_alert("E1"), fw_alert("E2", key="5.6.7.8")]
no_cred = SRC.replace('MISP_NODE = "misp_key"', 'MISP_NODE = "http_9"')
r = run(src=no_cred)
check("M6 missing MISP credentials: one error, both alerts written, MISP never called",
      sum("misp credentials not found" in e for e in r["errors"]) == 1 and len(W.alerts) == 2 and W.misp_requests == [], r)

# M7 context stays within 2 KB with many events and tags
reset()
W.engine = [fw_alert("E1")]
W.misp_fn = lambda v: [mattr(str(i), "ip-dst", str(1000 + i), "event %d " % i + "x" * 100, tags=tuple("tag-%d-%s" % (i, "y" * 40) for i in range(5)),
                             comment="comment %d" % i) for i in range(60)]
run()
d = alerts_for("1.2.3.4")[0]["description"]
sec = "**MISP context**" + d.split("**MISP context**", 1)[1]
check("M7 context bounded to 2 KB, newest events first, cut is announced",
      len(sec.encode()) <= 2048 and "#1059" in sec and re.search(r"\+\d+ more", sec), (len(sec.encode()), sec[:300]))

# M8 closed alerts without new activity cost no MISP query
reset()
W.engine = [fw_alert("E1")]
run()
alerts_for("1.2.3.4")[0]["stage"] = "Closed"
W.misp_requests.clear()
r = run()
check("M8 skipped closed alert: no MISP query", r["skipped_closed"] == ["E1"] and W.misp_requests == [], r)
W.engine = [fw_alert("E1", count=70, last=BASE + 99000)]
r = run()
check("M8 recreated alert gets its own context", len(r["recreated"]) == 1 and "**MISP context**" in alerts_for("1.2.3.4")[1]["description"] and len(W.misp_requests) == 1, r)

# M9 dry run: MISP is read, nothing is written
reset()
W.engine = [fw_alert("E1")]
r = run(dry=True)
check("M9 dry run queries MISP read-only and plans the context", W.alerts == {} and len(W.misp_requests) == 1 and r["plan"]["E1"]["misp"]["status"] == "ok", r)

# M10 decay agrees with the overrides: an attribute for another model never counts
reset()
W.engine = [fw_alert("E1")]
W.misp_fn = lambda v: [mattr("1", "ip-dst", "7", "e", decayed=True, score=0.3, model_id="2")]
run()
d = alerts_for("1.2.3.4")[0]["description"]
check("M10 only the configured decaying model is reported", "- Decay (" not in d, d[-300:])


# M11 a rejected key is diagnosable from the output without revealing the key
reset()
W.engine = [fw_alert("E1")]
W.misp_status = 403
r = run()
e = next((e for e in r["errors"] if "misp query failed" in e), "")
check("M11 error carries MISP's own message and the shape of the key, never the key",
      "status 403" in e and "Authentication failed" in e and "Authorization length 7" in e and "MISPKEY" not in json.dumps(r), r["errors"])
check("M11 the output names the credential node in use", r.get("misp_node") == "misp_key", r.get("misp_node"))
bad_key = SRC.replace('"Authorization: MISPKEY"', '"Authorization: MISPKEY"')
class SdkBadKey(Sdk):
    def __init__(self):
        super().__init__()
        for a in self.full_execution["workflow"]["actions"]:
            if a["label"] == "misp_key":
                a["parameters"][0]["value"] = 'Authorization: "MISPKEY" '
_orig_sdk = Sdk
Sdk = SdkBadKey
r = run()
Sdk = _orig_sdk
e = next((e for e in r["errors"] if "misp query failed" in e), "")
check("M11 a quoted key is flagged in the error text", "has quote" in e and "MISPKEY" not in e, r["errors"])

# T14 hygiene
reset()
W.engine = [fw_alert()]
r = run()
text = json.dumps(r)
check("T14 output carries no credentials", "Bearer" not in text and "MISPKEY" not in text and '"p"' not in text and "password" not in text.lower(), text[:200])
check("T14 no comment endpoint, no case-folding calls, no cache use, no secrets in the code",
      not re.search(r"/comment|\.lower\(|\.upper\(|casefold|get_cache|set_cache|api[_-]?key\s*=", SRC), "")
check("T14 DRY_RUN ships as True", SRC.count("DRY_RUN = True") == 1)
check("T14 only GET to the alerting API, ACTIVE and ACKNOWLEDGED requested", all(g.startswith("/_plugins/_alerting/monitors/alerts?") and ("alertState=ACTIVE" in g or "alertState=ACKNOWLEDGED" in g) for g in W.gets) and len(W.gets) == 2, W.gets)

# ---------------------------------------------------------------------------
# H: hash monitors (v1.4)
# ---------------------------------------------------------------------------
H256 = "15cd209c995b7d3009c91ca40892d5b8f1fb162f3e5f10716642ea278e8e0d7b"
HMD5 = "040194d8b98280c088c5b435eda3dd1f"
HSHA1 = "a80c0c7fa18b61b33f34ebdfa6b5927dc6344fa8"
HIMP = "f34d5f2d4577ed6d9ceec516c1f5a744"   # an import hash value; no monitor handles it
IMG = "C:\\Windows\\System32\\cmd.exe"
PAR = "C:\\Program Files (x86)\\ossec-agent\\wazuh-agent.exe"


def hash_alert(aid, monitor, key, count=59, last=BASE + 5000, agent=(("CLT601", 59),), state="ACTIVE", **extra):
    lists = dict(rule=[("92052", count)], event=[("1", count)], image=[(IMG, count)], parent=[(PAR, count)],
                 ids=[("1792499837.43550994", 1), ("1792499320.43086261", 1)])
    lists.update(extra)
    return eng(aid, monitor, key, count, BASE, last, agent=agent, state=state, **lists)


# H1 a SHA256 alert end to end
reset()
W.engine = [hash_alert("H1", "ti-match-hash-sha256-endpoint", H256)]
r = run()
a = alerts_for(H256)[0] if alerts_for(H256) else {}
check("H1 one alert created, no errors", len(r["created"]) == 1 and r["errors"] == [], r)
check("H1 title keeps the pattern; the indicator is the full hash",
      a.get("title") == "Threat Activity Detected (%s, misp-hash-t1, CLT601)" % H256, a.get("title"))
check("H1 observable is the hash with type hash", [(o["dataType"], o["data"]) for o in a.get("observables", [])] == [("hash", H256)], a.get("observables"))
check("H1 tags carry indicator, engine alert, monitor and hash type",
      {"ioc:" + H256, "engine-alert:H1", "monitor:ti-match-hash-sha256-endpoint", "hash-type:sha256"} <= set(a.get("tags", [])), a.get("tags"))
check("H1 the observable carries the hash type tag too", "hash-type:sha256" in (a.get("observables") or [{}])[0].get("tags", []), a.get("observables"))
check("H1 sourceRef is the engine alert id, date the first seen", a.get("sourceRef") == "H1" and a.get("date") == BASE, a)
d = a.get("description", "")
check("H1 description header names the hash type and the list",
      d.splitlines()[0] == "**Threat Activity Detected** | SHA256 hash `%s` | source misp-hash-t1" % H256 if d else False, d[:200])
for line in ("- Process: " + IMG + " (59)", "- Parent process: " + PAR + " (59)", "- Event ID: 1 (59)",
             "- Reported by: CLT601 (59)", "- Rules: 92052 (59)", "- Match side: SHA256 (Sysmon hashes field)",
             "- Alarm IDs (latest 2): 1792499837.43550994, 1792499320.43086261"):
    check("H1 description line: " + line[:50], line in d.splitlines(), d)
check("H1 nothing written to comments", W.comments == [])

# H2 every hash monitor is accepted and labelled
for mon, htype, key, label in (("ti-match-hash-sha256-endpoint", "sha256", H256, "SHA256 hash"), ("ti-match-hash-md5-endpoint", "md5", HMD5, "MD5 hash"),
                               ("ti-match-hash-sha1-endpoint", "sha1", HSHA1, "SHA1 hash")):
    reset()
    W.engine = [hash_alert("X", mon, key)]
    r = run()
    al = alerts_for(key)
    ok = len(al) == 1 and r["ignored_monitor"] == 0 and r["errors"] == []
    check("H2 %s: accepted, one alert, no errors" % mon, ok, r)
    if al:
        a = al[0]
        check("H2 %s: hash-type tag and observable type" % mon, "hash-type:" + htype in a["tags"] and a["observables"][0]["dataType"] == "hash", a["tags"])
        check("H2 %s: header label and list" % mon, ("| %s `%s` | source misp-hash-t1" % (label, key)) in a["description"].splitlines()[0], a["description"][:160])
        check("H2 %s: no other hash type tag" % mon, [t for t in a["tags"] if t.startswith("hash-type:")] == ["hash-type:" + htype], a["tags"])

# H3 IP and domain alerts are unchanged: no hash tag, no hash-only detail lines
reset()
W.engine = [fw_alert(), eng("E2", "ti-match-domain-dns-query", "ioc-test.example", 3, BASE, BASE + 1000, agent=(("CLT601", 3),), rule=[("100322", 3)])]
run()
for ind in ("1.2.3.4", "ioc-test.example"):
    a = alerts_for(ind)[0]
    check("H3 %s alert has no hash tag and no hash-only lines" % ind,
          not any(t.startswith("hash-type:") for t in a["tags"]) and "Parent process" not in a["description"] and "Event ID" not in a["description"]
          and not any(t.startswith("hash-type:") for t in a["observables"][0]["tags"]), a["tags"])

# H4 the title stays within 256 bytes and keeps the whole hash
reset()
agents = tuple(("HOST-%03d" % i, 100 - i) for i in range(60))
W.engine = [hash_alert("H4", "ti-match-hash-sha256-endpoint", H256, agent=agents)]
run()
t = alerts_for(H256)[0]["title"]
check("H4 hash title within 256 bytes, whole hash kept, cut announced", len(t.encode()) <= 256 and H256 in t and "HOST-000" in t and re.search(r" \+\d+\)$", t), t)

# H5 MISP context for a hash: queried by value, no decay line when MISP gives no decay score
reset()
W.engine = [hash_alert("H5", "ti-match-hash-sha256-endpoint", H256)]
W.misp_fn = lambda v: [dict(mattr("9", "sha256", "31", "Malware sample", cat="Payload delivery"), decay_score=[]),
                       dict(mattr("10", "filename|sha256", "31", "Malware sample", cat="Payload delivery"), decay_score=[])]
r = run()
d = alerts_for(H256)[0]["description"]
check("H5 MISP is queried with the hash value", len(W.misp_requests) == 1 and W.misp_requests[0][0]["value"] == H256, W.misp_requests)
check("H5 context lists the attribute types of the hash", "- Attributes: sha256 (1), filename|sha256 (1) | Category: Payload delivery" in d.splitlines(), d[-300:])
check("H5 no decay line when no decay score is returned", "- Decay (" not in d and r["plan"]["H5"]["misp"] == {"status": "ok", "attributes": 2}, r["plan"])

# H6 an unknown hash monitor is ignored
reset()
W.engine = [hash_alert("U1", "ioc-hash-sha512-t1", "a" * 128), hash_alert("U2", "ioc-hash-sha256-t1-test", H256)]
r = run()
check("H6 monitors outside the allow-list are ignored, nothing written", r["ignored_monitor"] == 2 and W.alerts == {} and r["errors"] == [], r)

# H7 closed hash alert: new activity opens a new alert that keeps the hash type
reset()
W.engine = [hash_alert("H7", "ti-match-hash-sha256-endpoint", H256)]
run()
alerts_for(H256)[0]["stage"] = "Closed"
W.engine = [hash_alert("H7", "ti-match-hash-sha256-endpoint", H256, count=60, last=BASE + 90000)]
r = run()
al = alerts_for(H256)
check("H7 recreated hash alert keeps the hash type and the engine id", len(al) == 2 and len(r["recreated"]) == 1
      and "hash-type:sha256" in al[1]["tags"] and al[1]["sourceRef"] == "H7|%d" % (BASE + 90000), [a["tags"] for a in al])

# H8 details stay within 2 KB for a hash alert with many processes
reset()
many = lambda p, n: [("%s-%03d-" % (p, i) + "x" * 40, 1) for i in range(n)]
W.engine = [hash_alert("H8", "ti-match-hash-sha256-endpoint", H256, image=many("img", 20), parent=many("par", 20))]
run()
desc = alerts_for(H256)[0]["description"]
block = desc.split("**Details**\n\n", 1)[1].split("\n\n**MISP context**")[0]
check("H8 hash details block within 2 KB", len(block.encode()) <= 2048, len(block.encode()))
check("H8 short lists survive the cut", "- Event ID: 1 (59)" in block and "- Reported by: CLT601 (59)" in block and "- Rules: 92052 (59)" in block, block[:300])

# H9 an engine alert without the hash-only sub-aggregations adds no empty lines
reset()
W.engine = [eng("H9", "ti-match-hash-md5-endpoint", HMD5, 2, BASE, BASE + 5, agent=(("SRV202", 2),), rule=[("100170", 2)])]
run()
d = alerts_for(HMD5)[0]["description"]
check("H9 missing sub-aggregations produce no Parent process or Event ID line", "Parent process" not in d and "Event ID" not in d and "- Rules: 100170 (2)" in d.splitlines(), d)

# H10 dry run plans the hash alert and writes nothing
reset()
W.engine = [hash_alert("H10", "ti-match-hash-md5-endpoint", HMD5)]
r = run(dry=True)
check("H10 dry run plans the md5 alert, writes nothing",
      W.alerts == {} and r["plan"]["H10"]["action"] == "create" and r["plan"]["H10"]["indicator"] == HMD5
      and r["plan"]["H10"]["title"] == "Threat Activity Detected (%s, misp-hash-t1, CLT601)" % HMD5, r)

# H11 version and configuration
check("H11 version is 2.0 and exactly three hash monitors are configured with the same list",
      'VERSION = "2.0"' in SRC and len(re.findall(r'"source": "misp-hash-t1"', SRC)) == 3 and len(re.findall(r'"htype": "', SRC)) == 3, "")

# H12 IMPHASH is not mirrored: an engine alert of an imphash monitor is ignored, nothing is written
reset()
W.engine = [hash_alert("I1", "ioc-hash-imphash-t1", HIMP)]
r = run()
check("H12 an imphash monitor alert is ignored, nothing written, no error",
      r["ignored_monitor"] == 1 and W.alerts == {} and r["errors"] == [] and "imphash" not in SRC, r)

# ---------------------------------------------------------------------------
# B: heartbeat (v1.6, unchanged in v1.7 and v1.8)
# ---------------------------------------------------------------------------
HB_PATH = "/ioc-reader-heartbeat/_doc/reader"
HB_KEYS = {"last_run", "version", "ok", "critical_errors", "errors", "alerts_seen", "created", "updated", "recreated"}

# B1 a live run writes exactly one heartbeat document with the expected shape and credentials
reset()
W.engine = [fw_alert()]
t_before = time.time()
r = run()
t_after = time.time()
check("B1 exactly one heartbeat PUT to the fixed document id", len(W.hb) == 1 and W.hb[0][0] == HB_PATH, W.hb)
doc = W.hb[0][1] if W.hb else {}
check("B1 document has exactly the agreed fields", set(doc) == HB_KEYS, sorted(doc))
check("B1 ok true, version 2.0, counts match the run",
      doc.get("ok") is True and doc.get("version") == "2.0" and doc.get("critical_errors") == 0 and doc.get("alerts_seen") == 1
      and doc.get("created") == 1 and doc.get("updated") == 0 and doc.get("recreated") == 0 and doc.get("errors") == 0, doc)
try:
    lr = datetime.strptime(doc.get("last_run", ""), "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()
except ValueError:
    lr = 0
check("B1 last_run is the current UTC time in ISO milliseconds", t_before - 2 <= lr <= t_after + 2, doc.get("last_run"))
check("B1 heartbeat uses the indexer credentials (Basic auth)", W.hb_auth == "Basic " + base64.b64encode(b"u:p").decode(), W.hb_auth)
check("B1 output reports the heartbeat", r["heartbeat"] == {"written": True, "status": 201, "ok": True}, r["heartbeat"])

# B2 the heartbeat is the LAST request of the run, after the TheHive writes
check("B2 heartbeat comes after the create", [e[0] for e in W.events] == ["create", "hb"], W.events)
reset()
W.engine = [fw_alert()]
run()
W.engine = [fw_alert(count=99, last=BASE + 99000)]
W.events.clear()
run()
check("B2 heartbeat comes after the update", [e[0] for e in W.events] == ["patch", "hb"], W.events)

# B3 dry run writes no heartbeat
reset()
W.engine = [fw_alert()]
r = run(dry=True)
check("B3 dry run: no PUT at all, output says why", W.hb == [] and [e for e in W.events if e[0] == "hb"] == []
      and r["heartbeat"] == {"written": False, "reason": "dry run"}, r["heartbeat"])

# B4 no engine alerts: the heartbeat is still written (it proves the reader runs, not that something matched)
reset()
r = run()
check("B4 quiet run still writes an ok heartbeat", len(W.hb) == 1 and W.hb[0][1]["ok"] is True and W.hb[0][1]["alerts_seen"] == 0, W.hb)

# B5 MISP trouble does not make the heartbeat unhealthy
reset()
W.engine = [fw_alert()]
W.misp_status = 500
r = run()
check("B5 MISP failure: errors recorded and counted, heartbeat still ok",
      r["errors"] != [] and W.hb[0][1]["ok"] is True and W.hb[0][1]["critical_errors"] == 0
      and W.hb[0][1]["errors"] == len(r["errors"]), (r["errors"], W.hb))

# B6 Alerting API failure makes it unhealthy, the heartbeat is still written
reset()
W.engine_status = 403
r = run()
check("B6 Alerting API failure: heartbeat written with ok false", len(W.hb) == 1 and W.hb[0][1]["ok"] is False and W.hb[0][1]["critical_errors"] >= 1, W.hb)

# B7 TheHive query failure
reset()
W.engine = [fw_alert()]
W.query_status = 500
r = run()
check("B7 TheHive query failure: ok false", len(W.hb) == 1 and W.hb[0][1]["ok"] is False and W.hb[0][1]["critical_errors"] == 1, (W.hb, r["errors"]))

# B8 TheHive update failure
reset()
W.engine = [fw_alert()]
run()
W.engine = [fw_alert(count=99, last=BASE + 99000)]
W.patch_fail = True
W.hb.clear()
r = run()
check("B8 TheHive update failure: ok false", len(W.hb) == 1 and W.hb[0][1]["ok"] is False and W.hb[0][1]["critical_errors"] == 1, (W.hb, r["errors"]))

# B9 TheHive create failure
reset()
W.engine = [fw_alert()]
W.create_fail = True
r = run()
check("B9 TheHive create failure: ok false", len(W.hb) == 1 and W.hb[0][1]["ok"] is False and W.hb[0][1]["critical_errors"] == 1, (W.hb, r["errors"]))

# B10 a refused heartbeat write is reported and does not stop the run or the TheHive work
reset()
W.engine = [fw_alert()]
W.hb_status = 403
r = run()
check("B10 refused heartbeat: error reported, TheHive alert still written, not marked written",
      "heartbeat write failed (status 403)" in r["errors"] and len(r["created"]) == 1 and r["heartbeat"]["written"] is False
      and r["heartbeat"]["status"] == 403, r)

# B11 a dropped connection on the heartbeat write is caught
reset()
W.engine = [fw_alert()]
W.hb_drop = True
r = run()
check("B11 dropped heartbeat connection: no crash, status 0 reported",
      "heartbeat write failed (status 0)" in r["errors"] and len(r["created"]) == 1 and r["heartbeat"]["status"] == 0, r)

# B12 missing credentials: nothing is written, including the heartbeat
reset()
W.engine = [fw_alert()]
r = run(src=SRC.replace('INDEXER_NODE = "http_1"', 'INDEXER_NODE = "http_9"'))
check("B12 missing credentials: no heartbeat, no TheHive write, error reported",
      W.hb == [] and W.alerts == {} and any("credentials not found" in e for e in r["errors"]), r)

# B13 the same document is overwritten every run, no new document per run
reset()
run()
run()
run()
check("B13 three runs, three PUTs, one and the same path", len(W.hb) == 3 and {p for p, _ in W.hb} == {HB_PATH}, [p for p, _ in W.hb])

# B14 a run that writes nothing (closed alert, nothing newer) still writes the heartbeat
reset()
W.engine = [fw_alert()]
run()
for a in W.alerts.values():
    a["stage"] = "Closed"
W.hb.clear()
r = run()
check("B14 skipped-closed run still writes an ok heartbeat", len(r["skipped_closed"]) == 1 and len(W.hb) == 1 and W.hb[0][1]["ok"] is True, r)

# B15 the run time budget does not suppress the heartbeat and is not a critical error
reset()
W.engine = [fw_alert()]
r = run(src=SRC.replace("MAX_RUN_SECONDS = 50", "MAX_RUN_SECONDS = -1"))
check("B15 budget reached: heartbeat written, ok stays true",
      any("run time budget reached" in e for e in r["errors"]) and len(W.hb) == 1 and W.hb[0][1]["ok"] is True, r)

# B16 configuration and hygiene
check("B16 heartbeat index and id are the agreed constants, written once in the code",
      'HEARTBEAT_INDEX = "ioc-reader-heartbeat"' in SRC and 'HEARTBEAT_ID = "reader"' in SRC and SRC.count("write_heartbeat(") == 2, "")
reset()
W.engine = [fw_alert()]
r = run()
check("B16 output still carries no credentials", "password" not in json.dumps(r).lower() and "Basic" not in json.dumps(r), r["heartbeat"])

# ---------------------------------------------------------------------------
# F: firewall feed-block monitors (v1.7): an address dropped because it is on an external threat-feed
# alias is not a MISP match, so it is labelled differently and never looked up in MISP
# ---------------------------------------------------------------------------
FEED = "1.14.3.170"


def feed_alert(aid, monitor, key=FEED, count=27, last=BASE + 5000, state="ACTIVE"):
    return eng(aid, monitor, key, count, BASE, last, agent=(("OPNsense", count),), state=state,
               action=[("block", count)], proto=[("tcp", count)], port=[("80", count)],
               src=[("10.1.60.10", count)], rule=[("100360", count)], ids=[("1795178647.606", 1)])


# F1 destination feed block: own source label, feed-block tag, no MISP tags, no MISP lookup
reset()
W.engine = [feed_alert("F1", "ioc-fw-feed-block-dst")]
r = run()
a = alerts_for(FEED)[0] if alerts_for(FEED) else {}
check("F1 one alert created, no errors", len(r["created"]) == 1 and r["errors"] == [], r)
check("F1 title carries the feed-block source label",
      a.get("title") == "Threat Activity Detected (%s, opnsense-feed-block, OPNsense)" % FEED, a.get("title"))
check("F1 tags: feed-block, indicator, engine alert, monitor; no misp-ioc and no tier1",
      {"feed-block", "ioc:" + FEED, "engine-alert:F1", "monitor:ioc-fw-feed-block-dst"} <= set(a.get("tags", []))
      and "misp-ioc" not in a.get("tags", []) and "tier1" not in a.get("tags", []), a.get("tags"))
o = (a.get("observables") or [{}])[0]
check("F1 observable is the ip, labelled as a feed block, tagged feed-block only",
      (o.get("dataType"), o.get("data")) == ("ip", FEED) and o.get("message") == "Threat feed block (OPNsense alias)"
      and "feed-block" in o.get("tags", []) and "misp-ioc" not in o.get("tags", []) and "tier1" not in o.get("tags", []), o)
check("F1 no MISP query was made and the description has no MISP context section",
      W.misp_requests == [] and "**MISP context**" not in a.get("description", ""), W.misp_requests)
check("F1 plan says MISP is not applicable", r["plan"]["F1"]["misp"] == {"status": "not applicable (feed block)", "attributes": None}, r["plan"])
d = a.get("description", "")
for line in ("- Action: block (27)", "- Rules: 100360 (27)", "- Match side: destination", "- Source IP: 10.1.60.10 (27)"):
    check("F1 description line: " + line, line in d.splitlines(), d)
check("F1 description header names the feed-block source", "source opnsense-feed-block" in d.splitlines()[0], d[:200])

# F2 source side feed block
reset()
W.engine = [feed_alert("F2", "ioc-fw-feed-block-src")]
r = run()
a = alerts_for(FEED)[0] if alerts_for(FEED) else {}
check("F2 source side: accepted, labelled, no MISP lookup",
      len(r["created"]) == 1 and r["errors"] == [] and "feed-block" in a.get("tags", []) and "misp-ioc" not in a.get("tags", [])
      and "- Match side: source" in a.get("description", "").splitlines() and W.misp_requests == [], r)

# F3 the same address in a MISP monitor and a feed monitor stays two alerts with their own labels
reset()
W.engine = [fw_alert("E1", key=FEED), feed_alert("F3", "ioc-fw-feed-block-dst")]
run()
al = alerts_for(FEED)
by = {x["sourceRef"]: x for x in al}
check("F3 MISP match and feed block for one address are two alerts with their own labels",
      len(al) == 2 and "tier1" in by["E1"]["tags"] and "misp-ioc" in by["E1"]["tags"] and "feed-block" not in by["E1"]["tags"]
      and "feed-block" in by["F3"]["tags"] and "tier1" not in by["F3"]["tags"], [x["tags"] for x in al])
check("F3 only the MISP alert was looked up in MISP", len(W.misp_requests) == 1, W.misp_requests)

# F4 update and closed handling work the same for a feed alert and never query MISP
reset()
W.engine = [feed_alert("F4", "ioc-fw-feed-block-dst")]
run()
W.engine = [feed_alert("F4", "ioc-fw-feed-block-dst", count=30, last=BASE + 65000)]
r = run()
check("F4 count change patches description and summary only, no MISP query",
      W.patches[-1][1] == ["description", "summary"] and W.misp_requests == [] and "**MISP context**" not in alerts_for(FEED)[0]["description"], W.patches)
alerts_for(FEED)[0]["stage"] = "Closed"
W.engine = [feed_alert("F4", "ioc-fw-feed-block-dst", count=31, last=BASE + 90000)]
r = run()
al = alerts_for(FEED)
check("F4 new activity after closure opens a new feed-block alert, still no MISP query",
      len(r["recreated"]) == 1 and len(al) == 2 and "feed-block" in al[1]["tags"] and W.misp_requests == [], [x["tags"] for x in al])

# F5 MISP down does not touch a feed alert
reset()
W.engine = [feed_alert("F5", "ioc-fw-feed-block-dst")]
W.misp_status = 500
r = run()
check("F5 MISP failure is irrelevant for a feed alert: no error, heartbeat ok", r["errors"] == [] and W.hb[0][1]["ok"] is True, r["errors"])

# F6 configuration: both feed monitors configured with the same label, TI match monitors untouched
check("F6 two feed monitors share one source label and are flagged as feed",
      len(re.findall(r'"source": "opnsense-feed-block"', SRC)) == 2 and len(re.findall(r'"feed": True', SRC)) == 2
      and '"ti-match-ip-firewall-destination": {' in SRC and '"ti-match-ip-firewall-source": {' in SRC, "")

# F7 dry run plans the feed alert and writes nothing
reset()
W.engine = [feed_alert("F7", "ioc-fw-feed-block-src")]
r = run(dry=True)
check("F7 dry run plans a create with the feed-block title, writes nothing, no MISP query",
      W.alerts == {} and r["plan"]["F7"]["action"] == "create" and "opnsense-feed-block" in r["plan"]["F7"]["title"] and W.misp_requests == [], r)

# ---------------------------------------------------------------------------
# S: source labels from the rule groups of the bucket (v1.8): one monitor per indicator type covers every
# threat source; an indicator listed by two sources stays one alert that names both
# ---------------------------------------------------------------------------
def dom_alert(aid, key, groups, rules=(("100320", 1),), count=1, last=BASE + 1000, state="ACTIVE"):
    return eng(aid, "ti-match-domain-dns-query", key, count, BASE, last, agent=(("CLT601", count),), state=state,
               rule=list(rules), groups=[(g, count) for g in groups])


# S1 MISP tier 1 and sgb-feed for one name: one alert naming both, MISP context added
reset()
W.engine = [dom_alert("S1", "both.example", ("ioc_multi_source", "misp_ioc_domain_t1", "sgb_feed_domain"), rules=(("100374", 1),))]
r = run()
al = alerts_for("both.example")
a = al[0] if al else {}
check("S1 one alert, title names both sources (Splunk threat_source_id)",
      len(al) == 1 and a.get("title") == "Threat Activity Detected (both.example, misp-domain-t1+sgb-feed-domain, CLT601)", a.get("title"))
check("S1 description header names both sources", "source misp-domain-t1+sgb-feed-domain" in a.get("description", "").splitlines()[0], a.get("description", "")[:200])
check("S1 tags: misp-ioc, tier1 and sgb-feed", {"misp-ioc", "tier1", "sgb-feed"} <= set(a.get("tags", [])) and "tier2" not in a.get("tags", []), a.get("tags"))
check("S1 observable message names both", (a.get("observables") or [{}])[0].get("message") == "MISP IOC (tier 1) + sgb-feed IOC", a.get("observables"))
check("S1 MISP queried once, context present", len(W.misp_requests) == 1 and "**MISP context**" in a.get("description", ""), W.misp_requests)
check("S1 plan lists the sources", r["plan"]["S1"]["sources"] == ["misp-domain-t1", "sgb-feed-domain"], r["plan"]["S1"])

# S2 sgb-feed only: own label and tag, no MISP tags, no MISP lookup, no error
reset()
W.engine = [dom_alert("S2", "sgbonly.example", ("sgb_feed_domain",), rules=(("100371", 1),))]
r = run()
a = alerts_for("sgbonly.example")[0] if alerts_for("sgbonly.example") else {}
check("S2 title carries the sgb-feed label", a.get("title") == "Threat Activity Detected (sgbonly.example, sgb-feed-domain, CLT601)", a.get("title"))
check("S2 tags: sgb-feed, no misp-ioc, no tier", "sgb-feed" in a.get("tags", []) and not {"misp-ioc", "tier1", "tier2"} & set(a.get("tags", [])), a.get("tags"))
o = (a.get("observables") or [{}])[0]
check("S2 observable says sgb-feed IOC and carries the same tags", o.get("message") == "sgb-feed IOC" and o.get("tags") == ["sgb-feed"], o)
check("S2 no MISP query, no context section, plan says why",
      W.misp_requests == [] and "**MISP context**" not in a.get("description", "")
      and r["plan"]["S2"]["misp"] == {"status": "not applicable (no MISP match)", "attributes": None} and r["errors"] == [], r)

# S3 sgb-feed and MISP tier 2: both named, sgb-feed first, tier2 tag, MISP queried
reset()
W.engine = [dom_alert("S3", "t2.example", ("sgb_feed_domain", "misp_ioc_domain_t2", "ioc_multi_source"), rules=(("100390", 1),))]
r = run()
a = alerts_for("t2.example")[0] if alerts_for("t2.example") else {}
check("S3 title: sgb-feed then MISP tier 2", "t2.example, sgb-feed-domain+misp-domain-t2, CLT601" in a.get("title", ""), a.get("title"))
check("S3 tags: misp-ioc, tier2, sgb-feed; no tier1", {"misp-ioc", "tier2", "sgb-feed"} <= set(a.get("tags", [])) and "tier1" not in a.get("tags", []), a.get("tags"))
check("S3 MISP queried", len(W.misp_requests) == 1, W.misp_requests)

# S4 a bucket without the groups sub-aggregation keeps the monitor label (v1.7 behaviour)
reset()
W.engine = [eng("S4", "ti-match-domain-dns-query", "old.example", 2, BASE, BASE + 5, agent=(("CLT601", 2),), rule=[("100320", 2)])]
r = run()
a = alerts_for("old.example")[0]
check("S4 no groups: monitor label, misp-ioc and tier1, MISP queried",
      "old.example, misp-domain-t1, CLT601" in a["title"] and {"misp-ioc", "tier1"} <= set(a["tags"]) and len(W.misp_requests) == 1, (a["title"], a["tags"]))

# S5 a source added later (catalog fallback rule 100379): labelled other-source, no MISP lookup
reset()
W.engine = [dom_alert("S5", "new.example", ("misp_ioc_domain_script", "ioc_domain_other_source"), rules=(("100379", 1),))]
r = run()
a = alerts_for("new.example")[0]
check("S5 other source: label, tag and message", "new.example, other-source, CLT601" in a["title"] and "other-source" in a["tags"]
      and a["observables"][0]["message"] == "IOC (other source)" and W.misp_requests == [], (a["title"], a["tags"]))

# S6 groups that name no threat source fall back to the monitor label
reset()
W.engine = [dom_alert("S6", "odd.example", ("windows", "sysmon"))]
run()
check("S6 unrelated groups only: monitor label kept", "odd.example, misp-domain-t1, CLT601" in alerts_for("odd.example")[0]["title"], alerts_for("odd.example")[0]["title"])

# S7 firewall: sgb-feed only and MISP+sgb-feed in the destination monitor
reset()
W.engine = [eng("S7", "ti-match-ip-firewall-destination", "1.80.218.75", 3, BASE, BASE + 9, rule=[("100382", 3)], action=[("pass", 3)],
                groups=[("sgb_feed_ip", 3), ("ioc_dir_dst", 3)]),
            eng("S8", "ti-match-ip-firewall-destination", "1.12.37.113", 2, BASE, BASE + 9, rule=[("100394", 2)], action=[("pass", 2)],
                groups=[("ioc_multi_source", 2), ("misp_ioc_fw_t1", 2), ("sgb_feed_ip", 2), ("ioc_dir_dst", 2)])]
run()
a1, a2 = alerts_for("1.80.218.75")[0], alerts_for("1.12.37.113")[0]
check("S7 firewall sgb-feed only: sgb-feed-ip label, no MISP", "1.80.218.75, sgb-feed-ip, OPNsense" in a1["title"] and "misp-ioc" not in a1["tags"], a1["title"])
check("S7 firewall MISP and sgb-feed: both named", "1.12.37.113, misp-ip-t1+sgb-feed-ip, OPNsense" in a2["title"] and {"tier1", "sgb-feed"} <= set(a2["tags"]), a2["title"])
check("S7 only the MISP-matched address was looked up", [b["value"] for b, _ in W.misp_requests] == ["1.12.37.113"], W.misp_requests)

# S8 the feed-block monitors ignore the groups: label stays opnsense-feed-block
reset()
fa = feed_alert("S9", "ioc-fw-feed-block-dst")
fa["agg_alert_content"]["bucket"]["groups"] = lst([("ioc_fw_block", 27), ("sgb_feed_ip", 27)])
W.engine = [fa]
run()
a = alerts_for(FEED)[0]
check("S8 feed-block alert keeps its label and tag even with groups present",
      "opnsense-feed-block" in a["title"] and a["tags"][0] == "feed-block" and "sgb-feed" not in a["tags"] and W.misp_requests == [], (a["title"], a["tags"]))

# S9 a second source appearing later updates the title of the open alert
reset()
W.engine = [dom_alert("S10", "grow.example", ("misp_ioc_domain_t1",), count=1)]
run()
W.engine = [dom_alert("S10", "grow.example", ("misp_ioc_domain_t1", "sgb_feed_domain"), count=2, last=BASE + 5000)]
r = run()
a = alerts_for("grow.example")[0]
check("S9 new source on an open alert: title patched, still one alert",
      len(alerts_for("grow.example")) == 1 and "misp-domain-t1+sgb-feed-domain" in a["title"] and "title" in W.patches[-1][1], (a["title"], W.patches))

# S10 MISP down: an sgb-feed-only alert has no MISP error at all
reset()
W.engine = [dom_alert("S11", "sgbonly2.example", ("sgb_feed_domain",))]
W.misp_status = 500
r = run()
check("S10 MISP failure does not touch an sgb-feed-only alert", r["errors"] == [] and len(r["created"]) == 1, r["errors"])

# S11 two groups that mean the same source are named once
reset()
W.engine = [eng("S12", "ti-match-ip-endpoint-network", "9.9.9.9", 2, BASE, BASE + 5, agent=(("CLT601", 2),), rule=[("100301", 2)],
                groups=[("misp_ioc_t1", 1), ("misp_ioc_fw_t1", 1)])]
run()
check("S11 one label per source", "9.9.9.9, misp-ip-t1, CLT601" in alerts_for("9.9.9.9")[0]["title"], alerts_for("9.9.9.9")[0]["title"])


# ---------------------------------------------------------------------------
# L: monitor rename (v1.9). The TI match monitors are named ti-match-<indicator>-<where it matched>; engine alerts that
# still carry the old name are read as the new monitor and keep updating the same TheHive alert (sourceRef = engine id).
OLD_NEW = (("ioc-fw-dst-t1", "ti-match-ip-firewall-destination"), ("ioc-fw-src-t1", "ti-match-ip-firewall-source"),
           ("ioc-sysmon-ip-t1", "ti-match-ip-endpoint-network"), ("ioc-domain-t1", "ti-match-domain-dns-query"),
           ("ioc-hash-sha256-t1", "ti-match-hash-sha256-endpoint"), ("ioc-hash-md5-t1", "ti-match-hash-md5-endpoint"),
           ("ioc-hash-sha1-t1", "ti-match-hash-sha1-endpoint"))

# L1 an engine alert under the old name is mirrored exactly like one under the new name
for old, new in OLD_NEW:
    reset()
    W.engine = [eng("L1", old, "1.2.3.4", 2, BASE, BASE + 5, agent=(("OPNsense", 2),), rule=[("100330", 2)])]
    r_old = run(dry=True)
    reset()
    W.engine = [eng("L1", new, "1.2.3.4", 2, BASE, BASE + 5, agent=(("OPNsense", 2),), rule=[("100330", 2)])]
    r_new = run(dry=True)
    check("L1 %s is read as %s (same plan, not ignored)" % (old, new),
          r_old["ignored_monitor"] == 0 and r_new["ignored_monitor"] == 0 and r_old["plan"]["L1"]["title"] == r_new["plan"]["L1"]["title"]
          and r_old["plan"]["L1"]["sources"] == r_new["plan"]["L1"]["sources"], (r_old["plan"], r_new["plan"]))

# L2 same engine alert seen first under the old name, then under the new one: still ONE TheHive alert, updated
reset()
W.engine = [fw_alert("L2", count=3, monitor="ioc-fw-dst-t1")]
run()
W.engine = [fw_alert("L2", count=5, last=BASE + 9000, monitor="ti-match-ip-firewall-destination")]
r = run()
check("L2 rename mid-life: one TheHive alert, updated, nothing recreated",
      len(alerts_for("1.2.3.4")) == 1 and r["created"] == [] and r["recreated"] == [] and len(r["updated"]) == 1, r)

# L3 a new alert under the new name carries the new monitor tag
reset()
W.engine = [fw_alert("L3", monitor="ti-match-ip-firewall-destination")]
run()
check("L3 tag monitor:<new name>", "monitor:ti-match-ip-firewall-destination" in alerts_for("1.2.3.4")[0]["tags"], alerts_for("1.2.3.4")[0]["tags"])

# L4 configuration: every old name maps to a configured monitor, no old name is configured itself, no -t1 monitor name
check("L4 legacy map is complete and points at configured monitors",
      all(('"%s": "%s",' % (o, n)) in SRC and ('"%s": {' % n) in SRC and ('"%s": {' % o) not in SRC for o, n in OLD_NEW)
      and not re.search(r'^    "[a-z0-9-]*-t1": \{', SRC, re.M), "")

# L5 feed-block monitors keep their names
check("L5 feed-block monitor names unchanged", '"ioc-fw-feed-block-dst": {' in SRC and '"ioc-fw-feed-block-src": {' in SRC, "")


# ---------------------------------------------------------------------------
# V: hash sources named from the attribution documents (v2.0)
# ---------------------------------------------------------------------------
BASIC = "Basic " + base64.b64encode(b"u:p").decode()

# V1 a hash listed only by another source: its label, its tag, no MISP tags and no MISP query
reset()
W.hash_sources = {H256: ["opencti"]}
W.engine = [hash_alert("V1", "ti-match-hash-sha256-endpoint", H256)]
r = run()
a = alerts_for(H256)[0] if alerts_for(H256) else {}
check("V1 title names the other source", a.get("title") == "Threat Activity Detected (%s, opencti-hash, CLT601)" % H256, a.get("title"))
check("V1 tag ioc-source, no misp-ioc/tier1 tags", "ioc-source:opencti" in a.get("tags", []) and "misp-ioc" not in a.get("tags", [])
      and "tier1" not in a.get("tags", []), a.get("tags"))
check("V1 no MISP lookup, plan says not applicable", W.misp_requests == [] and r["plan"]["V1"]["misp"]["status"] == "not applicable (no MISP match)", r["plan"])
check("V1 observable message names the source", a.get("observables", [{}])[0].get("message") == "opencti IOC", a.get("observables"))
check("V1 no errors", r["errors"] == [] and r["critical_errors"] == 0, r["errors"])

# V2 the lookup request: slot index, type and lowercase value, reader credentials
q, auth = W.hash_requests[0] if W.hash_requests else ({}, None)
flt = q.get("query", {}).get("bool", {}).get("filter", [])
check("V2 attribution lookup by type and value with the reader's credentials",
      {"term": {"type": "sha256"}} in flt and {"term": {"members": H256}} in flt and auth == BASIC and q.get("_source") == ["source"], q)

# V3 listed by MISP and another source: both named, MISP first, MISP tags and context
reset()
W.hash_sources = {HMD5: ["zeta", "misp", "abuse"]}
W.engine = [hash_alert("V3", "ti-match-hash-md5-endpoint", HMD5)]
r = run()
a = alerts_for(HMD5)[0] if alerts_for(HMD5) else {}
check("V3 title names all sources, MISP first", a.get("title") == "Threat Activity Detected (%s, misp-hash-t1+abuse-hash+zeta-hash, CLT601)" % HMD5, a.get("title"))
check("V3 tags: misp-ioc, tier1 and one ioc-source tag per other source",
      {"misp-ioc", "tier1", "ioc-source:abuse", "ioc-source:zeta"} <= set(a.get("tags", [])), a.get("tags"))
check("V3 MISP is asked", len(W.misp_requests) == 1, W.misp_requests)

# V4 lookup refused (403): source unknown, non-critical error, MISP still asked, heartbeat ok
reset()
W.hash_status = 403
W.engine = [hash_alert("V4", "ti-match-hash-sha1-endpoint", HSHA1)]
r = run()
a = alerts_for(HSHA1)[0] if alerts_for(HSHA1) else {}
check("V4 label hash-source-unknown in title and tags", "hash-source-unknown" in a.get("title", "") and "hash-source-unknown" in a.get("tags", []), a)
check("V4 error recorded, not critical, heartbeat ok", any("hash source lookup failed (status 403)" in e for e in r["errors"])
      and r["critical_errors"] == 0 and r["heartbeat"].get("ok") is True, r)
check("V4 MISP context still requested", len(W.misp_requests) == 1, W.misp_requests)
check("V4 observable message says the source is unknown", a.get("observables", [{}])[0].get("message") == "IOC (source unknown)", a.get("observables"))

# V5 nothing found (value left the lists meanwhile): unknown, no error
reset()
W.hash_sources = {H256: []}
W.engine = [hash_alert("V5", "ti-match-hash-sha256-endpoint", H256)]
r = run()
check("V5 empty lookup: unknown label, no error", r["plan"]["V5"]["sources"] == ["hash-source-unknown"] and r["errors"] == [], r)

# V6 junk in the hits is ignored
reset()
W.hash_bad_hit = True
W.engine = [hash_alert("V6", "ti-match-hash-sha256-endpoint", H256)]
r = run()
check("V6 invalid source names are ignored", r["plan"]["V6"]["sources"] == ["hash-source-unknown"] and "<b>" not in json.dumps(W.alerts), r["plan"])

# V7 a source called misp-backup is not MISP
reset()
W.hash_sources = {H256: ["misp-backup"]}
W.engine = [hash_alert("V7", "ti-match-hash-sha256-endpoint", H256)]
r = run()
a = alerts_for(H256)[0] if alerts_for(H256) else {}
check("V7 misp-backup-hash is not treated as MISP", "misp-ioc" not in a.get("tags", []) and W.misp_requests == []
      and "ioc-source:misp-backup" in a.get("tags", []), a.get("tags"))

# V8 a second source appears later: the open alert's title is updated
reset()
W.engine = [hash_alert("V8", "ti-match-hash-sha256-endpoint", H256)]
run()
W.hash_sources = {H256: ["misp", "opencti"]}
r = run()
a = alerts_for(H256)[0] if alerts_for(H256) else {}
check("V8 title updated to name both sources", len(alerts_for(H256)) == 1 and a.get("title") == "Threat Activity Detected (%s, misp-hash-t1+opencti-hash, CLT601)" % H256
      and any(u["fields"] == ["description", "title"] for u in r["updated"]), (a.get("title"), r["updated"]))

# V9 IP, domain and feed-block alerts never ask the slot index
reset()
W.engine = [fw_alert("V9")]
run()
check("V9 no attribution lookup for non-hash alerts", W.hash_requests == [], W.hash_requests)

# V10 dry run still looks the source up (read only) and writes nothing
reset()
W.hash_sources = {HMD5: ["opencti"]}
W.engine = [hash_alert("V10", "ti-match-hash-md5-endpoint", HMD5)]
r = run(dry=True)
check("V10 dry run plans the named source, writes nothing", r["plan"]["V10"]["sources"] == ["opencti-hash"] and W.alerts == {}, r["plan"])

print("\n%d checks, %d failed" % (count[0], len(fails)))
sys.exit(1 if fails else 0)
