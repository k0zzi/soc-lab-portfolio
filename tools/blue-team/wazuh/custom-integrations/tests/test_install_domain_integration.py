import json, os, shutil, stat, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
INSTALLER = os.environ.get("INSTALL_DOMAIN_INTEGRATION", os.path.join(HERE, "..", "install_domain_integration.py"))
STANDALONE = os.path.join(HERE, "..", "custom-ioc-domain")
RULES_LIVE_IDS = ("100322", "100323", "100324", "100325", "100326", "100378", "100379")

CONF = """<ossec_config>
  <global><jsonout_output>yes</jsonout_output></global>
  <ruleset>
    <list>etc/lists/misp-domain-t1</list>
    <list>etc/lists/misp-domain-t2</list>
    <list>etc/lists/sgb-feed-domain-part1</list>
  </ruleset>
  <integration>
    <name>shuffle</name>
    <hook_url>http://10.1.30.11:3001/api/v1/hooks/webhook_SECRET</hook_url>
    <level>13</level>
  </integration>
</ossec_config>

<ossec_config>
  <localfile><location>/var/log/x</location></localfile>
</ossec_config>
"""
RULES = '<group name="local,">\n  <rule id="100160" level="3"><description>ATT&CK bare ampersand</description></rule>\n</group>'
LISTS = {"misp-domain-t1": "c2.badhost.net:hostname\nevil.com:domain\n",
         "misp-domain-t2": "raw.example.org:domain\n",
         "sgb-feed-domain-part1": "sgbonly.example:domain\n",
         "misp-ip-t1": "1.2.3.4:\n"}
CATALOG = {"misp": [("misp-ip-t1", "ip"), ("misp-domain-t1", "domain"), ("misp-domain-t2", "domain")],
           "sgb-feed-domain-part1": [("sgb-feed-domain-part1", "domain")]}


def mk_tree(conf=CONF, lists=LISTS, catalog=CATALOG):
    root = tempfile.mkdtemp() + "/ossec"
    for d in ("etc/rules", "etc/lists", "ruleset/rules", "integrations", "bin"):
        os.makedirs(root + "/" + d)
    os.makedirs(root + "/../bak")
    open(root + "/etc/ossec.conf", "w").write(conf); os.chmod(root + "/etc/ossec.conf", 0o660)
    open(root + "/etc/rules/local_rules.xml", "w").write(RULES); os.chmod(root + "/etc/rules/local_rules.xml", 0o640)
    open(root + "/ruleset/rules/0100.xml", "w").write('<group name="x"><rule id="100100" level="3"></rule></group>')
    for n, body in lists.items():
        open(root + "/etc/lists/" + n, "w").write(body)
    if catalog is not None:
        os.makedirs(root + "/etc/lists/ioc-feed-sync.d")
        for src, ls in catalog.items():
            doc = {"source": src, "lists": [{"list": l, "kind": k, "tier": "", "rank": 2} for l, k in ls]}
            open(root + "/etc/lists/ioc-feed-sync.d/%s.json" % src, "w").write(json.dumps(doc))
    fake = root + "/bin/wazuh-analysisd"
    open(fake, "w").write('#!/bin/sh\nif [ -f "%s/FAIL" ]; then echo "CRITICAL: Configuration error" >&2; exit 1; fi\nexit 0\n' % root)
    os.chmod(fake, 0o755)
    return root


def run(root, *extra):
    p = subprocess.run([sys.executable, INSTALLER, "--ossec-root", root, "--backup-dir", root + "/../bak"] + list(extra),
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def snap(root):
    return (open(root + "/etc/ossec.conf", "rb").read(), open(root + "/etc/rules/local_rules.xml", "rb").read())


fails = []
def check(name, cond, info=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(info)[:600]) if (info and not cond) else ""))
    if not cond: fails.append(name)


# I1 dry run
root = mk_tree(); s0 = snap(root)
rc, out = run(root, "--dry-run")
check("I1 dry run rc 0, nothing changed", rc == 0 and snap(root) == s0 and not os.path.exists(root + "/integrations/custom-ioc-domain") and not os.listdir(root + "/../bak"), out)

# I2 install
rc, out = run(root); print(out)
inst = root + "/integrations/custom-ioc-domain"
conf = open(root + "/etc/ossec.conf").read(); rules = open(root + "/etc/rules/local_rules.xml").read()
check("I2 install rc 0", rc == 0, out)
# a Windows checkout of the repository can carry CRLF line ends; the installed script always has LF
check("I2 installed script equals the standalone file (line ends normalised)", open(inst, "rb").read() == open(STANDALONE, "rb").read().replace(b"\r\n", b"\n"))
check("I2 script mode 750", stat.S_IMODE(os.stat(inst).st_mode) == 0o750)
check("I2 integration block once, inside the LAST ossec_config block", conf.count("<name>custom-ioc-domain</name>") == 1
      and conf.rfind("custom-ioc-domain") > conf.find("</ossec_config>") and conf.index("custom-ioc-domain") > conf.index("/var/log/x"), conf)
check("I2 block is filtered on rule 100160 with JSON format", "<rule_id>100160</rule_id>" in conf and "<alert_format>json</alert_format>" in conf)
check("I2 existing shuffle integration untouched", "webhook_SECRET" in conf and "<level>13</level>" in conf)
check("I2 local_rules: original is a prefix, all seven rules present once", rules.startswith(RULES)
      and all(rules.count('id="%s"' % i) == 1 for i in RULES_LIVE_IDS), rules[-400:])
check("I2 rules key on the integration name and the list names", rules.count("<field name=\"integration\">^custom-ioc-domain$</field>") == 5
      and "^misp-domain-t1$" in rules and "^sgb-feed-domain-" in rules and "(^|,)misp-domain-t2(,|$)" in rules)
baks = os.listdir(root + "/../bak")
check("I2 two backups, byte-identical to the originals", len(baks) == 2 and any(open(root + "/../bak/" + b, "rb").read() == s0[0] for b in baks)
      and any(open(root + "/../bak/" + b, "rb").read() == s0[1] for b in baks))

# I3 second install
s1 = snap(root)
rc, out = run(root)
check("I3 second install aborts, nothing changed", rc == 2 and "already" in out and snap(root) == s1, out)

# I4 failed analysisd -t: rollback
rb = mk_tree(); open(rb + "/FAIL", "w").write("x"); sb = snap(rb)
rc, out = run(rb)
check("I4 failed analysisd -t: rc 3, files restored byte for byte, script removed", rc == 3 and snap(rb) == sb
      and not os.path.exists(rb + "/integrations/custom-ioc-domain") and "restored" in out, out)

# I5 rule id collisions are all named
rc5 = mk_tree(); open(rc5 + "/ruleset/rules/0200.xml", "w").write('<group name="y"><rule id="100323" level="3"></rule><rule id="100378" level="3"></rule></group>')
rc, out = run(rc5)
check("I5 rule id collision aborts and names every id", rc == 2 and "100323 already used" in out and "100378 already used" in out, out)

# I6 untyped list
r6 = mk_tree(lists=dict(LISTS, **{"misp-domain-t2": "raw.example.org:\n"}))
rc, out = run(r6)
check("I6 a catalog list without typed lines aborts", rc == 2 and "misp-domain-t2 has no 'name:domain'" in out, out)

# I7 missing integrations dir
r7 = mk_tree(); shutil.rmtree(r7 + "/integrations")
rc, out = run(r7)
check("I7 missing integrations dir aborts", rc == 2 and "integrations directory missing" in out, out)

# I8 catalog missing / empty / no domain list
r8 = mk_tree(catalog=None); rc, out = run(r8)
check("I8a no source catalog aborts with the reason", rc == 2 and "source catalog missing" in out, out)
r8b = mk_tree(catalog={}); rc, out = run(r8b)
check("I8b empty source catalog aborts", rc == 2 and "source catalog is empty" in out, out)
r8c = mk_tree(catalog={"misp": [("misp-ip-t1", "ip")]}); rc, out = run(r8c)
check("I8c catalog without a domain list aborts", rc == 2 and "names no domain list" in out, out)
r8d = mk_tree(); open(r8d + "/etc/lists/ioc-feed-sync.d/broken.json", "w").write("{not json"); rc, out = run(r8d)
check("I8d unreadable catalog file aborts, nothing changed", rc == 2 and "not in the expected format" in out and not os.path.exists(r8d + "/integrations/custom-ioc-domain"), out)

# I9 catalog list missing on disk / not declared
r9 = mk_tree(lists={k: v for k, v in LISTS.items() if k != "sgb-feed-domain-part1"}); rc, out = run(r9)
check("I9a list named in the catalog but missing on disk aborts", rc == 2 and "list missing or empty" in out and "sgb-feed-domain-part1" in out, out)
r9b = mk_tree(conf=CONF.replace("    <list>etc/lists/sgb-feed-domain-part1</list>\n", "")); rc, out = run(r9b)
check("I9b list not declared in ossec.conf aborts (no .cdb would exist)", rc == 2 and "not declared in ossec.conf" in out, out)

# I10 the older integration is installed
r10 = mk_tree(); open(r10 + "/integrations/custom-misp-domain", "w").write("#!/bin/sh\n"); rc, out = run(r10)
check("I10 old custom-misp-domain script present -> abort, no migration", rc == 2 and "older custom-misp-domain" in out, out)
r10b = mk_tree(conf=CONF.replace("<name>shuffle</name>", "<name>custom-misp-domain</name>")); rc, out = run(r10b)
check("I10 old integration block in ossec.conf -> abort", rc == 2 and "older custom-misp-domain" in out, out)

# I11 the embedded script and rules are what this repository ships
import importlib.util
sp = importlib.util.spec_from_file_location("inst", INSTALLER); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m)
check("I11 embedded script equals the standalone custom-ioc-domain", m.SCRIPT_TEXT == open(STANDALONE).read())
LR = os.path.join(HERE, "..", "..", "local_rules", "local_rules.xml")
if os.path.exists(LR):
    check("I11 embedded rules are byte-identical to the group in local_rules.xml", m.RULES_BLOCK.rstrip("\n") in open(LR).read())
else:
    print("SKIP I11 local_rules.xml not found next to this folder")

print("\nFAILED:" if fails else "\nALL PASSED", fails)
raise SystemExit(1 if fails else 0)
