#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
install_domain_integration.py  (v0.2)

Installs the custom-ioc-domain integration into a Wazuh manager that does not have it yet:
  1. /var/ossec/integrations/custom-ioc-domain  (embedded below, root:wazuh, mode 750)
  2. an <integration> block in ossec.conf, filtered on rule 100160, JSON alert format
  3. the rule group misp_ioc_domain_script appended to local_rules.xml: 100322 (MISP tier 1,
     level 10), 100323 (MISP tier 2, level 7), 100378 (sgb-feed, level 10), 100379 (any other
     source, level 10), 100324 (script failure, level 12), 100325 and 100326 (second source)

The integration finds the domain lists through the source catalog that ioc_feed_sync.py writes
(<lists>/ioc-feed-sync.d/<source>.json), so the feed sync must have run once for every source.

Safety: every precondition is checked before anything is written (catalog present, every
domain list it names exists, carries typed lines and is declared in ossec.conf, rule ids free,
neither this integration nor the older custom-misp-domain installed). The two config files are
backed up, `wazuh-analysisd -t` is run, and if it fails everything is restored byte for byte
and the script is removed. `wazuh-analysisd -t` does NOT validate the <integration> block, and
the manager is NOT restarted here: an integration change needs a restart (Wazuh
documentation), which is a separate, visible step.

v0.2 installs custom-ioc-domain v1.0 (it replaced custom-misp-domain v0.1 in December 2026).
A manager that still runs custom-misp-domain is not migrated by this script: the old script,
its <integration> block and its rules 100322-100324 are replaced by hand (see the README of
ioc-feed-sync).
"""
import argparse
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

__version__ = "0.2"
SCRIPT_NAME = "custom-ioc-domain"
OLD_SCRIPT_NAME = "custom-misp-domain"
RULE_IDS = ("100322", "100323", "100324", "100325", "100326", "100378", "100379")
CATALOG_DIR = "ioc-feed-sync.d"

SCRIPT_TEXT = r'''#!/var/ossec/framework/python/bin/python3
# -*- coding: utf-8 -*-
"""
custom-ioc-domain  (v1.0)

Wazuh custom integration (integratord runs it once per matching alert). Replaces
custom-misp-domain v0.1, which knew only the two MISP domain lists.

Input : an alert of rule 100160 (a Sysmon Event 22 DNS query whose name was not an
        exact, case-identical match on any domain list), as a JSON file, argv[1].
Output: when the queried name matches one or more domain lists, ONE event is written
        back to the manager's local queue socket, attributed to the agent that asked.
        It names every matching list (D3-B: one alert, every source visible) and the
        primary match. Rules 100322-100326 and 100378-100379 turn it into an alert;
        rule 100324 reports a script failure.

Which lists: the source catalog written by ioc_feed_sync.py, one JSON file per source
in /var/ossec/etc/lists/ioc-feed-sync.d/. A new source added to the sync is searched
without a change here. Lookups use the .cdb file Wazuh compiles for each declared
list (standard cdb format, constant time per key), never the plain text file.

Matching (language independent, RFC 4343):
  * case: only the ASCII letters A-Z are folded, never a language-specific mapping.
  * one trailing dot is ignored.
  * names with non-ASCII characters go through IDNA to their ASCII form (xn--...),
    the same transformation the list writer applies.
  * the full name is looked up first, in any entry type. Then the parent names,
    always on a label boundary and never down to the bare TLD, but ONLY against
    entries of type "domain" (a MISP "hostname" entry means that exact host only).
  * every list is searched; the primary match is the one with the lowest rank
    (catalog field "rank": MISP tier 1 = 1, other sources = 2, MISP tier 2 = 3, the
    same order the exact-match rules are tried in), then the catalog order.
"""
import json
import os
import socket
import string
import struct
import sys
import time

NAME = "custom-ioc-domain"
LOCATION = "ioc-domain"
PWD = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))     # /var/ossec
LISTS = os.path.join(PWD, "etc", "lists")
CATALOG = os.path.join(LISTS, "ioc-feed-sync.d")
SOCKET_ADDR = os.path.join(PWD, "queue", "sockets", "queue")
LOG_FILE = os.path.join(PWD, "logs", "integrations.log")
ASCII_FOLD = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def log(msg):
    try:
        with open(LOG_FILE, "a") as fh:
            fh.write("%s %s: %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), NAME, msg))
    except OSError:
        pass


def normalize(name):
    """ASCII-only case fold, one trailing dot dropped, IDNA for non-ASCII."""
    n = name.translate(ASCII_FOLD)
    if n.endswith("."):
        n = n[:-1]
    if not n.isascii():
        try:
            n = n.encode("idna").decode("ascii").translate(ASCII_FOLD)
        except UnicodeError:
            return n, False
    return n, True


def candidates(n):
    labels = n.split(".")
    # the name itself, then its parents with at least two labels left
    return [n] + [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


def cdb_hash(key):
    h = 5381
    for c in key:
        h = (((h << 5) + h) ^ c) & 0xffffffff
    return h


def cdb_get(fh, key):
    """Value for key in a standard (D. J. Bernstein) cdb file, or None."""
    h = cdb_hash(key)
    fh.seek((h & 255) * 8)
    pos, slots = struct.unpack("<II", fh.read(8))
    if slots == 0:
        return None
    start = (h >> 8) % slots
    for i in range(slots):
        fh.seek(pos + ((start + i) % slots) * 8)
        hh, rec = struct.unpack("<II", fh.read(8))
        if rec == 0:
            return None
        if hh == h:
            fh.seek(rec)
            klen, vlen = struct.unpack("<II", fh.read(8))
            if fh.read(klen) == key:
                return fh.read(vlen)
    return None


def load_catalog():
    """Domain lists from the per-source catalog files, sorted by rank then name."""
    lists = []
    for fname in sorted(os.listdir(CATALOG)):
        if not fname.endswith(".json"):
            continue
        with open(os.path.join(CATALOG, fname), "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        for e in doc.get("lists") or []:
            if e.get("kind") == "domain" and e.get("list"):
                lists.append({"list": str(e["list"]), "source": str(doc.get("source") or fname[:-5]),
                              "tier": str(e.get("tier") or ""), "rank": int(e.get("rank", 2))})
    lists.sort(key=lambda x: (x["rank"], x["list"]))
    return lists


def entry_type(raw):
    value = raw.decode("ascii", "replace").strip()
    return value if value in ("domain", "hostname") else "hostname"      # unknown: exact only


def match_all(n, lists, missing):
    cands = [c.encode("utf-8") for c in candidates(n)]
    hits = []
    for lst in lists:
        path = os.path.join(LISTS, lst["list"] + ".cdb")
        try:
            fh = open(path, "rb")
        except FileNotFoundError:
            missing.append(lst["list"])
            continue
        with fh:
            for idx, cand in enumerate(cands):
                raw = cdb_get(fh, cand)
                if raw is None:
                    continue
                typ = entry_type(raw)
                if idx == 0:
                    hits.append(dict(lst, matched=cand.decode(), match_kind="exact", entry_type=typ))
                    break
                if typ == "domain":
                    hits.append(dict(lst, matched=cand.decode(), match_kind="suffix", entry_type=typ))
                    break
    return hits


def send_event(payload, agent):
    msg = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    if not agent or agent.get("id") in (None, "", "000"):
        line = "1:%s:%s" % (LOCATION, msg)
    else:
        line = "1:[%s] (%s) %s->%s:%s" % (agent["id"], agent.get("name", "?"),
                                           agent.get("ip", "any"), LOCATION, msg)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.connect(SOCKET_ADDR)
        sock.send(line.encode("utf-8"))
    finally:
        sock.close()


def main(argv):
    if len(argv) < 2:
        log("no alert file argument")
        return 1
    agent = None
    try:
        with open(argv[1], "r", encoding="utf-8") as fh:
            alert = json.load(fh)
        agent = alert.get("agent")
        query = (((alert.get("data") or {}).get("win") or {}).get("eventdata") or {}).get("queryName")
        if not query or not isinstance(query, str):
            return 0                                  # not a DNS query alert: nothing to do
        n, idna_ok = normalize(query)
        if not n or not idna_ok:
            return 0                                  # cannot be on a list (lists hold A-labels)
        lists = load_catalog()
        if not lists:
            raise RuntimeError("no domain list in the source catalog %s" % CATALOG)
        missing = []
        hits = match_all(n, lists, missing)
        if missing:
            log("lists without a compiled .cdb (not declared in ossec.conf?): %s" % ", ".join(missing))
        if not hits:
            return 0
        p = hits[0]
        send_event({"integration": NAME,
                    "ioc_domain": {"query": query, "normalized": n,
                                   "matched": p["matched"], "match_kind": p["match_kind"],
                                   "entry_type": p["entry_type"], "list": p["list"],
                                   "source": p["source"], "tier": p["tier"],
                                   "lists": ",".join(h["list"] for h in hits),
                                   "match_count": str(len(hits)),
                                   "source_rule": str((alert.get("rule") or {}).get("id", "")),
                                   "source_alert": str(alert.get("id", ""))}}, agent)
        return 0
    except Exception as exc:                          # fail visible: report, never swallow
        text = "%s: %s" % (type(exc).__name__, exc)
        log("FAILED: " + text)
        try:
            send_event({"integration": NAME, "ioc_domain_error": text[:300]}, agent)
            return 0
        except Exception as exc2:
            log("FAILED to report the failure: %s: %s" % (type(exc2).__name__, exc2))
            return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
'''

INTEGRATION_BLOCK = """  <integration>
    <name>custom-ioc-domain</name>
    <rule_id>100160</rule_id>
    <alert_format>json</alert_format>
  </integration>
"""

RULES_BLOCK = """<group name="misp_ioc_domain_script,">
  <!--
    Events written back by the custom-ioc-domain integration (v1.0, replaces custom-misp-domain).
    It runs for rule 100160 (DNS queries that matched no list exactly), searches every domain
    list in the ioc-feed-sync source catalog (case, trailing dot, IDNA, parent names of
    "domain" entries) and names every matching list in ioc_domain.lists; ioc_domain.list is
    the primary match (MISP tier 1, then other sources, then MISP tier 2: the same order the
    exact-match rules are tried in). A second source shows as a child rule (decision D3-B).
  -->
  <rule id="100322" level="10">
    <decoded_as>json</decoded_as>
    <field name="integration">^custom-ioc-domain$</field>
    <field name="ioc_domain.list" type="pcre2">^misp-domain-t1$</field>
    <description>MISP IOC (tier 1, $(ioc_domain.match_kind) match): DNS query $(ioc_domain.query) matched $(ioc_domain.matched)</description>
    <group>misp_ioc_domain_t1,</group>
  </rule>
  <rule id="100323" level="7">
    <decoded_as>json</decoded_as>
    <field name="integration">^custom-ioc-domain$</field>
    <field name="ioc_domain.list" type="pcre2">^misp-domain-t2$</field>
    <description>MISP IOC (tier 2, $(ioc_domain.match_kind) match): DNS query $(ioc_domain.query) matched $(ioc_domain.matched)</description>
    <group>misp_ioc_domain_t2,</group>
  </rule>
  <rule id="100378" level="10">
    <decoded_as>json</decoded_as>
    <field name="integration">^custom-ioc-domain$</field>
    <field name="ioc_domain.list" type="pcre2">^sgb-feed-domain-</field>
    <description>sgb-feed IOC ($(ioc_domain.list), $(ioc_domain.match_kind) match): DNS query $(ioc_domain.query) matched $(ioc_domain.matched)</description>
    <group>sgb_feed_domain,</group>
  </rule>
  <rule id="100379" level="10">
    <decoded_as>json</decoded_as>
    <field name="integration">^custom-ioc-domain$</field>
    <field name="ioc_domain.list" type="pcre2" negate="yes">^(misp-domain-t[12]$|sgb-feed-domain-)</field>
    <description>IOC from source $(ioc_domain.source) ($(ioc_domain.list), $(ioc_domain.match_kind) match): DNS query $(ioc_domain.query) matched $(ioc_domain.matched)</description>
    <group>ioc_domain_other_source,</group>
  </rule>
  <rule id="100324" level="12">
    <decoded_as>json</decoded_as>
    <field name="integration">^custom-ioc-domain$</field>
    <field name="ioc_domain_error">.+</field>
    <description>custom-ioc-domain integration failed: $(ioc_domain_error)</description>
    <group>ioc_domain_error,</group>
  </rule>
  <rule id="100325" level="10">
    <if_sid>100322</if_sid>
    <field name="ioc_domain.lists" type="pcre2">(^|,)sgb-feed-domain-</field>
    <description>MISP IOC (tier 1) and sgb-feed IOC ($(ioc_domain.match_kind) match): DNS query $(ioc_domain.query) matched $(ioc_domain.matched), lists $(ioc_domain.lists)</description>
    <group>misp_ioc_domain_t1,sgb_feed_domain,</group>
  </rule>
  <rule id="100326" level="10">
    <if_sid>100378</if_sid>
    <field name="ioc_domain.lists" type="pcre2">(^|,)misp-domain-t2(,|$)</field>
    <description>sgb-feed IOC and MISP IOC (tier 2, $(ioc_domain.match_kind) match): DNS query $(ioc_domain.query) matched $(ioc_domain.matched), lists $(ioc_domain.lists)</description>
    <group>misp_ioc_domain_t2,sgb_feed_domain,</group>
  </rule>
</group>
"""


class Abort(Exception):
    pass


def read_bytes(path):
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise Abort("cannot read %s: %s" % (path, exc))


def atomic_replace(path, data, ref):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, ref.st_mode & 0o7777)
        try:
            os.chown(tmp, ref.st_uid, ref.st_gid)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def insert_integration(conf):
    i = conf.rfind("</ossec_config>")
    if i < 0:
        raise Abort("no </ossec_config> found in ossec.conf")
    head = conf[:i]
    if not head.endswith("\n"):
        head += "\n"
    return head + INTEGRATION_BLOCK + conf[i:]


def append_rules(rules):
    sep = "" if rules.endswith("\n") or not rules else "\n"
    return rules + sep + "\n" + RULES_BLOCK


def catalog_domain_lists(paths):
    """Domain lists named by the source catalog, as [(source file, list name)]."""
    found = []
    files = sorted(glob.glob(os.path.join(paths["catalog"], "*.json")))
    for f in files:
        try:
            doc = json.loads(read_bytes(f).decode("utf-8"))
            lists = doc["lists"]
            for e in lists:
                if e.get("kind") == "domain":
                    found.append((os.path.basename(f), str(e["list"])))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise Abort("source catalog file %s is not in the expected format: %s" % (f, exc))
    return files, found


def check(paths, conf, rules):
    problems = []
    if not os.path.isdir(paths["catalog"]):
        problems.append("source catalog missing: %s (run ioc_feed_sync.py for every source first)" % paths["catalog"])
    else:
        files, lists = catalog_domain_lists(paths)
        if not files:
            problems.append("source catalog is empty: %s (run ioc_feed_sync.py for every source first)" % paths["catalog"])
        elif not lists:
            problems.append("the source catalog names no domain list")
        for src, name in lists:
            p = os.path.join(paths["lists"], name)
            if not os.path.isfile(p) or os.path.getsize(p) == 0:
                problems.append("list missing or empty: %s (named in %s)" % (p, src))
            elif not re.search(rb":(domain|hostname)\r?$", read_bytes(p)[:4096], re.M):
                problems.append("%s has no 'name:domain' / 'name:hostname' lines" % p)
            if not re.search(r"<list>\s*etc/lists/%s\s*</list>" % re.escape(name), conf):
                problems.append("list %s is not declared in ossec.conf (<list>etc/lists/%s</list>), so Wazuh "
                                "builds no .cdb for it" % (name, name))
    if not os.path.isdir(paths["integrations"]):
        problems.append("integrations directory missing: %s" % paths["integrations"])
    if os.path.exists(paths["script"]):
        problems.append("%s already exists (nothing changed)" % paths["script"])
    if SCRIPT_NAME in conf:
        problems.append("ossec.conf already mentions %s (nothing changed)" % SCRIPT_NAME)
    if os.path.exists(paths["old_script"]) or OLD_SCRIPT_NAME in conf:
        problems.append("the older %s is installed; replace it by hand (script, <integration> block, "
                        "rules 100322-100324), this script does not migrate" % OLD_SCRIPT_NAME)
    if 'name="misp_ioc_domain_script,"' in rules:
        problems.append("local_rules.xml already contains the integration rules (nothing changed)")
    idre = re.compile(r'\bid\s*=\s*"(%s)"' % "|".join(RULE_IDS))
    for d in paths["rule_dirs"]:
        for f in sorted(glob.glob(os.path.join(d, "*.xml"))):
            for hit in sorted(set(idre.findall(read_bytes(f).decode("utf-8", "replace")))):
                problems.append("rule id %s already used in %s" % (hit, f))
    try:
        ET.fromstring("<root>%s</root>" % RULES_BLOCK)
        compile(SCRIPT_TEXT, SCRIPT_NAME, "exec")
    except (ET.ParseError, SyntaxError) as exc:
        problems.append("internal error in the embedded rules or script: %s" % exc)
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description="Install the custom-ioc-domain integration")
    ap.add_argument("--ossec-root", default="/var/ossec")
    ap.add_argument("--backup-dir", default="/root")
    ap.add_argument("--dry-run", action="store_true", help="run all checks, change nothing")
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    args = ap.parse_args(argv)
    r = args.ossec_root
    paths = {"conf": os.path.join(r, "etc", "ossec.conf"),
             "rules": os.path.join(r, "etc", "rules", "local_rules.xml"),
             "script": os.path.join(r, "integrations", SCRIPT_NAME),
             "old_script": os.path.join(r, "integrations", OLD_SCRIPT_NAME),
             "integrations": os.path.join(r, "integrations"),
             "lists": os.path.join(r, "etc", "lists"),
             "catalog": os.path.join(r, "etc", "lists", CATALOG_DIR),
             "analysisd": os.path.join(r, "bin", "wazuh-analysisd"),
             "rule_dirs": [os.path.join(r, "ruleset", "rules"), os.path.join(r, "etc", "rules")]}
    try:
        conf_b, rules_b = read_bytes(paths["conf"]), read_bytes(paths["rules"])
        problems = check(paths, conf_b.decode("utf-8"), rules_b.decode("utf-8"))
        if problems:
            raise Abort("; ".join(problems))
        if args.dry_run:
            print("dry run: all checks passed, nothing was changed")
            return 0
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        conf_bak = os.path.join(args.backup_dir, "ossec.conf.bak-%s" % ts)
        rules_bak = os.path.join(args.backup_dir, "local_rules.xml.bak-%s" % ts)
        shutil.copy2(paths["conf"], conf_bak)
        shutil.copy2(paths["rules"], rules_bak)
        conf_st, rules_st = os.stat(paths["conf"]), os.stat(paths["rules"])

        with open(paths["script"], "wb") as fh:
            fh.write(SCRIPT_TEXT.encode("utf-8"))
        os.chmod(paths["script"], 0o750)
        try:
            shutil.chown(paths["script"], user="root", group="wazuh")
        except (LookupError, OSError) as exc:
            print("warning: could not set owner root:wazuh on the script (%s); set it by hand" % exc)
        atomic_replace(paths["conf"], insert_integration(conf_b.decode("utf-8")).encode("utf-8"), conf_st)
        atomic_replace(paths["rules"], append_rules(rules_b.decode("utf-8")).encode("utf-8"), rules_st)

        proc = subprocess.run([paths["analysisd"], "-t"], capture_output=True, text=True)
        if proc.returncode != 0:
            atomic_replace(paths["conf"], conf_b, conf_st)
            atomic_replace(paths["rules"], rules_b, rules_st)
            os.unlink(paths["script"])
            tail = (proc.stderr or proc.stdout).strip().splitlines()[-6:]
            print("wazuh-analysisd -t FAILED (exit %d); config files restored, script removed." % proc.returncode)
            for ln in tail:
                print("  " + ln)
            return 3
        print("wazuh-analysisd -t: OK (note: it does not validate the <integration> block)")
        print("installed: %s (750), <integration> block in ossec.conf, rules %s" % (paths["script"], ", ".join(RULE_IDS)))
        print("backups: %s , %s" % (conf_bak, rules_bak))
        print("NEXT: restart the manager (integration changes need it), then verify.")
        return 0
    except Abort as exc:
        print("ABORT, nothing was changed: %s" % exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
