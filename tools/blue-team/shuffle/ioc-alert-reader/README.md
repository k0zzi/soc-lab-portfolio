# IOC alert reader (Wazuh Alerting to TheHive)

A Shuffle Python node that mirrors the open alerts of the
[Wazuh Alerting monitors](../../wazuh/alerting-monitors/) into TheHive and adds MISP context to each
alert. It keeps **no state of its own**: grouping, counters and the alert lifecycle live in the
Alerting plugin of the Wazuh indexer; TheHive is the analyst-facing view. Wazuh has no incident or
case object, so promoting an alert to a case stays an analyst action in TheHive.

```
MISP, sgb-feed -> CDB lists (ioc-feed-sync) -> Wazuh rules (Sysmon IP, DNS, firewall) -> wazuh-alerts-*
     -> bucket-level monitors (ti-match-*), one alert per indicator (engine keeps count, first/last seen, state)
     -> this node, every 60 s: reads the Alerting API, names the source(s), asks MISP when a MISP list matched
     -> one TheHive alert per engine alert
```

The hash monitors work the same way over `ioc_hash.*` fields that an ingest pipeline adds to the alerts; see the
[alerting monitors](../../wazuh/alerting-monitors/), the [ingest hook](../../wazuh/ingest/) and the
[slot writer](../../wazuh/misp-hash-slots/).

## What a TheHive alert contains

| Field | Value |
|---|---|
| Title | `Threat Activity Detected (<indicator>, <source list(s)>, <reporting hosts>)`, at most 256 bytes; two sources are joined with `+` (`misp-domain-t1+sgb-feed-domain`) |
| `sourceRef` | the engine alert id; `<id>\|<last seen ms>` for an alert opened after an analyst closed the previous one |
| `date` | first seen in the monitor window at creation |
| Tags | one tag set per source: `misp-ioc` with `tier1` (a MISP tier 1 list matched) or `tier2` (only MISP tier 2), `sgb-feed`, `other-source`; then `wazuh`, `ioc:<indicator>`, `engine-alert:<id>`, `monitor:<name>`, and `hash-type:<type>` for hash monitors. The feed-block monitors carry `feed-block` instead. Tags are set when the alert is created; an update does not change them |
| Observable | the indicator (`ip`, `domain` or `hash`; a hash observable also carries `hash-type:<type>`), with the same source tags and a message naming the source(s), for example `MISP IOC (tier 1) + sgb-feed IOC`. For a feed block the observable message reads `Threat feed block (OPNsense alias)` and it carries `feed-block` |
| Description | header, monitor, engine alert id and state, when the engine alert opened, alarms in the window, first/last seen, match side, **Details** value lists, then the **MISP context** section |
| Summary | `count=N first=<UTC> last=<UTC>` |
| Comments | never written; they stay for analysts. TheHive's History tab records every update |

**Details** lists show `value (count)` for action, protocol, port, source IP, destination IP, process, parent process,
event id, DNS query, match kind, reporting host and rules, plus the latest alarm ids, capped at 2 KB combined
(least frequent values go first, oldest alarm ids first). Protocol and port are separate lists because a
bucket aggregation cannot pair them.

**Sources.** The source label of an alert comes from the rule groups of its alarms (the monitors aggregate
`rule.groups` per bucket): `misp_ioc_*_t1` gives `misp-<ip|domain>-t1`, `sgb_feed_*` gives `sgb-feed-<ip|domain>`,
`ioc_domain_other_source` gives `other-source`, `misp_ioc_*_t2` gives `misp-<ip|domain>-t2`, in that order. An
indicator on two sources is **one** alert that names both, as in the vendors: Splunk ES de-duplicates threat matches
on the matched value and names the threat source in the title, Sentinel groups an indicator's alerts into one incident,
QRadar indexes one offense per value. A bucket without the `groups` aggregation (an engine alert written before it was
added) keeps the label of its monitor.

A feed block (monitors `ioc-fw-feed-block-dst` and `-src`: the firewall dropped an address that is on an external
threat-feed alias, not a list match) has the source label `opnsense-feed-block`, makes **no MISP query** and has no
MISP context section. An alert without a MISP source (sgb-feed only) makes no MISP query either; its plan shows the
MISP state `not applicable (no MISP match)`.

**MISP context** (only when a MISP list matched) comes from a live `attributes/restSearch` for the indicator (published events, IDS flag,
the same decay overrides the list sync uses) and lists the events (id, info, creating organisation,
date, analysis state), attribute types and categories, tags, comments, first/last seen when MISP has
them, the decay score under the lists' own policy (only when MISP returns one for the attribute), and links to the events. Example:

```
**MISP context** (live MISP query: published events, IDS flag)
- Events: #1234 Example feed event (example.org, 2026-08-06, analysis ongoing); #99 Test (soc.dev, 2026-06-22, analysis completed)
- Attributes: ip-dst (2), ip-src (1) | Category: Network activity
- Tags: tlp:clear, osint:source-type="manual-collection"
- Decay (NIDS Simple Decaying Model, lifetime 365, threshold 10): best score 44.22; not decayed in 3 of 3 attributes
- MISP: https://misp.example/events/view/1234 https://misp.example/events/view/99
```

MISP text is treated as untrusted: control characters, HTML, backticks and Markdown link syntax are
removed and `http(s)://`, `ftp://` and `www.` are defanged (`hxxp://`, `www[.]`). The section is capped at
2 KB. MISP has no confidence field, so none is shown; the threat level is not shown because
`threat_level_id` and `ThreatLevel` disagreed in the lab's MISP 2.5.40 response.

The engine owns title, description and summary and rewrites them on the next run if an analyst edits
them. Analysts own status, assignee, comments and tags; the reader never changes them.

## Lifecycle

| Situation | Reader |
|---|---|
| Engine alert `ACTIVE` or `ACKNOWLEDGED` | mirrored (an analyst working on an alert does not stop updates) |
| Engine alert `COMPLETED`, `DELETED`, `ERROR` | ignored; the TheHive alert keeps its last content |
| TheHive alert open (New, InProgress, or imported into an open case) | updated in place, only the fields that changed |
| TheHive alert closed | never reopened or edited. New activity (last seen later than the closed alert's) opens a **new** alert |
| No alarm for an indicator for 5 days, then a new alarm | the engine opens a new alert, so a new TheHive alert follows |
| MISP cannot be queried | the alert is still written; a new alert simply has no MISP section yet, and an existing section is kept as it is. The failure is listed in `errors` with MISP's own message and the shape (not the value) of the key |
| MISP finds no record | the section says so (the lists refresh once a day, so a removed indicator can still alert) |

## Heartbeat

The node writes one document to the index `ioc-reader-heartbeat` (fixed id `reader`, overwritten every time) as the
**last step** of every live run, after the TheHive writes. A dry run writes nothing.

| Field | Meaning |
|---|---|
| `last_run` | UTC time of the write |
| `version` | reader version |
| `ok` | `false` only when the reader could not do its job: the Alerting query failed, or a TheHive query, update or create failed. MISP trouble does not count; it only thins the MISP section |
| `critical_errors`, `errors` | the number of such failures, and of all entries in the run's `errors` list |
| `alerts_seen`, `created`, `updated`, `recreated` | what the run did |

A query-level monitor (`thehive-forwarding-stopped` in the [monitors folder](../../wazuh/alerting-monitors/)) looks for a document with
`ok: true` that is younger than 10 minutes and sends a Telegram message through a Notifications channel when there is none.
When the node cannot authenticate it writes nothing, so a missing document and a stale one look the same to the monitor, which is
intended. A heartbeat that cannot be written is listed in `errors` as `heartbeat write failed (status N)` and does not stop the run.

The write needs the role in [`heartbeat/role.json`](heartbeat/role.json), mapped to the reader's indexer user. In the lab a
role with only `indices:data/write/index*` was refused with a 403 that named `indices:data/write/bulk[s]`, so the role carries
both write actions, on that one index and nothing else.

## How this compares with the vendors

| Topic | Vendors (documentation read in Oct 2026) | This design |
|---|---|---|
| Where grouping and state live | In the SIEM engine: QRadar offense, Sentinel alert and incident, Splunk ES finding group | In the Wazuh Alerting monitor alert. Same place; Wazuh has no case object |
| Alert granularity | One row or alert per indicator (Sentinel threat-intelligence templates, QRadar offense indexed by indicator) | One alert per indicator and monitor |
| Closed, then new activity | QRadar: new offense. Sentinel: new incident, or the old one reopened if the rule setting is on (not available in the Defender portal). Splunk ES: the same finding group is reopened with an automatic note when new findings arrive within its maximum append time (8.2 and later can keep it closed) | New TheHive alert. **Deviation:** its content is the monitor window, so it can repeat alarms already shown in the closed alert. This resembles a Sentinel alert (evidence over a lookback window) and differs from QRadar (fresh count) and Splunk (same group) |
| Analyst working on it | Not a stop condition on any page read; closing (or the grouping time frame) ends updates | Same: acknowledged and in-progress alerts keep updating |
| Inactivity | QRadar: dormant 5 days, then inactive | 5 days, as a sliding query window |
| Alert detail fields | Sentinel custom details surface chosen event fields as value lists (50 values, 2 KB combined); Splunk shows additional fields | Value lists as above, with a count per value (the count is engine data, not in Sentinel's custom details) |
| Indicator context in the alert | Sentinel's threat-intelligence templates join the indicator table and carry indicator fields into the alert (templates read in full); Splunk ES threat matching adds fields of the matched intelligence record to the notable (excerpts only); QRadar not checked for this point | **Deviation:** a live MISP query when the alert is written, not a join against a local indicator store. It shows MISP's current state, not the state at the last list refresh |
| Watching the pipeline itself | Sentinel logs every automation rule run and its result in a health table and notes that a successful launch of a playbook says nothing about how it ended (both pages read in full). QRadar's technical blog describes a tracker rule that refreshes an expiring reference-set entry and a watcher rule that fires when it expires (read in full as a translated page; the blog says it is provided as is). Splunk's Monitoring Console shows skipped scheduled searches (page text as returned by a search); alerting on skips is community advice | A record written after the work, and a monitor that fires when no healthy record is fresh. **Deviation:** in the vendors' products the components log their own execution; here the node writes a custom record, so its own code decides what counts as healthy |
| Title | Splunk ES default notable title `Threat Activity Detected ($threat_match_value$, $threat_source_id$, ...)` | Same pattern with the reporting host added |
| Same indicator on two sources | Splunk ES de-duplicates the threat matches of a value and names the threat source; Sentinel groups the alerts of one indicator into one incident; QRadar indexes one offense per value (earlier sessions, Dec 2026) | One alert per indicator and monitor, naming every source |

### Documented deviations

- **Polling, not push.** The bucket-level monitors send no notifications: Wazuh 4.14 ships no default channel (a custom webhook
  channel can be created), and in a limited test (two template paths) a monitor action template resolved the
  bucket key but not the bucket's counts or lists. Other template paths were not explored.
- **One-way.** Closing a TheHive alert does not touch the engine alert; acknowledging in Wazuh does not
  change the TheHive status.
- **Windowed counts** (see the monitors README) and `first` moving forward as old alarms leave the window.
- **No cross-family merge.** The same indicator seen by two monitors gives two alerts; merging is a case-level action.
- **Firewall alerts show raw addresses.** The internal client is a plain IP; the reporting host is the firewall.
- **MISP context is a live query**, with no confidence value and no threat level (see above).
- Hash alerts exist for SHA256, MD5 and SHA1 only. IMPHASH is not matched (see the monitors README).
- MISP tier 2 alone is not mirrored; a MISP tier 2 match on an indicator that another source also lists is named in
  that alert.
- **Tags are not updated.** When a second source appears on an open alert, its title and description name both
  sources, but its tags keep the set of the first run.
- **Feed blocks** are mirrored by their own monitors and labelled differently from MISP matches (see above). The
  six feed aliases share one rule label per direction, so the alert cannot name which feed list blocked the address.
- **TheHive severity is fixed** (medium) for every alert; it does not follow the firewall action. The rule level in
  Wazuh does (see the monitors README).

## Verification

Live (lab, 19 Oct 2026): reading ACTIVE and ACKNOWLEDGED alerts with the read-only account, creating
alerts, no duplicates on re-run, updating description, summary and title (an analyst edit of the title
was restored on the next run), History entries, updating an InProgress alert, closed alert followed by
new activity opening a new alert, an acknowledged engine alert keeps updating the TheHive alert, the
MISP context section written into the alerts (3 and 2 attributes found; the rendered section was checked in
TheHive on one of them), a MISP 403 (wrong credential node) reported per alert in a dry run.

Live (lab, 22 Oct 2026, reader 1.5): a hash alert for a SHA256 value that was placed into a slot as a control.
TheHive accepted the observable type `hash`; the tags including `hash-type:sha256`, the Details lists with
process, parent process and event id, and the MISP section for a value that MISP does not know were checked
in TheHive. The engine alert completed when the control value was removed from the slot.

Live (lab, 26 Oct 2026, reader 1.6): the heartbeat document was rewritten every minute under the reader's own
account (document version 3 to 39 over 36 minutes, `ok: true`). A write to the heartbeat index was accepted (201) and a write
to another index was refused (403). Stopping the Shuffle orchestrator (Orborus) at 10:39:20 UTC froze the document at 10:38:56 UTC; the
monitor's Telegram message carried the period end 10:49:22 UTC, ten minutes after the stop; after the restart the heartbeat resumed
within about two minutes and the monitor's alert closed on its own. A real DNS query from the lab client for a listed domain opened one
alert; a second query from a new process 18 minutes later raised its count to 2 within about a minute (same alert, MISP section for the
domain included). Six synthetic Sysmon network events sent to the Wazuh analysis socket opened one alert for the Sysmon IP monitor that
grouped two rules and two processes and carried the MISP section.

Live (lab, 20 Nov 2026, reader 1.7): a real connection attempt from the lab client to an address on a threat-feed
alias (blocked by the firewall, rule 100360) reached TheHive as an alert; that first alert was written before the
feed-block monitors existed, carried the MISP labels and showed no MISP record, which led to the feed-block monitors
and reader 1.7. The 1.7 dry run over the 29 open engine alerts reported no errors and no created alerts; the live
run updated one alert and wrote the heartbeat (HTTP 200: the document already existed). With `ioc-fw-feed-block-dst`
running, the new alert carried the tags `feed-block`, `ioc:<ip>`, `wazuh` and `monitor:ioc-fw-feed-block-dst`, no `misp-ioc`
or `tier1`, an `ip` observable tagged `feed-block`, the Details lists (action block, rule 100360) and no MISP section
(checked in TheHive). The observable's message text was not looked at in TheHive.

Only against fakes: the lifecycle of imported alerts with open or closed cases, the 256-byte title, 2 KB
details and 2 KB context bounds with hundreds of values, a failing Alerting query for one state,
the behaviour when MISP is down or unreachable (alert still written, existing section kept), the
sanitising and defanging of MISP text, missing MISP credentials, the alert content of the MD5 and SHA1
monitors, MISP context for a hash that MISP does know, the heartbeat's `ok: false` paths (a failing Alerting
query, a failing TheHive query, update or create), and a refused or dropped heartbeat write, the feed-block alerts (labels, no MISP query, update and closed
handling, MISP down) and the source-side feed-block monitor.

Live (lab, 3 Dec 2026, reader 1.8 and 1.9): real DNS queries from the lab client for names on sgb-feed lists. A name
on an sgb-feed list only opened an alert labelled `sgb-feed-domain` with the tag `sgb-feed`, no `misp-ioc` and no MISP
section; names on MISP tier 1 and an sgb-feed list were labelled `misp-domain-t1+sgb-feed-domain` (title updated on
the open alert); names on an sgb-feed list and MISP tier 2 were labelled `sgb-feed-domain+misp-domain-t2`. After the
monitors were renamed (`ti-match-*`), the 16 open engine alerts still carried their old monitor names and were read
through the old-name map (no alert created twice); a new alert opened under `ti-match-domain-dns-query` carried the
tag `monitor:ti-match-domain-dns-query` (checked in TheHive).

Not verified: monitor content for `ti-match-ip-firewall-source` and `ioc-fw-feed-block-src` on real alarms, `ti-match-ip-endpoint-network` on a real IOC connection
(only synthetic events were seen), the Shuffle run-quota impact of a 60 s schedule (about 43,200 runs per 30
days if the unit is workflow runs), `alertState=ACKNOWLEDGED` outside the lab's Wazuh 4.14.5, and whether the
heartbeat monitor's 60-minute throttle suppresses a second message in a long outage (the setting was read back
from the live monitor; the test outage lasted 11 minutes).

## Setup

1. Map the reserved `alerting_read_access` role to the read-only indexer user:
   `PUT _plugins/_security/api/rolesmapping/alerting_read_access` with `{"users": ["<user>"]}`
   (check first that the mapping does not exist; the request replaces it).
2. Create the monitors from [`../../wazuh/alerting-monitors/`](../../wazuh/alerting-monitors/): six for IP
   addresses and domains (two of them for firewall feed blocks), three for hashes (the hash monitors need the slot index and its documents first).
   The reader knows the monitors by name (`MONITORS`); keep the names of the files.
3. In a Shuffle workflow add three HTTP nodes that only carry credentials, plus the Python node:
   - `http_1`: `username` and `password` parameters of the indexer account,
   - `http_2`: `headers` parameter `Authorization: Bearer <TheHive service account key>`,
   - `misp_key` (rename the node to exactly this label): `headers` parameter `Authorization: <MISP auth key>`,
     without quotes or a `Bearer` prefix. Use a key of a read-only MISP user, restricted to the Shuffle
     host's address; check it from that host first with `curl` (a wrong or address-restricted key
     answers 403),
   - a *Shuffle Tools, Execute Python* node with `ioc_alert_reader.py`, on a schedule (60 s in the lab).
   Credentials are read from the parameters at run time and never printed.
4. Keep `DRY_RUN = True` for the first run and check the plan (each alert lists its `misp` status); set it
   to `False` to write. The dry run reads MISP but writes nothing. The file in this repository ships with
   `True`; the lab runs the same code with `False` (that one line is the only difference).
5. Heartbeat (recommended): create the index from [`heartbeat/index.json`](heartbeat/index.json) (strict mapping,
   one shard, no replica), create the role from [`heartbeat/role.json`](heartbeat/role.json) and map it to the same
   indexer user (check first that the mapping does not exist; the request replaces it):
   `PUT ioc-reader-heartbeat`, `PUT _plugins/_security/api/roles/ioc_reader_heartbeat_write`,
   `PUT _plugins/_security/api/rolesmapping/ioc_reader_heartbeat_write` with `{"users": ["<user>"]}`.
   Then create the monitor from
   [`thehive-forwarding-stopped.json`](../../wazuh/alerting-monitors/thehive-forwarding-stopped.json) and a Notifications
   channel (see the monitors README). The reader account is then no longer read-only: it can write to that
   one index; in the lab a write to another index was refused.

Constants at the top of the script: `SOURCE`, `ALERT_TYPE`, `INDEXER_URL`, `THEHIVE_URL`, `MISP_URL`,
`MISP_NODE`, `MISP_DECAY` and `MISP_DECAY_MODEL` (keep them equal to the list sync's decay settings),
`MONITORS` (monitor name to indicator type, default source label, match side, a `feed` flag for the feed-block monitors and, for hashes, label and hash type),
`LEGACY_MONITOR_NAMES` (monitor names before the 3 Dec 2026 rename, read as the new ones; open engine alerts keep the
name they were opened with), `GROUP_SOURCES` (rule group to source label, in naming order), `SOURCE_TEXT`, `READ_STATES`, `MAX_ALERTS`
(500 per state), `MAX_TITLE_BYTES`, `MAX_DETAILS_BYTES`, `MAX_CONTEXT_BYTES`, `MAX_RUN_SECONDS`, `HEARTBEAT_INDEX`, `HEARTBEAT_ID`, `HEARTBEAT_TIMEOUT`.

## Tests

```
python3 tests/test_ioc_alert_reader.py
```

Standard library only; it starts a fake Alerting API, a fake TheHive and a fake MISP on 127.0.0.1 and
runs 205 checks. During development deliberate faults were injected into the node (31 for the original
version, 14 more for the hash monitors, 20 more for the heartbeat, 6 more for the feed-block monitors, 1 more for the
monitor rename) and each one was caught (the harness is not part of this repository).

## Sources

| Source | Read |
|---|---|
| Wazuh indexer Alerting module (5.0-rc documentation; behaviour measured on Wazuh 4.14.5) | in full |
| Microsoft Learn, [Scheduled analytics rules in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview) | in full |
| Splunk ES 8.5, [Create finding groups](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/findings/create-finding-groups-in-splunk-enterprise-security) and [Change the status of a finding](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/findings/change-the-status-of-a-finding-or-an-investigation-in-splunk-enterprise-security) | in full |
| QRadar offense retention, as reproduced in the [Juniper JSA 7.5.0 documentation](https://www.juniper.net/documentation/us/en/software/jsa7.5.0/jsa/topics/concept/concept-jsa-user-offense-retention.html) | in full |
| Microsoft Learn, [Auditing and health monitoring in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/health-audit) and [Monitor the health of your automation rules and playbooks](https://learn.microsoft.com/en-us/azure/sentinel/monitor-automation-health) | in full |
| IBM technical blog "Device Stopped Sending Events" (QRadar tracker and watcher rules), [Japanese translation in IBM Docs](https://www.ibm.com/docs/ja/SS42VS_SHR/com.ibm.dcblog.doc/c_blog_device_stop_sending_events.html) | in full (translated page; the English original was not read) |
| Splunk, [Monitoring Console: Search, Scheduler Activity](https://help.splunk.com/en/splunk-enterprise/administer/monitor/10.6/monitoring-console-dashboard-reference/search-scheduler-activity) | page text as returned by a search, page not fetched |
| Wazuh blog, [Exploring security alerting options for improved threat detection in Wazuh, Part 2](https://wazuh.com/blog/exploring-security-alerting-options-for-improved-threat-detection-in-wazuh-part-2) (Telegram notification channel; written for Wazuh 4.8.1) | in full |
| Sentinel threat-intelligence analytic rule templates (YAML), IBM QRadar offense indexing and its MD5 example (earlier sessions) | in full |
| Sentinel custom details limits, Splunk additional fields, default notable title and threat-match fields | search excerpts only |
