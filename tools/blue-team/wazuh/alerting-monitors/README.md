# Wazuh Alerting monitors for IOC alerts

Nine bucket-level monitors over `wazuh-alerts-*` (six for IP addresses and domains, three for file hashes)
and six query-level monitors (a hash health check, the reader heartbeat and four pipeline health monitors). Each bucket-level monitor groups the alarms of the last
5 days by **indicator** and keeps the count, first/last seen and value lists in the Alerting
plugin's own alert (state `ACTIVE`, `ACKNOWLEDGED`, `COMPLETED`). The bucket-level monitors send no notifications
(`actions` is empty); the alerts are read through the Alerting API by the
[IOC alert reader](../../shuffle/ioc-alert-reader/), which mirrors them into TheHive.

## Names and selection

The threat-intelligence match monitors are named `ti-match-<indicator>-<where it matched>`. The pattern follows the
vendors' built-in TI rules, which name the indicator type and the data it is matched against and never the list or a
tier: Microsoft Sentinel "TI map Domain entity to DnsEvents", Elastic "Threat Intel IP Address Indicator Match", Google
SecOps "Non-prioritized Domain IOC Matching". "match" is the word Elastic and Google use; the place of the match stays in
the name because each monitor keys on a different field. Until 3 Dec 2026 the monitors were named `ioc-<...>-t1` (MISP
tier 1); engine alerts opened before the rename keep the old name in `monitor_name` (measured), and the reader maps the
old names to the new ones.

The match monitors select their alarms by **rule group**, not by rule id, so a new feed source with its own rules and
group is covered without changing them, and an alarm of a child rule (an event that matched two sources) is not lost.
Each also aggregates `rule.groups` per bucket (`groups`), which the reader turns into the source label of the TheHive
alert. The feed-block and hash monitors do not select by rule group: a feed block is not a TI list match, and the hash
monitors compare against slot documents. The health monitors are named after the problem they report, in plain words
(until 3 Dec 2026: `ioc-reader-heartbeat`, `ioc-sync-failure`, `ioc-hash-slots-failure`, `filebeat-index-rejects`,
`ioc-feed-unconfigured`, `ioc-hash-health`; see the table below and Message format).

| File | Alarms selected | Bucket key | Value lists kept in the alert | Verification |
|---|---|---|---|---|
| `ti-match-ip-firewall-destination.json` | groups `misp_ioc_fw_t1` or `sgb_feed_ip`, together with `ioc_dir_dst` (firewall, destination matched; allowed and blocked) | `data.dstip` | action, protocol, port, source IP, reporting host, rules, rule groups, alarm ids | Live: alert content and lifecycle observed on real alarms |
| `ti-match-ip-firewall-source.json` | groups `misp_ioc_fw_t1` or `sgb_feed_ip`, together with `ioc_dir_src` (firewall, source matched; allowed and blocked) | `data.srcip` | action, protocol, port, destination IP, reporting host, rules, rule groups, alarm ids | Dry run clean; no real alert content seen yet |
| `ioc-fw-feed-block-dst.json` | 100360 (firewall block by a threat-feed alias, destination listed) | `data.dstip` | action, protocol, port, source IP, reporting host, rules, alarm ids | Live, real blocked connection (20 Nov 2026): the alert reached TheHive with the feed-block labels |
| `ioc-fw-feed-block-src.json` | 100361 (firewall block by a threat-feed alias, source listed) | `data.srcip` | action, protocol, port, destination IP, reporting host, rules, alarm ids | Dry run clean (no matching alarm yet); no real alert content seen |
| `ti-match-ip-endpoint-network.json` | groups `misp_ioc_t1` or `sgb_feed_ip`, with a `data.win.eventdata.destinationIp` (Sysmon network connection, PowerShell included) | `data.win.eventdata.destinationIp` | port, process image, reporting host, rules, rule groups, alarm ids | Dry run clean; no real alert content seen yet |
| `ti-match-domain-dns-query.json` | groups `misp_ioc_domain_t1`, `sgb_feed_domain` or `ioc_domain_other_source` (DNS, exact and integration matches) | scripted (see below) | queried name, match kind, reporting host, rules, rule groups, alarm ids | Live (3 Dec 2026): real DNS queries from a lab client for names on sgb-feed lists only and on MISP tier 1 and sgb-feed together; each name gave one alert with the right source label, and an alert opened after the rename carried the new monitor name |
| `ti-match-hash-sha256-endpoint.json` | alerts whose `ioc_hash.sha256` is in the slot documents `sha256-1` to `sha256-4` | `ioc_hash.sha256` | process image, parent process, event id, reporting host, rules, alarm ids | Dry run with a positive-control slot (one real hash, 59 alarms, every list filled); no real MISP match seen yet |
| `ti-match-hash-md5-endpoint.json` | alerts whose `ioc_hash.md5` is in `md5-1` to `md5-4` | `ioc_hash.md5` | same as SHA256 | Created and running on schedule; same query shape as SHA256, no positive control run |
| `ti-match-hash-sha1-endpoint.json` | alerts whose `ioc_hash.sha1` is in `sha1-1` | `ioc_hash.sha1` | same as SHA256 | Created and running on schedule; no positive control run |
| `hash-fields-missing.json` | query-level health monitor, see below | n/a | n/a | Dry run: 0 hits over 30 minutes, 5 hits over 8 hours (documents from before the pipeline hook); notification test (3 Dec 2026): the Telegram message arrived |
| `thehive-forwarding-stopped.json` | query-level monitor over the `ioc-reader-heartbeat` index, see below | n/a | n/a | Live: a real outage of the reader's orchestrator produced the message after 10 minutes and cleared itself |
| `feed-list-update-failed.json` | query-level, rules 100311 and 100313 (success) and 100312 (failure), per feed source, see below | n/a | n/a | Saved monitor read back, dry run and notification test; the failure branch has not been seen on a real failure of the per-source version |
| `feed-file-unconfigured.json` | query-level, rule 100313 (a feed lists a file no source reads), see below | n/a | n/a | Live, end to end with a synthetic event (3 Dec 2026): the alert fired and the Telegram message arrived |
| `hash-list-update-failed.json` | query-level, rules 100341 (success) and 100342 (failure), see below | n/a | n/a | Both branches checked against real data; a real failure raised an alert and a Telegram message (2 Nov 2026); closing after a later success has not been observed |
| `alerts-not-saved.json` | query-level, rule 100350, see below | n/a | n/a | Live, end to end with a synthetic log line (3 Nov 2026): the alert fired, the repeat was held by the throttle, and the alert closed on its own once the line left the 10-minute window |

## Behaviour

- Window `now-5d` on `timestamp`, interval 1 minute. The 5 days follow QRadar's offense lifecycle
  (a dormant offense becomes inactive after 5 days and new events then open a new offense). The
  mechanism here is different: a sliding query window, not a state machine. When the newest alarm of
  a bucket is older than 5 days the bucket disappears, the alert completes, and a later alarm opens a
  new alert. Counts and `first` are therefore **windowed**: they drop when old alarms leave the window.
- Trigger `doc_count > 0` per bucket, severity 3. One alert per bucket key; the alert content
  (`agg_alert_content`) is rewritten on every run, also while the alert is acknowledged.
- `terms` buckets are capped (100 indicators; 50 values for IPs, ports, queried names and alarm ids;
  20 hosts and processes; 10 for actions, protocols, rules and match kinds).
- The domain monitor keys the bucket on `data.ioc_domain.matched` (the normalised list entry written by the
  `custom-ioc-domain` integration), then `data.misp_domain.matched` (the same field of the integration it replaced,
  for alarms still in the window), then `data.win.eventdata.queryName` (exact CDB matches), so the exact and the
  integration rules of every source land in one alert per indicator. The queried name and the match kind use the
  same order and fall back to the name and `exact` for exact CDB matches, so every alarm of the bucket is listed.
  The `containsKey` guards are there because `doc[...]` access on a field that is not mapped in an in-range index
  throws in Painless (OpenSearch behaviour, not checked against its documentation here).
- MISP tier 2 alone is not selected. An event on a MISP tier 2 list and an sgb-feed list is selected through the
  sgb-feed group, and the reader names both sources.
- The firewall monitors see the firewall as the reporting host (`agent.name`); the internal client
  appears only as a raw address in the source/destination list.
- Some JSON files leave the `terms` ordering, `min_doc_count` and the trigger's `gap_policy` at their defaults, others
  write them out; the live monitors return them written out (and add `boost` and `from`/`to` ranges), so the files are
  equivalent to the live definitions, not byte-identical. Each file of this folder was compared with the live monitor
  after normalising those differences (3 Dec 2026).
- The two firewall match monitors also select the rule ids 100330/100334 (destination) and 100331/100335 (source).
  The direction groups were added to the rules on 3 Dec 2026, so older alarms in the 5-day window carry no
  `ioc_dir_*` group; the rule-id clause keeps them until they leave the window, and it is to be removed after
  8 Dec 2026.

## Firewall block monitors

Two kinds of firewall alarms reach the four firewall monitors. List matches (MISP tier 1: rules 100330, 100331,
100334 and 100335; sgb-feed: 100382 and 100383; both sources on one event: their child rules) go to
`ti-match-ip-firewall-*`, and blocks by the OPNsense threat-feed aliases (rules 100360 and 100361) to
`ioc-fw-feed-block-*`. MISP tier 2 alone (100332, 100333, 100336, 100337) raises Wazuh alerts only; no monitor mirrors
it to TheHive. A feed block is not a MISP match: the address is on an external feed list that the firewall
enforces, so the TheHive alert carries the tag `feed-block` and the source label `opnsense-feed-block`, not `misp-ioc`
and `tier1`, and the reader makes no MISP lookup for it. If an address is both a MISP indicator and on a feed list,
the MISP rule (100334 or 100335) wins in the rule engine (measured) and the alarm lands in the match monitor. The
sgb-feed firewall rules match allowed and translated traffic only, so an sgb-feed address blocked by a feed alias is
reported by 100360/100361.

Rule levels (see `local_rules.xml`): an allowed connection to a listed address is level 10, a blocked one level 7,
for both MISP tiers; sgb-feed matches (allowed and translated) are level 10. The tier stays in the rule id and group (`misp_ioc_fw_t1`, `misp_ioc_fw_t2`), not in the level.

Deviations from the vendors, to be read as our choice rather than a standard:

* **Level scale.** The split by firewall action follows Microsoft Sentinel's documentation (allowed rated higher than
  blocked), read in full. Splunk Enterprise Security 8.0 (read in full) does not change severity for a source: a source
  weight (1 to 100, default 60) feeds the risk score. IBM QRadar (read through a Juniper JSA 7.5.0 mirror; IBM's own
  pages could not be read) uses a confidence threshold at match time, and denied sessions can create offenses by
  default. The three disagree on how the source and the action should count, so the scale is ours; keeping the tier
  out of the level is our reading of that disagreement.
* **Tier-weighted risk score** (the Splunk approach) is not implemented; it needs a layer that aggregates scores.
* **Feed list not named.** The six feed aliases share one rule label per direction, so the alert cannot say which
  list blocked the address.
* **TheHive severity** is fixed (medium) and does not follow the action; only the Wazuh level does.
* A `nat` action of the firewall is matched by rule 100330 at level 10.

## Hash monitors

The hash monitors do not select alarms by rule. Sysmon reports all hashes of an event in one string
(`SHA1=...,MD5=...,SHA256=...`, plus `IMPHASH=...` when configured) and Windows event-channel events do not pass through XML
decoders, so an ingest processor in the Wazuh Filebeat module pipeline splits the string into the lowercase
fields `ioc_hash.sha1`, `ioc_hash.md5` and `ioc_hash.sha256`. Each monitor compares one of
those fields with a terms lookup against the slot documents of the `ioc-hash-slots` index (written daily from MISP by
`misp_hash_slots.py`; at most 65,000 values per document because of OpenSearch's terms limit). Only the last
30 days of published MISP hash indicators are loaded.

Limits to know about:

* Only events that Wazuh stores as alerts are visible to these monitors. Events that raise no alert are not
  searched, so coverage is partial unless those events are stored as well.
* The ingest processor lives in a file of the Wazuh Filebeat module. The upgrade guides of the Wazuh versions
  checked (4.3 to 4.9) extract that module again, which replaces the file; the health monitor below shows when the
  processor is gone.
* IMPHASH (import hash) is deliberately not matched. It identifies a shared import table, not a file, and unrelated
  software can share a value; in our MISP data one value occurred in thousands of unrelated events. The vendor
  indicator documentation read for this design (a Microsoft Sentinel template, Palo Alto Cortex, CrowdStrike) lists
  MD5, SHA1 and SHA256 at most. It remains useful as a manual hunting pivot, not as a detection indicator.

`hash-fields-missing` is a query-level monitor (severity 2, every minute). It triggers when an alert of the last 30
minutes has a `data.win.eventdata.hashes` field but no `ioc_hash.sha256`, i.e. when the normalisation is not running
(for example after a Wazuh upgrade replaced the Filebeat module file). It shows the current state only; it does not
report gaps from the past. It posts to the same Notifications channel as the other health monitors, throttle 60 minutes.

## Reader heartbeat monitor

`thehive-forwarding-stopped.json` is a query-level monitor over the `ioc-reader-heartbeat` index (written by the
[alert reader](../../shuffle/ioc-alert-reader/) as the last step of every live run), severity 1, every minute. Its query asks for the document
`reader` with `ok: true` and a `last_run` newer than 10 minutes; the trigger fires when there is none
(`hits.total.value == 0`). Its action posts to a Notifications channel with a throttle of 60 minutes. The message
template is the body that Telegram's `sendMessage` expects (`chat_id`, `parse_mode` and `text`, see Message format below). The file carries two placeholders you
must replace before posting it: `<CHAT_ID>` and `<NOTIFICATION_CHANNEL_ID>`.

The channel is a *Custom webhook* channel (method POST) whose URL is `https://api.telegram.org/bot<token>/sendMessage`,
the approach in Wazuh's own [blog post](https://wazuh.com/blog/exploring-security-alerting-options-for-improved-threat-detection-in-wazuh-part-2)
(written for Wazuh 4.8.1). The bot token is part of that URL, so it is stored in the channel configuration and readable by
whoever can read the Notifications configuration; it is not part of this repository.

It catches the reader node, the Shuffle orchestrator under it, or the path to TheHive stopping, so that no healthy run is
recorded. It does not catch the Wazuh VM itself being down (the monitor runs there), a failure of the Telegram path, or a MISP outage
(the reader still writes an ok heartbeat; failures of the list refresh have their own rules and monitors, see below).

Live (lab, 26 Oct 2026): stopping the Shuffle orchestrator at 10:39:20 UTC froze the heartbeat at 10:38:56 UTC; the Telegram
message arrived with the period end 10:49:22 UTC; after the restart the heartbeat came back within about two minutes and the alert closed on its own. The 60-minute throttle
was read back from the live monitor; whether it suppresses a repeat message in a long outage was not observed (the test outage lasted 11 minutes).
The `ok: false` paths of the reader were exercised against fakes only.

## Pipeline health monitors

Four query-level monitors watch the list refresh and the indexing path (severity 2 and every 5 minutes, except
`feed-file-unconfigured`: severity 3, every 60 minutes). They read alerts of
`wazuh-alerts-*` and post to the same Notifications channel as the heartbeat monitor; each file carries the same two
placeholders, `<CHAT_ID>` and `<NOTIFICATION_CHANNEL_ID>`.

* `feed-list-update-failed.json`: every run of the IP and domain list refresh (`ioc_feed_sync.py`, one run per feed source)
  writes rule 100311 on success (100313 when the run is OK but the feed lists a file no source reads) and rule 100312
  on failure, with the source in `data.source` (records without it are older MISP runs). The monitor looks at the last
  7 days per source and triggers when a source has a failure older than 30 minutes and no success after the latest of
  those failures; the message names the failing source(s). The 30 minutes give a later run time to succeed before
  anyone is notified. Throttle 10 minutes.
* `feed-file-unconfigured.json`: triggers when rule 100313 fired in the last 70 minutes (interval 60 minutes) and names
  the files from `data.unconfigured_feeds`. A feed that publishes a new file (a new part of a list) would otherwise be
  missed silently. Throttle 60 minutes.
* `hash-list-update-failed.json`: the same pattern for the hash slot writer, rule 100342 (failure) and rule 100341
  (success). Throttle 10 minutes.
* `alerts-not-saved.json`: triggers when rule 100350 fired in the last 10 minutes. The rule matches the line
  `Cannot index event` of the Filebeat log, which Wazuh reads through a `localfile` entry on `/var/log/filebeat/filebeat`
  (`log_format` syslog, `restrict` `Cannot index event`). That entry belongs to the manager's `ossec.conf`, which is not part of
  this repository. Throttle 60 minutes.

These monitors read alerts that travel through the same Filebeat and indexer path they watch: if Filebeat or the indexer
stops completely, they stay silent, like the heartbeat monitor.

## Message format

The six health monitors share one message layout, so that a Telegram message can be read at a glance: a status line
(`🔴 SOC Infrastructure ALERT`, or `🟡 SOC Infrastructure WARNING` for `feed-file-unconfigured`, which asks for a
decision rather than reporting a fault), a bold title saying what is wrong, a `Component:` line saying where, one or
two lines on the effect, a `Check:` (or `Fix:`) line, the period end in UTC and the monitor name. The body sets
`"parse_mode": "HTML"`, which Telegram's Bot API accepts for `sendMessage`; only the tags `<b>` and `<i>` are used.
In HTML mode Telegram expects `<`, `>` and `&` outside tags to be written as entities, so text added to these templates
must not contain them. The layout follows community Telegram templates for Grafana and Zabbix (status word first,
then the problem and the affected component); it is a readability choice, not a vendor format.

Query-level monitors notify when they trigger only; there is no message when the condition clears. The alert closes on
its own and is visible in Alerting.

## Create

Wazuh dashboard, Indexer management, Dev Tools (one request per file; the body is the file content). The hash monitors
need the `ioc-hash-slots` index and its documents first:

```
POST _plugins/_alerting/monitors
{ ...content of the JSON file... }
```

Test a monitor without keeping it: `POST _plugins/_alerting/monitors/_execute?dryrun=true` with the
same body. The heartbeat monitor also needs its index, role and Notifications channel first (see the reader's README); the four pipeline health monitors need the same channel. Reading the alerts requires the reserved `alerting_read_access` role (alerts get, monitor
get/search, findings get); map it to the read-only user the reader uses.

To rename an existing monitor, `PUT _plugins/_alerting/monitors/<id>` with the full body and the new `name`; keeping the
trigger id keeps the open alerts. Those alerts keep the old `monitor_name` (measured on 3 Dec 2026), so whatever reads
them by monitor name must accept both names until they close.

## Limits

Monitor and alert ids are assigned by your indexer and are not part of these files. Wazuh 4.14 ships
no default notification channels (Notifications, Channels: 0 on the lab), and in a limited test (two
template paths) a monitor action template resolved the bucket key but not the bucket's counts or value
lists, which is why the alerts are read through the API instead of being pushed. Other template paths
were not explored. The lab later created one custom webhook channel (Telegram) for the heartbeat monitor, and the four pipeline health monitors use the same channel; the bucket-level
monitors still send nothing.
