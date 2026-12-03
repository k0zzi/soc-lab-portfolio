# Threat-feed IOC matching on Wazuh (IPv4 and domains)

Indicators from more than one threat feed are matched **locally on the Wazuh manager** instead of querying a feed
for every event. Only matches leave the manager. Tested on Wazuh 4.14.x (the manager runs 4.14.5 at the time of
writing), MISP 2.5.40, TheHive 5.5.3.

Two sources are configured in the lab: **MISP** (built in, daily) and **sgb-feed** (a lab service that mirrors a
national threat feed as flat files described by an `index.json`, hourly). Each source has its own section in the
configuration, its own Wazuh command module (wodle), its own CDB lists and its own status line, so one failing feed
does not stop the others. `ioc_feed_sync.py` replaced `misp_ioc_sync.py` (v0.7.1) in December 2026; for the MISP
source the list output is the same.

```
MISP     --(restSearch, daily + on start)-->  ioc_feed_sync.py --source misp
             writes: misp-ip-t1 / misp-ip-t2 / misp-domain-t1 / misp-domain-t2
sgb-feed --(index.json + one file, hourly)-->  ioc_feed_sync.py --source sgb-feed-<file>   (one wodle per file)
             writes: sgb-feed-domain-part1..4 / sgb-feed-ip-part1
             every source also writes its entry of the source catalog (lists/ioc-feed-sync.d/<source>.json)
        |
        v
Wazuh rules   100301-100305  MISP IPv4 match (Sysmon Event 3)
              100380/100381  sgb-feed IPv4 match (Sysmon Event 3)
              100320/100321  MISP exact domain match (Sysmon Event 22, CDB lookup)
              100370-100373  sgb-feed exact domain match, one rule per list
              100330-100337  MISP IPv4 match on OPNsense firewall logs (both ends; blocks rank lower)
              100382/100383  sgb-feed IPv4 match on OPNsense firewall logs (allowed/translated only)
              100374-100377, 100384-100399  second source on the same event (child rules, see below)
              100360/100361  firewall blocks by the threat-feed aliases (not a list match)
        |
        +-- rule 100160 alerts (every non-excluded DNS query)
              --> custom-ioc-domain (integration script)  normalized + suffix match on every list in the catalog
              --> rules 100322/100323 (MISP), 100378 (sgb-feed), 100379 (any other source),
                  100325/100326 (second source), 100324 (script failure)
        v
Wazuh Alerting monitors (ti-match-*, one alert per indicator)  -->  Shuffle alert reader  -->  TheHive
```

## Components

| Path | What it is |
|---|---|
| `ioc_feed_sync.py` | Pulls indicators from one source per run (`--source`) and writes its CDB lists and its catalog entry. One JSON status line per run (alert rules 100310-100313) |
| `../custom-integrations/custom-ioc-domain` | Wazuh integration: matches the DNS name after normalization against every domain list in the source catalog, and its parent names for `domain` entries |
| `../custom-integrations/install_domain_integration.py` | Installs the integration, its rules and the `<integration>` block on a manager that does not have it yet, with pre-checks (source catalog, list files and their `<list>` declarations, free rule ids) and rollback. It does not migrate a manager that still runs `custom-misp-domain`; the lab was migrated with a one-off script that is not part of this repository. Tested against a fake Wazuh tree only |
| `../validation/domain_ioc_marker_test.py` | Acceptance harness: harmless `.example` markers, real DNS queries from an endpoint, PASS/FAIL per query |
| `../alerting-monitors/` | Wazuh Alerting monitors that group the matches per indicator (they select by rule group, so every source is covered) |
| `../../shuffle/ioc-alert-reader/` | Shuffle node that mirrors the monitors' alerts into TheHive, names the source(s) and adds MISP context |
| `../../shuffle/misp-domain-workflow/` | Node code and TheHive request body of the earlier per-match domain workflow (switched off on 26 Oct 2026; kept for reference) |

## Sources

- **`misp`** (built in): the MISP settings are in the `[misp]`, `[filters]` and `[output]` sections; see Design
  decisions below.
- **`sgb-feed` type**: every `[source:<name>]` section with `type = sgb-feed` is one source = one file of the feed
  = one CDB list named `<name>`. Shared settings (`base_url`, `ca_file`, `timeout`, `retries`, `retry_interval`,
  `min_keep_ratio`, `min_previous`, `watch_kinds`, `rank`) go in `[sgb-feed]` and can be overridden per source. A
  run reads `index.json`, downloads the file, reads `index.json` again and retries once when the file changed in
  between; the line count must match the index. Domain entries are written as `name:domain` (the name and its
  subdomains match), IPv4 entries as `address:`. Invalid lines are dropped and counted; IPv6, CIDR and non-public addresses are
  skipped and counted.
- **Vendor model followed for file feeds**: each feed URL is its own source with its own status (Splunk ES
  URL-based sources, FortiSIEM feeds, QRadar reference sets); each run replaces the list completely (FortiSIEM
  "Full"); invalid entries are dropped and reported (Microsoft Sentinel); `timeout`, `retries` and `retry_interval`
  follow Splunk ES. On any failure nothing is written and the last good list stays; the vendors do not document
  that case, it is the behaviour of a firewall external dynamic list.
- **Source catalog**: after its lists, every source writes `<list_dir>/ioc-feed-sync.d/<source>.json` (its lists,
  kind, tier and `rank`). `custom-ioc-domain` reads the catalog, so a new source is searched without a code change.
  `rank` orders the primary match: MISP tier 1 = 1, other sources = 2 (default), MISP tier 2 = 3.
- **Files nobody reads**: when `index.json` lists a full-scope file of a watched kind that no configured source
  reads (a new part, for example), the run stays OK but reports the files in `unconfigured_feeds`; rule 100313 and
  the monitor `feed-file-unconfigured` turn that into a notification.
- **Health per source**: the status line carries `source`; rule 100312 (failure) and the monitor `feed-list-update-failed`
  report the failing source(s) by name.

## Matching across sources

Each list has its own exact-match rule. When one event matches two sources it stays **one alert**, and a child
rule names the second source (its groups carry both sources). Measured on Wazuh 4.14.5 (live Sysmon Event 22 and
`wazuh-logtest`): among sibling rules the one with the higher level is tried first, on a tie the one defined first.
So MISP tier 1 (level 10, defined earlier) wins over sgb-feed and gets sgb-feed children (100374-100377, 100384,
100385, 100394, 100395, 100398, 100399); sgb-feed (level 10) wins over MISP tier 2 (level 7) and gets MISP tier 2
children (100390-100393, 100386, 100387); on the firewall the MISP rules 100330-100337 win and get sgb-feed
children (100394-100399, 100388, 100389). The integration path does the same with 100325 (MISP tier 1 + sgb-feed)
and 100326 (sgb-feed + MISP tier 2).

Every sgb-feed match is level 10, also on a DNS query, whether or not the resolver blocked the name. The Sysmon
Event 22 record keeps the query result (`queryResults` is `0.0.0.0;` when the lab's resolver blocked the name), and
the Wazuh alert carries it, but no rule interprets it: `0.0.0.0` is not proof of a block (any name can resolve to it),
and a query the IDS drops first gets no answer from the resolver at all. Blocked and allowed queries are therefore not told
apart, and the TheHive alert does not show the query result. Rule groups name the source (`misp_ioc_domain_t1`,
`misp_ioc_t1`, `misp_ioc_fw_t1`, `sgb_feed_domain`, `sgb_feed_ip`, `ioc_domain_other_source`, and the tier 2
groups); the Alerting monitors and the reader key on these groups, not on rule ids.

## Firewall matching (rules 100330-100337, 100382-100383, 100360-100361)

OPNsense filterlog events (decoded by the stock `pf` decoder, children of rule 87700) are matched against the IP
CDB lists on both ends of the connection: `dstip` (100330 tier 1, 100332 tier 2) and `srcip` (100331 tier 1,
100333 tier 2). Passed and translated (`nat`) traffic stays at level 10 for both tiers. Blocked traffic is caught
by child rules at level 7: 100334 and 100335 (tier 1, `dstip` and `srcip`), 100336 and 100337 (tier 2). The level
follows the firewall action; the tier stays in the rule id and in the group (`misp_ioc_fw_t1` / `misp_ioc_fw_t2`,
plus `misp_ioc_fw_block` for blocks). The level scale and keeping the tier out of the level are a local choice:
Sentinel, Splunk ES and QRadar do not agree on how source confidence and action affect severity.

The sgb-feed IPv4 list is matched the same way for allowed and translated traffic: 100382 (`dstip`) and 100383
(`srcip`), level 10, with `<action negate="yes">block</action>`. The direction is a rule group on every firewall
rule (`ioc_dir_dst`, `ioc_dir_src`), so the monitors can split by direction without listing rule ids.

Rules 100360 (`dstip`) and 100361 (`srcip`) are different: they are children of the stock rule 87701 (a firewall
block) and fire when an OPNsense threat-feed alias rule blocked the traffic. They do not use the CDB lists and
cannot name the feed list because the aliases share one rule label per direction. Level 7. A block of an address
that is also on the sgb-feed list is reported by these rules, not by 100382/100383.

No `<integration>` block forwards these alerts. Tier 1 and sgb-feed matches and the feed blocks reach TheHive
through Wazuh Alerting monitors and the Shuffle reader
([`../alerting-monitors/`](../alerting-monitors/), [`../../shuffle/ioc-alert-reader/`](../../shuffle/ioc-alert-reader/));
MISP tier 2 alone stays in Wazuh. The rules live in `../local_rules/local_rules.xml`.

## Design decisions

- **MISP filters:** `to_ids=1`, decaying model overrides (lifetime 365, threshold 10), `enforceWarninglist`.
- **MISP retrieval (`[filters] retrieval` for the IP lists, `[filters] domain_retrieval` for the domain lists):** `text-bulk` (default) asks MISP for one large text
  export per type and tier and lets MISP apply the decay filter and the warninglists. `json-paged` fetches paged
  JSON, following the pattern of the Microsoft Sentinel MISP connector (paged JSON, warninglists enforced by MISP,
  decay from the scores MISP returns): MISP enforces the warninglists, and the decay decision is taken
  here from the decay scores MISP returns (`includeDecayScore` with the same `modelOverrides`; a value is kept when
  MISP marks it not decayed under `decay_model_id`). The run stops without writing when the decaying model is
  missing or disabled (rows without a score), when paging does not finish, or when a list shrinks too much.
- **MISP tiers:** tier 1 = indicators from published MISP events, tier 2 = unpublished. In MISP, *published* is a
  publication state, not a quality signal; using it as a curation proxy is a local heuristic.
- **Domain semantics (MISP data model):** a `domain` entry matches the name and everything below it, a
  `hostname` entry matches that exact host only. The list value carries the type: `name:domain` / `name:hostname`.
  sgb-feed entries are all `domain`, so their subdomains match too (the Sentinel template matches the exact name
  only; matching subdomains here is a documented deviation).
- **Normalization (RFC 4343):** only ASCII `A-Z` is case-folded, one trailing dot is ignored, non-ASCII names go
  through IDNA. No locale-dependent call is used anywhere (checked by a static test).
- **Safe writes:** nothing is written unless every query succeeded and every list passes a shrink guard (MISP:
  by default keep at least 50 % of a list of 100 or more entries, 500 for the domain lists; sgb-feed: 90 % of a
  list of 1,000 or more);
  writes are atomic; the ruleset is hot-reloaded through analysisd; a failed run is an alert (rule 100312).
- **TheHive:** matches reach TheHive through the Alerting monitors and the alert reader, one alert per
  indicator (see [`../../shuffle/ioc-alert-reader/`](../../shuffle/ioc-alert-reader/)). The earlier per-match
  domain workflow (`sourceRef` = Wazuh alert id, one TheHive alert per match) and the per-match IPv4 workflow were
  switched off on 26 Oct 2026; their `<integration>` blocks are disabled.
- **Failed runs** raise rule 100312; the monitor `feed-list-update-failed` sends a notification when no successful run
  (rule 100311 or 100313) of the same source follows a failure (see [`../alerting-monitors/`](../alerting-monitors/)).

## Observed behaviour (lab, Wazuh 4.14.x)

- Exact name: rule 100320 (MISP tier 1) / 100321 (MISP tier 2) / 100370-100373 (sgb-feed). Subdomain, trailing dot,
  upper case: 100322 / 100323 / 100378.
- A name with a letter glued in front (`xevil.com` vs `evil.com`) and a `hostname` entry's subdomains do not match.
- Turkish dotted capital I (U+0130) is a different name from ASCII `I`, as in DNS.
- CDB lookups are exact and case-sensitive. Sysmon Event 22 keeps the case and logs non-ASCII names as Unicode.
- integratord runs integrations sequentially: about 0.5 s per alert was observed.
- Sibling rule order (higher level first, then definition order) was measured with live Sysmon Event 22 events and
  `wazuh-logtest` on 3 Dec 2026; a name on MISP tier 1 and an sgb-feed list raised one alert that names both.
- `wazuh-logtest` does not apply a rule's `ignore` option, so the once-an-hour limit of rule 100313 is not verified.
- **MISP 2.5.40, bulk text export, warninglists:** for the tier 2 `ip-dst` set `enforceWarninglist` removed 34,980 of
  119,228 IPs, while MISP's own `warninglists/checkValue` flagged almost none of them (1 of 300 sampled) and a
  single-value query returned them. Paged JSON removed 24 and `checkValue` confirmed all 24; tier 1 removed 9, all 9
  confirmed.
- **MISP 2.5.40, bulk text export, decay:** for tier 1 `ip-dst|port` the text export kept 7,232 IPs, the paged JSON
  with client-side decay 26,588. Single-value queries with the same decay filter returned 20 of 20 sampled IPs of the
  19,358 that only the JSON path kept (by IP and by attribute UUID), so the text export drops live indicators. For
  plain `ip-dst` both paths agree.
- A paged JSON query with `excludeDecayed` leaves leading pages empty (MISP filters after paging), so the JSON path
  asks for decay scores and decides client-side. The scores honour `modelOverrides` when the query carries them; the
  two client rules (`decayed` flag, score above threshold) agreed on every indicator.
- A single-value query by the full composite string (`ip|port`) returns nothing; query by IP or by attribute UUID.

## Known limits

- The MISP lists are used for detection only; they are not published to the firewall or the DNS resolver. The lab's
  OPNsense blocks addresses and names from external feed lists configured on the firewall itself (not from MISP and
  not part of this repository). Rules 100360 and 100361 report the address blocks. A DNS query for a name on an
  sgb-feed list raises an alert whether or not the resolver blocked it; the query result is kept in the Wazuh
  alert but not interpreted (see Matching across sources).
- sgb-feed entries carry no age or expiry: a list is whatever the feed publishes in that file.
- `json-paged` pulls every attribute of a type and decides decay locally, so a run is slower than `text-bulk`
  (composite types return many rows). Measured in the lab: a live run (IP lists with `json-paged`, domain lists
  with `text-bulk`) took 199 s; a dry run with `json-paged` for both took 397 s (6 min 37 s). The Wazuh command
  timeout is 900 s.
- The MISP domain lists are fetched with `text-bulk` in the live setup; only the IP lists use `json-paged`. The
  `json-paged` result for domains is not verified: the tier 1 list has 76,620 entries (domain and hostname)
  with `text-bulk` and 319,177 in a `json-paged` dry run, and no single-value check has been made yet to
  decide which is right.
- IPv6 and CIDR entries are skipped in the CDB lists (CDB keys cannot hold them).
- Rule 100160 excludes some noisy suffixes, so IOCs under those suffixes are not seen by the integration.
- Suffix matching can raise false positives for shared platforms; no popularity filter is enabled yet.
- MISP tier 2 alone is not forwarded to TheHive. Hashes are not covered by this component (see
  [`../misp-hash-slots/`](../misp-hash-slots/)).

## Deployment notes (placeholders only)

Configuration: `/etc/ioc-feed-sync/ioc-feed-sync.conf` (root only). The MISP key (`misp.key`), the sgb-feed CA
certificate (`sgb-feed-ca.crt`) and the hash slot writer's indexer password live in the same directory; the key
and the password are root-only files (mode 600).

```ini
[misp]
url = https://<MISP_HOST>
key_file = /etc/ioc-feed-sync/misp.key

[filters]
retrieval = json-paged

[sgb-feed]
base_url = https://<SGB_FEED_HOST>:<PORT>/feed
ca_file = /etc/ioc-feed-sync/sgb-feed-ca.crt

[source:sgb-feed-domain-part1]
type = sgb-feed
file = domain-part1.txt
kind = domain

# ... one section per file: sgb-feed-domain-part2..4 (kind = domain), sgb-feed-ip-part1 (kind = ip)
```

```xml
<!-- ruleset: every list a rule or the integration reads is declared, so Wazuh compiles it to .cdb -->
<list>etc/lists/sgb-feed-domain-part1</list>
<!-- ... sgb-feed-domain-part2..4, sgb-feed-ip-part1 (the MISP lists are declared the same way) -->

<wodle name="command">
  <disabled>no</disabled><tag>ioc-feed-sync-misp</tag>
  <command>/usr/bin/python3 /usr/local/sbin/ioc_feed_sync.py --source misp --wazuh</command>
  <interval>1d</interval><time>10:00</time><run_on_start>yes</run_on_start>
  <ignore_output>no</ignore_output><timeout>900</timeout>
</wodle>

<wodle name="command">
  <disabled>no</disabled><tag>ioc-feed-sync-sgb-feed-domain-part1</tag>
  <command>/usr/bin/python3 /usr/local/sbin/ioc_feed_sync.py --source sgb-feed-domain-part1 --wazuh</command>
  <interval>1h</interval><run_on_start>yes</run_on_start>
  <ignore_output>no</ignore_output><timeout>900</timeout>
</wodle>
<!-- ... one wodle per sgb-feed source -->

<integration>
  <name>custom-ioc-domain</name>
  <rule_id>100160</rule_id>
  <alert_format>json</alert_format>
</integration>
```

The tag gives the event location `command_ioc-feed-sync-<source>`, which rule 100310 keys on. Wazuh requires a
custom integration's name to start with `custom-`; the script is installed as
`/var/ossec/integrations/custom-ioc-domain` (owner `root:wazuh`, mode 750).

The lab's hosts are switched off at night, so a fixed night-time `<time>` never ran there; the MISP time was moved
to 10:00 and `run_on_start` covers the start of the day. The run at start fails if MISP is not ready yet (in the lab
MISP answered HTTP 500 for about 12 minutes after boot, one measurement); the failure is an alert (rule 100312) and
the previous lists stay in place.

The `shuffle` integration block of the earlier per-match domain workflow (group `misp_ioc_domain_t1`) is disabled in
the live configuration and is not shown here.

The Wazuh Shuffle integration sends no authentication header (its `api_key` option is not used), so the webhook
must not require one. Checked on the lab's Wazuh 4.14.5 on 20 Nov 2026: the installed `shuffle.py` sends only
`content-type` and `Accept-Charset`, no `shuffle` block sets `<api_key>`, and the webhooks it calls run on those
requests. The upstream Wazuh shuffle script (current master) writes its arguments, including any `<api_key>` value
and the hook URL, to `integrations.log`; check whether the installed version does the same before putting a secret
there.

## Tests

Each component has a `tests/` folder. They need only the Python standard library and a Linux host
(`/proc`, Unix sockets): `python3 tests/<file>.py`. They use a fake MISP server, a fake sgb-feed server and a fake
Wazuh tree. Here: `tests/test_ioc_feed_sync.py` (MISP source) and `tests/test_sgb_feed.py` (sgb-feed sources,
catalog, unconfigured files); the integration's and its installer's tests are in `../custom-integrations/tests/`.
