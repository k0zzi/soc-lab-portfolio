# SOC Lab Portfolio

A self-built Security Operations Center Lab: SIEM detection engineering,
SOAR-driven threat intel correlation, case management, and adversary
emulation / detection validation, built and verified end-to-end on a
two-node Proxmox homelab.

This repository is not a tutorial. It documents real decisions, real
bugs found and fixed, and real live-traffic verification — the goal is
to show how the system was reasoned about, not just that it runs.

**Live documentation: [k0zzi.github.io/soc-lab-portfolio](https://k0zzi.github.io/soc-lab-portfolio/)**<br>
**Atomic Red Team findings: [tools/red-team/findings/](tools/red-team/findings/)**

## Scope

- **SIEM**: Wazuh (Sysmon-based endpoint telemetry, Suricata IDS/IPS
  network telemetry), tuned with the Olaf Hartong sysmon-modular
  community config plus custom correlation rules.
- **Threat intelligence matching**: indicators (IPv4 addresses and domain
  names) from more than one threat feed are exported by one script into
  Wazuh CDB lists and matched locally on the manager, so only matches leave
  the SIEM instead of every event being looked up in a feed. Each feed is a
  source with its own section, schedule, lists and health record: MISP is
  refreshed daily, and sgb-feed (a lab service that mirrors a national
  threat feed) hourly, one list per published file. IPv4 indicators are
  matched on Sysmon network connections and on OPNsense firewall logs (both
  directions; a blocked connection ranks lower than an allowed one). DNS
  names are normalized (ASCII-only case folding, trailing dot, IDNA) and
  matched on label boundaries, including subdomains of domain-type
  indicators, against the lists of every source. An event that matches two
  sources stays one alert, and a child rule names the second source. See
  [tools/blue-team/wazuh/ioc-feed-sync/](tools/blue-team/wazuh/ioc-feed-sync/).
- **Alert layer**: Wazuh Alerting monitors group the IOC alarms per
  indicator and keep the count, first/last seen and alert state in the
  engine. There is one monitor per indicator type and place of the match
  (`ti-match-<indicator>-<where>`, for example `ti-match-ip-firewall-destination`),
  and each selects its alarms by rule group, not by rule id, so a new feed
  source is covered without changing the monitors. A Shuffle node mirrors
  the open alerts into TheHive, one alert per indicator, names the
  source(s) from the rule groups of the matched alarms, summarises the
  matched events and adds MISP context (events, tags, decay score) when a
  MISP list matched. The vendor comparison and the documented
  deviations are in
  [tools/blue-team/shuffle/ioc-alert-reader/](tools/blue-team/shuffle/ioc-alert-reader/);
  the monitor definitions are in
  [tools/blue-team/wazuh/alerting-monitors/](tools/blue-team/wazuh/alerting-monitors/).
  The reader also writes a heartbeat record after every run, and a monitor sends a Telegram message when no healthy
  record is fresh for 10 minutes. Further monitors send a Telegram message when a feed source's list refresh or a
  hash source's sync fails, when a hash type nears its slot capacity, when a feed publishes a file that no source
  reads, or when Filebeat reports that the indexer rejected an alert.
- **Hash matching**: file hashes do not use the CDB route, because Wazuh's decoders did not split
  the Sysmon hash string for Windows event-channel events in the lab. An ingest pipeline splits it into typed
  fields at index time, a script keeps hash indicators (SHA256, MD5, SHA1) from MISP, and from flat lists or TAXII 2.1
  collections when configured, in a store (each value until its source has not returned it for 15 days, or until
  its `valid_until`) and writes them into slot documents in the indexer, and three Alerting monitors compare the
  fields with those documents through terms lookups; the alert layer above mirrors the result into TheHive and names
  the source(s) of a matched hash. Only events that
  Wazuh stores as alerts are searched, and IMPHASH is deliberately not matched. See
  [tools/blue-team/wazuh/ioc-hash-sync/](tools/blue-team/wazuh/ioc-hash-sync/),
  [tools/blue-team/wazuh/ingest/](tools/blue-team/wazuh/ingest/) and
  [tools/blue-team/wazuh/alerting-monitors/](tools/blue-team/wazuh/alerting-monitors/).
- **Enforcement (partial)**: OPNsense blocks addresses on external threat-feed lists in both directions
  (URL-table aliases) and answers names on a national feed's domain list with `0.0.0.0` (Unbound DNS blocklist).
  These lists are configured on the firewall and are not MISP data; the firewall configuration is not part of this
  repository. Address blocks raise Wazuh alerts (rules 100360 and 100361) that the alert layer mirrors into TheHive
  with their own label. The same national feed is also matched in the SIEM through sgb-feed (see above), so a DNS
  query for a listed name raises a Wazuh alert whether or not the resolver blocked it. The rule level does not
  depend on the block: the Wazuh alert keeps the Sysmon query result (`0.0.0.0` when the resolver blocked the
  name), but that value is not interpreted, and the TheHive alert does not show it.
- **Firewall panels**: an OPNsense filter log line names a rule only by its label. A script reads the rule list from
  the OPNsense API every hour and rewrites a scripted field of the Wazuh Dashboards index pattern, so the firewall
  panels show the rule descriptions; rules that were removed keep their last description. Two monitors send a
  Telegram message when the job fails or stops. See
  [tools/blue-team/wazuh/fw-rule-sync/](tools/blue-team/wazuh/fw-rule-sync/) and
  [tools/blue-team/wazuh/alerting-monitors/](tools/blue-team/wazuh/alerting-monitors/).
- **SOAR**: the alert layer above is the only IOC path into TheHive. The
  earlier IOC workflows, which queried MISP for every network, DNS or
  process-hash event with deduplication and fail-closed error handling, and
  the per-match workflows that created one TheHive alert per match, were
  switched off on 26 Oct 2026 (their Wazuh integration blocks are disabled);
  the per-event exports remain here for reference. The port-scan workflow
  (Suricata scan alert, OPNsense block, TheHive case) is separate and
  unchanged.
- **Case management**: TheHive + Cortex for incident triage.
- **Detection-as-code**: Sigma and Wazuh rules, version-controlled,
  scanned for secrets by gitleaks in CI on every push. The feed sync, hash sync and firewall rule
  name sync scripts, the domain matching integration, the Shuffle node code (domain workflow and alert
  reader) and the acceptance harness have unit tests (standard library only).
- **Adversary emulation & detection validation**: Atomic Red Team
  techniques run against live telemetry — each result (caught, missed,
  or prevented) traced to a specific root cause and cross-checked
  against MITRE ATT&CK, CISA, and major-vendor detection guidance,
  with fixes verified through genuine before/after comparisons rather
  than assumed.

## Repository structure

```
tools/
  blue-team/
    wazuh/
      local_rules/           — local detection rules (Suricata, Sysmon, Atomic Red Team, threat-feed IOC)
      sysmon/                — Sysmon config and notes
      ioc-feed-sync/         — threat feed (MISP, sgb-feed) to Wazuh CDB list sync, with tests and design notes
      custom-integrations/   — domain matching integration for every feed's lists (normalization, subdomains) and its installer, with tests
      validation/            — acceptance harness for the domain IOC rules, with tests
      alerting-monitors/     — Wazuh Alerting monitors that group IOC alarms per indicator (IP, domain, hash), plus health and heartbeat monitors
      ioc-hash-sync/         — hash indicator store (MISP, flat lists, TAXII 2.1) to indexer slot documents for terms lookups, with tests
      fw-rule-sync/          — OPNsense rule descriptions into a Dashboards scripted field, with tests
      ingest/                — ingest pipeline that splits Sysmon hashes into typed fields, and how to hook it in
    shuffle/
      shuffle-workflows/     — exported SOAR workflows (port-scan block, Telegram alert receiver, retired per-event IOC workflows)
      misp-domain-workflow/  — node code and TheHive request body of the retired per-match domain workflow
      ioc-alert-reader/      — Shuffle node that mirrors the monitors' alerts into TheHive with MISP context and writes a heartbeat, with tests
    thehive/   — case-management integration notes
    sigma/     — SIEM-agnostic detection rules (Sigma format)
  red-team/
    findings/  — Atomic Red Team per-technique results, root causes, sourcing,
                 plus the overall coverage summary and validation-cycle write-up
docs/ — step-by-step build documentation (HTML)
```

## A note on secrets

All webhook UUIDs, API keys, service credentials and chat ids in this
repo have been replaced by placeholders (`<REDACTED_TYPE>`,
`YOUR_VALUE_HERE`, `<CHAT_ID>` and similar). Lab-internal IP
addresses (RFC1918, `10.1.x.x`) are left intact — they're not usable
outside this network and are useful for explaining the VLAN
architecture. See `secret-scan.sh` for the manual literal-string scan
used alongside gitleaks CI.

## Status

Work in progress. IPv4 and domain matching run for MISP and sgb-feed. Verified on
live traffic: the sgb-feed domain lists, with real DNS queries from a lab client;
the firewall destination and domain monitors and the TheHive reader with MISP
context; a real blocked connection to an address on a feed list, which reached
TheHive with the feed-block label; the reader's heartbeat and its Telegram
notification, by stopping the Shuffle orchestrator on purpose. The sgb-feed IPv4
rules were checked with `wazuh-logtest`, and the Sysmon IP monitor with synthetic
events sent to the analysis socket. Hash values are kept in a store per source
(MISP, 60-day window); the chain from a Sysmon hash to a TheHive alert, with the
name of the source, was verified end to end with a control value and a test
source. IPv6 and CIDR indicators are not matched, and the firewall and the DNS
resolver block with external feed lists, not with MISP lists. The MISP page
under `docs/` covers the original per-event design and summarises the current
one; the details are in the tool folders linked above (verification:
[tools/blue-team/shuffle/ioc-alert-reader/](tools/blue-team/shuffle/ioc-alert-reader/)).

See the [live documentation](https://k0zzi.github.io/soc-lab-portfolio/) or the `docs/` folder for completed build steps.
