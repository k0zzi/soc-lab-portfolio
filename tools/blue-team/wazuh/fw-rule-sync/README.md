# fw_rule_label_sync.py

Keeps the Painless scripted field `fw_rule_description` of the Wazuh Dashboards index pattern `wazuh-archives-*` in
step with the rule list of OPNsense, so that a firewall rule with a description shows up in the dashboards by that
name and a new rule needs no manual edit of the script.

## Why a script

An OPNsense filter log line names the rule only by its **label** (Wazuh field `data.id`), never by its description.
The label is a UUID for rules of the current rule editor, a 32-character hexadecimal string for legacy and system
rules, and `0` on NAT lines. The description is available from the firewall's API
(`GET /api/diagnostics/firewall/list_rule_ids`, one `id` and `descr` pair per rule). A scripted field is evaluated per
document at query time and cannot read another index, so the map from label to description sits in the script
itself, and this job rewrites the script when the rule list changes. A visualization that groups or lists
`fw_rule_description` instead of `data.id` then shows rule names; a label that is not in the map shows as itself.

## How it works

One run:

1. The index pattern is read through the Dashboards saved objects API and the label-to-description map is taken out
   of the saved script. The script has a fixed form (two head lines, the NAT line, one `if` line per rule, `return
   id;`); a script of any other form stops the run.
2. The rule list is read from the OPNsense API. Labels are validated; entries without a description and duplicate
   labels are skipped and counted.
3. The two are merged. The current rules win. A rule that is no longer on the firewall keeps its last description in
   a separate section at the end of the script (`// --- Rules no longer on OPNsense (last known description) ---`),
   so events recorded while the rule existed keep their name; newly retired rules are appended after the older ones.
   A label that comes back moves back to the active part (counted as `revived`). The map is keyed by label, so two
   labels can carry the same description; a panel then shows one name for both.
4. Implausible input is refused (see Safety rules), the script is built, and it is written only if it differs from the
   saved one. The comparison ignores the line ends the editor stored.
5. The object is written with the `version` it was read with (optimistic locking; a conflict is retried once with the
   fresh object, so an edit made in the dashboard in between is kept). It is then read again, and the run succeeds
   only if the field list equals what was written and the version has changed. Only the one scripted field is
   touched; every other field of the index pattern is sent back as it was read.

## Safety rules

* Dry run by default. Nothing is written without `--write`.
* An empty list is refused. So is a list with fewer than `min_ratio` (default 0.5) of the rules the saved map has as
  active, when the saved map has at least 10 (exit 4); a half-empty answer from the firewall must not retire half of
  the map.
* Before every write the body of the saved object is copied to `state_dir` (mode 0600, the last 10 are kept).
* The OPNsense certificate is pinned: the script connects to the configured address, validates the certificate
  against the pinned file for the configured `server_name`, and sends the API key only after that. The Dashboards
  connection verifies against the CA file given; `http://` is refused.
* Descriptions are written into a single-quoted Painless string literal: backslash and quote are escaped, control
  characters are replaced by a space, runs of spaces are collapsed.
* The API key, the secret and the password are never printed or logged; the summary line holds counts only.

## Summary line and exit codes

One JSON line per run (also appended to `log_file`), with keys sorted and a space after each colon; the Wazuh rules
match `"event": "fw-rule-sync"` and the `"status"` value. Keys: `event`, `version`, `time`, `status`, `rules` (active),
`retired` (kept in the retired section), `added`, `revived`, `renamed`, `retired_now` (retired by this run),
`shared_descriptions` (descriptions used by more than one label), `unnamed`, `bad_id`, `duplicate_ids`.

| `status` | Meaning |
|---|---|
| `updated` | The map changed and was written and read back |
| `unchanged` | The saved script already equals the new one (`--write`) |
| `dry-run-unchanged`, `dry-run-would-update` | The same outcomes without `--write` |
| `error` | Adds `stage` (`config`, `opnsense`, `dashboards`, `parse`, `guard`, `verify`), `exit` and `detail` |

| Code | Meaning |
|---|---|
| 0 | OK (updated, unchanged or dry run) |
| 2 | OPNsense could not be read or the answer is not `{"items": [...]}` |
| 3 | Dashboards could not be read or written, the saved object or script has an unexpected form, or a version conflict happened twice |
| 4 | The guard refused the new list |
| 5 | The read-back after a write differs from what was written |
| 6 | Configuration error (missing key or file, unreadable certificate, `base_url` not `https://host[:port]`) |

## Configuration

`/etc/fw-rule-sync/fw-rule-sync.conf` (root only; the directory also holds the API key file, the pinned certificate
and the Dashboards password file):

```ini
[opnsense]
connect_ip = <OPNSENSE_ADDRESS>
server_name = <NAME_IN_THE_CERTIFICATE>
ca_file = /etc/fw-rule-sync/opnsense.crt
key_file = /etc/fw-rule-sync/api.key

[dashboards]
base_url = https://127.0.0.1
ca_file = /etc/wazuh-dashboard/certs/root-ca.pem
user = fw-rule-sync
password_file = /etc/fw-rule-sync/dashboards.pass
index_pattern_id = <INDEX_PATTERN_ID>

[output]
state_dir = /var/lib/fw-rule-sync
log_file = /var/log/fw-rule-sync.log
min_ratio = 0.5
timeout = 20
```

The key file is the file OPNsense offers when an API key is created, with the lines `key=...` and `secret=...`.
`port` in `[opnsense]` defaults to 443. The Dashboards certificate of the lab's install lists only the loopback
address, so the script connects to `https://127.0.0.1` and verifies it with the Dashboards' own root CA. The index
pattern id is the last part of the address of the index pattern's page in Dashboards management.

## Deployment on a Wazuh manager

1. **OPNsense.** Create a user for the job (System, Access, Users) with only the privilege *Diagnostics: Firewall
   sessions*, create an API key for it, and save the key file as `/etc/fw-rule-sync/api.key` (mode 0600). Save the
   certificate that the firewall presents as `/etc/fw-rule-sync/opnsense.crt`
   (`openssl s_client -connect <address>:443 -servername <name> </dev/null | openssl x509 -out opnsense.crt`).
   `server_name` must be a name the certificate lists; the script connects to `connect_ip` regardless of it.
2. **Dashboards.** The job needs a role that may read and write the saved objects of the global tenant and nothing
   else (Dev Tools of the Wazuh dashboard):

```
PUT _plugins/_security/api/roles/fw_rule_sync_dashboards
{
  "description": "Edits saved objects of the global tenant; no other index",
  "cluster_permissions": ["cluster_composite_ops"],
  "index_permissions": [{
    "index_patterns": [".kibana*", ".opensearch_dashboards*"],
    "allowed_actions": ["read", "index"]
  }],
  "tenant_permissions": [{
    "tenant_patterns": ["global_tenant"],
    "allowed_actions": ["kibana_all_write"]
  }]
}

PUT _plugins/_security/api/rolesmapping/fw_rule_sync_dashboards
{"users":["fw-rule-sync"]}
```

   The internal user `fw-rule-sync` is created in the dashboard (Indexer management, Security, Internal users) so that
   its password never appears in a request; the password goes to `/etc/fw-rule-sync/dashboards.pass` (mode 0600).
3. **Scripted field.** The job edits an existing scripted field, so create it once before the first write (Dashboards
   management, Index patterns, `wazuh-archives-*`, Scripted fields: name `fw_rule_description`, language `painless`,
   type `string`) with the script of an empty map; the job fills it in:

```
if (doc['data.id'].size() == 0) { return null; }
String id = doc['data.id'].value;
if (id == '0') { return 'NAT'; }
return id;
```

4. **Install** the script as `/usr/local/sbin/fw_rule_label_sync.py` (owner root, mode 0755) and the configuration as
   above (the directory mode 0700), then run it once without `--write`; the summary line shows what would change.
   The script creates `state_dir` (mode 0700) on the first write.
5. **Schedule** it with a Wazuh command module (`ossec.conf`, restart the manager once; a restart also runs it once
   because of `run_on_start`):

```
<wodle name="command">
  <disabled>no</disabled>
  <tag>fw-rule-label-sync</tag>
  <command>/usr/bin/python3 -I /usr/local/sbin/fw_rule_label_sync.py --config /etc/fw-rule-sync/fw-rule-sync.conf --write</command>
  <interval>1h</interval>
  <run_on_start>yes</run_on_start>
  <ignore_output>no</ignore_output>
  <timeout>120</timeout>
</wodle>
```

6. **Rules and monitors.** Rules `100400` to `100402` in [`local_rules.xml`](../local_rules/local_rules.xml): `100400`
   matches the location `command_fw-rule-label-sync` and the line `"event": "fw-rule-sync"`, `100401` (level 3) the
   success lines (`"status": "updated"` or `"status": "unchanged"`) and `100402` (level 12) the error line. The
   monitors `firewall-rule-names-update-failed` and `firewall-rule-names-not-updating` in
   [`../alerting-monitors/`](../alerting-monitors/) send the notifications.
7. **Visualizations.** Use `fw_rule_description` instead of `data.id` (Terms aggregation, table column, or both).

## Limits

* A rule without a description is not in the map and shows its label. A rule deleted before the first run has no
  entry either.
* Rules that share a description share a name in the panels; give rules distinct descriptions to tell them apart.
* The retired section grows with every rule removed from the firewall; entries are not removed by age.
* The pinned OPNsense certificate expires. The run then fails with exit 2, rule 100402 and the monitor
  `firewall-rule-names-update-failed` report it, and the saved map stays as it is; replace the file to resume.
* The failure alerts travel through the same Filebeat and indexer path as the other health monitors: if that path
  stops completely, they stay silent.

## Tests

```
python3 -B tests/test_fw_rule_label_sync.py
```

The tests call the script's `main` function against a fake OPNsense server and a fake Dashboards server, both over real
TLS with certificate verification on (the `openssl` command creates throw-away certificates). They do not talk to a
real firewall or Dashboards. Every behaviour listed above is covered by a test that fails when a deliberate fault is
injected into the script (55 injected faults; 54 caught, the remaining one does not change behaviour: a read-back whose
field list equals what was written always differs from the object before the write, so the version comparison is a
second check of the same thing).
