# ioc_hash_sync.py

Keeps a persistent store of file-hash indicators (MD5, SHA1, SHA256) from one or more threat-intelligence sources
and builds the "slot" documents that the Wazuh Alerting hash monitors read through OpenSearch terms lookups. It is
the hash counterpart of the CDB-list synchronization used for IP addresses and domains
([`../ioc-feed-sync/`](../ioc-feed-sync/)), for the case where the matching has to happen in the indexer.
Until 9 Dec 2026 the lab ran `misp_hash_slots.py` in its place (MISP only, rebuilt from a 30-day window every day).

## Why slots

Sysmon reports all file hashes of an event in one string (`SHA1=...,MD5=...,SHA256=...`). Wazuh's CDB lookup needs a
single decoded value, and Windows event-channel events do not pass through XML decoders, so the string is split by
an ingest pipeline instead (fields `ioc_hash.<type>`, see [`../ingest/`](../ingest/)). An Alerting monitor then
compares those fields with a terms lookup against slot documents. A terms query is limited by the index setting
`index.max_terms_count` (default 65,536 terms), so each hash type is stored in a fixed number of slot documents with
at most 65,000 values each: `sha256-1..4`, `md5-1..4`, `sha1-1..2`.

Measured on the lab indexer on 4 Dec 2026 (OpenSearch 2.19.5, 7 GB heap, real `wazuh-alerts-*` indices of the last
five days, the SHA256 monitor's query with its aggregations, random test values plus one real hash as a positive
control that matched 2,082 alerts): 4 slots (260,000 values) 123-128 ms, 8 slots (520,000) 365-533 ms, 16 slots
(1,040,000) 560-984 ms per query, no parent circuit breaker trip. One run of three measurements per size while the
real monitors were running. IMPHASH is deliberately not handled: it identifies a shared import table rather than a
file and is shared by unrelated software.

## How it works

One run handles one source (`--source NAME`); each source has its own Wazuh command module.

1. The source is read (types below). Values are lowercased and validated (length and hex); everything skipped is
   counted.
2. The source's part of the store (`/var/lib/ioc-hash-sync/store.json`) is updated. Every returned value gets
   `last_seen` = now (new values also `first_seen`) and, for TAXII, the indicator's `valid_until`. A value leaves the
   source's part when
   * its `valid_until` has passed, or the source revoked it (TAXII), or
   * it has no `valid_until` and was not returned for `retention_days` (default 15), but only while the source
     looks fresh (see the table below).
3. When a hash type over all sources would exceed its slot capacity, the values seen least recently (latest
   `last_seen` over all sources, then `first_seen`, then the value) are evicted from every source until it fits.
   Values returned by the current run are therefore evicted last.
4. The slot documents are written with the union of all sources. For every source, attribution documents
   `src-<source>-<type>-<n>` (field `members`) are written too; documents a source no longer needs are deleted.
   Every document is read back with a real-time GET. The store is replaced only after that.

| Type | What is read | Window | Fresh when | Empty result |
|---|---|---|---|---|
| `misp` | `attributes/restSearch`, types `md5`, `sha1`, `sha256` and their `filename|` variants, `to_ids=1`, `published=1`, `enforceWarninglist=1`, paged JSON | `window_days` (60) by publish time | an event was published within `freshness_days` (14), one `events/restSearch` call | refused when MISP is fresh; accepted when stale |
| `url-list` | a file over HTTP(S): one hash per line (anything after the first word is ignored, `#` lines are comments) or a CSV column; type from `hash_type` or from the length | the whole file, every run | always | refused (like an external dynamic list on a firewall: an empty list is not applied) |
| `taxii21` | a TAXII 2.1 collection, `match[type]=indicator`, `added_after` = now - `window_days` (60), paged with `more`/`next`; per indicator id the latest `modified` wins | `window_days` by the time added to the collection | at least one indicator came back | accepted, nothing expires by age |

STIX patterns are accepted only when they consist of `file:hashes.<MD5|SHA-1|SHA-256>` comparisons joined by `OR`
(for example `[file:hashes.'SHA-256' = '...'] OR [file:hashes.MD5 = '...']`); `AND`, other objects, other hash
algorithms and non-STIX patterns are skipped and counted. An indicator whose `valid_until` has already passed when it
arrives is not added and removes the values it names. With `expiry = last_seen` a TAXII source ignores
`valid_until` and expires by age like the other types.

A store without any data yet and a first run that returns nothing is refused, so a new store never starts empty.

### Vendor model and own choices

* Same as the vendors: per-value `last_seen` and removal by age per source (QRadar reference sets: time to live since
  last seen; Splunk Enterprise Security: an entry is removed when it is no longer in the source list, the list was
  processed and the last seen time is older than the source's maximum age); the source's own `valid_until` and
  revocation for STIX/TAXII sources (Microsoft Sentinel; Elastic's custom threat intelligence integration also uses
  `valid_until`, `revoked` and a default expiry when neither is given); removing the oldest indicators when a store
  grows past its size limit (Splunk Enterprise Security, Threat Intelligence Management: older indicators are removed
  when they exceed the retention or size thresholds; its general KV store guidance prefers time-based retention for
  threat intelligence, which is the primary rule here as well).
* Different from Sentinel: an indicator without `valid_until` is kept forever there; here it falls back to
  `retention_days`.
* This project's choices (no vendor equivalent found): the publish/added window instead of the whole source (MISP
  serves its whole corpus; the slots and the MISP API limit the size), the freshness check of a MISP source, slot
  documents (OpenSearch terms limit), the lock, and refusing an empty MISP window or an empty list. FortiSIEM
  replaces a feed completely on every run ("Full") or only adds ("Incremental"); this model follows the other
  vendors.

## Safety rules

* Dry run by default. Nothing is written without `--write` (neither documents nor store).
* A failed run changes nothing: store, slot documents and attribution documents stay as they were. A failure while
  writing documents can leave a mix of new and old documents; the store is not replaced and the next run writes all
  documents again.
* The store is validated on every load: known source names, known hash types, valid lowercase hex of the right
  length, integer time stamps with `first_seen <= last_seen`, `valid_until` empty or an integer, no `last_seen` more
  than five minutes in the future, no more values than the slot capacity, a regular file (symbolic links are not
  followed) owned by the user running the script without group or other permissions, and a directory without group
  or other write permission. A store that fails the check stops the run (exit 5); it is never repaired or rebuilt
  automatically, because a rebuild would drop the values that are only kept by retention. To start a new store, an
  operator removes the file; the next run of each source fills it again.
* A source that is in the store but no longer in the configuration stops every run (exit 5) until it is removed
  with `--drop-source NAME --write`, which deletes its part of the store and its attribution documents.
* The store is written to a temporary file in the same directory (mode 0600), synced and renamed over the old file.
  Writing runs take an exclusive lock and wait for it up to `lock_wait_seconds` (600; at start every source's
  command module may start in the same minute).
* Secrets and hash values are never printed or logged; the summary line holds counts only. A broken configuration
  file and any unexpected error still produce one JSON line with `"result": "error"` (exit 1 or 6), so rule 100342
  sees it.
* The indexer connection always verifies TLS. Source connections follow the source's `verify_tls` (default `true`,
  `false` for the `misp` source of the lab PKI) and `ca_file`.

## Summary line and exit codes

One JSON line per run, with a space after each colon (the Wazuh rules match `"result": "ok"`,
`"result": "error"` and `"capacity_warning": true`). It carries `source`, `source_type`, `dry_run`, `feed_stale`,
`store_seeded`, `fetched` (counters of the source), `types` (per hash type of this source: `window`,
`stored_before`, `stored`, `added`, `refreshed`, `expired`, `revoked`), `capacity` (per hash type over all sources:
`union`, `capacity`, `capacity_used_pct`, `evicted`, `slots_used`, `slots_total`), `capacity_warning` (true when a
type is at or above `capacity_warning_percent` or values were evicted), `sources_in_store`, the document counts and
`result`. It has no `program` field: in the Wazuh alerts index `data.program` is an object, and a string there would
make the indexer reject the alert.

| Code | Meaning |
|---|---|
| 0 | OK (dry run or write) |
| 1 | Configuration error |
| 2 | Source error (unreachable, HTTP error, unexpected answer, paging) |
| 3 | Refused (empty MISP window while MISP is fresh, empty list, first run without data) |
| 4 | Indexer error |
| 5 | Store error (validation, permissions, lock, unknown source, write) |
| 6 | Unexpected error |

## Configuration

`/etc/ioc-feed-sync/ioc-hash-sync.conf` (root only; the directory also holds the MISP key and the indexer password
of the writer). Without `[source:...]` sections the built-in `misp` source is used. Unknown sections and options are
rejected.

| Section | Option | Default |
|---|---|---|
| indexer | url / user / password_file | https://127.0.0.1:9200 / ioc_hash_writer / /etc/ioc-feed-sync/indexer-writer.pass |
| indexer | ca_file / index / timeout | /etc/wazuh-indexer/certs/root-ca.pem / ioc-hash-slots / 60 |
| store | store_file / log_file / lock_wait_seconds | /var/lib/ioc-hash-sync/store.json / /var/log/ioc-hash-sync.log / 600 |
| slots | slot_capacity (at most 65536) / slots_sha256 / slots_md5 / slots_sha1 | 65000 / 4 / 4 / 2 |
| slots | capacity_warning_percent | 90 |
| source:NAME (every type) | type / retention_days / timeout / verify_tls / ca_file / max_bytes | required / 15 / 120 / true / (empty) / 268435456 |
| source:NAME, type misp | url / key_file / window_days / freshness_days / page_size / max_pages | required / required / 60 / 14 / 5000 / 600 (verify_tls default false) |
| source:NAME, type url-list | url / hash_type / format / csv_column / auth_header_file | required / auto / plain / 1 / (empty) |
| source:NAME, type taxii21 | url (the collection's `.../objects/` URL) / auth (none, basic, bearer) / user / secret_file / window_days / expiry (source, last_seen) / page_size / max_pages | required / none / (empty) / (empty) / 60 / source / 1000 / 1000 |

Source names: `a-z`, `0-9`, `_` and `-`, at most 40 characters. A source called `misp` is shown as `misp-hash-t1` by the
alert reader, any other source as `<name>-hash`. `auth_header_file` holds one line `Name: value`; `secret_file` holds
the TAXII token or password. Example with placeholders:

```ini
[source:misp]
type = misp
url = https://10.1.30.15
key_file = /etc/ioc-feed-sync/misp.key

[source:opencti]
type = taxii21
url = https://<opencti-host>/taxii2/root/collections/<collection-id>/objects/
auth = bearer
secret_file = /etc/ioc-feed-sync/opencti.token
ca_file = /etc/ioc-feed-sync/opencti-ca.crt
```

## Index, roles and documents

The index `ioc-hash-slots` has a strict mapping ([`index/index.json`](index/index.json)): `type`, `slot`, `count`,
`generated_at`, `window_days`, `values` (slot documents; not indexed, a terms lookup reads it from `_source`),
`source` and `members` (attribution documents; indexed, so the reader can search them). An index created for
`misp_hash_slots.py` needs the two new fields once: `PUT ioc-hash-slots/_mapping` with
[`index/mapping-update.json`](index/mapping-update.json). The writer account needs the `crud` action group on the
index (single-document writes, reads and deletes; no bulk permission). The alert reader's account needs `read` on
the index ([`../../shuffle/ioc-alert-reader/hash-sources/role.json`](../../shuffle/ioc-alert-reader/hash-sources/role.json));
with it the reader can read every listed hash value, not only the matched ones it sees in the alerts.

## Deployment on a Wazuh manager

1. Install the script as `/usr/local/sbin/ioc_hash_sync.py` (owner root, mode 0755) and the configuration as above.
   The script creates `/var/lib/ioc-hash-sync` (mode 0700) on the first write.
2. Index and roles: create the index from [`index/index.json`](index/index.json) (`PUT ioc-hash-slots`) or update an
   existing one with [`index/mapping-update.json`](index/mapping-update.json); the writer role and its mapping:

```
PUT _plugins/_security/api/roles/ioc_hash_writer
{
  "description": "Writes IOC hash slot documents; no access to any other index",
  "cluster_permissions": [],
  "index_permissions": [{"index_patterns": ["ioc-hash-slots"], "allowed_actions": ["crud"]}],
  "tenant_permissions": []
}

PUT _plugins/_security/api/rolesmapping/ioc_hash_writer
{"users":["ioc_hash_writer"]}
```

   The account itself is created in the dashboard (Indexer management, Security, Internal users), so that its
   password never appears in a request. The indexer certificate of the lab's install lists only the loopback
   address, so the script connects to `https://127.0.0.1:9200` and verifies it with the indexer's own root CA.
3. One Wazuh command module per source (`ossec.conf`, restart the manager once):

```
<wodle name="command">
  <disabled>no</disabled>
  <tag>ioc-hash-sync-misp</tag>
  <command>/usr/bin/python3 /usr/local/sbin/ioc_hash_sync.py --config /etc/ioc-feed-sync/ioc-hash-sync.conf --source misp --write</command>
  <interval>1d</interval>
  <time>10:15</time>
  <run_on_start>yes</run_on_start>
  <ignore_output>no</ignore_output>
  <timeout>900</timeout>
</wodle>
```

4. Rules `100340` to `100343` in [`local_rules.xml`](../local_rules/local_rules.xml): `100340` matches the location
   `command_ioc-hash-sync-<source>`, `100341` (level 3) the success line, `100342` (level 12) the failure line and
   `100343` (level 10, a child of `100341`) a successful run with `"capacity_warning": true`. The monitors
   `hash-list-update-failed` (per source: a failure not followed by a success) and `hash-list-near-capacity` in
   [`../alerting-monitors/`](../alerting-monitors/) send the notifications.
5. The hash monitors compare the `ioc_hash.*` fields of the ingest pipeline ([`../ingest/`](../ingest/)) with the
   slot documents; the SHA1 monitor reads `sha1-1` and `sha1-2`.

### Moving from misp_hash_slots.py

Remove the `misp-hash-slots` command module, update the index mapping, install the script, the configuration and the
`ioc-hash-sync-misp` command module, load the new rules, the new monitor and the changed monitors, and give the
reader its role. The first run of the `misp` source starts the store from the 60-day window and rewrites all slot
documents. `--accept-shrink` no longer exists and is rejected.

Verified in the lab (the move from `misp_hash_slots.py`): after the mapping update and the reader role, a dry run and
a manual `--write` of the `misp` source started the store from the 60-day window (48,275 MD5, 37,221 SHA1 and 87,457
SHA256 values; 14 documents, 10 slots and 4 attribution documents; a store file of 14.2 MB; about 39 s), and the
command module replaced `misp-hash-slots`. The run at the following manager start refreshed every value and added
none. `wazuh-logtest` with the location `command_ioc-hash-sync-misp` matched rules `100341`, `100343` and `100342`
for a real summary line, the same line with `"capacity_warning": true` and a synthetic failure line; the real
`100341` alert was indexed with its summary fields (no Filebeat reject, rule `100350`).

### Start order

The run at manager start (`run_on_start`) fails if MISP is not ready yet, and rule `100342` raises a level 12 alert;
the slot documents then keep their previous content. A fixed `<time>` does not help on a host that is powered off at
that time. In the lab the hosts are switched off at night, so the night-time schedule never ran and the time was
moved to 10:15. In one measurement the MISP and Wazuh machines started in the same minute and MISP answered HTTP 500
for about 12 minutes; the run at start failed and the 10:15 run is the one that refreshes the slots. Starting MISP
first (in Proxmox: the Start/Shutdown order and the `up` delay) avoids the failure at start.

### Shrink guard after a feed outage (until 0.2.1)

The publish window counts from each event's publish time. When MISP stops receiving feed updates, the window
empties and the shrink guard refused the next write (the previous slots stayed in place); a later bulk publication
filled the window again, and when it aged out the guard could refuse again. In the lab the feed fetch was off from
30 Sep to 2 Nov 2026; after it was turned back on the MD5 count stayed below half of the previous run, so the guard
kept refusing and rule `100342` fired every day. Version 0.2.1 added `--accept-shrink` for this case; the lab's log
shows one write with `"shrink_guard": "accepted"`, and the runs since then succeeded. The window shrank with the
publications: the runs of 3 Dec 2026 found 5,933 hash attributes in the 30-day window (231,141 on 2 Nov 2026, right
after the feed fetch was turned back on).

`ioc_hash_sync.py` replaces the guard with the store: the 60-day window of 4 Dec 2026 held 48,210 MD5, 37,177 SHA1
and 87,160 SHA256 values (counted in MISP's database; dry runs of `misp_hash_slots.py` found one value fewer per
type), and when the bulk publication of 2 Nov 2026 leaves the window, its values stay in the store for another 15
days and are then removed without any operator step. With a store of about 222,000 values and a window of about
172,000 values, a run against the fake servers of the tests took 1.6 s and at most 203 MB of memory; the store file
was 17 MB and 15 documents were written. The MISP 60-day window took about 40 s to read in the lab (dry run of
`misp_hash_slots.py`, 4 Dec 2026); a 90-day window did not finish.

### Clock

`last_seen` comes from the manager's clock. If the clock runs ahead and is corrected later, stored values can carry a
`last_seen` more than five minutes in the future, and every run is refused (exit 5) until an operator removes the
store; the next run of each source fills it again.

## Tests

```
python3 -B tests/test_ioc_hash_sync.py
```

The tests run the script as a real process against a fake threat-intelligence server (MISP, TAXII 2.1 and a flat
list) and a fake OpenSearch server over plain HTTP. They do not talk to a real MISP, TAXII server or OpenSearch
cluster; the TAXII client has been run against the fake TAXII server only, and the fakes do not use TLS. Every other
behaviour listed above is covered by a test that fails when a deliberate fault is injected into the script (48
injected faults; 47 caught, the remaining one does not change behaviour: after an eviction the used share is always
100 %, so the threshold already raises the warning).
