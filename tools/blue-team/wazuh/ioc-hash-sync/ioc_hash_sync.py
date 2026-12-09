#!/usr/bin/env python3
"""ioc_hash_sync.py - keep a persistent store of file-hash indicators from one or
more threat-intelligence sources and build the "slot" documents that the Wazuh
Alerting hash monitors read through OpenSearch terms lookups.

One run handles one source (--source NAME, one Wazuh command module per source).
Source types:
  misp      MISP attributes/restSearch, publish window, freshness check (events)
  url-list  a flat file over HTTP(S): one hash per line or a CSV column
  taxii21   a TAXII 2.1 collection of STIX 2.1 indicators (file hash patterns),
            valid_until and revoked honoured
Every source keeps its own part of the store (first seen, last seen, valid
until per value). The slot documents hold the union of all sources; for every
source, attribution documents (src-<source>-<type>-<n>, field "members") let
the alert reader name the source(s) of a matched hash.

Safety rules:
  * dry run by default; nothing is written without --write
  * a failed source run changes nothing (store, slots and attribution stay)
  * a value leaves a source's part when it has not been returned for
    retention_days (or when its valid_until has passed, or the source revoked
    it); last-seen expiry is skipped while the source looks stale
  * when a hash type would exceed its slot capacity, the values seen least
    recently are evicted (counted, capacity_warning in the summary)
  * the store is validated on every load and never repaired automatically;
    a store that holds a source missing from the configuration stops the run
    until it is removed with --drop-source
  * slot and attribution documents are written and read back before the store
    is replaced atomically; a lock keeps writing runs apart
  * secrets and hash values are never printed or logged (counts only)
"""
import argparse
import base64
import calendar
import configparser
import errno
import fcntl
import json
import math
import os
import re
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"

HASH_LEN = {"md5": 32, "sha1": 40, "sha256": 64}
LEN_TO_HASH = {32: "md5", 40: "sha1", 64: "sha256"}
HEX_RE = re.compile(r"^[0-9a-f]+$")
HASH_ORDER = ("sha256", "md5", "sha1")
SOURCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
SOURCE_TYPES = ("misp", "url-list", "taxii21")
MISP_TYPES = ["md5", "sha1", "sha256", "filename|md5", "filename|sha1", "filename|sha256"]
ATTR_TO_HASH = {
    "md5": "md5", "sha1": "sha1", "sha256": "sha256",
    "filename|md5": "md5", "filename|sha1": "sha1", "filename|sha256": "sha256",
}
STIX_ALGOS = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256"}
STIX_COMPARISON = re.compile(
    r"file:hashes\.(?:'([^']*)'|\"([^\"]*)\"|([A-Za-z0-9_-]+))\s*=\s*'([^']*)'")
STIX_REST_OK = re.compile(r"^[\s\[\]()]*(?:OR[\s\[\]()]+)*$")
STORE_FORMAT = 1
CLOCK_SKEW_S = 300
EARLIEST_TS = 946684800  # 2000-01-01T00:00:00Z
MAX_STORE_BYTES = 256 * 1024 * 1024
DAY_S = 86400
LOCK_POLL_S = 2

EXIT_OK, EXIT_CONFIG, EXIT_SOURCE, EXIT_REFUSED, EXIT_INDEXER, EXIT_STORE, EXIT_INTERNAL = 0, 1, 2, 3, 4, 5, 6

GENERAL_DEFAULTS = {
    "indexer": {
        "url": "https://127.0.0.1:9200",
        "user": "ioc_hash_writer",
        "password_file": "/etc/ioc-feed-sync/indexer-writer.pass",
        "ca_file": "/etc/wazuh-indexer/certs/root-ca.pem",
        "index": "ioc-hash-slots",
        "timeout": "60",
    },
    "store": {
        "store_file": "/var/lib/ioc-hash-sync/store.json",
        "log_file": "/var/log/ioc-hash-sync.log",
        "lock_wait_seconds": "600",
    },
    "slots": {
        "slot_capacity": "65000",
        "slots_sha256": "4",
        "slots_md5": "4",
        "slots_sha1": "2",
        "capacity_warning_percent": "90",
    },
}
SOURCE_COMMON = {"type": None, "retention_days": "15", "timeout": "120", "verify_tls": "true",
                 "ca_file": "", "max_bytes": "268435456"}
SOURCE_DEFAULTS = {
    "misp": {"url": None, "key_file": None, "verify_tls": "false", "window_days": "60",
             "freshness_days": "14", "page_size": "5000", "max_pages": "600"},
    "url-list": {"url": None, "hash_type": "auto", "format": "plain", "csv_column": "1",
                 "auth_header_file": ""},
    "taxii21": {"url": None, "auth": "none", "user": "", "secret_file": "", "window_days": "60",
                "expiry": "source", "page_size": "1000", "max_pages": "1000"},
}
# used when the configuration file defines no [source:...] section (and without a file)
BUILTIN_SOURCES = {"misp": {"type": "misp", "url": "https://10.1.30.15",
                            "key_file": "/etc/ioc-feed-sync/misp.key"}}


class ConfigError(Exception):
    pass


class SourceError(Exception):
    pass


class RefusedError(Exception):
    pass


class IndexerError(Exception):
    pass


class StoreError(Exception):
    pass


# ---- configuration -------------------------------------------------------------
def _int(raw, name, lo, hi=None):
    try:
        value = int(str(raw).strip())
    except ValueError:
        raise ConfigError("%s must be an integer" % name)
    if value < lo or (hi is not None and value > hi):
        raise ConfigError("%s must be between %d and %s" % (name, lo, hi if hi is not None else "any"))
    return value


def _bool(raw, name):
    low = str(raw).strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    raise ConfigError("%s must be true or false" % name)


def _https_url(raw, name, allow_http=True):
    url = str(raw or "").strip()
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port  # noqa: B018 (raises ValueError for a bad port)
    except ValueError:
        raise ConfigError("%s is not a valid URL" % name)
    if parts.scheme not in (("http", "https") if allow_http else ("https",)) or not parts.netloc:
        raise ConfigError("%s must be an http(s) URL" % name)
    return url


def read_secret(path, name):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            value = handle.read().rstrip("\r\n")
    except OSError as exc:
        raise ConfigError("cannot read %s file: %s" % (name, exc.strerror or exc))
    if not value:
        raise ConfigError("%s file is empty" % name)
    return value


def load_config(path):
    general = {section: dict(values) for section, values in GENERAL_DEFAULTS.items()}
    sources_raw = {}
    if path:
        parser = configparser.ConfigParser(interpolation=None)
        try:
            if not parser.read(path, encoding="utf-8"):
                raise ConfigError("cannot read config file: %s" % path)
        except (configparser.Error, UnicodeDecodeError) as exc:
            raise ConfigError("config file cannot be parsed: %s" % type(exc).__name__)
        for section in parser.sections():
            if section.startswith("source:"):
                name = section[len("source:"):]
                if not SOURCE_NAME_RE.match(name):
                    raise ConfigError("invalid source name [%s] (a-z, 0-9, _ and -, at most 40)" % section)
                sources_raw[name] = dict(parser.items(section))
                continue
            if section not in general:
                raise ConfigError("unknown section [%s]" % section)
            for key, value in parser.items(section):
                if key not in general[section]:
                    raise ConfigError("unknown option [%s] %s" % (section, key))
                general[section][key] = value
    if not sources_raw:
        sources_raw = {name: dict(values) for name, values in BUILTIN_SOURCES.items()}
    ix, sto, sl = general["indexer"], general["store"], general["slots"]
    st = {
        "idx_url": _https_url(ix["url"], "indexer.url").rstrip("/"),
        "idx_user": ix["user"],
        "idx_password_file": ix["password_file"],
        "idx_ca_file": ix["ca_file"],
        "idx_index": ix["index"],
        "idx_timeout": _int(ix["timeout"], "indexer.timeout", 1),
        "store_file": sto["store_file"],
        "log_file": sto["log_file"],
        "lock_wait": _int(sto["lock_wait_seconds"], "store.lock_wait_seconds", 0),
        "slot_capacity": _int(sl["slot_capacity"], "slots.slot_capacity", 1, 65536),
        "warn_percent": _int(sl["capacity_warning_percent"], "slots.capacity_warning_percent", 1, 100),
    }
    for htype in HASH_ORDER:
        st["slots_" + htype] = _int(sl["slots_" + htype], "slots.slots_" + htype, 1, 64)
    if not re.match(r"^[a-z0-9][a-z0-9._-]*$", st["idx_index"]):
        raise ConfigError("indexer.index has an invalid name")
    if not os.path.isabs(st["store_file"]):
        raise ConfigError("store.store_file must be an absolute path")
    st["sources"] = {name: load_source(name, raw) for name, raw in sorted(sources_raw.items())}
    return st


def load_source(name, raw):
    stype = (raw.get("type") or "").strip()
    if stype not in SOURCE_TYPES:
        raise ConfigError("[source:%s] type must be one of %s" % (name, ", ".join(SOURCE_TYPES)))
    allowed = dict(SOURCE_COMMON)
    allowed.update(SOURCE_DEFAULTS[stype])
    for key in raw:
        if key not in allowed:
            raise ConfigError("unknown option [source:%s] %s (type %s)" % (name, key, stype))
    values = dict(allowed)
    values.update(raw)
    for key, value in values.items():
        if value is None:
            raise ConfigError("[source:%s] %s is required" % (name, key))
    p = "source:%s." % name
    src = {"name": name, "type": stype,
           "retention_days": _int(values["retention_days"], p + "retention_days", 1),
           "timeout": _int(values["timeout"], p + "timeout", 1),
           "verify_tls": _bool(values["verify_tls"], p + "verify_tls"),
           "ca_file": values["ca_file"].strip(),
           "max_bytes": _int(values["max_bytes"], p + "max_bytes", 1)}
    if stype == "misp":
        src.update(url=_https_url(values["url"], p + "url").rstrip("/"), key_file=values["key_file"],
                   window_days=_int(values["window_days"], p + "window_days", 1),
                   freshness_days=_int(values["freshness_days"], p + "freshness_days", 1),
                   page_size=_int(values["page_size"], p + "page_size", 1),
                   max_pages=_int(values["max_pages"], p + "max_pages", 1))
    elif stype == "url-list":
        fmt = values["format"].strip()
        if fmt not in ("plain", "csv"):
            raise ConfigError(p + "format must be plain or csv")
        htype = values["hash_type"].strip()
        if htype not in ("auto",) + HASH_ORDER:
            raise ConfigError(p + "hash_type must be auto, sha256, md5 or sha1")
        src.update(url=_https_url(values["url"], p + "url"), format=fmt, hash_type=htype,
                   csv_column=_int(values["csv_column"], p + "csv_column", 1),
                   auth_header_file=values["auth_header_file"].strip(), window_days=0)
    else:
        auth = values["auth"].strip()
        if auth not in ("none", "basic", "bearer"):
            raise ConfigError(p + "auth must be none, basic or bearer")
        if auth != "none" and not values["secret_file"].strip():
            raise ConfigError(p + "secret_file is required with auth %s" % auth)
        if auth == "basic" and not values["user"].strip():
            raise ConfigError(p + "user is required with auth basic")
        expiry = values["expiry"].strip()
        if expiry not in ("source", "last_seen"):
            raise ConfigError(p + "expiry must be source or last_seen")
        url = _https_url(values["url"], p + "url")
        if not urllib.parse.urlsplit(url).path.rstrip("/").endswith("/objects"):
            raise ConfigError(p + "url must be the collection objects URL (.../collections/<id>/objects/)")
        src.update(url=url, auth=auth, user=values["user"].strip(), secret_file=values["secret_file"].strip(),
                   window_days=_int(values["window_days"], p + "window_days", 1), expiry=expiry,
                   page_size=_int(values["page_size"], p + "page_size", 1),
                   max_pages=_int(values["max_pages"], p + "max_pages", 1))
    return src


# ---- HTTP ----------------------------------------------------------------------
def _context(url, verify, ca_file):
    if not url.lower().startswith("https://"):
        return None
    if verify:
        return ssl.create_default_context(cafile=ca_file or None)
    return ssl._create_unverified_context()  # noqa: SLF001 (lab PKI, configurable per source)


def _http(url, method, headers, body, timeout, context, max_bytes=None):
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as resp:
            if max_bytes is None:
                return resp.status, resp.read().decode("utf-8", "replace"), resp.headers
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise SourceError("response larger than max_bytes=%d" % max_bytes)
            return resp.status, raw.decode("utf-8", "replace"), resp.headers
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4096).decode("utf-8", "replace"), exc.headers


def _snippet(text):
    return " ".join(str(text).split())[:200]


def source_get(src, url, headers, body=None, method="GET"):
    try:
        status, text, _ = _http(url, method, headers, body, src["timeout"],
                                _context(url, src["verify_tls"], src["ca_file"]), src["max_bytes"])
    except SourceError:
        raise
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise SourceError("source unreachable: %s" % (getattr(exc, "reason", None) or exc))
    if status != 200:
        raise SourceError("source HTTP %d: %s" % (status, _snippet(text)))
    return text


def source_json(src, url, headers, body=None, method="GET"):
    text = source_get(src, url, headers, body, method)
    try:
        return json.loads(text)
    except ValueError:
        raise SourceError("source returned invalid JSON")


def valid_hash(htype, value):
    return isinstance(value, str) and len(value) == HASH_LEN[htype] and bool(HEX_RE.match(value))


def empty_types():
    return {htype: {} for htype in HASH_ORDER}


class Fetched:
    """What one source run returned: value -> valid_until (int or None) per type,
    the values the source revoked, whether the source looks fresh, and counters."""

    def __init__(self):
        self.values = empty_types()
        self.revoked = {htype: set() for htype in HASH_ORDER}
        self.fresh = True
        self.stats = {}


# ---- source: misp ----------------------------------------------------------------
def misp_headers(src):
    return {"Authorization": src["secret"], "Accept": "application/json", "Content-Type": "application/json"}


def misp_post(src, path, body):
    return source_json(src, src["url"] + path, misp_headers(src), json.dumps(body).encode("utf-8"), "POST")


def fetch_misp(src):
    got = Fetched()
    body = {"returnFormat": "json", "published": 1, "publish_timestamp": "%dd" % src["freshness_days"],
            "metadata": True, "limit": 1, "page": 1}
    data = misp_post(src, "/events/restSearch", body)
    events = data.get("response") if isinstance(data, dict) else None
    if not isinstance(events, list):
        raise SourceError("unexpected MISP response shape (freshness check)")
    got.fresh = len(events) > 0
    attrs, page = [], 1
    while True:
        if page > src["max_pages"]:
            raise SourceError("pagination did not finish within max_pages=%d" % src["max_pages"])
        body = {"returnFormat": "json", "type": MISP_TYPES, "to_ids": 1, "published": 1,
                "enforceWarninglist": 1, "limit": src["page_size"], "page": page,
                "publish_timestamp": "%dd" % src["window_days"]}
        data = misp_post(src, "/attributes/restSearch", body)
        response = data.get("response") if isinstance(data, dict) else None
        rows = response.get("Attribute") if isinstance(response, dict) else None
        if not isinstance(rows, list):
            raise SourceError("unexpected MISP response shape")
        if not rows:
            break
        attrs.extend(rows)
        page += 1
    stats = {htype: {"raw": 0, "composite": 0, "invalid": 0} for htype in HASH_ORDER}
    unexpected = 0
    for attr in attrs:
        atype = attr.get("type") if isinstance(attr, dict) else None
        htype = ATTR_TO_HASH.get(atype)
        if htype is None:
            unexpected += 1
            continue
        stats[htype]["raw"] += 1
        value = attr.get("value")
        if not isinstance(value, str):
            stats[htype]["invalid"] += 1
            continue
        if atype.startswith("filename|"):
            stats[htype]["composite"] += 1
            if "|" not in value:
                stats[htype]["invalid"] += 1
                continue
            value = value.rsplit("|", 1)[1]
        value = value.strip().lower()
        if not valid_hash(htype, value):
            stats[htype]["invalid"] += 1
            continue
        got.values[htype][value] = None
    got.stats = {"attributes": len(attrs), "unexpected_types": unexpected, "per_type": stats}
    if got.fresh and not any(got.values[htype] for htype in HASH_ORDER):
        raise RefusedError("MISP published events within %d days but the %d-day window holds no hash"
                           % (src["freshness_days"], src["window_days"]))
    return got


# ---- source: url-list ------------------------------------------------------------
def header_from_file(path):
    line = read_secret(path, "auth header")
    if ":" not in line or "\n" in line:
        raise ConfigError("auth header file must hold one line 'Name: value'")
    name, value = line.split(":", 1)
    if not re.match(r"^[A-Za-z0-9-]+$", name.strip()):
        raise ConfigError("auth header file has an invalid header name")
    return name.strip(), value.strip()


def fetch_url_list(src):
    got = Fetched()
    headers = {"Accept": "text/plain, text/csv, */*"}
    if src.get("header"):
        headers[src["header"][0]] = src["header"][1]
    text = source_get(src, src["url"], headers)
    lines = invalid = comments = 0
    for raw in text.splitlines():
        line = raw.strip().lstrip("﻿")
        if not line:
            continue
        if line.startswith("#"):
            comments += 1
            continue
        lines += 1
        if src["format"] == "csv":
            cols = line.split(",")
            if len(cols) < src["csv_column"]:
                invalid += 1
                continue
            token = cols[src["csv_column"] - 1].strip().strip('"').strip()
        else:
            token = line.split()[0]
        value = token.lower()
        htype = src["hash_type"] if src["hash_type"] != "auto" else LEN_TO_HASH.get(len(value))
        if htype is None or not valid_hash(htype, value):
            invalid += 1
            continue
        got.values[htype][value] = None
    got.stats = {"lines": lines, "comments": comments, "invalid": invalid}
    if not any(got.values[htype] for htype in HASH_ORDER):
        raise RefusedError("the list holds no valid hash (%d lines, %d invalid); an empty list is not applied"
                           % (lines, invalid))
    return got


# ---- source: taxii21 -------------------------------------------------------------
def parse_stix_time(text):
    if not isinstance(text, str):
        return None
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?Z$", text.strip())
    if not m:
        return None
    try:
        return calendar.timegm(datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").timetuple())
    except ValueError:
        return None


def parse_hash_pattern(pattern):
    """Return [(htype, value), ...] for a pattern made only of file:hashes
    comparisons joined by OR; None for anything else."""
    if not isinstance(pattern, str):
        return None
    found = []
    for m in STIX_COMPARISON.finditer(pattern):
        algo = next(g for g in m.groups()[:3] if g is not None)
        htype = STIX_ALGOS.get(algo.upper().replace("-", "").replace("_", ""))
        value = m.group(4).strip().lower()
        if htype is None or not valid_hash(htype, value):
            return None
        found.append((htype, value))
    rest = STIX_COMPARISON.sub(" ", pattern)
    if not found or not STIX_REST_OK.match(rest + " "):
        return None
    return found


def taxii_headers(src):
    headers = {"Accept": "application/taxii+json;version=2.1"}
    if src["auth"] == "bearer":
        headers["Authorization"] = "Bearer " + src["secret"]
    elif src["auth"] == "basic":
        token = base64.b64encode(("%s:%s" % (src["user"], src["secret"])).encode("utf-8")).decode("ascii")
        headers["Authorization"] = "Basic " + token
    return headers


def fetch_taxii(src, now):
    got = Fetched()
    added_after = datetime.fromtimestamp(now - src["window_days"] * DAY_S, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    base = src["url"] if src["url"].endswith("/") else src["url"] + "/"
    params = {"added_after": added_after, "limit": str(src["page_size"]), "match[type]": "indicator"}
    latest, pages, objects_seen = {}, 0, 0
    while True:
        pages += 1
        if pages > src["max_pages"]:
            raise SourceError("pagination did not finish within max_pages=%d" % src["max_pages"])
        data = source_json(src, base + "?" + urllib.parse.urlencode(params), taxii_headers(src))
        if not isinstance(data, dict):
            raise SourceError("unexpected TAXII envelope")
        objs = data.get("objects", [])
        if not isinstance(objs, list):
            raise SourceError("unexpected TAXII envelope (objects)")
        for obj in objs:
            objects_seen += 1
            if not isinstance(obj, dict) or obj.get("type") != "indicator" or not isinstance(obj.get("id"), str):
                continue
            prev = latest.get(obj["id"])
            if prev is None or str(obj.get("modified", "")) >= str(prev.get("modified", "")):
                latest[obj["id"]] = obj
        if data.get("more") is True:
            nxt = data.get("next")
            if not isinstance(nxt, str) or not nxt:
                raise SourceError("TAXII envelope says more but carries no next")
            params["next"] = nxt
            continue
        break
    stats = {"objects": objects_seen, "indicators": len(latest), "unsupported_pattern": 0,
             "revoked": 0, "expired_on_arrival": 0, "invalid_valid_until": 0}
    alive = empty_types()
    for obj in latest.values():
        if obj.get("pattern_type", "stix") != "stix":
            stats["unsupported_pattern"] += 1
            continue
        pairs = parse_hash_pattern(obj.get("pattern"))
        if pairs is None:
            stats["unsupported_pattern"] += 1
            continue
        if obj.get("revoked") is True:
            stats["revoked"] += 1
            for htype, value in pairs:
                got.revoked[htype].add(value)
            continue
        until = None
        if src["expiry"] == "source" and obj.get("valid_until") is not None:
            until = parse_stix_time(obj.get("valid_until"))
            if until is None:
                stats["invalid_valid_until"] += 1
                continue
            if until <= now:
                stats["expired_on_arrival"] += 1
                for htype, value in pairs:
                    got.revoked[htype].add(value)
                continue
        for htype, value in pairs:
            current = alive[htype].get(value, 0)
            # the most lasting validity wins (None means "no end given")
            if value not in alive[htype] or until is None or (current is not None and until > current):
                alive[htype][value] = until
    for htype in HASH_ORDER:
        got.values[htype] = alive[htype]
        got.revoked[htype] -= set(alive[htype])
    got.fresh = len(latest) > 0
    got.stats = stats
    return got


def fetch(src, now):
    if src["type"] == "misp":
        return fetch_misp(src)
    if src["type"] == "url-list":
        return fetch_url_list(src)
    return fetch_taxii(src, now)


# ---- store -----------------------------------------------------------------------
def _check_owner_mode(info, what, path, forbidden_bits):
    if info.st_uid != os.geteuid():
        raise StoreError("%s %s is not owned by the user running the script" % (what, path))
    if info.st_mode & forbidden_bits:
        raise StoreError("%s %s has too broad permissions (%o)" % (what, path, stat.S_IMODE(info.st_mode)))


def check_store_dir(path, create):
    directory = os.path.dirname(path)
    try:
        info = os.lstat(directory)
    except FileNotFoundError:
        if not create:
            return False
        try:
            os.mkdir(directory, 0o700)
        except OSError as exc:
            raise StoreError("cannot create store directory %s: %s" % (directory, exc.strerror or exc))
        info = os.lstat(directory)
    except OSError as exc:
        raise StoreError("cannot inspect store directory %s: %s" % (directory, exc.strerror or exc))
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise StoreError("store directory %s is not a plain directory" % directory)
    _check_owner_mode(info, "store directory", directory, stat.S_IWGRP | stat.S_IWOTH)
    return True


def load_store(st, now, capacities):
    """Return (store, seeded). store: {source: {type: {value: [first, last, until]}}}."""
    path = st["store_file"]
    if not check_store_dir(path, create=False):
        return {}, True
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return {}, True
    except OSError as exc:
        raise StoreError("cannot open store %s: %s" % (path, exc.strerror or exc))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise StoreError("store %s is not a regular file" % path)
        _check_owner_mode(info, "store", path, stat.S_IRWXG | stat.S_IRWXO)
        if info.st_size > MAX_STORE_BYTES:
            raise StoreError("store %s is larger than %d bytes" % (path, MAX_STORE_BYTES))
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = None
            text = handle.read(MAX_STORE_BYTES + 1)
    finally:
        if fd is not None:
            os.close(fd)
    try:
        data = json.loads(text)
    except ValueError:
        raise StoreError("store %s is not valid JSON" % path)
    return validate_store(data, now, capacities), False


def validate_store(data, now, capacities):
    if not isinstance(data, dict) or data.get("format") != STORE_FORMAT:
        raise StoreError("store has an unknown format")
    sources = data.get("sources")
    if not isinstance(sources, dict):
        raise StoreError("store has no sources object")
    store = {}
    totals = {htype: set() for htype in HASH_ORDER}
    for source, types in sources.items():
        if not isinstance(source, str) or not SOURCE_NAME_RE.match(source):
            raise StoreError("store holds an invalid source name")
        if not isinstance(types, dict) or set(types) - set(HASH_ORDER):
            raise StoreError("store source %s has an unknown hash type" % source)
        store[source] = empty_types()
        for htype, entries in types.items():
            if not isinstance(entries, dict):
                raise StoreError("store %s/%s is not an object" % (source, htype))
            for value, stamps in entries.items():
                if not valid_hash(htype, value):
                    raise StoreError("store %s/%s holds an invalid value" % (source, htype))
                if (not isinstance(stamps, list) or len(stamps) != 3
                        or not all(type(s) is int for s in stamps[:2])
                        or not (stamps[2] is None or type(stamps[2]) is int)):
                    raise StoreError("store %s/%s holds an invalid time stamp entry" % (source, htype))
                first, last, until = stamps
                if first < EARLIEST_TS or first > last or (until is not None and until < EARLIEST_TS):
                    raise StoreError("store %s/%s holds an impossible time stamp entry" % (source, htype))
                if last > now + CLOCK_SKEW_S:
                    raise StoreError("store %s/%s holds a last seen time in the future" % (source, htype))
                store[source][htype][value] = [first, last, until]
                totals[htype].add(value)
    for htype in HASH_ORDER:
        if len(totals[htype]) > capacities[htype]:
            raise StoreError("store %s holds %d values, more than the slot capacity %d"
                             % (htype, len(totals[htype]), capacities[htype]))
    return store


def update_source(part, got, src, now):
    """Apply one fetch to one source's part of the store. Returns (new part, counts)."""
    limit = now - src["retention_days"] * DAY_S
    new, counts = empty_types(), {}
    for htype in HASH_ORDER:
        before, after, fetched = part.get(htype, {}), new[htype], got.values[htype]
        added = refreshed = expired = revoked = 0
        for value, (first, last, until) in before.items():
            if value in fetched:
                after[value] = [first, now, fetched[value]]
                refreshed += 1
            elif value in got.revoked[htype]:
                revoked += 1
            elif until is not None and until <= now:
                expired += 1
            elif until is None and got.fresh and last < limit:
                expired += 1
            else:
                after[value] = [first, last, until]
        for value, until in fetched.items():
            if value not in before:
                after[value] = [now, now, until]
                added += 1
        counts[htype] = {"window": len(fetched), "stored_before": len(before), "stored": len(after),
                         "added": added, "refreshed": refreshed, "expired": expired, "revoked": revoked}
    return new, counts


def evict(store, capacities):
    """Drop the values seen least recently (over all sources) until every type fits."""
    evicted = {}
    for htype in HASH_ORDER:
        info = {}
        for types in store.values():
            for value, (first, last, _until) in types[htype].items():
                old = info.get(value)
                info[value] = (max(last, old[0]), min(first, old[1])) if old else (last, first)
        excess = len(info) - capacities[htype]
        evicted[htype] = max(excess, 0)
        if excess <= 0:
            continue
        victims = sorted(info, key=lambda v: (info[v][0], info[v][1], v))[:excess]
        for value in victims:
            for types in store.values():
                types[htype].pop(value, None)
    return evicted


def union_values(store):
    merged = {htype: set() for htype in HASH_ORDER}
    for types in store.values():
        for htype, entries in types.items():
            merged[htype].update(entries)
    return merged


def save_store(st, store, now):
    path = st["store_file"]
    check_store_dir(path, create=True)
    payload = {"format": STORE_FORMAT, "updated_at": now,
               "sources": {source: {htype: dict(sorted(entries.items())) for htype, entries in types.items()}
                           for source, types in sorted(store.items())}}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    directory = os.path.dirname(path)
    tmp = os.path.join(directory, ".%s.tmp-%d" % (os.path.basename(path), os.getpid()))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(tmp, flags, 0o600)
    except OSError as exc:
        raise StoreError("cannot create temporary store file: %s" % (exc.strerror or exc))
    try:
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                target = os.lstat(path)
            except FileNotFoundError:
                target = None
            if target is not None and not stat.S_ISREG(target.st_mode):
                raise StoreError("store %s is not a regular file, not replaced" % path)
            os.replace(tmp, path)
        except OSError as exc:
            raise StoreError("cannot write store: %s" % (exc.strerror or exc))
    except StoreError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass
    return len(raw)


def take_lock(st):
    """Exclusive lock (waits up to lock_wait_seconds) so writing runs never interleave."""
    path = st["store_file"]
    check_store_dir(path, create=True)
    try:
        fd = os.open(path + ".lock", os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as exc:
        raise StoreError("cannot open lock file: %s" % (exc.strerror or exc))
    deadline = time.time() + st["lock_wait"]
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                os.close(fd)
                raise StoreError("cannot take the store lock: %s" % (exc.strerror or exc))
            if time.time() >= deadline:
                os.close(fd)
                raise StoreError("another run held the store lock for more than %d s" % st["lock_wait"])
            time.sleep(LOCK_POLL_S)


# ---- indexer ---------------------------------------------------------------------
def indexer_request(st, method, path, body=None):
    token = base64.b64encode(("%s:%s" % (st["idx_user"], st["idx_password"])).encode("utf-8")).decode("ascii")
    headers = {"Authorization": "Basic " + token, "Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    url = st["idx_url"] + path
    try:
        status, text, _ = _http(url, method, headers, data, st["idx_timeout"],
                                _context(url, True, st["idx_ca_file"]))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise IndexerError("indexer unreachable: %s" % (getattr(exc, "reason", None) or exc))
    return status, text


def chunks(values, capacity):
    return [values[i:i + capacity] for i in range(0, len(values), capacity)]


def build_docs(st, store, stamp):
    """Slot documents (union, fixed ids) and attribution documents (per source)."""
    capacity = st["slot_capacity"]
    merged = union_values(store)
    docs, stale = [], []
    for htype in HASH_ORDER:
        values = sorted(merged[htype])
        slots = st["slots_" + htype]
        if len(values) > slots * capacity:
            raise RefusedError("%s: %d values exceed capacity %d" % (htype, len(values), slots * capacity))
        for number in range(1, slots + 1):
            chunk = values[(number - 1) * capacity:number * capacity]
            docs.append(("%s-%d" % (htype, number),
                         {"type": htype, "slot": number, "count": len(chunk), "generated_at": stamp,
                          "window_days": 0, "values": chunk}))
    for source in sorted(st["sources"]) + sorted(set(store) - set(st["sources"])):
        types = store.get(source)
        window = st["sources"].get(source, {}).get("window_days", 0)
        for htype in HASH_ORDER:
            parts = chunks(sorted(types[htype]), capacity) if types else []
            for number, chunk in enumerate(parts, 1):
                docs.append(("src-%s-%s-%d" % (source, htype, number),
                             {"type": htype, "slot": number, "count": len(chunk), "generated_at": stamp,
                              "window_days": window, "source": source, "members": chunk}))
            stale += ["src-%s-%s-%d" % (source, htype, n) for n in range(len(parts) + 1, st["slots_" + htype] + 1)]
    return docs, stale


def write_docs(st, docs, stale):
    for doc_id, doc in docs:
        status, text = indexer_request(st, "PUT", "/%s/_doc/%s" % (st["idx_index"], doc_id), doc)
        if status not in (200, 201):
            raise IndexerError("indexer HTTP %d writing %s: %s" % (status, doc_id, _snippet(text)))
        try:
            reply = json.loads(text)
        except ValueError:
            raise IndexerError("indexer returned invalid JSON writing %s" % doc_id)
        if reply.get("result") not in ("created", "updated") or reply.get("_shards", {}).get("failed", 0):
            raise IndexerError("indexer did not confirm the write of %s" % doc_id)
    # read every document back with a real-time GET (independent of the refresh interval)
    for doc_id, doc in docs:
        status, text = indexer_request(
            st, "GET", "/%s/_doc/%s?_source_includes=type,slot,count,source" % (st["idx_index"], doc_id))
        if status != 200:
            raise IndexerError("indexer HTTP %d reading back %s" % (status, doc_id))
        try:
            stored = json.loads(text).get("_source", {})
        except ValueError:
            raise IndexerError("indexer returned invalid JSON reading back %s" % doc_id)
        if (stored.get("type") != doc["type"] or stored.get("slot") != doc["slot"]
                or stored.get("count") != doc["count"] or stored.get("source") != doc.get("source")):
            raise IndexerError("read-back of %s does not match what was written" % doc_id)
    removed = 0
    for doc_id in stale:
        status, text = indexer_request(st, "DELETE", "/%s/_doc/%s" % (st["idx_index"], doc_id))
        if status == 200:
            removed += 1
        elif status != 404:
            raise IndexerError("indexer HTTP %d deleting %s: %s" % (status, doc_id, _snippet(text)))
    return len(docs), removed


# ---- run -------------------------------------------------------------------------
def capacity_report(st, store, evicted):
    merged = union_values(store)
    report, warn = {}, False
    for htype in HASH_ORDER:
        cap = st["slots_" + htype] * st["slot_capacity"]
        pct = round(100.0 * len(merged[htype]) / cap, 1)
        report[htype] = {"union": len(merged[htype]), "capacity": cap, "capacity_used_pct": pct,
                         "evicted": evicted.get(htype, 0),
                         "slots_used": int(math.ceil(len(merged[htype]) / float(st["slot_capacity"]))),
                         "slots_total": st["slots_" + htype]}
        if pct >= st["warn_percent"] or evicted.get(htype, 0):
            warn = True
    return report, warn


def run(st, source_name, write, drop=False):
    started = time.time()
    now = int(started)
    summary = {"version": VERSION, "dry_run": not write, "source": source_name}
    capacities = {htype: st["slots_" + htype] * st["slot_capacity"] for htype in HASH_ORDER}
    stage = "config"
    try:
        src = None
        if drop:
            summary["operation"] = "drop-source"
            if source_name in st["sources"]:
                raise ConfigError("source %s is still configured; remove its [source:%s] section first"
                                  % (source_name, source_name))
        else:
            src = st["sources"].get(source_name)
            if src is None:
                raise ConfigError("source %s is not configured" % source_name)
            summary.update(source_type=src["type"], retention_days=src["retention_days"])
            if src.get("window_days"):
                summary["window_days"] = src["window_days"]
            if src["type"] == "misp":
                summary["freshness_days"] = src["freshness_days"]
                src["secret"] = read_secret(src["key_file"], "MISP key")
            elif src["type"] == "taxii21" and src["auth"] != "none":
                src["secret"] = read_secret(src["secret_file"], "TAXII secret")
            elif src["type"] == "url-list" and src["auth_header_file"]:
                src["header"] = header_from_file(src["auth_header_file"])
        if write:
            st["idx_password"] = read_secret(st["idx_password_file"], "indexer password")
        stage = "store"
        if write:
            st["lock_fd"] = take_lock(st)  # held until the process exits
        store, seeded = load_store(st, now, capacities)
        summary["store_seeded"] = seeded
        unknown = sorted(set(store) - set(st["sources"]) - ({source_name} if drop else set()))
        if unknown:
            raise StoreError("store holds source(s) missing from the configuration: %s; "
                             "remove them with --drop-source" % ", ".join(unknown))
        if drop:
            if source_name not in store:
                raise StoreError("source %s is not in the store" % source_name)
            summary["dropped"] = {htype: len(store[source_name][htype]) for htype in HASH_ORDER}
            del store[source_name]
            evicted = {}
        else:
            stage = "source"
            got = fetch(src, now)
            summary["feed_stale"] = not got.fresh
            summary["fetched"] = got.stats
            stage = "plan"
            part, counts = update_source(store.get(source_name, empty_types()), got, src, now)
            store[source_name] = part
            if seeded and not any(union_values(store)[htype] for htype in HASH_ORDER):
                raise RefusedError("no store yet and the source returned no hash; a new store is not started empty")
            evicted = evict(store, capacities)
            for htype in HASH_ORDER:
                counts[htype]["stored"] = len(store[source_name][htype])
            summary["types"] = counts
        stage = "plan"
        summary["capacity"], summary["capacity_warning"] = capacity_report(st, store, evicted)
        stamp = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        docs, stale = build_docs(st, store, stamp)
        if drop:
            stale += ["src-%s-%s-%d" % (source_name, htype, n) for htype in HASH_ORDER
                      for n in range(1, st["slots_" + htype] + 1)]
        summary["sources_in_store"] = sorted(store)
        if write:
            stage = "indexer"
            summary["indexer_documents"], summary["indexer_documents_removed"] = write_docs(st, docs, stale)
            stage = "store"
            summary["store_bytes"] = save_store(st, store, now)
        summary["result"] = "ok"
        code = EXIT_OK
    except ConfigError as exc:
        summary.update(result="error", stage="config", error=str(exc))
        code = EXIT_CONFIG
    except StoreError as exc:
        summary.update(result="error", stage="store", error=str(exc))
        code = EXIT_STORE
    except SourceError as exc:
        summary.update(result="error", stage="source", error=str(exc))
        code = EXIT_SOURCE
    except RefusedError as exc:
        summary.update(result="error", stage=stage, error=str(exc))
        code = EXIT_REFUSED
    except IndexerError as exc:
        summary.update(result="error", stage=stage, error=str(exc))
        code = EXIT_INDEXER
    summary["duration_s"] = round(time.time() - started, 1)
    return code, summary


def emit(summary, log_file, write):
    line = json.dumps(summary, sort_keys=True)
    print(line)
    if write and log_file:
        stamped = "%s %s\n" % (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), line)
        try:
            with open(log_file, "a", encoding="utf-8") as handle:
                handle.write(stamped)
        except OSError:
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(description="Keep the IOC hash store and build the slot documents.")
    parser.add_argument("--config", help="INI file (see README)")
    parser.add_argument("--source", help="source to run (a [source:NAME] section; default: misp)")
    parser.add_argument("--drop-source", metavar="NAME",
                        help="remove a source that is no longer configured from the store and the index")
    parser.add_argument("--write", action="store_true", help="write the store and the documents (default: dry run)")
    parser.add_argument("--accept-shrink", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--version", action="store_true")
    args = parser.parse_args(argv)
    if args.version:
        print("ioc_hash_sync.py %s" % VERSION)
        return EXIT_OK

    def fail(message):
        print(json.dumps({"version": VERSION, "result": "error", "stage": "config", "error": message},
                         sort_keys=True))
        return EXIT_CONFIG

    if args.accept_shrink:
        return fail("--accept-shrink was removed (no shrink guard; values expire by age)")
    if args.drop_source and args.source:
        return fail("--drop-source and --source cannot be combined")
    if args.drop_source and not SOURCE_NAME_RE.match(args.drop_source):
        return fail("invalid source name for --drop-source")
    try:
        st = load_config(args.config)
    except ConfigError as exc:
        return fail(str(exc))
    except Exception as exc:  # the Wazuh rules need one JSON line with "result": "error"
        return fail("unexpected %s while reading the configuration" % type(exc).__name__)
    name = args.drop_source or args.source or "misp"
    try:
        code, summary = run(st, name, args.write, drop=bool(args.drop_source))
    except Exception as exc:  # last resort: the Wazuh rules need one JSON line with "result": "error"
        code = EXIT_INTERNAL
        summary = {"version": VERSION, "dry_run": not args.write, "source": name, "result": "error",
                   "stage": "internal", "error": "unexpected %s" % type(exc).__name__}
    emit(summary, st["log_file"], args.write)
    return code


if __name__ == "__main__":
    sys.exit(main())
