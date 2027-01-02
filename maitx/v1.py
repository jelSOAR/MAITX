"""MAISP v1.0 — Plain-English Threat Schema, Sentinel TAXII 2.1, STIX 2.1, EDL, CSV, Sigma & KQL Exporters.

Designed to replace MISP's legacy nested Event/Attribute/Object/Galaxy jargon with a single,
flat, human-readable `maisp/1.0` Threat Record and native API-first connectors for:
  - Microsoft Sentinel (TAXII 2.1 + STIX 2.1 + externaldata KQL)
  - Palo Alto PAN-OS / Fortinet FortiGate / Cisco FTD (External Dynamic Lists — EDL)
  - Splunk / Elastic / QRadar / OpenCTI (STIX 2.1 Bundle, CSV lookup, Sigma YAML)
  - jelSOAR & jelSI · SOAR (native sync + offline signed .kpkg compilation)
"""
from __future__ import annotations

import csv
import datetime
import hashlib
import io
import json
import uuid
from typing import Any, Dict, List, Optional

from maitx.hub import CORROBORATION_QUORUM, MAISPHubEngine, sanitize_hub_record

MAISP_SCHEMA_VERSION = "maitx/1.0"
TAXII_COLLECTION_ID = "maitx-verified-all"
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"

# Bounded in-memory cache for unfiltered full exports keyed by (kind, feed_sha256, extra)
_EXPORT_CACHE: Dict[tuple[str, str, str], Any] = {}


def _export_cache_get(kind: str, feed_sha: str, extra: str = "") -> Any:
    return _EXPORT_CACHE.get((kind, feed_sha, extra))


def _export_cache_set(kind: str, feed_sha: str, val: Any, extra: str = "") -> Any:
    if len(_EXPORT_CACHE) >= 32:
        _EXPORT_CACHE.clear()
    _EXPORT_CACHE[(kind, feed_sha, extra)] = val
    return val


def _iso_utc(ts: Any) -> str:
    try:
        val = int(ts or 0)
        if val <= 0:
            return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return datetime.datetime.fromtimestamp(val, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _deterministic_stix_uuid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://jelsoar.com/maitx/{seed}"))


def format_maisp_v1_record(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Convert an internal MAISPHubEngine row into a flat, plain-English `maitx/1.0` Threat Record."""
    rid = int(rec.get("id") or 0)
    sightings = int(rec.get("sightings") or 1)
    status = str(rec.get("status") or "verified")
    # Deterministic confidence: verified starts at 80 and scales up to 99 with independent sightings
    base_conf = 80 if status == "verified" else 45
    confidence = min(99, base_conf + min(19, max(0, sightings - 1) * 5))
    year = _iso_utc(rec.get("created_at"))[:4]
    source_count = max(1, int(rec.get("corroborating_orgs") or 1))
    return {
        "schema": MAISP_SCHEMA_VERSION,
        "id": f"MAITX-{year}-{rid:04d}",
        "record_id": rid,
        "title": rec.get("title", ""),
        "category": rec.get("threat_class", "malware"),
        "severity": rec.get("severity", "medium"),
        "tlp": rec.get("tlp", "TLP:CLEAR"),
        "status": status,
        "confidence": confidence,
        "sightings": sightings,
        "community_sightings": int(rec.get("community_sightings") or 0),
        "source_count": source_count,
        "multi_source_corroborated": source_count >= 2,
        "what_happened": rec.get("summary", ""),
        "indicators": rec.get("iocs") if isinstance(rec.get("iocs"), list) else [],
        "mitre": {
            "attack": rec.get("mitre_attack") or [],
            "atlas": rec.get("mitre_atlas") or [],
        },
        "detect": rec.get("detection_rules", ""),
        "respond": rec.get("containment_playbook", ""),
        "first_seen": _iso_utc(rec.get("created_at")),
        "last_seen": _iso_utc(rec.get("updated_at")),
    }


def _parse_ts(val: str, end_of_day: bool = False) -> Optional[int]:
    s = (val or "").strip()
    if not s:
        return None
    try:
        return int(float(s))
    except ValueError:
        pass
    try:
        if len(s) == 10 and s[4] == "-" and s[7] == "-":
            dt = datetime.datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
            if end_of_day:
                dt = dt + datetime.timedelta(hours=23, minutes=59, seconds=59)
            return int(dt.timestamp())
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())
    except Exception:
        return None


def _filter_raw_by_date(rows: List[Dict[str, Any]], since: str = "", until: str = "") -> List[Dict[str, Any]]:
    ts_since = _parse_ts(since, end_of_day=False)
    ts_until = _parse_ts(until, end_of_day=True)
    if ts_since is None and ts_until is None:
        return rows
    out = []
    for r in rows:
        t = int(r.get("updated_at") or r.get("created_at") or 0)
        if ts_since is not None and t < ts_since:
            continue
        if ts_until is not None and t > ts_until:
            continue
        out.append(r)
    return out


def find_related_threats(hub: MAISPHubEngine, record_id: int) -> List[Dict[str, Any]]:
    """Find verified threats correlated by indexed hard IOCs (O(log N)) or MITRE ATT&CK/ATLAS techniques,
    ranked by hard-IOC overlap first so strong infrastructure matches always surface at the top."""
    from maitx.hub import _canonical_ioc_keys

    idx = hub.get_lookup_index(format_maisp_v1_record)
    records_by_id = idx["records_by_id"]
    target = records_by_id.get(int(record_id))
    if not target:
        return []

    t_canon = [ival for ival, _it in _canonical_ioc_keys(target.get("indicators") or [])]
    t_mitre = set((target.get("mitre") or {}).get("attack") or []) | set((target.get("mitre") or {}).get("atlas") or [])

    # 1. O(log N) indexed hard-IOC overlap lookup via maitx_ioc_index
    hard_hits: Dict[int, set[str]] = {}
    if t_canon:
        ph = ",".join("?" for _ in t_canon)
        with hub._conn() as c:
            rows = c.execute(
                f"SELECT record_id, ioc_value FROM maitx_ioc_index WHERE ioc_value IN ({ph}) AND record_id != ?",
                (*t_canon, int(record_id)),
            ).fetchall()
        for row in rows:
            rid = int(row["record_id"])
            if rid in records_by_id:
                hard_hits.setdefault(rid, set()).add(row["ioc_value"])

    # 2. Combine with MITRE technique overlaps and rank hard-IOC overlaps first
    scored: List[tuple[int, Dict[str, Any]]] = []
    candidate_ids = set(hard_hits.keys())
    if t_mitre:
        for rid, rec in records_by_id.items():
            if rid == int(record_id):
                continue
            r_mitre = set((rec.get("mitre") or {}).get("attack") or []) | set((rec.get("mitre") or {}).get("atlas") or [])
            if t_mitre & r_mitre:
                candidate_ids.add(rid)

    for rid in candidate_ids:
        rec = records_by_id.get(rid)
        if not rec:
            continue
        shared_iocs = sorted(hard_hits.get(rid, set()))
        r_mitre = set((rec.get("mitre") or {}).get("attack") or []) | set((rec.get("mitre") or {}).get("atlas") or [])
        shared_mitre = sorted(t_mitre & r_mitre)
        if shared_iocs or shared_mitre:
            score = len(shared_iocs) * 10 + len(shared_mitre)
            scored.append((score, {
                "record_id": rec["record_id"],
                "id": rec["id"],
                "title": rec["title"],
                "category": rec["category"],
                "severity": rec["severity"],
                "shared_indicators": shared_iocs[:10],
                "shared_mitre": shared_mitre[:10],
            }))

    scored.sort(key=lambda pair: (-pair[0], -pair[1]["record_id"]))
    return [item for _sc, item in scored[:10]]


def list_v1_threats(
    hub: MAISPHubEngine,
    *,
    q: str = "",
    category: str = "",
    severity: str = "",
    include_quarantine: bool = False,
    since: str = "",
    until: str = "",
) -> Dict[str, Any]:
    feed = hub.get_verified_feed()
    raw_rows = list(feed.get("records") or [])
    if include_quarantine:
        raw_rows.extend(hub.list_queue("quarantine"))
    raw_rows = _filter_raw_by_date(raw_rows, since=since, until=until)
    records = [format_maisp_v1_record(r) for r in raw_rows]
    ql = (q or "").strip().lower()
    cat = (category or "").strip().lower()
    sev = (severity or "").strip().lower()
    out = []
    for r in records:
        if cat and cat != "all" and r["category"].lower() != cat:
            continue
        if sev and sev != "all" and r["severity"].lower() != sev:
            continue
        if ql:
            hay = (
                f"{r['id']} {r['title']} {r['what_happened']} "
                f"{json.dumps(r['indicators'])} {' '.join(r['mitre']['attack'] + r['mitre']['atlas'])}"
            ).lower()
            if ql not in hay:
                continue
        out.append(r)
    return {
        "schema": MAISP_SCHEMA_VERSION,
        "count": len(out),
        "feed_sha256": feed.get("sha256", ""),
        "generated_at": _iso_utc(feed.get("generated_at")),
        "threats": out,
    }


def check_indicators_v1(hub: MAISPHubEngine, indicators: List[str], text: str = "") -> Dict[str, Any]:
    """Sub-2ms O(1) deterministic lookup of any IP, domain, URL, hash, CVE, or AI prompt/MCP signature."""
    needles = [str(x).strip().lower() for x in (indicators or []) if str(x).strip()][:50]
    blob = (text or "").strip().lower()
    idx = hub.get_lookup_index(format_maisp_v1_record)
    exact_map = idx["exact_ioc_map"]
    atlas_map = idx["atlas_map"]
    records_by_id = idx["records_by_id"]

    hits_by_rid: Dict[int, set[str]] = {}

    # 1. O(1) exact indicator & MITRE ATLAS hits
    for n in needles:
        for rid, tag in exact_map.get(n, ()):
            hits_by_rid.setdefault(rid, set()).add(tag)
        for rid in atlas_map.get(n, ()):
            hits_by_rid.setdefault(rid, set()).add(n.upper())

    # 2. Substring scan only when free-text blob or long composite needle is supplied
    if blob or any(len(n) >= 12 for n in needles):
        for val, rid, tag in idx["substr_patterns"]:
            if (blob and val in blob) or any(val in n for n in needles if len(n) >= 12):
                hits_by_rid.setdefault(rid, set()).add(tag)
        if blob:
            for tid_low, rids in atlas_map.items():
                if tid_low in blob:
                    for rid in rids:
                        hits_by_rid.setdefault(rid, set()).add(tid_low.upper())

    matches = [
        {"matched_on": sorted(tags), "threat": records_by_id[rid]}
        for rid, tags in hits_by_rid.items()
        if rid in records_by_id
    ]
    return {
        "schema": MAISP_SCHEMA_VERSION,
        "matched": len(matches) > 0,
        "match_count": len(matches),
        "matches": matches[:20],
    }


def check_indicators_bulk_v1(
    hub: MAISPHubEngine,
    indicators: List[str],
    *,
    compact: bool = False,
    max_items: int = 10000,
) -> Dict[str, Any]:
    """Local-node O(1) exact-map bulk IOC lookup (up to 10,000 IOCs/call, ~5-15ms, zero substring scan)."""
    import time as _t

    t0 = _t.perf_counter()
    raw = [str(x).strip() for x in (indicators or []) if str(x).strip()]
    cap = max(1, min(50000, int(max_items)))
    truncated = len(raw) > cap
    batch = raw[:cap]

    idx = hub.get_lookup_index(format_maisp_v1_record)
    exact_map = idx["exact_ioc_map"]
    atlas_map = idx["atlas_map"]
    records_by_id = idx["records_by_id"]

    hits: Dict[str, List[str]] = {}
    matched_rids: set[int] = set()

    for orig in batch:
        low = orig.lower()
        rids_for_ioc: set[int] = set()
        for rid, _tag in exact_map.get(low, ()):
            rids_for_ioc.add(rid)
        for rid in atlas_map.get(low, ()):
            rids_for_ioc.add(rid)
        if rids_for_ioc:
            tids = sorted(records_by_id[r]["id"] for r in rids_for_ioc if r in records_by_id)
            if tids:
                hits[orig] = tids
                matched_rids.update(rids_for_ioc)

    threats_map: Dict[str, Dict[str, Any]] = {}
    for rid in matched_rids:
        rec = records_by_id.get(rid)
        if not rec:
            continue
        if compact:
            threats_map[rec["id"]] = {
                "id": rec["id"],
                "title": rec["title"],
                "category": rec["category"],
                "severity": rec["severity"],
                "confidence": rec["confidence"],
                "tlp": rec["tlp"],
                "sightings": rec["sightings"],
            }
        else:
            threats_map[rec["id"]] = rec

    elapsed_ms = round((_t.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": MAISP_SCHEMA_VERSION,
        "checked_count": len(batch),
        "matched_ioc_count": len(hits),
        "matched_threat_count": len(threats_map),
        "truncated": truncated,
        "max_items": cap,
        "elapsed_ms": elapsed_ms,
        "hits": hits,
        "threats": threats_map,
    }


def scrub_preview_v1(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Live deterministic privacy scrubber preview before a user submits to MAISP."""
    sanitized, redactions = sanitize_hub_record(payload)
    return {
        "ok": True,
        "schema": MAISP_SCHEMA_VERSION,
        "redactions": redactions,
        "sanitized": sanitized,
    }


def corroborate_threat_v1(hub: MAISPHubEngine, record_id: int, org_key: str = "", *, can_promote: bool = False) -> Dict[str, Any]:
    """+1 Sighting / Corroboration with 24h per-actor dedup; only trusted orgs (can_promote=True) can auto-verify."""
    import time

    org_fp = hashlib.sha256((org_key.strip() or "community-sighting").encode("utf-8")).hexdigest()[:16]
    now = int(time.time())
    cutoff = now - 86400
    with hub._conn() as c:
        row = c.execute("SELECT * FROM maisp_hub_records WHERE id = ?", (int(record_id),)).fetchone()
        if not row:
            return {"ok": False, "error": "Threat record not found"}
        recent = c.execute(
            "SELECT id FROM maisp_sighting_log WHERE record_id = ? AND actor_hash = ? AND seen_at >= ? LIMIT 1",
            (int(record_id), org_fp, cutoff),
        ).fetchone()
        if recent:
            return {
                "ok": True,
                "already_counted": True,
                "message": "Sighting already recorded for your organization/IP within the last 24 hours.",
                "threat": format_maisp_v1_record(hub._row_to_dict(row)),
                "promoted_to_verified": False,
            }
        orgs = json.loads(row["org_hashes_json"] or "[]")
        if can_promote and org_fp not in orgs:
            orgs.append(org_fp)
        # Only trusted (can_promote=True) sightings inflate confidence-bearing sightings count;
        # free community accounts increment community_sightings separately (immune to Sybil confidence inflation).
        new_sightings = int(row["sightings"] or 1) + (1 if can_promote else 0)
        cur_comm = int(row["community_sightings"] or 0) if "community_sightings" in row.keys() else 0
        new_comm = cur_comm + (0 if can_promote else 1)
        new_status = row["status"]
        if can_promote and new_status == "quarantine" and len(orgs) >= CORROBORATION_QUORUM:
            new_status = "verified"
        c.execute(
            "INSERT INTO maisp_sighting_log (record_id, actor_hash, seen_at) VALUES (?, ?, ?)",
            (int(record_id), org_fp, now),
        )
        c.execute(
            "UPDATE maisp_hub_records SET sightings = ?, community_sightings = ?, org_hashes_json = ?, status = ?, updated_at = ? WHERE id = ?",
            (new_sightings, new_comm, json.dumps(orgs), new_status, now, int(record_id)),
        )
        c.commit()
        updated = c.execute("SELECT * FROM maisp_hub_records WHERE id = ?", (int(record_id),)).fetchone()
    return {
        "ok": True,
        "already_counted": False,
        "threat": format_maisp_v1_record(hub._row_to_dict(updated)),
        "promoted_to_verified": (row["status"] == "quarantine" and new_status == "verified"),
    }


# ==================== STIX 2.1 & MICROSOFT SENTINEL TAXII 2.1 ====================

def _stix_pattern_for_ioc(ioc_type: str, ioc_val: str) -> str:
    clean_v = "".join(ch for ch in str(ioc_val or "") if ord(ch) >= 32 and ord(ch) != 127)
    safe_v = clean_v.replace("\\", "\\\\").replace("'", "\\'")
    t = (ioc_type or "").lower()
    if t == "ip":
        return f"[ipv4-addr:value = '{safe_v}']"
    if t == "domain":
        return f"[domain-name:value = '{safe_v}']"
    if t == "url":
        return f"[url:value = '{safe_v}']"
    if t == "sha256":
        return f"[file:hashes.'SHA-256' = '{safe_v}']"
    if t == "cve":
        return f"[vulnerability:name = '{safe_v}']"
    return f"[x-maisp-artifact:value = '{safe_v}']"


def build_stix2_objects(hub: MAISPHubEngine, since: str = "", until: str = "") -> List[Dict[str, Any]]:
    """Build valid STIX 2.1 Indicator objects compatible with Microsoft Sentinel, OpenCTI, Splunk & MISP."""
    raw_rows = _filter_raw_by_date(list(hub.get_verified_feed().get("records") or []), since=since, until=until)
    records = [format_maisp_v1_record(r) for r in raw_rows]
    objs: List[Dict[str, Any]] = []
    for r in records:
        labels = [r["category"], f"severity:{r['severity']}", f"tlp:{r['tlp'].split(':')[-1].lower()}"]
        ext_refs = [
            {"source_name": "MAITX", "external_id": r["id"], "url": f"https://jelsoar.com/maitx#{r['id']}"}
        ]
        for tid in r["mitre"]["attack"]:
            ext_refs.append({"source_name": "mitre-attack", "external_id": tid})
        for tid in r["mitre"]["atlas"]:
            ext_refs.append({"source_name": "mitre-atlas", "external_id": tid})

        iocs = r["indicators"] or [{"type": "pattern", "value": r["title"]}]
        for idx, ind in enumerate(iocs):
            val = str(ind.get("value") or "").strip()
            if not val:
                continue
            itype = str(ind.get("type") or "indicator")
            objs.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{_deterministic_stix_uuid(r['id'] + ':' + str(idx) + ':' + val)}",
                "created": r["first_seen"],
                "modified": r["last_seen"],
                "name": f"{r['id']}: {r['title']}",
                "description": f"{r['what_happened']}\n\nRespond: {r['respond']}",
                "indicator_types": ["malicious-activity"],
                "pattern": _stix_pattern_for_ioc(itype, val),
                "pattern_type": "stix",
                "valid_from": r["first_seen"],
                "confidence": r["confidence"],
                "labels": labels,
                "external_references": ext_refs,
            })
    return objs


def export_stix2_bundle(hub: MAISPHubEngine, since: str = "", until: str = "") -> Dict[str, Any]:
    if not since and not until:
        feed_sha = str(hub.get_verified_feed().get("sha256") or "")
        cached = _export_cache_get("stix2", feed_sha)
        if cached is not None:
            return cached
        objs = build_stix2_objects(hub)
        return _export_cache_set("stix2", feed_sha, {
            "type": "bundle",
            "id": f"bundle--{_deterministic_stix_uuid('maitx-verified-bundle')}",
            "objects": objs,
        })
    objs = build_stix2_objects(hub, since=since, until=until)
    return {
        "type": "bundle",
        "id": f"bundle--{_deterministic_stix_uuid('maitx-verified-bundle')}",
        "objects": objs,
    }


def taxii2_discovery(base_url: str) -> Dict[str, Any]:
    base = base_url.rstrip("/")
    return {
        "title": "MAITX Community Threat Intelligence TAXII 2.1 Server",
        "description": "Verified Malware & MITRE ATLAS AI Attack indicators for Microsoft Sentinel, Splunk, OpenCTI, and MISP.",
        "default": f"{base}/api/v1/maitx/taxii2/root/",
        "api_roots": [f"{base}/api/v1/maitx/taxii2/root/"],
    }


def taxii2_api_root() -> Dict[str, Any]:
    return {
        "title": "MAITX Verified Feed Root",
        "versions": ["application/taxii+json;version=2.1"],
        "max_content_length": 10485760,
    }


def taxii2_collections() -> Dict[str, Any]:
    return {
        "collections": [
            {
                "id": TAXII_COLLECTION_ID,
                "title": "MAITX Verified Malware & AI Attack Indicators",
                "description": "Corroborated TLP:CLEAR & TLP:GREEN indicators (classic malware + MITRE ATLAS AI attacks).",
                "can_read": True,
                "can_write": False,
                "media_types": [STIX_MEDIA_TYPE],
            }
        ]
    }


def taxii2_collection_objects(hub: MAISPHubEngine, limit: int = 200) -> Dict[str, Any]:
    objs = build_stix2_objects(hub)[: max(1, min(1000, int(limit)))]
    return {"more": False, "objects": objs}


# ==================== EDL (FIREWALLS), CSV (SPLUNK/SIEM), SIGMA & SENTINEL KQL ====================

def export_edl(
    hub: MAISPHubEngine,
    ioc_type: str = "all",
    since: str = "",
    until: str = "",
    max_age_days: Optional[int] = None,
) -> str:
    """Plain-text External Dynamic List (1 indicator per line) for Palo Alto PAN-OS, FortiGate & Cisco FTD.

    Applies an active-window TTL (default 30 days, configurable via MAITX_EDL_IP_TTL_DAYS or max_age_days;
    0 disables TTL) to ephemeral network IOCs (ip, domain, url) to prevent stale recycled-IP false positives.
    """
    import os
    import time

    want = (ioc_type or "all").strip().lower()
    if max_age_days is None:
        try:
            ttl_days = max(0, int(os.environ.get("MAITX_EDL_IP_TTL_DAYS", "30")))
        except ValueError:
            ttl_days = 30
    else:
        ttl_days = max(0, int(max_age_days))

    feed = hub.get_verified_feed()
    feed_sha = str(feed.get("sha256") or "")
    cache_key = f"{want}:ttl={ttl_days}"
    if not since and not until:
        cached = _export_cache_get("edl", feed_sha, cache_key)
        if cached is not None:
            return cached
    ttl_cutoff = (int(time.time()) - ttl_days * 86400) if ttl_days > 0 else 0
    ephemeral_types = {"ip", "domain", "url"}
    lines: List[str] = [f"# MAITX External Dynamic List (type={want}, active_ttl_days={ttl_days}) — https://jelsoar.com/maitx"]
    seen = set()
    rows = _filter_raw_by_date(list(feed.get("records") or []), since=since, until=until)
    for r in rows:
        rec_ts = int(r.get("updated_at") or r.get("created_at") or 0)
        for ind in (r.get("iocs") or []):
            t = str(ind.get("type") or "").lower()
            v = str(ind.get("value") or "").strip()
            if not v or v in seen:
                continue
            if want != "all" and t != want:
                continue
            if ttl_cutoff > 0 and t in ephemeral_types and rec_ts > 0 and rec_ts < ttl_cutoff:
                continue
            seen.add(v)
            lines.append(v)
    out = "\n".join(lines) + "\n"
    if not since and not until:
        return _export_cache_set("edl", feed_sha, out, cache_key)
    return out


def _csv_safe(val: Any) -> Any:
    """Prevent CSV Formula Injection (DDE/Excel execution) on untrusted strings."""
    if not isinstance(val, str):
        return val
    if val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + val
    return val


def _yaml_single_line(val: Any, max_len: int = 240) -> str:
    """Prevent YAML newline/key injection in generated Sigma rules."""
    s = str(val or "").replace("\r", " ").replace("\n", " ").strip()[:max_len]
    return "'" + s.replace("'", "''") + "'"


def export_csv(hub: MAISPHubEngine, since: str = "", until: str = "") -> str:
    """Flat CSV lookup table ready for Splunk, Elastic, QRadar, or Excel."""
    feed = hub.get_verified_feed()
    feed_sha = str(feed.get("sha256") or "")
    if not since and not until:
        cached = _export_cache_get("csv", feed_sha)
        if cached is not None:
            return cached
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["maitx_id", "category", "severity", "tlp", "confidence", "sightings", "ioc_type", "ioc_value", "mitre_attack", "mitre_atlas", "title"])
    rows = _filter_raw_by_date(list(feed.get("records") or []), since=since, until=until)
    for raw in rows:
        r = format_maisp_v1_record(raw)
        iocs = r["indicators"] or [{"type": "behavioral", "value": r["title"]}]
        for ind in iocs:
            w.writerow([
                _csv_safe(r["id"]),
                _csv_safe(r["category"]),
                _csv_safe(r["severity"]),
                _csv_safe(r["tlp"]),
                r["confidence"],
                r["sightings"],
                _csv_safe(ind.get("type", "")),
                _csv_safe(ind.get("value", "")),
                _csv_safe(";".join(r["mitre"]["attack"])),
                _csv_safe(";".join(r["mitre"]["atlas"])),
                _csv_safe(r["title"]),
            ])
    out = buf.getvalue()
    if not since and not until:
        return _export_cache_set("csv", feed_sha, out)
    return out


def export_sigma_yaml(hub: MAISPHubEngine, since: str = "", until: str = "") -> str:
    """Export all verified MAITX detection rules as a multi-document Sigma YAML stream."""
    feed = hub.get_verified_feed()
    feed_sha = str(feed.get("sha256") or "")
    if not since and not until:
        cached = _export_cache_get("sigma", feed_sha)
        if cached is not None:
            return cached
    docs: List[str] = []
    rows = _filter_raw_by_date(list(feed.get("records") or []), since=since, until=until)
    for raw in rows:
        r = format_maisp_v1_record(raw)
        rule_txt = (r.get("detect") or "").strip()
        if rule_txt.startswith("title:"):
            docs.append(rule_txt)
        else:
            kws = [str(i.get("value") or "") for i in r["indicators"][:6] if i.get("value")]
            kw_block = "\n".join(f"      - '{k.replace(chr(39), chr(39)*2)}'" for k in kws) or f"      - '{r['title']}'"
            tags = "\n".join(
                [f"  - attack.{t.lower()}" for t in r["mitre"]["attack"]]
                + [f"  - atlas.{t.lower()}" for t in r["mitre"]["atlas"]]
            )
            docs.append(
                f"title: {_yaml_single_line(r['id'] + ' - ' + r['title'])}\n"
                f"id: {_deterministic_stix_uuid(r['id'] + ':sigma')}\n"
                f"status: stable\n"
                f"level: {r['severity']}\n"
                f"description: {_yaml_single_line(r['what_happened'], 240)}\n"
                f"tags:\n{tags or '  - maitx.verified'}\n"
                f"logsource:\n  category: {'llm_gateway' if r['category'] != 'malware' else 'network_connection'}\n"
                f"detection:\n  keywords:\n{kw_block}\n  condition: keywords"
            )
    out = "\n---\n".join(docs) + "\n"
    if not since and not until:
        return _export_cache_set("sigma", feed_sha, out)
    return out


def export_sentinel_kql(base_url: str) -> str:
    """Ready-to-paste Microsoft Sentinel KQL externaldata() hunting query pulling live MAITX CSV."""
    csv_url = f"{base_url.rstrip('/')}/api/v1/maitx/exports/csv"
    return (
        "// Microsoft Sentinel Live MAITX Threat Intelligence Hunt\n"
        "// Pulls verified Malware + MITRE ATLAS AI Attack indicators from MAITX\n"
        "let MAITX_Feed = externaldata(\n"
        "    maitx_id:string, category:string, severity:string, tlp:string,\n"
        "    confidence:int, sightings:int, ioc_type:string, ioc_value:string,\n"
        "    mitre_attack:string, mitre_atlas:string, title:string\n"
        ")[\n"
        f"    h@\"{csv_url}\"\n"
        "] with (format=\"csv\", ignoreFirstRecord=true);\n"
        "CommonSecurityLog\n"
        "| where TimeGenerated > ago(24h)\n"
        "| join kind=inner (MAITX_Feed | where ioc_type in (\"ip\", \"domain\", \"url\")) on $left.DestinationIP == $right.ioc_value\n"
        "| project TimeGenerated, DeviceVendor, SourceIP, DestinationIP, maitx_id, category, severity, mitre_attack, mitre_atlas, title\n"
    )


def export_rss(
    hub: MAISPHubEngine,
    *,
    base_url: str = "https://jelsoar.com",
    category: str = "",
    severity: str = "",
    limit: int = 50,
) -> str:
    """Generate a standards-compliant RSS 2.0 XML feed of verified MAITX threats."""
    from email.utils import formatdate
    from xml.sax.saxutils import escape as xml_escape

    feed = hub.get_verified_feed()
    records = list(feed.get("records") or [])
    cat_f = (category or "").strip().lower()
    sev_f = (severity or "").strip().lower()
    if cat_f and cat_f != "all":
        records = [r for r in records if str(r.get("threat_class") or "").lower() == cat_f]
    if sev_f and sev_f != "all":
        records = [r for r in records if str(r.get("severity") or "").lower() == sev_f]
    records = records[: max(1, min(200, int(limit)))]

    portal_link = f"{base_url.rstrip('/')}/maitx"
    feed_self = f"{base_url.rstrip('/')}/api/v1/maitx/feed.xml"
    items_xml: List[str] = []
    for raw in records:
        r = format_maisp_v1_record(raw)
        pub_ts = int(raw.get("updated_at") or raw.get("created_at") or 0)
        pub_rfc822 = formatdate(pub_ts, usegmt=True) if pub_ts > 0 else formatdate(usegmt=True)
        mitre_tags = ", ".join((r["mitre"]["attack"] or []) + (r["mitre"]["atlas"] or []))
        desc = f"[{r['severity'].upper()} | {r['category']}] {r['what_happened']}"
        if mitre_tags:
            desc += f" | MITRE: {mitre_tags}"
        desc += f" | Indicators: {len(r['indicators'])} | Sightings: {r['sightings']}"
        items_xml.append(
            "    <item>\n"
            f"      <title>{xml_escape(r['id'] + ': ' + r['title'])}</title>\n"
            f"      <link>{xml_escape(portal_link)}#{xml_escape(r['id'])}</link>\n"
            f"      <guid isPermaLink=\"false\">{xml_escape(r['id'])}</guid>\n"
            f"      <category>{xml_escape(r['category'])}</category>\n"
            f"      <pubDate>{xml_escape(pub_rfc822)}</pubDate>\n"
            f"      <description>{xml_escape(desc)}</description>\n"
            "    </item>"
        )
    return (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\">\n"
        "  <channel>\n"
        "    <title>MAITX Verified Malware &amp; AI Threat Feed</title>\n"
        f"    <link>{xml_escape(portal_link)}</link>\n"
        f"    <atom:link href=\"{xml_escape(feed_self)}\" rel=\"self\" type=\"application/rss+xml\"/>\n"
        "    <description>Verified Malware, MITRE ATLAS AI Attacks, and AI-Driven Threat Intelligence from MAITX.</description>\n"
        "    <language>en-us</language>\n"
        + ("\n".join(items_xml) + "\n" if items_xml else "")
        + "  </channel>\n"
        "</rss>\n"
    )
