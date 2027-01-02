"""Automated Layer-A OSINT & MITRE ATLAS Background Feed Sync Worker for MAISP Hub.

Pulls verified, permissively licensed threat intelligence every 6 hours at $0 cost:
  1. CISA KEV (actively exploited CVEs)
  2. abuse.ch Feodo Tracker (active botnet C2 IPs)
  3. Spamhaus DROP (hijacked/botnet netblocks)
  4. MITRE ATLAS official GitHub case studies (real-world AI/ML attacks)
  5. Optional abuse.ch ThreatFox & URLhaus (auto-enabled when ABUSECH_AUTH_KEY env var is set)

All records pass through MAISPHubEngine.submit_upstream() so smart IOC/title correlation
merges new indicators without ever creating duplicates.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
import urllib.request
from typing import Any

from maitx.hub import MAISPHubEngine, is_high_rank_review_ioc

DEFAULT_INTERVAL_HOURS = 6
MAX_AUTO_VERIFY_PER_SOURCE = int(os.environ.get("MAITX_OSINT_BATCH_CAP", "40"))
_LAST_RUN_SUMMARY: dict[str, Any] = {"ran": False, "last_run_at": 0, "sources": {}}
_SYNC_BATCH_AUTO_VERIFIED: dict[str, int] = {}


def _http_get_text(url: str, headers: dict[str, str] | None = None, timeout: int = 20) -> str:
    hdrs = {"User-Agent": "MAISP-Hub-Sync/1.0 (+https://jelsoar.com/maisp)"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _http_post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None, timeout: int = 20) -> Any:
    hdrs = {"User-Agent": "MAISP-Hub-Sync/1.0", "Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST", headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _upsert_verified(hub: MAISPHubEngine, record: dict[str, Any], org_id: str) -> bool:
    """Submit an automated Layer-A OSINT record with high-rank benign domain & spike circuit-breaker guards."""
    iocs = record.get("iocs") if isinstance(record.get("iocs"), list) else []
    hits_high_rank = any(
        str(i.get("type") or "").lower() in ("domain", "url") and is_high_rank_review_ioc(str(i.get("value") or ""))
        for i in iocs
        if isinstance(i, dict)
    )
    src_cnt = _SYNC_BATCH_AUTO_VERIFIED.get(org_id, 0)
    spike_tripped = src_cnt >= MAX_AUTO_VERIFY_PER_SOURCE

    res = hub.submit_upstream(record, org_identity=org_id, can_promote=not (hits_high_rank or spike_tripped))
    rec = res.get("record") or {}
    rid = rec.get("id")
    if rid:
        if hits_high_rank or spike_tripped:
            # Hold suspicious high-rank domain or sudden volume spike in quarantine for human review
            return True
        if rec.get("status") != "verified":
            hub.set_status(int(rid), "verified")
            _SYNC_BATCH_AUTO_VERIFIED[org_id] = src_cnt + 1
        return True
    return False


def sync_cisa_kev(hub: MAISPHubEngine, limit: int = 25) -> int:
    raw = _http_get_text("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    data = json.loads(raw)
    vulns = sorted(data.get("vulnerabilities") or [], key=lambda v: str(v.get("dateAdded") or ""), reverse=True)[:limit]
    count = 0
    for v in vulns:
        cve = str(v.get("cveID") or "").strip()
        if not cve:
            continue
        vendor = str(v.get("vendorProject") or "").strip()
        prod = str(v.get("product") or "").strip()
        is_ransom = str(v.get("knownRansomwareCampaignUse") or "").lower() == "known"
        ok = _upsert_verified(hub, {
            "title": f"{cve}: {vendor} {prod} Actively Exploited Vulnerability",
            "threat_class": "malware",
            "severity": "critical" if is_ransom else "high",
            "tlp": "TLP:CLEAR",
            "summary": str(v.get("shortDescription") or f"CISA KEV actively exploited vulnerability in {vendor} {prod}."),
            "iocs": [{"type": "cve", "value": cve}],
            "mitre_attack": ["T1190"],
            "containment_playbook": str(v.get("requiredAction") or "Apply vendor patch immediately per CISA KEV directive."),
        }, org_id="osint:cisa_kev")
        if ok:
            count += 1
    return count


def sync_feodo_tracker(hub: MAISPHubEngine, limit: int = 12) -> int:
    raw = _http_get_text("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
    data = json.loads(raw)
    grouped: dict[str, list[str]] = {}
    for item in (data if isinstance(data, list) else []):
        fam = str(item.get("malware") or "Botnet-C2").strip()
        ip = str(item.get("ip_address") or "").strip()
        if ip:
            grouped.setdefault(fam, [])
            if ip not in grouped[fam] and len(grouped[fam]) < 12:
                grouped[fam].append(ip)
    count = 0
    for fam, ips in list(grouped.items())[:limit]:
        ok = _upsert_verified(hub, {
            "title": f"Feodo Tracker Botnet C2 Infrastructure: {fam}",
            "threat_class": "malware",
            "severity": "critical",
            "tlp": "TLP:CLEAR",
            "summary": f"Verified active {fam} botnet C2 server IPs published by abuse.ch Feodo Tracker.",
            "iocs": [{"type": "ip", "value": ip} for ip in ips],
            "mitre_attack": ["T1071", "T1573"],
            "containment_playbook": "Block C2 IP addresses at perimeter firewall EDL and hunt outbound TLS flows for beaconing.",
        }, org_id="osint:feodotracker")
        if ok:
            count += 1
    return count


def sync_spamhaus_drop(hub: MAISPHubEngine) -> int:
    raw = _http_get_text("https://www.spamhaus.org/drop/drop.txt")
    cidrs: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        cidr = line.split(";")[0].strip()
        if "/" in cidr and len(cidrs) < 25:
            cidrs.append(cidr)
    if not cidrs:
        return 0
    ok = _upsert_verified(hub, {
        "title": "Spamhaus DROP Hijacked & Botnet Netblocks (Active Top 25)",
        "threat_class": "malware",
        "severity": "high",
        "tlp": "TLP:CLEAR",
        "summary": "Spamhaus Don't Route Or Peer (DROP) hijacked IP ranges actively leased by cybercrime and botnet operations.",
        "iocs": [{"type": "cidr", "value": c} for c in cidrs],
        "mitre_attack": ["T1583.003", "T1071"],
        "containment_playbook": "Drop ingress/egress traffic to Spamhaus DROP netblocks at perimeter BGP/firewall.",
    }, org_id="osint:spamhaus_drop")
    return 1 if ok else 0


def sync_mitre_atlas_cases(hub: MAISPHubEngine, limit: int = 15) -> int:
    """Pull real-world documented AI/ML attack case studies directly from MITRE ATLAS GitHub."""
    url = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml"
    raw = _http_get_text(url, timeout=25)
    # Lightweight YAML case-study parser (zero PyYAML dependency required)
    blocks = re.split(r"\n(?=\s*- id:\s*AML\.CS)", raw)
    count = 0
    for blk in blocks:
        m_id = re.search(r"id:\s*(AML\.CS\d+)", blk)
        m_name = re.search(r"name:\s*(.+)", blk)
        if not m_id or not m_name:
            continue
        cs_id = m_id.group(1).strip()
        name = m_name.group(1).strip().strip("\"'")
        techs = sorted(set(re.findall(r"AML\.T\d{4}(?:\.\d{3})?", blk)))[:8]
        m_sum = re.search(r"summary:\s*(?:\|\s*\n)?(.+?)(?:\n\s*[a-z_-]+:|\Z)", blk, re.DOTALL)
        summary = " ".join((m_sum.group(1) if m_sum else f"Documented MITRE ATLAS case study {cs_id}.").split())[:420]
        ok = _upsert_verified(hub, {
            "title": f"{cs_id}: {name}",
            "threat_class": "ai_attack",
            "severity": "high",
            "tlp": "TLP:CLEAR",
            "summary": summary,
            "iocs": [{"type": "atlas_case", "value": cs_id}] + [{"type": "atlas_technique", "value": t} for t in techs[:4]],
            "mitre_attack": [],
            "mitre_atlas": techs or ["AML.T0051"],
            "containment_playbook": "Review MITRE ATLAS mitigations, enforce prompt/tool input boundaries, and monitor AI gateway logs.",
        }, org_id="osint:mitre_atlas")
        if ok:
            count += 1
        if count >= limit:
            break
    return count


def _get_abusech_key() -> str:
    return (
        os.environ.get("abuse_ch")
        or os.environ.get("ABUSE_CH")
        or os.environ.get("ABUSECH_AUTH_KEY")
        or ""
    ).strip()


def sync_threatfox_optional(hub: MAISPHubEngine, limit: int = 12, days: int = 1) -> int:
    auth_key = _get_abusech_key()
    if not auth_key:
        return 0
    data = _http_post_json(
        "https://threatfox-api.abuse.ch/api/v1/",
        {"query": "get_iocs", "days": max(1, min(7, int(days)))},
        headers={"Auth-Key": auth_key},
    )
    items = data.get("data") if isinstance(data, dict) else []
    if not isinstance(items, list):
        return 0
    grouped: dict[str, list[dict[str, str]]] = {}
    for it in items:
        mal = str(it.get("malware_printable") or it.get("malware") or "Malware").strip()
        ioc_val = str(it.get("ioc") or "").strip()
        ioc_type = str(it.get("ioc_type") or "indicator").lower()
        if ioc_val:
            grouped.setdefault(mal, [])
            if len(grouped[mal]) < 8:
                grouped[mal].append({"type": "ip" if "ip" in ioc_type else ("url" if "url" in ioc_type else "domain"), "value": ioc_val})
    count = 0
    for mal, iocs in list(grouped.items())[:limit]:
        ok = _upsert_verified(hub, {
            "title": f"ThreatFox Active IOCs: {mal}",
            "threat_class": "malware",
            "severity": "high",
            "tlp": "TLP:CLEAR",
            "summary": f"Fresh 24-hour {mal} command-and-control and payload indicators from abuse.ch ThreatFox.",
            "iocs": iocs,
            "mitre_attack": ["T1071"],
            "containment_playbook": "Block listed ThreatFox indicators at firewall/proxy EDL and alert on matching SIEM telemetry.",
        }, org_id="osint:threatfox")
        if ok:
            count += 1
    return count


def sync_urlhaus_optional(hub: MAISPHubEngine, limit: int = 12) -> int:
    auth_key = _get_abusech_key()
    if not auth_key:
        return 0
    raw = _http_get_text(
        "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/",
        headers={"Auth-Key": auth_key},
    )
    data = json.loads(raw)
    urls = data.get("urls") if isinstance(data, dict) else []
    if not isinstance(urls, list):
        return 0
    grouped: dict[str, list[str]] = {}
    for u in urls:
        url_val = str(u.get("url") or "").strip()
        tags = u.get("tags") or []
        family = str(tags[0] if isinstance(tags, list) and tags else (u.get("threat") or "malware_download")).strip()
        if url_val:
            grouped.setdefault(family, [])
            if url_val not in grouped[family] and len(grouped[family]) < 8:
                grouped[family].append(url_val)
    count = 0
    for family, url_list in list(grouped.items())[:limit]:
        ok = _upsert_verified(hub, {
            "title": f"URLhaus Active Malware Distribution: {family}",
            "threat_class": "malware",
            "severity": "high",
            "tlp": "TLP:CLEAR",
            "summary": f"Active malicious payload URLs observed by abuse.ch URLhaus tagged '{family}'.",
            "iocs": [{"type": "url", "value": u} for u in url_list],
            "mitre_attack": ["T1105", "T1071.001"],
            "containment_playbook": "Block listed URLs at web proxy/firewall EDL and inspect endpoints for payload execution.",
        }, org_id="osint:urlhaus")
        if ok:
            count += 1
    return count


def _correlate_or_ingest_ip_list(
    hub: MAISPHubEngine,
    ips: list[str],
    *,
    source_id: str,
    title: str,
    summary: str,
    playbook: str,
    mitre_attack: list[str],
    severity: str = "high",
    max_novel: int = 35,
) -> int:
    """Cross-correlate IPs against existing MAITX records first (boosting multi-source sightings/confidence),
    then ingest remaining novel IPs cleanly without creating duplicates."""
    from maitx.v1 import corroborate_threat_v1, format_maisp_v1_record

    idx = hub.get_lookup_index(format_maisp_v1_record)
    exact_map = idx.get("exact_ioc_map") or {}
    corroborated_rids: set[int] = set()
    novel_ips: list[str] = []
    seen: set[str] = set()

    for raw_ip in ips:
        ip = raw_ip.strip()
        if not ip or ip in seen:
            continue
        seen.add(ip)
        hits = exact_map.get(ip.lower())
        if hits:
            for rid, _tag in hits:
                if rid not in corroborated_rids:
                    corroborated_rids.add(rid)
                    corroborate_threat_v1(hub, int(rid), org_key=source_id, can_promote=True)
        elif len(novel_ips) < max_novel:
            novel_ips.append(ip)

    count = len(corroborated_rids)
    if novel_ips:
        ok = _upsert_verified(hub, {
            "title": title,
            "threat_class": "malware",
            "severity": severity,
            "tlp": "TLP:CLEAR",
            "summary": summary,
            "iocs": [{"type": "ip", "value": ip} for ip in novel_ips],
            "mitre_attack": mitre_attack,
            "containment_playbook": playbook,
        }, org_id=source_id)
        if ok:
            count += 1
    return count


def sync_malwarebazaar_optional(hub: MAISPHubEngine, limit: int = 12) -> int:
    """Pull recent malware SHA-256 hashes from abuse.ch MalwareBazaar (uses existing abuse_ch key)."""
    auth_key = _get_abusech_key()
    if not auth_key:
        return 0
    import urllib.parse
    form = urllib.parse.urlencode({"query": "get_recent", "selector": "100"}).encode("utf-8")
    req = urllib.request.Request(
        "https://mb-api.abuse.ch/api/v1/",
        data=form,
        method="POST",
        headers={"Auth-Key": auth_key, "User-Agent": "MAITX-Hub-Sync/1.0", "Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    rows = data.get("data") if isinstance(data, dict) else []
    if not isinstance(rows, list):
        return 0
    grouped: dict[str, list[str]] = {}
    for item in rows:
        sha = str(item.get("sha256_hash") or "").strip().lower()
        sig = str(item.get("signature") or (item.get("tags") or ["Malware"])[0] if isinstance(item.get("tags"), list) and item.get("tags") else "Malware").strip()
        if len(sha) == 64:
            grouped.setdefault(sig, [])
            if sha not in grouped[sig] and len(grouped[sig]) < 10:
                grouped[sig].append(sha)
    count = 0
    for sig, hashes in list(grouped.items())[:limit]:
        ok = _upsert_verified(hub, {
            "title": f"MalwareBazaar Active Payload Hashes: {sig}",
            "threat_class": "malware",
            "severity": "high",
            "tlp": "TLP:CLEAR",
            "summary": f"Recent active {sig} malware SHA-256 file hashes verified by abuse.ch MalwareBazaar.",
            "iocs": [{"type": "sha256", "value": h} for h in hashes],
            "mitre_attack": ["T1204", "T1105"],
            "containment_playbook": "Block listed SHA-256 hashes in EDR/AV policies and hunt historical endpoint telemetry for execution.",
        }, org_id="osint:malwarebazaar")
        if ok:
            count += 1
    return count


def sync_sslbl(hub: MAISPHubEngine) -> int:
    """Pull abuse.ch SSLBL malicious C2 IPs (zero key) and cross-correlate against existing MAITX records."""
    raw = _http_get_text("https://sslbl.abuse.ch/blacklist/sslipblacklist.csv")
    ips: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = [p.strip() for p in s.split(",")]
        if len(parts) >= 2 and re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", parts[1]):
            ips.append(parts[1])
    return _correlate_or_ingest_ip_list(
        hub,
        ips,
        source_id="osint:sslbl",
        title="abuse.ch SSLBL Malicious TLS C2 Infrastructure",
        summary="Active botnet and RAT C2 server IPs associated with malicious SSL/TLS certificates tracked by abuse.ch SSLBL.",
        playbook="Block listed C2 IPs at perimeter firewall EDL and alert on outbound TLS connections to these endpoints.",
        mitre_attack=["T1071", "T1573"],
        severity="high",
        max_novel=35,
    )


def sync_openphish(hub: MAISPHubEngine, limit: int = 30) -> int:
    """Pull active phishing URLs from OpenPhish Community Feed (zero key)."""
    raw = _http_get_text("https://openphish.com/feed.txt")
    urls = [ln.strip() for ln in raw.splitlines() if ln.strip().startswith(("http://", "https://"))][:limit]
    if not urls:
        return 0
    ok = _upsert_verified(hub, {
        "title": "OpenPhish Active Credential-Harvesting Phishing URLs",
        "threat_class": "malware",
        "severity": "high",
        "tlp": "TLP:CLEAR",
        "summary": "Live active phishing and credential-harvesting URLs curated by the OpenPhish Community Feed.",
        "iocs": [{"type": "url", "value": u} for u in urls],
        "mitre_attack": ["T1566.002", "T1056"],
        "containment_playbook": "Block listed phishing URLs in secure web gateways and mail filters; reset credentials for any exposed users.",
    }, org_id="osint:openphish")
    return 1 if ok else 0


def sync_cinsscore(hub: MAISPHubEngine) -> int:
    """Pull CINSscore CI Army active attacker IPs (zero key) and cross-correlate against existing MAITX records."""
    raw = _http_get_text("https://cinsscore.com/list/ci-badguys.txt")
    ips = [ln.strip() for ln in raw.splitlines() if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ln.strip())]
    return _correlate_or_ingest_ip_list(
        hub,
        ips,
        source_id="osint:cinsscore",
        title="CINSscore CI Army Active Malicious Host IPs",
        summary="High-confidence active attacker IPs curated by CINSscore CI Army from global Sentinel sensor telemetry.",
        playbook="Apply perimeter firewall EDL blocking and correlate inbound/outbound SIEM flows against listed hosts.",
        mitre_attack=["T1595", "T1190"],
        severity="medium",
        max_novel=35,
    )


def sync_emerging_threats(hub: MAISPHubEngine) -> int:
    """Pull Proofpoint Emerging Threats Compromised IPs (zero key) and cross-correlate against existing MAITX records."""
    raw = _http_get_text("https://rules.emergingthreats.net/blockrules/compromised-ips.txt")
    ips = [ln.strip() for ln in raw.splitlines() if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ln.strip())]
    return _correlate_or_ingest_ip_list(
        hub,
        ips,
        source_id="osint:emerging_threats",
        title="Proofpoint Emerging Threats Actively Compromised Host IPs",
        summary="Actively compromised and hostile IP addresses published by Proofpoint Emerging Threats Open.",
        playbook="Block listed IPs at perimeter firewall EDL and inspect internal hosts communicating with these addresses.",
        mitre_attack=["T1071", "T1190"],
        severity="medium",
        max_novel=35,
    )


def sync_ghsa_ai_advisories(hub: MAISPHubEngine, limit: int = 15) -> int:
    """Pull recent high/critical AI/ML framework CVEs from GitHub Advisory Database (zero key required)."""
    ai_packages = [
        ("pip", "langchain"), ("pip", "langchain-core"), ("pip", "langchain-community"),
        ("pip", "mlflow"), ("pip", "ray"), ("pip", "vllm"), ("pip", "litellm"),
        ("pip", "gradio"), ("pip", "open-webui"), ("pip", "transformers"),
        ("pip", "llama-index"), ("pip", "mcp"), ("npm", "@modelcontextprotocol/sdk"),
    ]
    count = 0
    seen_cves: set[str] = set()
    for eco, pkg in ai_packages:
        if count >= limit:
            break
        try:
            url = f"https://api.github.com/advisories?ecosystem={eco}&affects={pkg}&per_page=8"
            raw = _http_get_text(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "MAITX-Hub-Sync/1.0"}, timeout=15)
            items = json.loads(raw)
        except Exception:
            continue
        if not isinstance(items, list):
            continue
        for adv in items:
            if count >= limit:
                break
            sev = str(adv.get("severity") or "high").lower()
            if sev not in ("critical", "high"):
                continue
            cve = str(adv.get("cve_id") or "").strip().upper()
            ghsa = str(adv.get("ghsa_id") or "").strip().upper()
            key = cve or ghsa
            if not key or key in seen_cves:
                continue
            seen_cves.add(key)
            summary_txt = str(adv.get("summary") or f"Critical/High vulnerability in AI framework {pkg}.").strip()[:360]
            iocs = []
            if cve.startswith("CVE-"):
                iocs.append({"type": "cve", "value": cve})
            if not iocs:
                continue
            ok = _upsert_verified(hub, {
                "title": f"{cve} ({pkg}): {summary_txt[:90]}",
                "threat_class": "ai_attack",
                "severity": "critical" if sev == "critical" else "high",
                "tlp": "TLP:CLEAR",
                "summary": f"GitHub Advisory ({ghsa}) affecting AI/ML package '{pkg}': {summary_txt}",
                "iocs": iocs,
                "mitre_attack": ["T1190", "T1195.002"],
                "mitre_atlas": ["AML.T0010", "AML.T0049"],
                "containment_playbook": f"Upgrade {pkg} to the patched release immediately, restrict external exposure of AI inference/orchestration endpoints, and audit recent tool/model invocations.",
            }, org_id="osint:ghsa_ai")
            if ok:
                count += 1
    return count


def sync_digitalside_threatintel(hub: MAISPHubEngine, limit: int = 20) -> int:
    """Pull recent malware C2 domains from DigitalSide Threat-Intel official GitHub mirror (zero key required)."""
    raw = _http_get_text("https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestdomains.txt", timeout=20)
    domains: list[str] = []
    for line in raw.splitlines():
        s = line.strip().lower()
        if not s or s.startswith("#") or "." not in s or " " in s:
            continue
        if s not in domains:
            domains.append(s)
        if len(domains) >= limit * 4:
            break
    if not domains:
        return 0
    # Group into clean chunks of 10 domains per threat record
    count = 0
    for idx in range(0, len(domains), 10):
        chunk = domains[idx:idx + 10]
        if not chunk:
            break
        batch_num = (idx // 10) + 1
        ok = _upsert_verified(hub, {
            "title": f"DigitalSide Threat-Intel Active Malware Domains (Batch #{batch_num})",
            "threat_class": "malware",
            "severity": "high",
            "tlp": "TLP:CLEAR",
            "summary": "Recently observed active malware distribution and C2 domains published by DigitalSide OSINT Threat-Intel.",
            "iocs": [{"type": "domain", "value": d} for d in chunk],
            "mitre_attack": ["T1071.001", "T1105"],
            "containment_playbook": "Sinkhole or block listed domains at DNS resolver / secure web gateway and investigate internal clients querying them.",
        }, org_id="osint:digitalside")
        if ok:
            count += 1
        if count >= limit:
            break
    return count


def run_layer_a_sync_once(hub: MAISPHubEngine | None = None) -> dict[str, Any]:
    """Run all Layer-A OSINT + MITRE ATLAS pullers synchronously and return a summary."""
    target_hub = hub or MAISPHubEngine()
    _SYNC_BATCH_AUTO_VERIFIED.clear()
    results: dict[str, Any] = {}
    for name, fn in [
        ("cisa_kev", sync_cisa_kev),
        ("feodotracker", sync_feodo_tracker),
        ("spamhaus_drop", sync_spamhaus_drop),
        ("mitre_atlas", sync_mitre_atlas_cases),
        ("ghsa_ai", sync_ghsa_ai_advisories),
        ("threatfox", sync_threatfox_optional),
        ("urlhaus", sync_urlhaus_optional),
        ("malwarebazaar", sync_malwarebazaar_optional),
        ("sslbl", sync_sslbl),
        ("openphish", sync_openphish),
        ("cinsscore", sync_cinsscore),
        ("emerging_threats", sync_emerging_threats),
        ("digitalside", sync_digitalside_threatintel),
    ]:
        try:
            n = fn(target_hub)
            results[name] = {"ok": True, "synced": n}
        except Exception as exc:
            results[name] = {"ok": False, "error": str(exc)[:160], "synced": 0}
    summary = {
        "ran": True,
        "last_run_at": int(time.time()),
        "total_synced": sum(int(v.get("synced") or 0) for v in results.values()),
        "sources": results,
    }
    _LAST_RUN_SUMMARY.clear()
    _LAST_RUN_SUMMARY.update(summary)
    return summary


def run_layer_a_backfill(hub: MAISPHubEngine | None = None) -> dict[str, Any]:
    """Controlled one-time/on-demand bulk backfill pulling expanded recent IOCs across all Layer-A feeds."""
    global MAX_AUTO_VERIFY_PER_SOURCE
    target_hub = hub or MAISPHubEngine()
    _SYNC_BATCH_AUTO_VERIFIED.clear()
    prev_cap = MAX_AUTO_VERIFY_PER_SOURCE
    MAX_AUTO_VERIFY_PER_SOURCE = 200
    results: dict[str, Any] = {}
    try:
        jobs = [
            ("cisa_kev", lambda h: sync_cisa_kev(h, limit=120)),
            ("feodotracker", lambda h: sync_feodo_tracker(h, limit=40)),
            ("spamhaus_drop", lambda h: sync_spamhaus_drop(h)),
            ("mitre_atlas", lambda h: sync_mitre_atlas_cases(h, limit=60)),
            ("ghsa_ai", lambda h: sync_ghsa_ai_advisories(h, limit=40)),
            ("threatfox", lambda h: sync_threatfox_optional(h, limit=60, days=7)),
            ("urlhaus", lambda h: sync_urlhaus_optional(h, limit=45)),
            ("malwarebazaar", lambda h: sync_malwarebazaar_optional(h, limit=45)),
            ("sslbl", lambda h: sync_sslbl(h)),
            ("openphish", lambda h: sync_openphish(h)),
            ("cinsscore", lambda h: sync_cinsscore(h)),
            ("emerging_threats", lambda h: sync_emerging_threats(h)),
            ("digitalside", lambda h: sync_digitalside_threatintel(h, limit=20)),
        ]
        for name, fn in jobs:
            try:
                n = fn(target_hub)
                results[name] = {"ok": True, "synced": n}
            except Exception as exc:
                results[name] = {"ok": False, "error": str(exc)[:160], "synced": 0}
    finally:
        MAX_AUTO_VERIFY_PER_SOURCE = prev_cap
    summary = {
        "ran": True,
        "mode": "backfill",
        "last_run_at": int(time.time()),
        "total_synced": sum(int(v.get("synced") or 0) for v in results.values()),
        "sources": results,
    }
    _LAST_RUN_SUMMARY.clear()
    _LAST_RUN_SUMMARY.update(summary)
    return summary


def get_sync_worker_status() -> dict[str, Any]:
    return dict(_LAST_RUN_SUMMARY)


async def maisp_background_sync_loop() -> None:
    """Async background loop for Starlette lifespan (initial sync after 15s, then every N hours).

    Automatically runs a one-time expanded Layer-A backfill on startup if the hub has < 250 verified records.
    """
    if os.environ.get("MAISP_SYNC_ENABLED", "true").strip().lower() in ("0", "false", "no"):
        return
    interval_h = max(1, int(os.environ.get("MAISP_SYNC_INTERVAL_HOURS", str(DEFAULT_INTERVAL_HOURS))))
    await asyncio.sleep(15)
    first_run = True
    while True:
        try:
            if first_run:
                first_run = False
                hub = MAISPHubEngine()
                verified_cnt = len((hub.get_verified_feed(limit=300) or {}).get("records") or [])
                if verified_cnt < 250 or os.environ.get("MAITX_FORCE_BACKFILL", "").strip().lower() in ("1", "true", "yes"):
                    await asyncio.to_thread(run_layer_a_backfill, hub)
                else:
                    await asyncio.to_thread(run_layer_a_sync_once, hub)
            else:
                await asyncio.to_thread(run_layer_a_sync_once)
        except Exception:
            pass
        await asyncio.sleep(interval_h * 3600)
