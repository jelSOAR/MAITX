"""MAISP Standalone Node â€” Self-Hosted Malware & AI Attack Info Sharing Platform.

Runs the full plain-English `maisp/1.0` web portal and API (TAXII 2.1 for Microsoft Sentinel,
STIX 2.1, PAN-OS/FortiGate EDL, CSV, Sigma YAML, Sentinel KQL, offline .kpkg export) with:
  - Local login gate (/login) with PBKDF2-SHA256 salted passwords & signed HttpOnly sessions
  - 3-tier RBAC: user (read-only), editor (submit/corroborate/review queue/sync), admin (users/SSO/settings)
  - RFC 6238 TOTP MFA (Authenticator app) + Enterprise SAML 2.0 & OIDC SSO
  - Configurable Upstream/Peer Sync (pull-only, bidirectional, or air-gapped)
"""
from __future__ import annotations

import asyncio
import csv
import datetime
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager
from pathlib import Path

_data_dir = os.environ.get("MAITX_DATA_DIR") or os.environ.get("MAISP_DATA_DIR") or os.environ.get("JELSOAR_DATA_DIR") or str(Path.cwd() / "data")
os.environ["JELSOAR_DATA_DIR"] = _data_dir
Path(_data_dir).mkdir(parents=True, exist_ok=True)


from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from maitx import __version__ as MAITX_VERSION
from maitx.hub import GLOBAL_RATE_LIMITER, MAISPHubEngine
from maitx.v1 import (
    STIX_MEDIA_TYPE,
    TAXII_MEDIA_TYPE,
    check_indicators_bulk_v1,
    check_indicators_v1,
    corroborate_threat_v1,
    export_csv,
    export_edl,
    export_rss,
    export_sentinel_kql,
    export_sigma_yaml,
    export_stix2_bundle,
    find_related_threats,
    format_maisp_v1_record,
    list_v1_threats,
    scrub_preview_v1,
    taxii2_api_root,
    taxii2_collection_objects,
    taxii2_collections,
    taxii2_discovery,
)
from maitx.auth import MAISPAuthStore, ROLE_RANK, SESSION_COOKIE, SESSION_TTL_SECONDS

TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "portal.html"
LOGIN_TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "login.html"
MAISP_API_KEY = (os.environ.get("MAISP_API_KEY") or "").strip()

_hub: MAISPHubEngine | None = None
_auth: MAISPAuthStore | None = None


def _get_hub() -> MAISPHubEngine:
    global _hub
    if _hub is None:
        _hub = MAISPHubEngine()
    return _hub


def _get_auth() -> MAISPAuthStore:
    global _auth
    if _auth is None:
        _auth = MAISPAuthStore(Path(_data_dir))
    return _auth


def _current_user(request: Request) -> dict | None:
    token = request.cookies.get(SESSION_COOKIE) or ""
    return _get_auth().verify_session_token(token)


# API keys are strictly scoped to Read (user) or Read/Write (editor); admin actions require an authenticated admin session
_API_SCOPE_TO_ROLE = {"read_only": "user", "read_write": "editor"}


def _resolve_api_key(request: Request) -> dict | None:
    hdr = (request.headers.get("x-api-key") or "").strip()
    auth = (request.headers.get("authorization") or "").strip()
    bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    candidate = hdr or bearer
    if not candidate:
        return None
    if MAISP_API_KEY and candidate == MAISP_API_KEY:
        return {"id": 0, "name": "env-api-key", "scope": "read_write", "issued_by": "env"}
    return _get_auth().verify_api_key(candidate)


def _has_valid_api_key(request: Request) -> bool:
    return _resolve_api_key(request) is not None


def _require_role(request: Request, min_role: str = "user") -> tuple[dict | None, JSONResponse | None]:
    kinfo = _resolve_api_key(request)
    if kinfo is not None:
        scope = kinfo.get("scope") or "read_only"
        mapped_role = _API_SCOPE_TO_ROLE.get(scope, "user")
        if ROLE_RANK.get(mapped_role, 0) < ROLE_RANK.get(min_role, 1):
            req_scope = "admin" if min_role == "admin" else ("read_write" if min_role == "editor" else "read_only")
            return None, JSONResponse(
                {"error": f"API key permission '{scope}' is insufficient for this endpoint; requires '{req_scope}' or higher."},
                status_code=403,
            )
        return {"id": 0, "email": f"apikey:{kinfo.get('name', 'key')}", "display_name": kinfo.get("name", "API Key"), "role": mapped_role, "mfa_enabled": False}, None
    user = _current_user(request)
    if not user:
        return None, JSONResponse({"error": "Authentication required."}, status_code=401)
    if ROLE_RANK.get(user.get("role", ""), 0) < ROLE_RANK.get(min_role, 1):
        return None, JSONResponse({"error": f"Insufficient permissions. Requires '{min_role}' role or higher."}, status_code=403)
    return user, None


def _set_session_cookie(response: Response, token: str, request: Request) -> None:
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_https,
        path="/",
    )


def _iso_utc(ts: int) -> str:
    return datetime.datetime.fromtimestamp(int(ts), tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append_time_window(url: str, since_ts: int, until_ts: int) -> str:
    parsed = urllib.parse.urlsplit(url)
    qs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    params = dict(qs)
    if since_ts > 0:
        # 5-second overlap prevents missing records committed mid-sync; dedup handles overlaps cleanly
        params["since"] = _iso_utc(max(1, since_ts - 5))
    params["until"] = _iso_utc(until_ts)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(params), parsed.fragment))


def _normalize_sync_record(rec: dict) -> dict:
    """Normalize either a maitx/1.0 threat record or a legacy hub record into hub.submit_upstream() shape."""
    mitre = rec.get("mitre") if isinstance(rec.get("mitre"), dict) else {}
    return {
        "title": rec.get("title") or "",
        "threat_class": rec.get("threat_class") or rec.get("category") or "malware",
        "severity": rec.get("severity") or "medium",
        "tlp": rec.get("tlp") or "TLP:CLEAR",
        "summary": rec.get("summary") or rec.get("what_happened") or "",
        "iocs": rec.get("iocs") if isinstance(rec.get("iocs"), list) else (rec.get("indicators") or []),
        "mitre_attack": rec.get("mitre_attack") or mitre.get("attack") or [],
        "mitre_atlas": rec.get("mitre_atlas") or mitre.get("atlas") or [],
        "detection_rules": rec.get("detection_rules") or rec.get("detect") or "",
        "containment_playbook": rec.get("containment_playbook") or rec.get("respond") or "",
    }


_ALWAYS_BLOCKED_METADATA_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}


def _validate_outbound_url(url: str) -> tuple[bool, str]:
    """SSRF defense for standalone outbound connectors & peer sync URLs."""
    try:
        parsed = urllib.parse.urlsplit((url or "").strip())
    except Exception:
        return False, "Malformed URL"
    if parsed.scheme not in ("http", "https"):
        return False, f"Blocked non-HTTP(S) scheme: {parsed.scheme}"
    host = (parsed.hostname or "").strip().lower().strip(".")
    if not host:
        return False, "Missing hostname"
    if host in _ALWAYS_BLOCKED_METADATA_HOSTS or host.startswith("169.254."):
        return False, f"Blocked cloud metadata target: {host}"
    allow_private = os.environ.get("MAITX_ALLOW_PRIVATE_PEERS", "false").lower() in ("1", "true", "yes")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except Exception as exc:
        return False, f"DNS resolution failed for {host}: {exc}"
    for _fam, _st, _pr, _cn, sockaddr in infos:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            return False, f"Blocked link-local/multicast target IP: {ip_str}"
        if not allow_private and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved):
            return False, f"Blocked private/loopback SSRF target IP: {ip_str} (set MAITX_ALLOW_PRIVATE_PEERS=true for internal peers)"
    return True, "ok"


def _sync_single_peer(peer: dict, full: bool = False) -> dict:
    """Run watermark-delta sync for a single configured MAITX Hub/Peer connection."""
    auth = _get_auth()
    cfg = auth.get_admin_settings()
    if cfg.get("sharing_mode") == "airgapped":
        return {"ok": True, "imported": 0, "mode": "airgapped", "message": "Global air-gapped mode enabled; sync skipped."}
    sdir = peer.get("sync_direction") or "pull_only"
    if sdir == "disabled":
        return {"ok": True, "imported": 0, "mode": "disabled", "message": "Sync disabled for this connection."}
    if sdir == "push_only":
        return {"ok": True, "imported": 0, "mode": "push_only", "message": "Outbound-only direction; inbound pull skipped."}
    base_url = (peer.get("url") or "").strip()
    ok_ssrf, ssrf_err = _validate_outbound_url(base_url)
    if not ok_ssrf:
        auth.record_peer_sync(peer["id"], f"Blocked: {ssrf_err}", 0)
        return {"ok": False, "imported": 0, "error": f"SSRF guard blocked ({ssrf_err})"}
    hub = _get_hub()
    sync_until = int(time.time())
    prev_sync = 0 if full else int(peer.get("last_sync_at") or 0)
    mode = "full_bootstrap" if prev_sync <= 0 else "delta"
    url = _append_time_window(base_url, prev_sync, sync_until)
    headers = {"User-Agent": "MAITX-Standalone/1.0"}
    if peer.get("api_key"):
        headers["X-API-Key"] = peer["api_key"]
    imported = 0
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        records = data.get("threats") or data.get("records") or []
        for rec in records:
            if isinstance(rec, dict) and rec.get("title"):
                norm = _normalize_sync_record(rec)
                res = hub.submit_upstream(norm, org_identity=f"peer:{peer['name']}", can_promote=True, auto_verify=True)
                rid = res.get("id")
                if rid and res.get("status") != "verified":
                    hub.set_status(int(rid), "verified")
                imported += 1
        # Pull and apply revocation tombstones so poisoned IOCs purged on the hub are automatically purged locally
        rev_applied = 0
        if "/threats" in base_url:
            rev_base = base_url.rsplit("/threats", 1)[0] + "/revocations"
            rev_url = _append_time_window(rev_base, prev_sync, sync_until) if prev_sync > 0 else rev_base
            ok_rev_ssrf, _ = _validate_outbound_url(rev_url)
            if ok_rev_ssrf:
                try:
                    rev_req = urllib.request.Request(rev_url, headers=headers)
                    with urllib.request.urlopen(rev_req, timeout=15) as rresp:
                        rdata = json.loads(rresp.read().decode("utf-8", errors="replace"))
                    revs = rdata.get("revocations") or []
                    if revs:
                        rres = hub.apply_revocations(revs)
                        rev_applied = int(rres.get("revocations_processed") or 0)
                except Exception:
                    pass
        status_note = f"OK ({mode}: +{imported}" + (f", -{rev_applied} revoked)" if rev_applied else ")")
        auth.record_peer_sync(peer["id"], status_note, imported, sync_ts=sync_until)
        return {
            "ok": True,
            "mode": mode,
            "peer": peer["name"],
            "since": _iso_utc(prev_sync) if prev_sync > 0 else None,
            "until": _iso_utc(sync_until),
            "imported": imported,
            "revocations_applied": rev_applied,
            "synced_at": sync_until,
        }
    except Exception as exc:
        auth.record_peer_sync(peer["id"], f"Error: {exc}", 0)
        return {"ok": False, "imported": 0, "error": str(exc)}


def _sync_from_feeds(full: bool = False) -> dict:
    """Sync all enabled MAITX peers that allow inbound pull."""
    auth = _get_auth()
    cfg = auth.get_admin_settings()
    if cfg.get("sharing_mode") == "airgapped":
        return {"ok": True, "imported": 0, "mode": "airgapped", "message": "Air-gapped mode enabled; external sync skipped."}
    peers = [p for p in auth.list_peers(include_secret=True) if p.get("enabled") and p.get("sync_direction") in ("pull_only", "bidirectional")]
    total_imported = 0
    errors = []
    modes = []
    for p in peers:
        r = _sync_single_peer(p, full=full)
        total_imported += int(r.get("imported") or 0)
        if r.get("mode"):
            modes.append(r["mode"])
        if not r.get("ok") and r.get("error"):
            errors.append(f"{p['name']}: {r['error']}")
    now = int(time.time())
    if not errors and peers:
        auth.set_setting("last_sync_at", str(now))
        auth.set_setting("last_sync_count", str(total_imported))
    return {
        "ok": len(errors) == 0,
        "mode": modes[0] if modes else "delta",
        "imported": total_imported,
        "synced_at": now,
        "sources": len(peers),
        "errors": errors,
    }


def _connection_is_due(conn: dict, now_ts: int, now_hhmm: str) -> bool:
    """Evaluate whether an individual peer or external connector is due to sync now."""
    if not conn.get("enabled"):
        return False
    sdir = conn.get("sync_direction") or "pull_only"
    if sdir not in ("pull_only", "bidirectional"):
        return False
    last_ts = int(conn.get("last_sync_at") or 0)
    times_str = (conn.get("sync_times") or "").strip()
    if times_str:
        slots = [t.strip() for t in times_str.split(",") if t.strip()]
        return now_hhmm in slots and (now_ts - last_ts) >= 90
    hrs = int(conn.get("sync_interval_hours") or 0)
    if hrs <= 0:
        return False
    return (now_ts - last_ts) >= (hrs * 3600)


async def _recurring_sync_loop() -> None:
    """Per-connection watermark-delta sync scheduler checking each MAITX peer & external connector independently."""
    startup_flag = (
        os.environ.get("MAITX_SYNC_ON_STARTUP")
        or os.environ.get("MAISP_SYNC_ON_STARTUP")
        or "false"
    ).lower() in ("1", "true", "yes")
    if startup_flag:
        try:
            res = await asyncio.to_thread(_sync_from_feeds)
            print(f"[MAITX] Startup {res.get('mode')} sync imported {res.get('imported', 0)} records.", flush=True)
        except Exception as exc:
            print(f"[MAITX] Startup sync error: {exc}", flush=True)

    while True:
        await asyncio.sleep(60)
        try:
            auth = _get_auth()
            if auth.get_admin_settings().get("sharing_mode") == "airgapped":
                continue
            now_dt = datetime.datetime.now(datetime.timezone.utc)
            now_ts = int(now_dt.timestamp())
            now_hhmm = now_dt.strftime("%H:%M")

            for peer in auth.list_peers(include_secret=True):
                if _connection_is_due(peer, now_ts, now_hhmm):
                    res = await asyncio.to_thread(_sync_single_peer, peer)
                    print(f"[MAITX] Scheduled peer sync '{peer['name']}': imported {res.get('imported', 0)}", flush=True)

            for conn in auth.list_connectors(include_secret=True):
                if _connection_is_due(conn, now_ts, now_hhmm):
                    res = await asyncio.to_thread(_pull_external_connector, conn, 15)
                    print(f"[MAITX] Scheduled connector sync '{conn['name']}': imported {res.get('imported', 0)}", flush=True)
        except Exception as exc:
            print(f"[MAITX] Scheduled sync tick error: {exc}", flush=True)


@asynccontextmanager
async def lifespan(_app: Starlette):
    _get_hub()
    _get_auth()
    sync_task = asyncio.create_task(_recurring_sync_loop())
    try:
        yield
    finally:
        sync_task.cancel()


# --- Pages ---
async def healthz(_request: Request):
    return JSONResponse({"status": "ok", "service": "maitx-standalone", "version": MAITX_VERSION, "schema": "maitx/1.0"})


async def login_page(request: Request):
    if _current_user(request):
        return RedirectResponse("/", status_code=302)
    if not LOGIN_TEMPLATE_PATH.exists():
        return PlainTextResponse("Login template missing.", status_code=500)
    return HTMLResponse(LOGIN_TEMPLATE_PATH.read_text(encoding="utf-8"))


async def portal_page(request: Request):
    cfg = _get_auth().get_public_sso_config()
    if cfg.get("require_login") and not _current_user(request):
        return RedirectResponse("/login", status_code=302)
    if not TEMPLATE_PATH.exists():
        return PlainTextResponse("MAISP portal template not found.", status_code=500)
    return HTMLResponse(TEMPLATE_PATH.read_text(encoding="utf-8"))


# --- Auth, MFA & SSO Endpoints ---
async def ep_auth_config(_request: Request):
    return JSONResponse(_get_auth().get_public_sso_config())


async def ep_node_info(request: Request):
    auth = _get_auth()
    user = _current_user(request)
    cfg = auth.get_admin_settings()
    return JSONResponse({
        "mode": "standalone",
        "version": MAITX_VERSION,
        "authenticated": bool(user),
        "user": user,
        "require_login": cfg["require_login"],
        "sharing_mode": cfg["sharing_mode"],
        "last_sync_at": cfg["last_sync_at"],
        "last_sync_count": cfg["last_sync_count"],
        "saml_enabled": cfg["saml_enabled"],
        "oidc_enabled": cfg["oidc_enabled"],
    })


async def ep_auth_login(request: Request):
    peer_ip = request.client.host if request.client else "unknown"
    ok_ip, retry_ip = GLOBAL_RATE_LIMITER.allow(f"standalone_login_ip:{peer_ip}", 10, 900)
    if not ok_ip:
        return JSONResponse(
            {"ok": False, "error": f"Too many login attempts. Try again in {retry_ip}s."},
            status_code=429,
            headers={"Retry-After": str(retry_ip)},
        )
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid JSON body."}, status_code=400)
    email = str(body.get("email") or "").strip().lower()
    if email:
        ok_em, retry_em = GLOBAL_RATE_LIMITER.allow(f"standalone_login_em:{email}", 10, 900)
        if not ok_em:
            return JSONResponse(
                {"ok": False, "error": f"Too many login attempts for this account. Try again in {retry_em}s."},
                status_code=429,
                headers={"Retry-After": str(retry_em)},
            )
    res = _get_auth().authenticate(
        email,
        str(body.get("password") or ""),
        str(body.get("totp_code") or ""),
    )
    if not res.get("ok"):
        return JSONResponse(res, status_code=401)
    resp = JSONResponse({"ok": True, "user": res["user"]})
    _set_session_cookie(resp, res["token"], request)
    return resp


async def ep_auth_logout(_request: Request):
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


async def ep_auth_me(request: Request):
    user = _current_user(request)
    if not user:
        return JSONResponse({"authenticated": False, "user": None}, status_code=401)
    return JSONResponse({"authenticated": True, "user": user})


async def ep_mfa_setup(request: Request):
    user, err = _require_role(request, "user")
    if err:
        return err
    return JSONResponse(_get_auth().begin_mfa_setup(int(user["id"])))


async def ep_mfa_verify(request: Request):
    user, err = _require_role(request, "user")
    if err:
        return err
    body = await request.json()
    res = _get_auth().confirm_mfa_setup(int(user["id"]), str(body.get("code") or ""))
    return JSONResponse(res, status_code=200 if res.get("ok") else 400)


async def ep_mfa_disable(request: Request):
    user, err = _require_role(request, "user")
    if err:
        return err
    return JSONResponse(_get_auth().disable_mfa(int(user["id"])))


async def ep_saml_metadata(request: Request):
    xml = _get_auth().build_saml_sp_metadata(str(request.base_url))
    return Response(content=xml, media_type="application/samlmetadata+xml")


async def ep_saml_login(request: Request):
    url = _get_auth().build_saml_login_url(str(request.base_url))
    if not url:
        return PlainTextResponse("SAML 2.0 SSO is not configured.", status_code=400)
    return RedirectResponse(url, status_code=302)


async def ep_saml_acs(request: Request):
    form = await request.form()
    saml_resp = str(form.get("SAMLResponse") or "")
    res = _get_auth().process_saml_acs(saml_resp)
    if not res.get("ok"):
        return JSONResponse(res, status_code=401)
    resp = RedirectResponse("/", status_code=302)
    _set_session_cookie(resp, res["token"], request)
    return resp


async def ep_oidc_login(request: Request):
    url = _get_auth().build_oidc_login_url(str(request.base_url))
    if not url:
        return PlainTextResponse("OIDC SSO is not configured.", status_code=400)
    return RedirectResponse(url, status_code=302)


async def ep_oidc_callback(request: Request):
    code = request.query_params.get("code") or ""
    if not code:
        return PlainTextResponse("Missing OIDC authorization code.", status_code=400)
    return PlainTextResponse(
        "OIDC callback received. Configure your IdP token endpoint exchange for production OIDC SSO.",
        status_code=200,
    )


# --- Admin: Users & Settings ---
async def ep_admin_list_users(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    return JSONResponse({"users": _get_auth().list_users()})


async def ep_admin_create_user(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    body = await request.json()
    res = _get_auth().create_user(
        email=str(body.get("email") or ""),
        password=str(body.get("password") or ""),
        role=str(body.get("role") or "user"),
        display_name=str(body.get("display_name") or ""),
    )
    return JSONResponse(res, status_code=201 if res.get("ok") else 400)


async def ep_admin_update_user(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    uid = int(request.path_params["uid"])
    body = await request.json()
    res = _get_auth().update_user(uid, body if isinstance(body, dict) else {})
    return JSONResponse(res, status_code=200 if res.get("ok") else 400)


async def ep_admin_delete_user(request: Request):
    acting, err = _require_role(request, "admin")
    if err:
        return err
    uid = int(request.path_params["uid"])
    res = _get_auth().delete_user(uid, acting_user_id=int(acting["id"]))
    return JSONResponse(res, status_code=200 if res.get("ok") else 400)


async def ep_admin_get_settings(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    return JSONResponse(_get_auth().get_admin_settings())


async def ep_admin_put_settings(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    body = await request.json()
    updated = _get_auth().update_admin_settings(body if isinstance(body, dict) else {})
    return JSONResponse({"ok": True, "settings": updated})


async def ep_admin_list_api_keys(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    return JSONResponse({"keys": _get_auth().list_api_keys()})


async def ep_admin_issue_api_key(request: Request):
    acting, err = _require_role(request, "admin")
    if err:
        return err
    body = await request.json()
    res = _get_auth().issue_api_key(
        name=str(body.get("name") or ""),
        issued_by=str(acting.get("email") or "admin"),
        scope=str(body.get("scope") or "read_only"),
    )
    return JSONResponse(res, status_code=201 if res.get("ok") else 400)


async def ep_admin_update_api_key(request: Request):
    acting, err = _require_role(request, "admin")
    if err:
        return err
    kid = int(request.path_params["kid"])
    body = await request.json()
    res = _get_auth().update_api_key(
        kid,
        name=body.get("name") if "name" in body else None,
        scope=body.get("scope") if "scope" in body else None,
        updated_by=str(acting.get("email") or "admin"),
    )
    return JSONResponse(res, status_code=200 if res.get("ok") else 400)


async def ep_admin_revoke_api_key(request: Request):
    acting, err = _require_role(request, "admin")
    if err:
        return err
    kid = int(request.path_params["kid"])
    permanent = (request.query_params.get("permanent") or "").lower() in ("1", "true", "yes")
    if permanent:
        res = _get_auth().delete_api_key(kid)
    else:
        res = _get_auth().revoke_api_key(kid, revoked_by=str(acting.get("email") or "admin"))
    return JSONResponse(res, status_code=200 if res.get("ok") else 404)


# --- Admin: Version & Update Management (Online + Air-Gapped Offline Upload) ---
def _fetch_remote_maitx_version() -> dict:
    url = os.environ.get("MAITX_UPDATE_CHECK_URL", "https://raw.githubusercontent.com/jelsoar/MAITX/main/pyproject.toml").strip()
    ok_ssrf, ssrf_err = _validate_outbound_url(url)
    if not ok_ssrf:
        return {"ok": False, "error": f"SSRF guard blocked update URL: {ssrf_err}"}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"MAITX-Updater/{MAITX_VERSION}"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            txt = resp.read().decode("utf-8", errors="replace")
        m = re.search(r'^version\s*=\s*"([^"]+)"', txt, flags=re.M)
        latest = m.group(1).strip() if m else MAITX_VERSION
        now = int(time.time())
        auth = _get_auth()
        auth.set_setting("last_update_check_at", str(now))
        auth.set_setting("latest_available_version", latest)
        return {
            "ok": True,
            "current_version": MAITX_VERSION,
            "latest_version": latest,
            "update_available": latest != MAITX_VERSION,
            "checked_at": now,
        }
    except Exception as exc:
        return {"ok": False, "error": f"Update check failed: {exc}"}


async def ep_admin_update_status(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    cfg = _get_auth().get_admin_settings()
    latest = cfg.get("latest_available_version") or MAITX_VERSION
    return JSONResponse({
        "ok": True,
        "current_version": MAITX_VERSION,
        "latest_version": latest,
        "update_available": bool(latest and latest != MAITX_VERSION),
        "last_checked_at": cfg.get("last_update_check_at") or 0,
        "check_frequency": cfg.get("update_check_frequency") or "daily",
        "check_time": cfg.get("update_check_time") or "03:00",
        "check_dow": cfg.get("update_check_dow", 0),
        "check_dom": cfg.get("update_check_dom", 1),
        "auto_update_enabled": bool(cfg.get("auto_update_enabled")),
        "airgapped": cfg.get("sharing_mode") == "airgapped",
    })


async def ep_admin_update_check(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    if _get_auth().get_admin_settings().get("sharing_mode") == "airgapped":
        return JSONResponse({"ok": False, "error": "Air-gapped mode is enabled. Upload an offline update package (.whl or .tar.gz) instead."}, status_code=400)
    res = await asyncio.to_thread(_fetch_remote_maitx_version)
    return JSONResponse(res, status_code=200 if res.get("ok") else 502)


def _run_pip_install_target(target: str) -> dict:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", "--upgrade", target],
            capture_output=True,
            text=True,
            timeout=120,
        )
        out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "output": out.strip()[-1200:],
            "restart_required": proc.returncode == 0,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


async def ep_admin_update_apply(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    if _get_auth().get_admin_settings().get("sharing_mode") == "airgapped":
        return JSONResponse({"ok": False, "error": "Air-gapped mode is enabled. Use offline update upload instead."}, status_code=400)
    pkg_url = os.environ.get("MAITX_UPDATE_TARBALL_URL", "https://github.com/jelsoar/MAITX/archive/refs/heads/main.tar.gz").strip()
    ok_ssrf, ssrf_err = _validate_outbound_url(pkg_url)
    if not ok_ssrf:
        return JSONResponse({"ok": False, "error": f"SSRF guard blocked update URL: {ssrf_err}"}, status_code=400)
    res = await asyncio.to_thread(_run_pip_install_target, pkg_url)
    return JSONResponse(res, status_code=200 if res.get("ok") else 500)


async def ep_admin_update_upload(request: Request):
    """Air-gapped offline MAITX update installer accepting a .whl or .tar.gz release file."""
    _u, err = _require_role(request, "admin")
    if err:
        return err
    form = await request.form()
    up = form.get("file")
    if not up or not hasattr(up, "filename"):
        return JSONResponse({"ok": False, "error": "Select a MAITX .whl or .tar.gz release archive to upload."}, status_code=400)
    fname = Path(str(up.filename)).name
    if not (fname.endswith(".whl") or fname.endswith(".tar.gz") or fname.endswith(".tgz")):
        return JSONResponse({"ok": False, "error": "Unsupported file type. Upload a MAITX .whl or .tar.gz package."}, status_code=400)
    raw = await up.read()
    if not raw or len(raw) > MAX_STANDALONE_BODY_BYTES:
        return JSONResponse({"ok": False, "error": "Update file is empty or exceeds maximum allowed size (5 MB)."}, status_code=400)
    td = Path(tempfile.mkdtemp(prefix="maitx_upd_"))
    pkg_path = td / fname
    try:
        pkg_path.write_bytes(raw)
        res = await asyncio.to_thread(_run_pip_install_target, str(pkg_path))
        res["filename"] = fname
        return JSONResponse(res, status_code=200 if res.get("ok") else 500)
    finally:
        try:
            pkg_path.unlink(missing_ok=True)
            td.rmdir()
        except Exception:
            pass


# --- Outbound External API Connectors (URLhaus, VirusTotal, OTX, CISA KEV, etc.) ---
def _build_outbound_request(conn: dict) -> urllib.request.Request:
    url = conn["base_url"]
    ok_ssrf, ssrf_err = _validate_outbound_url(url)
    if not ok_ssrf:
        raise ValueError(f"SSRF guard blocked connector URL: {ssrf_err}")
    headers = {"User-Agent": "MAITX-Connector/1.0", "Accept": "application/json, text/csv, text/plain, */*"}
    auth_type = conn.get("auth_type") or "none"
    api_key = conn.get("api_key") or ""
    hdr_name = conn.get("auth_header_name") or "X-API-Key"
    if api_key:
        if auth_type == "bearer":
            headers["Authorization"] = f"Bearer {api_key}"
        elif auth_type == "header":
            headers[hdr_name] = api_key
        elif auth_type == "query_param":
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.quote(hdr_name)}={urllib.parse.quote(api_key)}"
    return urllib.request.Request(url, headers=headers)


def _pull_external_connector(conn: dict, limit: int = 15) -> dict:
    provider = (conn.get("provider") or "custom_rest").lower()
    hub = _get_hub()
    req = _build_outbound_request(conn)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            http_status = resp.status
            raw_text = resp.read().decode("utf-8", errors="replace")
    except Exception as exc:
        _get_auth().record_connector_sync(conn["id"], f"Error: {exc}", 0)
        return {"ok": False, "error": str(exc), "imported": 0}

    imported = 0
    if provider == "urlhaus":
        # Parse abuse.ch URLhaus recent CSV (grouped by malware tag/threat)
        grouped: dict[str, list[str]] = {}
        reader = csv.reader(io.StringIO(raw_text))
        for row in reader:
            if not row or row[0].startswith("#") or len(row) < 7:
                continue
            url_val = row[2].strip()
            threat_lbl = (row[5] or "malware_download").strip()
            tags = [t.strip() for t in (row[6] or "").split(",") if t.strip()]
            family = tags[0] if tags else threat_lbl
            grouped.setdefault(family, [])
            if url_val and len(grouped[family]) < 6:
                grouped[family].append(url_val)
            if len(grouped) >= limit:
                break
        for family, urls in list(grouped.items())[:limit]:
            res = hub.submit_upstream({
                "title": f"URLhaus Active Malware Distribution: {family}",
                "threat_class": "malware",
                "severity": "high",
                "tlp": "TLP:CLEAR",
                "summary": f"Active malicious payload URLs observed by abuse.ch URLhaus tagged '{family}'.",
                "iocs": [{"type": "url", "value": u} for u in urls],
                "mitre_attack": ["T1105", "T1071.001"],
                "containment_playbook": "Block listed URLs/domains at web proxy and firewall EDL; inspect endpoints for payload execution.",
            }, org_identity=f"connector:urlhaus:{conn['id']}")
            rid = (res.get("record") or {}).get("id")
            if rid:
                hub.set_status(int(rid), "verified")
                imported += 1

    elif provider == "feodotracker":
        data = json.loads(raw_text)
        grouped_ip: dict[str, list[str]] = {}
        for item in (data if isinstance(data, list) else []):
            fam = str(item.get("malware") or "Botnet-C2").strip()
            ip = str(item.get("ip_address") or "").strip()
            if ip:
                grouped_ip.setdefault(fam, [])
                if ip not in grouped_ip[fam] and len(grouped_ip[fam]) < 8:
                    grouped_ip[fam].append(ip)
        for fam, ips in list(grouped_ip.items())[:limit]:
            res = hub.submit_upstream({
                "title": f"Feodo Tracker Botnet C2 Infrastructure: {fam}",
                "threat_class": "malware",
                "severity": "critical",
                "tlp": "TLP:CLEAR",
                "summary": f"Verified active {fam} botnet C2 server IPs published by abuse.ch Feodo Tracker.",
                "iocs": [{"type": "ip", "value": ip} for ip in ips],
                "mitre_attack": ["T1071", "T1573"],
                "containment_playbook": "Block C2 IP addresses at perimeter firewall EDL and hunt outbound flow logs for beaconing.",
            }, org_identity=f"connector:feodotracker:{conn['id']}")
            rid = (res.get("record") or {}).get("id")
            if rid:
                hub.set_status(int(rid), "verified")
                imported += 1

    elif provider == "cisa_kev":
        data = json.loads(raw_text)
        vulns = sorted(
            data.get("vulnerabilities") or [],
            key=lambda v: str(v.get("dateAdded") or ""),
            reverse=True,
        )[:limit]
        for v in vulns:
            cve = str(v.get("cveID") or "").strip()
            vendor = str(v.get("vendorProject") or "").strip()
            prod = str(v.get("product") or "").strip()
            if not cve:
                continue
            is_ransom = str(v.get("knownRansomwareCampaignUse") or "").lower() == "known"
            res = hub.submit_upstream({
                "title": f"{cve}: {vendor} {prod} Actively Exploited Vulnerability",
                "threat_class": "malware",
                "severity": "critical" if is_ransom else "high",
                "tlp": "TLP:CLEAR",
                "summary": str(v.get("shortDescription") or f"CISA KEV actively exploited vulnerability in {vendor} {prod}."),
                "iocs": [{"type": "cve", "value": cve}],
                "mitre_attack": ["T1190"],
                "containment_playbook": str(v.get("requiredAction") or "Apply vendor patch immediately per CISA KEV directive."),
            }, org_identity=f"connector:cisa_kev:{conn['id']}")
            rid = (res.get("record") or {}).get("id")
            if rid:
                hub.set_status(int(rid), "verified")
                imported += 1

    elif provider in ("alienvault_otx", "custom_rest"):
        try:
            data = json.loads(raw_text)
            items = data.get("results") or data.get("records") or data.get("threats") or (data if isinstance(data, list) else [])
            for item in items[:limit]:
                if not isinstance(item, dict):
                    continue
                title = str(item.get("name") or item.get("title") or "").strip()
                if not title:
                    continue
                raw_iocs = item.get("indicators") or item.get("iocs") or []
                norm_iocs = []
                for ind in raw_iocs[:10]:
                    if isinstance(ind, dict) and (ind.get("indicator") or ind.get("value")):
                        norm_iocs.append({"type": str(ind.get("type") or "indicator").lower(), "value": str(ind.get("indicator") or ind.get("value"))})
                res = hub.submit_upstream({
                    "title": title,
                    "threat_class": str(item.get("threat_class") or "malware"),
                    "severity": str(item.get("severity") or "high"),
                    "tlp": "TLP:GREEN",
                    "summary": str(item.get("description") or item.get("summary") or f"Imported via {conn['name']}."),
                    "iocs": norm_iocs,
                    "mitre_attack": item.get("mitre_attack") or [],
                }, org_identity=f"connector:{provider}:{conn['id']}")
                rid = (res.get("record") or {}).get("id")
                if rid:
                    hub.set_status(int(rid), "verified")
                    imported += 1
        except Exception:
            pass

    status_msg = f"HTTP {http_status} OK ({imported} threats imported)" if imported else f"HTTP {http_status} Connected (ready for lookups)"
    _get_auth().record_connector_sync(conn["id"], status_msg, imported)
    return {"ok": True, "http_status": http_status, "imported": imported, "status": status_msg}


# --- MAITX Hub & Peer Connections Endpoints ---
async def ep_list_peers(request: Request):
    _u, err = _require_role(request, "user")
    if err:
        return err
    return JSONResponse({"peers": _get_auth().list_peers()})


async def ep_create_peer(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    body = await request.json()
    res = _get_auth().create_peer(body if isinstance(body, dict) else {})
    return JSONResponse(res, status_code=201 if res.get("ok") else 400)


async def ep_update_peer(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    pid = int(request.path_params["pid"])
    body = await request.json()
    res = _get_auth().update_peer(pid, body if isinstance(body, dict) else {})
    return JSONResponse(res, status_code=200 if res.get("ok") else 400)


async def ep_delete_peer(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    pid = int(request.path_params["pid"])
    res = _get_auth().delete_peer(pid)
    return JSONResponse(res, status_code=200 if res.get("ok") else 404)


async def ep_sync_peer(request: Request):
    _u, err = _require_role(request, "editor")
    if err:
        return err
    pid = int(request.path_params["pid"])
    peer = _get_auth().get_peer(pid, include_secret=True)
    if not peer:
        return JSONResponse({"ok": False, "error": "MAITX peer not found."}, status_code=404)
    res = await asyncio.to_thread(_sync_single_peer, peer)
    return JSONResponse(res, status_code=200 if res.get("ok") else 502)


async def ep_list_connectors(request: Request):
    _u, err = _require_role(request, "user")
    if err:
        return err
    return JSONResponse({"connectors": _get_auth().list_connectors()})


async def ep_create_connector(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    body = await request.json()
    res = _get_auth().create_connector(body if isinstance(body, dict) else {})
    return JSONResponse(res, status_code=201 if res.get("ok") else 400)


async def ep_update_connector(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    cid = int(request.path_params["cid"])
    body = await request.json()
    res = _get_auth().update_connector(cid, body if isinstance(body, dict) else {})
    return JSONResponse(res, status_code=200 if res.get("ok") else 404)


async def ep_delete_connector(request: Request):
    _u, err = _require_role(request, "admin")
    if err:
        return err
    cid = int(request.path_params["cid"])
    res = _get_auth().delete_connector(cid)
    return JSONResponse(res, status_code=200 if res.get("ok") else 404)


async def ep_sync_connector(request: Request):
    _u, err = _require_role(request, "editor")
    if err:
        return err
    cid = int(request.path_params["cid"])
    conn = _get_auth().get_connector(cid, include_secret=True)
    if not conn:
        return JSONResponse({"ok": False, "error": "Connector not found."}, status_code=404)
    res = _pull_external_connector(conn, limit=12)
    return JSONResponse(res, status_code=200 if res.get("ok") else 502)


# --- Local Queue & Sync (Editor+) ---
async def ep_queue_list(request: Request):
    _u, err = _require_role(request, "editor")
    if err:
        return err
    rows = _get_hub().list_queue("quarantine")
    return JSONResponse({"count": len(rows), "records": [format_maisp_v1_record(r) for r in rows]})


async def ep_queue_decide(request: Request):
    _u, err = _require_role(request, "editor")
    if err:
        return err
    rid = int(request.path_params["rid"])
    body = await request.json()
    decision = str(body.get("decision") or "").lower()
    if decision not in ("verified", "rejected"):
        return JSONResponse({"ok": False, "error": "Decision must be 'verified' or 'rejected'."}, status_code=400)
    updated = _get_hub().set_status(rid, decision)
    if not updated:
        return JSONResponse({"ok": False, "error": "Record not found."}, status_code=404)
    return JSONResponse({"ok": True, "record": format_maisp_v1_record(updated)})


async def ep_sync_now(request: Request):
    _u, err = _require_role(request, "editor")
    if err:
        return err
    return JSONResponse(_sync_from_feeds())


# --- Core MAISP v1 Threat & SIEM Endpoints ---
def _check_feed_read_access(request: Request) -> JSONResponse | None:
    cfg = _get_auth().get_admin_settings()
    if cfg.get("public_feeds"):
        return None
    _u, err = _require_role(request, "user")
    return err


async def ep_legacy_feed(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    max_tlp = request.query_params.get("max_tlp") or "TLP:GREEN"
    limit = int(request.query_params.get("limit", "250"))
    return JSONResponse(_get_hub().get_verified_feed(max_tlp=max_tlp, limit=limit))


async def ep_list_threats(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    q = request.query_params.get("q") or ""
    category = request.query_params.get("category") or request.query_params.get("class") or ""
    severity = request.query_params.get("severity") or ""
    since = request.query_params.get("since") or ""
    until = request.query_params.get("until") or ""
    include_q = (request.query_params.get("include_quarantine") or "").lower() in ("1", "true", "yes")
    return JSONResponse(
        list_v1_threats(_get_hub(), q=q, category=category, severity=severity, include_quarantine=include_q, since=since, until=until),
        headers={"Cache-Control": "public, max-age=300"},
    )


async def ep_related_threats(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    rid = int(request.path_params["record_id"])
    return JSONResponse({"ok": True, "record_id": rid, "related": find_related_threats(_get_hub(), rid)})


async def ep_append_indicators(request: Request):
    user, err = _require_role(request, "editor")
    if err:
        return err
    rid = int(request.path_params["record_id"])
    body = await request.json()
    raw_iocs = body.get("iocs") if isinstance(body, dict) else []
    if not isinstance(raw_iocs, list) or not raw_iocs:
        return JSONResponse({"ok": False, "error": "Provide at least one indicator."}, status_code=400)
    res = _get_hub().append_indicators(rid, raw_iocs, org_identity=str(user.get("email") or "editor"))
    return JSONResponse(res, status_code=200 if res.get("ok") else 404)


async def ep_submit_threat(request: Request):
    user, err = _require_role(request, "editor")
    if err:
        return err
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)
    org_id = str(payload.get("source_org") or user.get("email") or "standalone-contributor")
    auto_verify = os.environ.get("MAISP_AUTO_VERIFY", "false").lower() in ("1", "true", "yes")
    hub = _get_hub()
    res = hub.submit_upstream(payload, org_identity=org_id)
    if auto_verify and res.get("id") and res.get("status") != "verified":
        hub.set_status(int(res["id"]), "verified")
        res["status"] = "verified"
    return JSONResponse(res, status_code=201)


async def ep_corroborate(request: Request):
    user, err = _require_role(request, "editor")
    if err:
        return err
    record_id = int(request.path_params["record_id"])
    org_key = request.headers.get("x-maisp-org") or user.get("email") or "standalone-peer"
    res = corroborate_threat_v1(_get_hub(), record_id, org_key=org_key)
    return JSONResponse(res, status_code=200 if res.get("ok") else 404)


async def ep_check(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)
    indicators = payload.get("indicators") if isinstance(payload, dict) else []
    text = str(payload.get("text") or "") if isinstance(payload, dict) else ""
    if not isinstance(indicators, list):
        return JSONResponse({"error": "'indicators' must be a list of strings"}, status_code=400)
    return JSONResponse(check_indicators_v1(_get_hub(), [str(x) for x in indicators[:500]], text=text))


async def ep_check_bulk(request: Request):
    """Local-node high-throughput bulk IOC lookup (up to 10,000 IOCs/request, JSON or newline text/plain)."""
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    ctype = (request.headers.get("content-type") or "").lower()
    compact = (request.query_params.get("compact") or "").lower() in ("1", "true", "yes")
    indicators: list[str] = []
    if "text/plain" in ctype or "ndjson" in ctype:
        raw_txt = (await request.body()).decode("utf-8", errors="replace")
        indicators = [ln.strip() for ln in raw_txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    else:
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse({"error": "Invalid JSON body"}, status_code=400)
        if not isinstance(payload, dict) or not isinstance(payload.get("indicators"), list):
            return JSONResponse({"error": "Expected JSON object with 'indicators' array (or text/plain newline list)."}, status_code=400)
        indicators = [str(x) for x in payload["indicators"]]
        if "compact" in payload:
            compact = bool(payload.get("compact"))
    return JSONResponse(check_indicators_bulk_v1(_get_hub(), indicators, compact=compact, max_items=10000))


async def ep_scrub_preview(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON body"}, status_code=400)
    return JSONResponse(scrub_preview_v1(payload if isinstance(payload, dict) else {}))


async def ep_export_stix2(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    since = request.query_params.get("since") or ""
    until = request.query_params.get("until") or ""
    return Response(
        content=json.dumps(export_stix2_bundle(_get_hub(), since=since, until=until), indent=2),
        media_type=STIX_MEDIA_TYPE,
        headers={
            "Content-Disposition": 'attachment; filename="maitx-stix2.json"',
            "Cache-Control": "public, max-age=300",
        },
    )


async def ep_list_revocations(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    from maitx.v1 import _parse_ts
    since_raw = request.query_params.get("since") or ""
    since_ts = _parse_ts(since_raw) or 0
    revs = _get_hub().list_revocations(since_ts=since_ts)
    return JSONResponse({"ok": True, "count": len(revs), "revocations": revs})


async def ep_export_edl(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    ioc_type = request.query_params.get("type") or "all"
    since = request.query_params.get("since") or ""
    until = request.query_params.get("until") or ""
    max_age_raw = request.query_params.get("max_age_days")
    max_age_days = None
    if max_age_raw is not None and str(max_age_raw).strip() != "":
        try:
            max_age_days = max(0, int(max_age_raw))
        except ValueError:
            max_age_days = None
    return PlainTextResponse(
        export_edl(_get_hub(), ioc_type=ioc_type, since=since, until=until, max_age_days=max_age_days),
        headers={
            "Content-Disposition": f'attachment; filename="maitx-edl-{ioc_type}.txt"',
            "Cache-Control": "public, max-age=300",
        },
    )


async def ep_export_rss(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    base_url = str(request.base_url).rstrip("/")
    cat = request.query_params.get("category") or ""
    sev = request.query_params.get("severity") or ""
    xml = export_rss(_get_hub(), base_url=base_url, category=cat, severity=sev)
    return Response(xml, media_type="application/rss+xml; charset=utf-8", headers={"Cache-Control": "public, max-age=300"})


async def ep_export_csv(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    since = request.query_params.get("since") or ""
    until = request.query_params.get("until") or ""
    return Response(
        content=export_csv(_get_hub(), since=since, until=until),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="maitx-indicators.csv"',
            "Cache-Control": "public, max-age=300",
        },
    )


async def ep_export_sigma(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    since = request.query_params.get("since") or ""
    until = request.query_params.get("until") or ""
    return Response(
        content=export_sigma_yaml(_get_hub(), since=since, until=until),
        media_type="application/x-yaml; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="maitx-sigma-rules.yml"',
            "Cache-Control": "public, max-age=300",
        },
    )


async def ep_export_kql(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    base = str(request.base_url).rstrip("/")
    return PlainTextResponse(export_sentinel_kql(base_url=base), headers={"Cache-Control": "public, max-age=300"})


async def ep_export_kpkg(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    since = request.query_params.get("since") or ""
    until = request.query_params.get("until") or ""
    data = list_v1_threats(_get_hub(), since=since, until=until)
    payload_str = json.dumps(data.get("threats") or [], sort_keys=True)
    digest = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
    pack = {
        "kpkg_version": "1.0",
        "pack_id": "maitx-offline-intel",
        "name": "MAITX Verified Malware & AI Threat Pack",
        "generated_at": int(time.time()),
        "sha256": digest,
        "count": data.get("count", 0),
        "records": data.get("threats") or [],
    }
    return Response(
        content=json.dumps(pack, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="maitx-offline-intel.kpkg"'},
    )


async def ep_import_kpkg(request: Request):
    """Import an offline .kpkg threat bundle into an air-gapped local MAITX node (editor/admin or read_write+ API key)."""
    _u, err = _require_role(request, "editor")
    if err:
        return err
    try:
        pack = await request.json()
    except Exception:
        return JSONResponse({"ok": False, "error": "Invalid .kpkg JSON payload"}, status_code=400)
    records = pack.get("records") if isinstance(pack, dict) else None
    if not isinstance(records, list):
        return JSONResponse({"ok": False, "error": "Missing 'records' array in .kpkg bundle"}, status_code=400)
    expected_sha = str(pack.get("sha256") or "").strip().lower()
    verified_sha = False
    if expected_sha:
        actual_sha = hashlib.sha256(json.dumps(records, sort_keys=True).encode("utf-8")).hexdigest().lower()
        if actual_sha != expected_sha:
            return JSONResponse({"ok": False, "error": "SHA-256 integrity check failed for .kpkg bundle."}, status_code=400)
        verified_sha = True
    hub = _get_hub()
    imported = 0
    for rec in records:
        if isinstance(rec, dict) and rec.get("title"):
            norm = _normalize_sync_record(rec)
            res = hub.submit_upstream(norm, org_identity="offline-kpkg-import", can_promote=True, auto_verify=True)
            rid = res.get("id")
            if rid and res.get("status") != "verified":
                hub.set_status(int(rid), "verified")
            imported += 1
    return JSONResponse({"ok": True, "imported": imported, "verified_sha256": verified_sha})


async def ep_taxii_discovery(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    base = str(request.base_url).rstrip("/")
    return Response(
        content=json.dumps(taxii2_discovery(base_url=base), indent=2),
        media_type=TAXII_MEDIA_TYPE,
        headers={"Cache-Control": "public, max-age=300"},
    )


async def ep_taxii_root(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    return Response(
        content=json.dumps(taxii2_api_root(), indent=2),
        media_type=TAXII_MEDIA_TYPE,
        headers={"Cache-Control": "public, max-age=300"},
    )


async def ep_taxii_collections(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    return Response(
        content=json.dumps(taxii2_collections(), indent=2),
        media_type=TAXII_MEDIA_TYPE,
        headers={"Cache-Control": "public, max-age=300"},
    )


async def ep_taxii_objects(request: Request):
    denied = _check_feed_read_access(request)
    if denied:
        return denied
    limit = int(request.query_params.get("limit", "200"))
    return Response(
        content=json.dumps(taxii2_collection_objects(_get_hub(), limit=limit), indent=2),
        media_type=TAXII_MEDIA_TYPE,
        headers={"Cache-Control": "public, max-age=300"},
    )


_base_routes = [
    Route("/", endpoint=portal_page, methods=["GET"]),
    Route("/maitx", endpoint=portal_page, methods=["GET"]),
    Route("/maisp", endpoint=portal_page, methods=["GET"]),
    Route("/login", endpoint=login_page, methods=["GET"]),
    Route("/healthz", endpoint=healthz, methods=["GET"]),
    Route("/api/maitx/feed.json", endpoint=ep_legacy_feed, methods=["GET"]),
    Route("/api/maisp/feed.json", endpoint=ep_legacy_feed, methods=["GET"]),
    Route("/api/v1/maisp/node-info", endpoint=ep_node_info, methods=["GET"]),
    Route("/api/v1/maisp/auth/config", endpoint=ep_auth_config, methods=["GET"]),
    Route("/api/v1/maisp/auth/login", endpoint=ep_auth_login, methods=["POST"]),
    Route("/api/v1/maisp/auth/logout", endpoint=ep_auth_logout, methods=["POST"]),
    Route("/api/v1/maisp/auth/me", endpoint=ep_auth_me, methods=["GET"]),
    Route("/api/v1/maisp/auth/mfa/setup", endpoint=ep_mfa_setup, methods=["POST"]),
    Route("/api/v1/maisp/auth/mfa/verify", endpoint=ep_mfa_verify, methods=["POST"]),
    Route("/api/v1/maisp/auth/mfa/disable", endpoint=ep_mfa_disable, methods=["POST"]),
    Route("/api/v1/maisp/auth/saml/metadata", endpoint=ep_saml_metadata, methods=["GET"]),
    Route("/api/v1/maisp/auth/saml/login", endpoint=ep_saml_login, methods=["GET"]),
    Route("/api/v1/maisp/auth/saml/acs", endpoint=ep_saml_acs, methods=["POST"]),
    Route("/api/v1/maisp/auth/oidc/login", endpoint=ep_oidc_login, methods=["GET"]),
    Route("/api/v1/maisp/auth/oidc/callback", endpoint=ep_oidc_callback, methods=["GET"]),
    Route("/api/v1/maisp/admin/users", endpoint=ep_admin_list_users, methods=["GET"]),
    Route("/api/v1/maisp/admin/users", endpoint=ep_admin_create_user, methods=["POST"]),
    Route("/api/v1/maisp/admin/users/{uid:int}", endpoint=ep_admin_update_user, methods=["PATCH"]),
    Route("/api/v1/maisp/admin/users/{uid:int}", endpoint=ep_admin_delete_user, methods=["DELETE"]),
    Route("/api/v1/maisp/admin/settings", endpoint=ep_admin_get_settings, methods=["GET"]),
    Route("/api/v1/maisp/admin/settings", endpoint=ep_admin_put_settings, methods=["PUT"]),
    Route("/api/v1/maisp/admin/api-keys", endpoint=ep_admin_list_api_keys, methods=["GET"]),
    Route("/api/v1/maisp/admin/api-keys", endpoint=ep_admin_issue_api_key, methods=["POST"]),
    Route("/api/v1/maisp/admin/api-keys/{kid:int}", endpoint=ep_admin_update_api_key, methods=["PATCH"]),
    Route("/api/v1/maisp/admin/api-keys/{kid:int}", endpoint=ep_admin_revoke_api_key, methods=["DELETE"]),
    Route("/api/v1/maisp/admin/updates/status", endpoint=ep_admin_update_status, methods=["GET"]),
    Route("/api/v1/maisp/admin/updates/check", endpoint=ep_admin_update_check, methods=["POST"]),
    Route("/api/v1/maisp/admin/updates/apply", endpoint=ep_admin_update_apply, methods=["POST"]),
    Route("/api/v1/maisp/admin/updates/upload", endpoint=ep_admin_update_upload, methods=["POST"]),
    Route("/api/v1/maisp/peers", endpoint=ep_list_peers, methods=["GET"]),
    Route("/api/v1/maisp/peers", endpoint=ep_create_peer, methods=["POST"]),
    Route("/api/v1/maisp/peers/{pid:int}", endpoint=ep_update_peer, methods=["PATCH"]),
    Route("/api/v1/maisp/peers/{pid:int}", endpoint=ep_delete_peer, methods=["DELETE"]),
    Route("/api/v1/maisp/peers/{pid:int}/sync", endpoint=ep_sync_peer, methods=["POST"]),
    Route("/api/v1/maisp/connectors", endpoint=ep_list_connectors, methods=["GET"]),
    Route("/api/v1/maisp/connectors", endpoint=ep_create_connector, methods=["POST"]),
    Route("/api/v1/maisp/connectors/{cid:int}", endpoint=ep_update_connector, methods=["PATCH"]),
    Route("/api/v1/maisp/connectors/{cid:int}", endpoint=ep_delete_connector, methods=["DELETE"]),
    Route("/api/v1/maisp/connectors/{cid:int}/sync", endpoint=ep_sync_connector, methods=["POST"]),
    Route("/api/v1/maisp/queue", endpoint=ep_queue_list, methods=["GET"]),
    Route("/api/v1/maisp/queue/{rid:int}/decide", endpoint=ep_queue_decide, methods=["POST"]),
    Route("/api/v1/maisp/sync", endpoint=ep_sync_now, methods=["POST"]),
    Route("/api/v1/maisp/threats", endpoint=ep_list_threats, methods=["GET"]),
    Route("/api/v1/maisp/revocations", endpoint=ep_list_revocations, methods=["GET"]),
    Route("/api/v1/maisp/threats/{record_id:int}/related", endpoint=ep_related_threats, methods=["GET"]),
    Route("/api/v1/maisp/threats/{record_id:int}/indicators", endpoint=ep_append_indicators, methods=["POST"]),
    Route("/api/v1/maisp/threats", endpoint=ep_submit_threat, methods=["POST"]),
    Route("/api/v1/maisp/threats/{record_id:int}/sighting", endpoint=ep_corroborate, methods=["POST"]),
    Route("/api/v1/maisp/check", endpoint=ep_check, methods=["POST"]),
    Route("/api/v1/maisp/check/bulk", endpoint=ep_check_bulk, methods=["POST"]),
    Route("/api/v1/maisp/imports/kpkg", endpoint=ep_import_kpkg, methods=["POST"]),
    Route("/api/v1/maisp/scrub-preview", endpoint=ep_scrub_preview, methods=["POST"]),
    Route("/api/v1/maisp/exports/stix2", endpoint=ep_export_stix2, methods=["GET"]),
    Route("/api/v1/maisp/exports/edl", endpoint=ep_export_edl, methods=["GET"]),
    Route("/api/v1/maisp/feed.xml", endpoint=ep_export_rss, methods=["GET"]),
    Route("/api/v1/maisp/exports/csv", endpoint=ep_export_csv, methods=["GET"]),
    Route("/api/v1/maisp/exports/sigma", endpoint=ep_export_sigma, methods=["GET"]),
    Route("/api/v1/maisp/exports/sentinel-kql", endpoint=ep_export_kql, methods=["GET"]),
    Route("/api/v1/maisp/exports/kpkg", endpoint=ep_export_kpkg, methods=["GET"]),
    Route("/api/v1/maisp/taxii2/", endpoint=ep_taxii_discovery, methods=["GET"]),
    Route("/api/v1/maisp/taxii2/root/", endpoint=ep_taxii_root, methods=["GET"]),
    Route("/api/v1/maisp/taxii2/root/collections/", endpoint=ep_taxii_collections, methods=["GET"]),
    Route("/api/v1/maisp/taxii2/root/collections/{collection_id}/objects/", endpoint=ep_taxii_objects, methods=["GET"]),
]
_maitx_routes = [
    Route(r.path.replace("/api/v1/maisp/", "/api/v1/maitx/", 1), endpoint=r.endpoint, methods=list(r.methods))
    for r in _base_routes
    if r.path.startswith("/api/v1/maisp/")
]

MAX_STANDALONE_BODY_BYTES = int(os.environ.get("MAITX_MAX_BODY_BYTES", str(5 * 1024 * 1024)))


class StandaloneSecurityMiddleware(BaseHTTPMiddleware):
    """Enforces body size caps, strict security headers, and no-store on auth/admin endpoints."""

    async def dispatch(self, request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl:
            try:
                if int(cl) > MAX_STANDALONE_BODY_BYTES:
                    return JSONResponse(
                        {"ok": False, "error": f"Request body exceeds maximum allowed size ({MAX_STANDALONE_BODY_BYTES} bytes)."},
                        status_code=413,
                    )
            except ValueError:
                pass
        response = await call_next(request)
        path = request.url.path
        if "/auth/" in path or "/admin/" in path or path == "/login":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if request.url.scheme == "https" or proto == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


app = Starlette(
    lifespan=lifespan,
    routes=_maitx_routes + _base_routes,
    middleware=[Middleware(StandaloneSecurityMiddleware)],
)

def main() -> None:
    import uvicorn

    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8090"))
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
