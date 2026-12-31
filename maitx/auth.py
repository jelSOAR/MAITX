"""MAISP Standalone Auth, 3-Tier RBAC (user/editor/admin), TOTP MFA, and SAML 2.0 / OIDC SSO.

Pure Python stdlib implementation (PBKDF2-HMAC-SHA256, HMAC-SHA256 signed cookies,
RFC 6238 TOTP MFA, SAML 2.0 SP Metadata & AuthnRequest/ACS, OIDC Auth/Callback).
Designed cleanly so the exact same MFA + SAML/OIDC SSO engine can be shared across
MAISP, jelSOAR, and jelSI enterprise deployments.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any

VALID_ROLES = ("user", "editor", "admin")
ROLE_RANK = {"user": 1, "editor": 2, "admin": 3}

SESSION_COOKIE = "maisp_session"
SESSION_TTL_SECONDS = 12 * 3600


def _hash_password(password: str, salt: str | None = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000)
    return f"pbkdf2_sha256$200000${salt_hex}${dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters_s, salt_hex, expected_hex = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters_s))
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_at(secret_b32: str, counter: int) -> str:
    padded = secret_b32.strip().upper()
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp(secret_b32: str, code: str, window: int = 1) -> bool:
    clean = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(clean) != 6 or not secret_b32:
        return False
    now_step = int(time.time()) // 30
    for delta in range(-window, window + 1):
        try:
            if hmac.compare_digest(_totp_at(secret_b32, now_step + delta), clean):
                return True
        except Exception:
            return False
    return False


def build_totp_uri(email: str, secret_b32: str, issuer: str = "MAISP") -> str:
    label = urllib.parse.quote(f"{issuer}:{email}")
    iss = urllib.parse.quote(issuer)
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={iss}&algorithm=SHA1&digits=6&period=30"


class MAISPAuthStore:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "maisp_auth.db"
        self._init_db()
        self.signing_key = self._load_or_create_signing_key()
        self._seed_defaults()

    def _conn(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path))
        con.row_factory = sqlite3.Row
        return con

    def _init_db(self) -> None:
        with self._conn() as con:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=NORMAL")
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'user',
                    password_hash TEXT NOT NULL,
                    mfa_enabled INTEGER NOT NULL DEFAULT 0,
                    mfa_secret TEXT NOT NULL DEFAULT '',
                    active INTEGER NOT NULL DEFAULT 1,
                    sso_provider TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    last_login INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS api_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    scope TEXT NOT NULL DEFAULT 'read_only',
                    issued_at INTEGER NOT NULL,
                    issued_by TEXT NOT NULL DEFAULT '',
                    updated_by TEXT NOT NULL DEFAULT '',
                    updated_at INTEGER NOT NULL DEFAULT 0,
                    last_used_at INTEGER NOT NULL DEFAULT 0,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS external_connectors (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    auth_type TEXT NOT NULL DEFAULT 'none',
                    auth_header_name TEXT NOT NULL DEFAULT 'X-API-Key',
                    api_key TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    sync_direction TEXT NOT NULL DEFAULT 'pull_only',
                    sync_interval_hours INTEGER NOT NULL DEFAULT 6,
                    sync_times TEXT NOT NULL DEFAULT '',
                    last_sync_at INTEGER NOT NULL DEFAULT 0,
                    last_status TEXT NOT NULL DEFAULT '',
                    records_imported INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS maitx_peers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    api_key TEXT NOT NULL DEFAULT '',
                    sync_direction TEXT NOT NULL DEFAULT 'pull_only',
                    sync_interval_hours INTEGER NOT NULL DEFAULT 6,
                    sync_times TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_sync_at INTEGER NOT NULL DEFAULT 0,
                    last_sync_count INTEGER NOT NULL DEFAULT 0,
                    last_status TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL
                );
                """
            )

    def _load_or_create_signing_key(self) -> bytes:
        env_secret = (os.environ.get("MAISP_SESSION_SECRET") or "").strip()
        if env_secret:
            return hashlib.sha256(env_secret.encode("utf-8")).digest()
        stored = self.get_setting("_signing_key")
        if stored:
            return bytes.fromhex(stored)
        raw = secrets.token_bytes(32)
        self.set_setting("_signing_key", raw.hex())
        return raw

    def _seed_defaults(self) -> None:
        defaults = {
            "require_login": "true",
            "enforce_mfa": "false",
            "public_feeds": "true",
            "saml_enabled": "false",
            "saml_idp_entity_id": "",
            "saml_sso_url": "",
            "saml_x509_cert": "",
            "saml_role_attr": "role",
            "oidc_enabled": "false",
            "oidc_issuer": "",
            "oidc_client_id": "",
            "oidc_client_secret": "",
            "oidc_role_claim": "roles",
            "upstream_url": os.environ.get("MAITX_UPSTREAM_URL") or os.environ.get("MAISP_UPSTREAM_URL", "https://jelsoar.com/api/v1/maitx/threats"),
            "sharing_mode": "pull_only",
            "sync_interval_hours": os.environ.get("MAITX_SYNC_INTERVAL_HOURS", "6"),
            "sync_times": os.environ.get("MAITX_SYNC_TIMES", ""),
            "peer_urls": "[]",
            "last_sync_at": "0",
            "last_sync_count": "0",
            "update_check_frequency": "daily",
            "update_check_time": "03:00",
            "update_check_dow": "0",
            "update_check_dom": "1",
            "auto_update_enabled": "false",
            "last_update_check_at": "0",
            "latest_available_version": "",
        }
        with self._conn() as con:
            # Safe schema migration for existing standalone DBs upgrading to scoped API keys
            existing_cols = {r["name"] for r in con.execute("PRAGMA table_info(api_keys)").fetchall()}
            if "scope" not in existing_cols:
                con.execute("ALTER TABLE api_keys ADD COLUMN scope TEXT NOT NULL DEFAULT 'read_write'")
            if "updated_by" not in existing_cols:
                con.execute("ALTER TABLE api_keys ADD COLUMN updated_by TEXT NOT NULL DEFAULT ''")
            if "updated_at" not in existing_cols:
                con.execute("ALTER TABLE api_keys ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0")
            # Safe schema migration for per-connection sync schedules on external_connectors
            conn_cols = {r["name"] for r in con.execute("PRAGMA table_info(external_connectors)").fetchall()}
            if "sync_direction" not in conn_cols:
                con.execute("ALTER TABLE external_connectors ADD COLUMN sync_direction TEXT NOT NULL DEFAULT 'pull_only'")
            if "sync_interval_hours" not in conn_cols:
                con.execute("ALTER TABLE external_connectors ADD COLUMN sync_interval_hours INTEGER NOT NULL DEFAULT 6")
            if "sync_times" not in conn_cols:
                con.execute("ALTER TABLE external_connectors ADD COLUMN sync_times TEXT NOT NULL DEFAULT ''")
            # Seed default MAITX Hub peer if maitx_peers table is empty
            peer_cnt = int(con.execute("SELECT COUNT(*) FROM maitx_peers").fetchone()[0])
            if peer_cnt == 0:
                default_hub_url = os.environ.get("MAITX_UPSTREAM_URL") or os.environ.get("MAISP_UPSTREAM_URL", "https://jelsoar.com/api/v1/maitx/threats")
                default_hrs = int(os.environ.get("MAITX_SYNC_INTERVAL_HOURS", "6") or 6)
                con.execute(
                    """INSERT INTO maitx_peers (name, url, api_key, sync_direction, sync_interval_hours, sync_times, enabled, created_at)
                       VALUES (?, ?, '', 'pull_only', ?, '', 1, ?)""",
                    ("MAITX Public Hub", default_hub_url, default_hrs, int(time.time())),
                )
            for k, v in defaults.items():
                con.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, str(v)))
            row = con.execute("SELECT COUNT(*) AS c FROM users").fetchone()
            if row and int(row["c"]) == 0:
                now = int(time.time())
                admin_pw = os.environ.get("MAISP_ADMIN_PASSWORD") or "MAITX-Admin-2026!"
                con.execute(
                    """INSERT INTO users (email, display_name, role, password_hash, active, created_at)
                       VALUES (?, ?, ?, ?, 1, ?)""",
                    ("admin@maitx.local", "SOC Admin", "admin", _hash_password(admin_pw), now),
                )
                if os.environ.get("MAISP_SEED_DEMO", "true").lower() not in ("0", "false", "no"):
                    con.execute(
                        """INSERT INTO users (email, display_name, role, password_hash, active, created_at)
                           VALUES (?, ?, ?, ?, 1, ?)""",
                        ("editor@maitx.local", "Threat Editor", "editor", _hash_password("MAITX-Editor-2026!"), now),
                    )
                    con.execute(
                        """INSERT INTO users (email, display_name, role, password_hash, active, created_at)
                           VALUES (?, ?, ?, ?, 1, ?)""",
                        ("analyst@maitx.local", "SOC Analyst", "user", _hash_password("MAITX-User-2026!"), now),
                    )

    # --- Settings ---
    def get_setting(self, key: str, default: str = "") -> str:
        with self._conn() as con:
            row = con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_setting(self, key: str, value: Any) -> None:
        with self._conn() as con:
            con.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )

    def get_public_sso_config(self) -> dict[str, Any]:
        return {
            "require_login": self.get_setting("require_login", "true").lower() == "true",
            "enforce_mfa": self.get_setting("enforce_mfa", "false").lower() == "true",
            "saml_enabled": self.get_setting("saml_enabled", "false").lower() == "true",
            "oidc_enabled": self.get_setting("oidc_enabled", "false").lower() == "true",
            "demo_hints": os.environ.get("MAISP_SEED_DEMO", "true").lower() not in ("0", "false", "no"),
        }

    def get_admin_settings(self) -> dict[str, Any]:
        keys = [
            "require_login", "enforce_mfa", "public_feeds",
            "saml_enabled", "saml_idp_entity_id", "saml_sso_url", "saml_x509_cert", "saml_role_attr",
            "oidc_enabled", "oidc_issuer", "oidc_client_id", "oidc_role_claim",
            "upstream_url", "sharing_mode", "sync_interval_hours", "sync_times", "peer_urls", "last_sync_at", "last_sync_count",
            "update_check_frequency", "update_check_time", "update_check_dow", "update_check_dom", "auto_update_enabled", "last_update_check_at", "latest_available_version",
        ]
        out: dict[str, Any] = {}
        for k in keys:
            val = self.get_setting(k, "")
            if k in ("require_login", "enforce_mfa", "public_feeds", "saml_enabled", "oidc_enabled", "auto_update_enabled"):
                out[k] = val.lower() == "true"
            elif k == "peer_urls":
                try:
                    out[k] = json.loads(val) if val else []
                except Exception:
                    out[k] = []
            elif k in ("last_sync_at", "last_sync_count", "sync_interval_hours", "last_update_check_at", "update_check_dow", "update_check_dom"):
                out[k] = int(val or (6 if k == "sync_interval_hours" else (1 if k == "update_check_dom" else 0)))
            else:
                out[k] = val
        out["oidc_client_secret_set"] = bool(self.get_setting("oidc_client_secret", ""))
        return out

    def update_admin_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        allowed = {
            "require_login", "enforce_mfa", "public_feeds",
            "saml_enabled", "saml_idp_entity_id", "saml_sso_url", "saml_x509_cert", "saml_role_attr",
            "oidc_enabled", "oidc_issuer", "oidc_client_id", "oidc_client_secret", "oidc_role_claim",
            "upstream_url", "sharing_mode", "sync_interval_hours", "sync_times", "peer_urls",
            "update_check_frequency", "update_check_time", "update_check_dow", "update_check_dom", "auto_update_enabled",
        }
        for k, v in patch.items():
            if k not in allowed:
                continue
            if k == "sharing_mode" and v not in ("pull_only", "push_only", "bidirectional", "airgapped"):
                continue
            if k == "update_check_frequency" and str(v).strip().lower() not in ("daily", "weekly", "monthly", "manual"):
                continue
            if k == "update_check_time":
                clean_t = self._clean_sync_times(str(v or "03:00").split(",")[0])
                self.set_setting(k, clean_t or "03:00")
                continue
            if k == "update_check_dow":
                try:
                    self.set_setting(k, str(max(0, min(6, int(v)))))
                except Exception:
                    pass
                continue
            if k == "update_check_dom":
                try:
                    self.set_setting(k, str(max(1, min(28, int(v)))))
                except Exception:
                    pass
                continue
            if k in ("require_login", "enforce_mfa", "public_feeds", "saml_enabled", "oidc_enabled", "auto_update_enabled"):
                self.set_setting(k, "true" if bool(v) else "false")
            elif k == "peer_urls":
                urls = [str(u).strip() for u in (v if isinstance(v, list) else []) if str(u).strip()]
                self.set_setting(k, json.dumps(urls))
            elif k == "sync_interval_hours":
                try:
                    hrs = max(0, min(168, int(v)))
                except Exception:
                    hrs = 6
                self.set_setting(k, str(hrs))
            elif k == "sync_times":
                # Validate comma-separated HH:MM UTC times
                valid_times = []
                for part in str(v or "").split(","):
                    p = part.strip()
                    if len(p) == 5 and p[2] == ":":
                        hh, mm = p.split(":", 1)
                        if hh.isdigit() and mm.isdigit() and 0 <= int(hh) <= 23 and 0 <= int(mm) <= 59:
                            valid_times.append(f"{int(hh):02d}:{int(mm):02d}")
                self.set_setting(k, ", ".join(sorted(set(valid_times))))
            elif k == "oidc_client_secret":
                if str(v or "").strip():
                    self.set_setting(k, str(v).strip())
            else:
                self.set_setting(k, str(v or "").strip())
        return self.get_admin_settings()

    # --- Users ---
    def _user_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "email": row["email"],
            "display_name": row["display_name"],
            "role": row["role"],
            "mfa_enabled": bool(row["mfa_enabled"]),
            "active": bool(row["active"]),
            "sso_provider": row["sso_provider"] or "",
            "created_at": int(row["created_at"] or 0),
            "last_login": int(row["last_login"] or 0),
        }

    def list_users(self) -> list[dict[str, Any]]:
        with self._conn() as con:
            rows = con.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
            return [self._user_dict(r) for r in rows]

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        with self._conn() as con:
            row = con.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._user_dict(row) if row else None

    def get_user_by_email(self, email: str) -> sqlite3.Row | None:
        with self._conn() as con:
            return con.execute("SELECT * FROM users WHERE lower(email) = lower(?)", (email.strip(),)).fetchone()

    def create_user(self, email: str, password: str, role: str = "user", display_name: str = "") -> dict[str, Any]:
        email_c = email.strip().lower()
        if not email_c or "@" not in email_c:
            return {"ok": False, "error": "Valid email address required."}
        if role not in VALID_ROLES:
            return {"ok": False, "error": f"Role must be one of: {', '.join(VALID_ROLES)}"}
        if len(password or "") < 8:
            return {"ok": False, "error": "Password must be at least 8 characters."}
        now = int(time.time())
        try:
            with self._conn() as con:
                cur = con.execute(
                    """INSERT INTO users (email, display_name, role, password_hash, active, created_at)
                       VALUES (?, ?, ?, ?, 1, ?)""",
                    (email_c, display_name.strip() or email_c.split("@")[0], role, _hash_password(password), now),
                )
                uid = int(cur.lastrowid)
                row = con.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
                return {"ok": True, "user": self._user_dict(row)}
        except sqlite3.IntegrityError:
            return {"ok": False, "error": "A user with that email already exists."}

    def update_user(self, user_id: int, patch: dict[str, Any]) -> dict[str, Any]:
        with self._conn() as con:
            row = con.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                return {"ok": False, "error": "User not found."}
            role = patch.get("role", row["role"])
            if role not in VALID_ROLES:
                return {"ok": False, "error": f"Invalid role: {role}"}
            display_name = str(patch.get("display_name", row["display_name"])).strip()
            active = 1 if bool(patch.get("active", bool(row["active"]))) else 0
            pw_hash = row["password_hash"]
            if patch.get("password"):
                if len(str(patch["password"])) < 8:
                    return {"ok": False, "error": "Password must be at least 8 characters."}
                pw_hash = _hash_password(str(patch["password"]))
            mfa_enabled = int(row["mfa_enabled"])
            mfa_secret = row["mfa_secret"]
            if patch.get("reset_mfa"):
                mfa_enabled = 0
                mfa_secret = ""
            con.execute(
                """UPDATE users SET display_name=?, role=?, active=?, password_hash=?, mfa_enabled=?, mfa_secret=?
                   WHERE id=?""",
                (display_name, role, active, pw_hash, mfa_enabled, mfa_secret, user_id),
            )
            updated = con.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return {"ok": True, "user": self._user_dict(updated)}

    def delete_user(self, user_id: int, acting_user_id: int) -> dict[str, Any]:
        if user_id == acting_user_id:
            return {"ok": False, "error": "You cannot delete your own account."}
        with self._conn() as con:
            cur = con.execute("DELETE FROM users WHERE id = ?", (user_id,))
            if cur.rowcount == 0:
                return {"ok": False, "error": "User not found."}
        return {"ok": True}

    # --- Admin-Only Scoped API Keys ---
    VALID_API_SCOPES = ("read_only", "read_write")

    def _api_key_dict(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(r["id"]),
            "name": r["name"],
            "key_prefix": r["key_prefix"],
            "scope": r["scope"] if "scope" in r.keys() and r["scope"] else "read_only",
            "issued_at": int(r["issued_at"]),
            "issued_by": r["issued_by"],
            "updated_by": (r["updated_by"] if "updated_by" in r.keys() else "") or r["issued_by"],
            "updated_at": int((r["updated_at"] if "updated_at" in r.keys() else 0) or r["issued_at"]),
            "last_used_at": int(r["last_used_at"] or 0),
            "revoked": bool(r["revoked"]),
        }

    def list_api_keys(self) -> list[dict[str, Any]]:
        with self._conn() as con:
            rows = con.execute("SELECT * FROM api_keys ORDER BY id DESC").fetchall()
            return [self._api_key_dict(r) for r in rows]

    def issue_api_key(self, name: str, issued_by: str, scope: str = "read_only") -> dict[str, Any]:
        clean_name = (name or "").strip()
        if not clean_name:
            return {"ok": False, "error": "API key name is required."}
        clean_scope = (scope or "read_only").strip().lower()
        if clean_scope not in self.VALID_API_SCOPES:
            return {"ok": False, "error": f"Invalid scope '{scope}'. Must be one of: {', '.join(self.VALID_API_SCOPES)}."}
        raw_key = "maitx_live_" + secrets.token_urlsafe(24)
        key_prefix = raw_key[:18] + "..."
        key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        now = int(time.time())
        with self._conn() as con:
            cur = con.execute(
                """INSERT INTO api_keys (name, key_prefix, key_hash, scope, issued_at, issued_by, updated_by, updated_at, last_used_at, revoked)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0)""",
                (clean_name, key_prefix, key_hash, clean_scope, now, issued_by, issued_by, now),
            )
            row = con.execute("SELECT * FROM api_keys WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return {"ok": True, "api_key": raw_key, "key": self._api_key_dict(row)}

    def update_api_key(self, key_id: int, *, name: str | None = None, scope: str | None = None, updated_by: str = "admin") -> dict[str, Any]:
        with self._conn() as con:
            row = con.execute("SELECT * FROM api_keys WHERE id = ?", (int(key_id),)).fetchone()
            if not row:
                return {"ok": False, "error": "API key not found."}
            if bool(row["revoked"]):
                return {"ok": False, "error": "Cannot edit a revoked API key."}
            new_name = (name.strip() if name is not None and name.strip() else row["name"])
            new_scope = (scope.strip().lower() if scope is not None and scope.strip() else (row["scope"] or "read_only"))
            if new_scope not in self.VALID_API_SCOPES:
                return {"ok": False, "error": f"Invalid scope '{scope}'. Must be one of: {', '.join(self.VALID_API_SCOPES)}."}
            now = int(time.time())
            con.execute(
                "UPDATE api_keys SET name = ?, scope = ?, updated_by = ?, updated_at = ? WHERE id = ?",
                (new_name, new_scope, updated_by or "admin", now, int(key_id)),
            )
            updated = con.execute("SELECT * FROM api_keys WHERE id = ?", (int(key_id),)).fetchone()
        return {"ok": True, "key": self._api_key_dict(updated)}

    def revoke_api_key(self, key_id: int, revoked_by: str = "") -> dict[str, Any]:
        now = int(time.time())
        with self._conn() as con:
            if revoked_by:
                cur = con.execute(
                    "UPDATE api_keys SET revoked = 1, updated_by = ?, updated_at = ? WHERE id = ?",
                    (revoked_by, now, int(key_id)),
                )
            else:
                cur = con.execute("UPDATE api_keys SET revoked = 1, updated_at = ? WHERE id = ?", (now, int(key_id)))
            if cur.rowcount == 0:
                return {"ok": False, "error": "API key not found."}
        return {"ok": True}

    def delete_api_key(self, key_id: int) -> dict[str, Any]:
        with self._conn() as con:
            cur = con.execute("DELETE FROM api_keys WHERE id = ?", (int(key_id),))
            if cur.rowcount == 0:
                return {"ok": False, "error": "API key not found."}
        return {"ok": True}

    def verify_api_key(self, raw_key: str) -> dict[str, Any] | None:
        if not raw_key:
            return None
        kh = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        now = int(time.time())
        with self._conn() as con:
            row = con.execute("SELECT * FROM api_keys WHERE key_hash = ? AND revoked = 0", (kh,)).fetchone()
            if not row:
                return None
            if now - int(row["last_used_at"] or 0) >= 60:
                con.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (now, int(row["id"])))
            return {
                "id": int(row["id"]),
                "name": row["name"],
                "scope": (row["scope"] if "scope" in row.keys() and row["scope"] else "read_only"),
                "issued_by": row["issued_by"],
            }

    # --- Per-Connection Sync Schedule Helpers ---
    VALID_SYNC_DIRECTIONS = ("pull_only", "push_only", "bidirectional", "disabled")

    @staticmethod
    def _clean_sync_times(raw: Any) -> str:
        valid_times = []
        for part in str(raw or "").split(","):
            p = part.strip()
            if len(p) == 5 and p[2] == ":":
                hh, mm = p.split(":", 1)
                if hh.isdigit() and mm.isdigit() and 0 <= int(hh) <= 23 and 0 <= int(mm) <= 59:
                    valid_times.append(f"{int(hh):02d}:{int(mm):02d}")
        return ", ".join(sorted(set(valid_times)))

    @classmethod
    def _clean_sync_direction(cls, raw: Any, default: str = "pull_only") -> str:
        val = str(raw or default).strip().lower()
        return val if val in cls.VALID_SYNC_DIRECTIONS else default

    @staticmethod
    def _clean_sync_interval(raw: Any, default: int = 6) -> int:
        try:
            return max(0, min(168, int(raw)))
        except Exception:
            return default

    # --- MAITX Hub & Peer Connections ---
    def _peer_dict(self, row: sqlite3.Row, include_secret: bool = False) -> dict[str, Any]:
        raw_key = row["api_key"] or ""
        masked = (raw_key[:4] + "••••" + raw_key[-4:]) if len(raw_key) > 8 else ("••••" if raw_key else "")
        out = {
            "id": int(row["id"]),
            "name": row["name"],
            "url": row["url"],
            "has_api_key": bool(raw_key),
            "api_key_masked": masked,
            "sync_direction": row["sync_direction"] or "pull_only",
            "sync_interval_hours": int(row["sync_interval_hours"] if row["sync_interval_hours"] is not None else 6),
            "sync_times": row["sync_times"] or "",
            "enabled": bool(row["enabled"]),
            "last_sync_at": int(row["last_sync_at"] or 0),
            "last_sync_count": int(row["last_sync_count"] or 0),
            "last_status": row["last_status"] or "",
            "created_at": int(row["created_at"] or 0),
        }
        if include_secret:
            out["api_key"] = raw_key
        return out

    def list_peers(self, include_secret: bool = False) -> list[dict[str, Any]]:
        with self._conn() as con:
            rows = con.execute("SELECT * FROM maitx_peers ORDER BY id ASC").fetchall()
            return [self._peer_dict(r, include_secret=include_secret) for r in rows]

    def get_peer(self, pid: int, include_secret: bool = False) -> dict[str, Any] | None:
        with self._conn() as con:
            row = con.execute("SELECT * FROM maitx_peers WHERE id = ?", (int(pid),)).fetchone()
            return self._peer_dict(row, include_secret=include_secret) if row else None

    def create_peer(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = str(payload.get("name") or "").strip()
        url = str(payload.get("url") or "").strip()
        api_key = str(payload.get("api_key") or "").strip()
        if not name or not url:
            return {"ok": False, "error": "Peer name and MAITX endpoint URL are required."}
        sdir = self._clean_sync_direction(payload.get("sync_direction"), "pull_only")
        s_hrs = self._clean_sync_interval(payload.get("sync_interval_hours", 6), 6)
        s_times = self._clean_sync_times(payload.get("sync_times", ""))
        now = int(time.time())
        with self._conn() as con:
            cur = con.execute(
                """INSERT INTO maitx_peers (name, url, api_key, sync_direction, sync_interval_hours, sync_times, enabled, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, 1, ?)""",
                (name, url, api_key, sdir, s_hrs, s_times, now),
            )
            row = con.execute("SELECT * FROM maitx_peers WHERE id = ?", (int(cur.lastrowid),)).fetchone()
            return {"ok": True, "peer": self._peer_dict(row)}

    def update_peer(self, pid: int, patch: dict[str, Any]) -> dict[str, Any]:
        with self._conn() as con:
            row = con.execute("SELECT * FROM maitx_peers WHERE id = ?", (int(pid),)).fetchone()
            if not row:
                return {"ok": False, "error": "MAITX peer not found."}
            name = str(patch.get("name", row["name"])).strip() or row["name"]
            url = str(patch.get("url", row["url"])).strip() or row["url"]
            api_key = str(patch.get("api_key")).strip() if patch.get("api_key") else row["api_key"]
            sdir = self._clean_sync_direction(patch.get("sync_direction", row["sync_direction"]), row["sync_direction"])
            s_hrs = self._clean_sync_interval(patch.get("sync_interval_hours", row["sync_interval_hours"]), int(row["sync_interval_hours"] or 6))
            s_times = self._clean_sync_times(patch["sync_times"]) if "sync_times" in patch else (row["sync_times"] or "")
            enabled = 1 if bool(patch.get("enabled", bool(row["enabled"]))) else 0
            con.execute(
                """UPDATE maitx_peers
                   SET name=?, url=?, api_key=?, sync_direction=?, sync_interval_hours=?, sync_times=?, enabled=?
                   WHERE id=?""",
                (name, url, api_key, sdir, s_hrs, s_times, enabled, int(pid)),
            )
            updated = con.execute("SELECT * FROM maitx_peers WHERE id = ?", (int(pid),)).fetchone()
            return {"ok": True, "peer": self._peer_dict(updated)}

    def record_peer_sync(self, pid: int, status: str, imported: int, sync_ts: int | None = None) -> None:
        with self._conn() as con:
            if sync_ts is not None:
                con.execute(
                    "UPDATE maitx_peers SET last_sync_at=?, last_sync_count=?, last_status=? WHERE id=?",
                    (int(sync_ts), int(imported), status[:240], int(pid)),
                )
            else:
                con.execute(
                    "UPDATE maitx_peers SET last_status=? WHERE id=?",
                    (status[:240], int(pid)),
                )

    def delete_peer(self, pid: int) -> dict[str, Any]:
        with self._conn() as con:
            cur = con.execute("DELETE FROM maitx_peers WHERE id = ?", (int(pid),))
            if cur.rowcount == 0:
                return {"ok": False, "error": "MAITX peer not found."}
        return {"ok": True}

    # --- External Threat Intel Connectors (URLhaus, VirusTotal, OTX, CISA KEV, etc.) ---
    def _connector_dict(self, row: sqlite3.Row, include_secret: bool = False) -> dict[str, Any]:
        raw_key = row["api_key"] or ""
        masked = (raw_key[:4] + "••••" + raw_key[-4:]) if len(raw_key) > 8 else ("••••" if raw_key else "")
        keys = row.keys()
        out = {
            "id": int(row["id"]),
            "name": row["name"],
            "provider": row["provider"],
            "base_url": row["base_url"],
            "auth_type": row["auth_type"],
            "auth_header_name": row["auth_header_name"],
            "has_api_key": bool(raw_key),
            "api_key_masked": masked,
            "enabled": bool(row["enabled"]),
            "sync_direction": (row["sync_direction"] if "sync_direction" in keys and row["sync_direction"] else "pull_only"),
            "sync_interval_hours": int(row["sync_interval_hours"]) if "sync_interval_hours" in keys and row["sync_interval_hours"] is not None else 6,
            "sync_times": (row["sync_times"] if "sync_times" in keys and row["sync_times"] else ""),
            "last_sync_at": int(row["last_sync_at"] or 0),
            "last_status": row["last_status"] or "",
            "records_imported": int(row["records_imported"] or 0),
            "created_at": int(row["created_at"] or 0),
        }
        if include_secret:
            out["api_key"] = raw_key
        return out

    def list_connectors(self, include_secret: bool = False) -> list[dict[str, Any]]:
        with self._conn() as con:
            rows = con.execute("SELECT * FROM external_connectors ORDER BY id DESC").fetchall()
            return [self._connector_dict(r, include_secret=include_secret) for r in rows]

    def get_connector(self, cid: int, include_secret: bool = False) -> dict[str, Any] | None:
        with self._conn() as con:
            row = con.execute("SELECT * FROM external_connectors WHERE id = ?", (int(cid),)).fetchone()
            return self._connector_dict(row, include_secret=include_secret) if row else None

    def create_connector(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = str(payload.get("name") or "").strip()
        provider = str(payload.get("provider") or "custom_rest").strip().lower()
        base_url = str(payload.get("base_url") or "").strip()
        auth_type = str(payload.get("auth_type") or "none").strip().lower()
        auth_header = str(payload.get("auth_header_name") or "X-API-Key").strip()
        api_key = str(payload.get("api_key") or "").strip()
        sdir = self._clean_sync_direction(payload.get("sync_direction"), "pull_only")
        s_hrs = self._clean_sync_interval(payload.get("sync_interval_hours", 6), 6)
        s_times = self._clean_sync_times(payload.get("sync_times", ""))
        if not name or not base_url:
            return {"ok": False, "error": "Connector name and endpoint URL are required."}
        if auth_type not in ("none", "header", "bearer", "query_param"):
            auth_type = "header"
        now = int(time.time())
        with self._conn() as con:
            cur = con.execute(
                """INSERT INTO external_connectors
                   (name, provider, base_url, auth_type, auth_header_name, api_key, enabled, sync_direction, sync_interval_hours, sync_times, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
                (name, provider, base_url, auth_type, auth_header, api_key, sdir, s_hrs, s_times, now),
            )
            row = con.execute("SELECT * FROM external_connectors WHERE id = ?", (int(cur.lastrowid),)).fetchone()
            return {"ok": True, "connector": self._connector_dict(row)}

    def update_connector(self, cid: int, patch: dict[str, Any]) -> dict[str, Any]:
        with self._conn() as con:
            row = con.execute("SELECT * FROM external_connectors WHERE id = ?", (int(cid),)).fetchone()
            if not row:
                return {"ok": False, "error": "Connector not found."}
            name = str(patch.get("name", row["name"])).strip()
            base_url = str(patch.get("base_url", row["base_url"])).strip()
            auth_type = str(patch.get("auth_type", row["auth_type"])).strip().lower()
            auth_header = str(patch.get("auth_header_name", row["auth_header_name"])).strip()
            api_key = str(patch.get("api_key")).strip() if patch.get("api_key") else row["api_key"]
            enabled = 1 if bool(patch.get("enabled", bool(row["enabled"]))) else 0
            cur_dir = row["sync_direction"] if "sync_direction" in row.keys() and row["sync_direction"] else "pull_only"
            cur_hrs = int(row["sync_interval_hours"]) if "sync_interval_hours" in row.keys() and row["sync_interval_hours"] is not None else 6
            cur_times = row["sync_times"] if "sync_times" in row.keys() and row["sync_times"] else ""
            sdir = self._clean_sync_direction(patch.get("sync_direction", cur_dir), cur_dir)
            s_hrs = self._clean_sync_interval(patch.get("sync_interval_hours", cur_hrs), cur_hrs)
            s_times = self._clean_sync_times(patch["sync_times"]) if "sync_times" in patch else cur_times
            con.execute(
                """UPDATE external_connectors
                   SET name=?, base_url=?, auth_type=?, auth_header_name=?, api_key=?, enabled=?, sync_direction=?, sync_interval_hours=?, sync_times=?
                   WHERE id=?""",
                (name, base_url, auth_type, auth_header, api_key, enabled, sdir, s_hrs, s_times, int(cid)),
            )
            updated = con.execute("SELECT * FROM external_connectors WHERE id = ?", (int(cid),)).fetchone()
            return {"ok": True, "connector": self._connector_dict(updated)}

    def record_connector_sync(self, cid: int, status: str, imported: int) -> None:
        with self._conn() as con:
            con.execute(
                "UPDATE external_connectors SET last_sync_at=?, last_status=?, records_imported=records_imported+? WHERE id=?",
                (int(time.time()), status[:240], int(imported), int(cid)),
            )

    def delete_connector(self, cid: int) -> dict[str, Any]:
        with self._conn() as con:
            cur = con.execute("DELETE FROM external_connectors WHERE id = ?", (int(cid),))
            if cur.rowcount == 0:
                return {"ok": False, "error": "Connector not found."}
        return {"ok": True}

    # --- Authentication & MFA ---
    _USED_TOTP_CACHE: dict[tuple[int, str], float] = {}
    _TOTP_FAILURES: dict[int, list[float]] = {}

    def authenticate(self, email: str, password: str, totp_code: str = "") -> dict[str, Any]:
        row = self.get_user_by_email(email)
        if not row or not bool(row["active"]):
            return {"ok": False, "error": "Invalid email or password."}
        if not _verify_password(password, row["password_hash"]):
            return {"ok": False, "error": "Invalid email or password."}
        if bool(row["mfa_enabled"]):
            uid = int(row["id"])
            if not totp_code:
                return {"ok": False, "mfa_required": True, "error": "Enter your 6-digit MFA code."}
            now_mono = time.monotonic()
            fails = [t for t in self._TOTP_FAILURES.get(uid, []) if now_mono - t < 900]
            if len(fails) >= 5:
                retry_after = max(1, int(900 - (now_mono - fails[0])) + 1)
                return {"ok": False, "mfa_required": True, "error": f"Too many failed MFA attempts. Try again in {retry_after}s."}
            clean_code = str(totp_code).strip().replace(" ", "")
            # Prune expired replay entries (>120s)
            for k in [k for k, ts in self._USED_TOTP_CACHE.items() if now_mono - ts > 120]:
                self._USED_TOTP_CACHE.pop(k, None)
            if (uid, clean_code) in self._USED_TOTP_CACHE:
                return {"ok": False, "mfa_required": True, "error": "MFA code already used. Wait for the next 30-second code."}
            if not verify_totp(row["mfa_secret"], clean_code):
                fails.append(now_mono)
                self._TOTP_FAILURES[uid] = fails
                return {"ok": False, "mfa_required": True, "error": "Invalid MFA code."}
            # Clear failure counter on valid TOTP login
            self._TOTP_FAILURES.pop(uid, None)
            self._USED_TOTP_CACHE[(uid, clean_code)] = now_mono
        with self._conn() as con:
            con.execute("UPDATE users SET last_login = ? WHERE id = ?", (int(time.time()), int(row["id"])))
        user = self._user_dict(row)
        token = self.issue_session_token(user)
        return {"ok": True, "user": user, "token": token}

    def begin_mfa_setup(self, user_id: int) -> dict[str, Any]:
        user = self.get_user_by_id(user_id)
        if not user:
            return {"ok": False, "error": "User not found."}
        secret = generate_totp_secret()
        with self._conn() as con:
            con.execute("UPDATE users SET mfa_secret = ? WHERE id = ?", (secret, user_id))
        return {
            "ok": True,
            "secret": secret,
            "otpauth_uri": build_totp_uri(user["email"], secret, issuer="MAISP"),
        }

    def confirm_mfa_setup(self, user_id: int, code: str) -> dict[str, Any]:
        with self._conn() as con:
            row = con.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row or not row["mfa_secret"]:
                return {"ok": False, "error": "No MFA setup in progress."}
            if not verify_totp(row["mfa_secret"], code):
                return {"ok": False, "error": "Invalid 6-digit verification code."}
            con.execute("UPDATE users SET mfa_enabled = 1 WHERE id = ?", (user_id,))
        return {"ok": True, "mfa_enabled": True}

    def disable_mfa(self, user_id: int) -> dict[str, Any]:
        with self._conn() as con:
            con.execute("UPDATE users SET mfa_enabled = 0, mfa_secret = '' WHERE id = ?", (user_id,))
        return {"ok": True, "mfa_enabled": False}

    # --- Signed Sessions ---
    def issue_session_token(self, user: dict[str, Any]) -> str:
        payload = {
            "uid": user["id"],
            "email": user["email"],
            "role": user["role"],
            "exp": int(time.time()) + SESSION_TTL_SECONDS,
        }
        raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
        sig = hmac.new(self.signing_key, raw.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{raw}.{sig}"

    def verify_session_token(self, token: str) -> dict[str, Any] | None:
        if not token or "." not in token:
            return None
        try:
            raw, sig = token.rsplit(".", 1)
            expected = hmac.new(self.signing_key, raw.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return None
            padded = raw + "=" * ((4 - len(raw) % 4) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            if int(data.get("exp", 0)) < int(time.time()):
                return None
            user = self.get_user_by_id(int(data["uid"]))
            if not user or not user["active"]:
                return None
            return user
        except Exception:
            return None

    # --- SAML 2.0 & OIDC SSO Helpers ---
    def build_saml_sp_metadata(self, base_url: str) -> str:
        base = base_url.rstrip("/")
        entity_id = f"{base}/api/v1/maisp/auth/saml/metadata"
        acs_url = f"{base}/api/v1/maisp/auth/saml/acs"
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">\n'
            '  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">\n'
            '    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>\n'
            f'    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
            f'Location="{acs_url}" index="1" isDefault="true"/>\n'
            '  </md:SPSSODescriptor>\n'
            '</md:EntityDescriptor>\n'
        )

    def build_saml_login_url(self, base_url: str) -> str | None:
        if self.get_setting("saml_enabled", "false").lower() != "true":
            return None
        sso_url = self.get_setting("saml_sso_url", "")
        if not sso_url:
            return None
        base = base_url.rstrip("/")
        req_id = "id_" + secrets.token_hex(12)
        issue_instant = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        xml = (
            f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
            f'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{req_id}" Version="2.0" '
            f'IssueInstant="{issue_instant}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
            f'AssertionConsumerServiceURL="{base}/api/v1/maisp/auth/saml/acs">'
            f'<saml:Issuer>{base}/api/v1/maisp/auth/saml/metadata</saml:Issuer>'
            f'</samlp:AuthnRequest>'
        )
        deflated = zlib.compress(xml.encode("utf-8"))[2:-4]
        encoded = base64.b64encode(deflated).decode("ascii")
        sep = "&" if "?" in sso_url else "?"
        return f"{sso_url}{sep}SAMLRequest={urllib.parse.quote(encoded)}"

    def process_saml_acs(self, saml_response_b64: str) -> dict[str, Any]:
        if self.get_setting("saml_enabled", "false").lower() != "true":
            return {"ok": False, "error": "SAML SSO is not enabled."}
        idp_cert = (self.get_setting("saml_x509_cert", "") or "").strip()
        if not idp_cert:
            return {"ok": False, "error": "SAML IdP X.509 certificate is not configured; refusing unsigned assertion."}
        try:
            xml_bytes = base64.b64decode(saml_response_b64)
        except Exception:
            return {"ok": False, "error": "Malformed SAMLResponse payload."}
        # Block XXE / Billion Laughs entity expansion attacks before XML parsing
        xml_head = xml_bytes[:4096].upper()
        if b"<!DOCTYPE" in xml_head or b"<!ENTITY" in xml_head:
            return {"ok": False, "error": "Rejected SAML XML containing DOCTYPE/ENTITY declarations."}
        # Fail closed unless cryptographic XML signature verification succeeds
        try:
            from signxml import XMLVerifier
            from lxml import etree as lxml_etree
        except ImportError:
            return {
                "ok": False,
                "error": "SAML cryptographic verification requires 'signxml' and 'lxml'. Refusing unverified SAML assertion.",
            }
        try:
            parser = lxml_etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False)
            parsed = lxml_etree.fromstring(xml_bytes, parser=parser)
            verified = XMLVerifier().verify(parsed, x509_cert=idp_cert)
            root = verified.signed_xml
        except Exception:
            return {"ok": False, "error": "SAML XML signature verification failed against configured IdP certificate."}
        email = ""
        for elem in root.iter():
            tag = str(elem.tag)
            if tag.endswith("NameID") and elem.text:
                email = elem.text.strip().lower()
                break
        if not email or "@" not in email:
            return {"ok": False, "error": "Verified SAML assertion missing email NameID."}
        # Enforce Conditions NotOnOrAfter if present
        import datetime as _dt
        for elem in root.iter():
            if str(elem.tag).endswith("Conditions"):
                noa = elem.attrib.get("NotOnOrAfter")
                if noa:
                    try:
                        exp = _dt.datetime.fromisoformat(noa.replace("Z", "+00:00"))
                        if _dt.datetime.now(_dt.timezone.utc) > exp + _dt.timedelta(seconds=60):
                            return {"ok": False, "error": "SAML assertion has expired (NotOnOrAfter)."}
                    except Exception:
                        return {"ok": False, "error": "Invalid SAML Conditions NotOnOrAfter timestamp."}
        role_attr = self.get_setting("saml_role_attr", "role").lower()
        mapped_role = "user"
        for elem in root.iter():
            if str(elem.tag).endswith("Attribute"):
                name = (elem.attrib.get("Name") or "").lower()
                if name == role_attr or name.endswith("/" + role_attr):
                    for val_el in elem:
                        txt = (val_el.text or "").strip().lower()
                        if txt in VALID_ROLES:
                            mapped_role = txt
                            break
        return self._jit_provision_sso_user(email, mapped_role, provider="saml")

    def build_oidc_login_url(self, base_url: str) -> str | None:
        if self.get_setting("oidc_enabled", "false").lower() != "true":
            return None
        issuer = self.get_setting("oidc_issuer", "").rstrip("/")
        client_id = self.get_setting("oidc_client_id", "")
        if not issuer or not client_id:
            return None
        redirect_uri = f"{base_url.rstrip('/')}/api/v1/maisp/auth/oidc/callback"
        state = secrets.token_urlsafe(16)
        params = urllib.parse.urlencode({
            "client_id": client_id,
            "response_type": "code",
            "scope": "openid email profile",
            "redirect_uri": redirect_uri,
            "state": state,
        })
        return f"{issuer}/authorize?{params}"

    def _jit_provision_sso_user(self, email: str, role: str, provider: str) -> dict[str, Any]:
        now = int(time.time())
        row = self.get_user_by_email(email)
        if row:
            if not bool(row["active"]):
                return {"ok": False, "error": "User account is disabled."}
            with self._conn() as con:
                con.execute("UPDATE users SET last_login = ?, sso_provider = ? WHERE id = ?", (now, provider, int(row["id"])))
            user = self._user_dict(row)
        else:
            with self._conn() as con:
                cur = con.execute(
                    """INSERT INTO users (email, display_name, role, password_hash, active, sso_provider, created_at, last_login)
                       VALUES (?, ?, ?, ?, 1, ?, ?, ?)""",
                    (email, email.split("@")[0], role, _hash_password(secrets.token_urlsafe(24)), provider, now, now),
                )
                new_row = con.execute("SELECT * FROM users WHERE id = ?", (int(cur.lastrowid),)).fetchone()
                user = self._user_dict(new_row)
        return {"ok": True, "user": user, "token": self.issue_session_token(user)}
