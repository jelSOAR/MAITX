"""MAISP Hub Account Registration, Social OAuth (Google, GitHub, Microsoft), and Self-Service API Keys.

Enables public users on jelsoar.com/maisp to:
  - Browse, search, and manually export threats with zero login friction
  - Register/Sign in via Email+Password, Google, GitHub, or Microsoft OAuth 2.0
  - Issue and revoke a personal MAITX API key (1 active Read + Sightings key per account) for automated SIEM/API use
  - Provision a cryptographically separate, dedicated MAISP API key directly from a jelSOAR instance
    (never reusing jelSOAR license keys, vault keys, or session secrets)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from maitx.hub import MAISP_HUB_DB

HUB_SESSION_COOKIE = "maisp_hub_session"
HUB_SESSION_TTL = 14 * 86400
HUB_SESSION_IDLE_TIMEOUT = max(60, int(os.environ.get("MAITX_HUB_IDLE_TIMEOUT_SEC", "1800")))
MAX_ACTIVE_KEYS_PER_USER = 1

FREE_EMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "hotmail.com",
    "outlook.com", "live.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "aol.com",
}


def _hash_pw(password: str, salt_hex: str | None = None) -> str:
    salt = salt_hex or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 200_000)
    return f"pbkdf2_sha256$200000${salt}${dk.hex()}"


def _verify_pw(password: str, stored: str) -> bool:
    try:
        scheme, iters, salt, expected = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), expected)
    except Exception:
        return False


def _signing_secret() -> bytes:
    raw = (
        os.environ.get("MAISP_SESSION_SECRET")
        or os.environ.get("JEL_SESSION_SECRET")
        or os.environ.get("SECRET_KEY")
        or "maisp-hub-default-signing-key-change-in-prod"
    )
    return hashlib.sha256(raw.encode("utf-8")).digest()


def _oauth_provider_config(provider: str) -> dict[str, str] | None:
    p = provider.lower()
    if p == "google":
        cid = (os.environ.get("MAISP_GOOGLE_CLIENT_ID") or os.environ.get("GOOGLE_CLIENT_ID") or "").strip()
        sec = (os.environ.get("MAISP_GOOGLE_CLIENT_SECRET") or os.environ.get("GOOGLE_CLIENT_SECRET") or "").strip()
        if not cid or not sec:
            return None
        return {
            "client_id": cid, "client_secret": sec,
            "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_url": "https://oauth2.googleapis.com/token",
            "userinfo_url": "https://www.googleapis.com/oauth2/v2/userinfo",
            "scope": "openid email profile",
        }
    if p == "github":
        cid = (os.environ.get("MAISP_GITHUB_CLIENT_ID") or os.environ.get("GITHUB_CLIENT_ID") or "").strip()
        sec = (os.environ.get("MAISP_GITHUB_CLIENT_SECRET") or os.environ.get("GITHUB_CLIENT_SECRET") or "").strip()
        if not cid or not sec:
            return None
        return {
            "client_id": cid, "client_secret": sec,
            "auth_url": "https://github.com/login/oauth/authorize",
            "token_url": "https://github.com/login/oauth/access_token",
            "userinfo_url": "https://api.github.com/user",
            "scope": "read:user user:email",
        }
    if p == "microsoft":
        cid = (os.environ.get("MAISP_MICROSOFT_CLIENT_ID") or os.environ.get("MICROSOFT_CLIENT_ID") or "").strip()
        sec = (os.environ.get("MAISP_MICROSOFT_CLIENT_SECRET") or os.environ.get("MICROSOFT_CLIENT_SECRET") or "").strip()
        if not cid or not sec:
            return None
        return {
            "client_id": cid, "client_secret": sec,
            "auth_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "userinfo_url": "https://graph.microsoft.com/v1.0/me",
            "scope": "openid email profile User.Read",
        }
    return None


class MAISPAccountEngine:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or MAISP_HUB_DB)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(str(self.db_path), timeout=15)
        c.row_factory = sqlite3.Row
        return c

    def _init_db(self) -> None:
        with self._conn() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS maisp_accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL DEFAULT '',
                    org_name TEXT NOT NULL DEFAULT '',
                    provider TEXT NOT NULL DEFAULT 'email',
                    password_hash TEXT NOT NULL DEFAULT '',
                    trust_tier TEXT NOT NULL DEFAULT 'community',
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL,
                    last_login INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS maisp_user_api_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    trust_tier TEXT NOT NULL DEFAULT 'community',
                    issued_at INTEGER NOT NULL,
                    last_used_at INTEGER NOT NULL DEFAULT 0,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS maisp_hub_sessions (
                    sid TEXT PRIMARY KEY,
                    account_id INTEGER NOT NULL,
                    last_activity_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_hub_sess_exp ON maisp_hub_sessions(expires_at);
                """
            )
            c.commit()

    def _acct_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "email": row["email"],
            "display_name": row["display_name"],
            "org_name": row["org_name"],
            "provider": row["provider"],
            "trust_tier": row["trust_tier"],
            "active": bool(row["active"]),
            "created_at": int(row["created_at"] or 0),
        }

    def available_oauth_providers(self) -> list[str]:
        return [p for p in ("google", "github", "microsoft") if _oauth_provider_config(p) is not None]

    # --- Email Registration & Login ---
    def register_email(self, email: str, password: str, display_name: str = "", org_name: str = "") -> dict[str, Any]:
        em = (email or "").strip().lower()
        if not em or "@" not in em or "." not in em.split("@")[-1]:
            return {"ok": False, "error": "Please enter a valid email address."}
        if len(password or "") < 8:
            return {"ok": False, "error": "Password must be at least 8 characters."}
        domain = em.split("@")[-1]
        trust_tier = "community" if domain in FREE_EMAIL_DOMAINS else "probation"
        now = int(time.time())
        try:
            with self._conn() as c:
                cur = c.execute(
                    """INSERT INTO maisp_accounts (email, display_name, org_name, provider, password_hash, trust_tier, active, created_at, last_login)
                       VALUES (?, ?, ?, 'email', ?, ?, 1, ?, ?)""",
                    (em, (display_name or em.split("@")[0]).strip(), (org_name or domain).strip(), _hash_pw(password), trust_tier, now, now),
                )
                c.commit()
                row = c.execute("SELECT * FROM maisp_accounts WHERE id = ?", (int(cur.lastrowid),)).fetchone()
            acct = self._acct_dict(row)
            return {"ok": True, "account": acct, "token": self.issue_session_token(acct)}
        except sqlite3.IntegrityError:
            return {"ok": False, "error": "An account with this email already exists. Sign in instead."}

    def login_email(self, email: str, password: str) -> dict[str, Any]:
        em = (email or "").strip().lower()
        with self._conn() as c:
            row = c.execute("SELECT * FROM maisp_accounts WHERE lower(email) = ?", (em,)).fetchone()
            if not row or not bool(row["active"]) or not row["password_hash"]:
                return {"ok": False, "error": "Invalid email or password."}
            if not _verify_pw(password, row["password_hash"]):
                return {"ok": False, "error": "Invalid email or password."}
            c.execute("UPDATE maisp_accounts SET last_login = ? WHERE id = ?", (int(time.time()), int(row["id"])))
            c.commit()
        acct = self._acct_dict(row)
        return {"ok": True, "account": acct, "token": self.issue_session_token(acct)}

    def upsert_oauth_account(self, email: str, display_name: str, provider: str) -> dict[str, Any]:
        em = (email or "").strip().lower()
        if not em or "@" not in em:
            return {"ok": False, "error": "OAuth provider did not return an email address."}
        now = int(time.time())
        domain = em.split("@")[-1]
        trust_tier = "community" if domain in FREE_EMAIL_DOMAINS else "probation"
        with self._conn() as c:
            row = c.execute("SELECT * FROM maisp_accounts WHERE lower(email) = ?", (em,)).fetchone()
            if row:
                if not bool(row["active"]):
                    return {"ok": False, "error": "Account is disabled."}
                c.execute("UPDATE maisp_accounts SET last_login = ? WHERE id = ?", (now, int(row["id"])))
                c.commit()
            else:
                cur = c.execute(
                    """INSERT INTO maisp_accounts (email, display_name, org_name, provider, password_hash, trust_tier, active, created_at, last_login)
                       VALUES (?, ?, ?, ?, '', ?, 1, ?, ?)""",
                    (em, (display_name or em.split("@")[0]).strip(), domain, provider, trust_tier, now, now),
                )
                c.commit()
                row = c.execute("SELECT * FROM maisp_accounts WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        acct = self._acct_dict(row)
        return {"ok": True, "account": acct, "token": self.issue_session_token(acct)}

    # --- OAuth 2.0 Redirect & Token Exchange ---
    def build_oauth_redirect(self, provider: str, base_url: str, *, state: str | None = None) -> str | None:
        cfg = _oauth_provider_config(provider)
        if not cfg:
            return None
        redirect_uri = f"{base_url.rstrip('/')}/api/v1/maitx/account/oauth/{provider}/callback"
        params = urllib.parse.urlencode({
            "client_id": cfg["client_id"],
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": cfg["scope"],
            "state": state or secrets.token_urlsafe(24),
        })
        return f"{cfg['auth_url']}?{params}"

    def complete_oauth_callback(self, provider: str, code: str, base_url: str) -> dict[str, Any]:
        cfg = _oauth_provider_config(provider)
        if not cfg:
            return {"ok": False, "error": f"{provider} OAuth is not configured on this server."}
        redirect_uri = f"{base_url.rstrip('/')}/api/v1/maitx/account/oauth/{provider}/callback"
        form = urllib.parse.urlencode({
            "client_id": cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "code": code,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }).encode("utf-8")
        try:
            req = urllib.request.Request(
                cfg["token_url"], data=form, method="POST",
                headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "MAITX/1.0"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                tok_data = json.loads(resp.read().decode("utf-8"))
            access_token = tok_data.get("access_token")
            if not access_token:
                return {"ok": False, "error": "OAuth token exchange failed."}
            ureq = urllib.request.Request(
                cfg["userinfo_url"],
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json", "User-Agent": "MAITX/1.0"},
            )
            with urllib.request.urlopen(ureq, timeout=15) as uresp:
                uinfo = json.loads(uresp.read().decode("utf-8"))
            email = uinfo.get("email") or uinfo.get("mail") or uinfo.get("userPrincipalName") or ""
            name = uinfo.get("name") or uinfo.get("displayName") or uinfo.get("login") or ""
            if not email and provider == "github":
                ereq = urllib.request.Request(
                    "https://api.github.com/user/emails",
                    headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json", "User-Agent": "MAITX/1.0"},
                )
                with urllib.request.urlopen(ereq, timeout=15) as eresp:
                    emails = json.loads(eresp.read().decode("utf-8"))
                primary = next((e["email"] for e in emails if e.get("primary") and e.get("verified")), "")
                email = primary or (emails[0]["email"] if emails else "")
            return self.upsert_oauth_account(email, name, provider)
        except Exception as exc:
            return {"ok": False, "error": f"OAuth error: {exc}"}

    # --- Signed Session Tokens (with server-side idle timeout + revocation) ---
    def issue_session_token(self, acct: dict[str, Any]) -> str:
        now = int(time.time())
        sid = secrets.token_hex(16)
        exp = now + HUB_SESSION_TTL
        with self._conn() as c:
            c.execute("DELETE FROM maisp_hub_sessions WHERE expires_at < ? OR last_activity_at < ?", (now, now - HUB_SESSION_IDLE_TIMEOUT))
            c.execute(
                "INSERT INTO maisp_hub_sessions (sid, account_id, last_activity_at, expires_at) VALUES (?, ?, ?, ?)",
                (sid, int(acct["id"]), now, exp),
            )
            c.commit()
        payload = {"aid": acct["id"], "email": acct["email"], "sid": sid, "iat": now, "exp": exp}
        raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
        sig = hmac.new(_signing_secret(), raw.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{raw}.{sig}"

    def revoke_session_token(self, token: str) -> None:
        if not token or "." not in token:
            return
        try:
            raw, sig = token.rsplit(".", 1)
            expected = hmac.new(_signing_secret(), raw.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return
            padded = raw + "=" * ((4 - len(raw) % 4) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            sid = str(data.get("sid") or "").strip()
            if sid:
                with self._conn() as c:
                    c.execute("DELETE FROM maisp_hub_sessions WHERE sid = ?", (sid,))
                    c.commit()
        except Exception:
            pass

    def verify_session_token(self, token: str) -> dict[str, Any] | None:
        if not token or "." not in token:
            return None
        try:
            raw, sig = token.rsplit(".", 1)
            expected = hmac.new(_signing_secret(), raw.encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return None
            padded = raw + "=" * ((4 - len(raw) % 4) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            now = int(time.time())
            if int(data.get("exp", 0)) < now:
                return None
            sid = str(data.get("sid") or "").strip()
            with self._conn() as c:
                if sid:
                    srow = c.execute(
                        "SELECT account_id, last_activity_at, expires_at FROM maisp_hub_sessions WHERE sid = ?",
                        (sid,),
                    ).fetchone()
                    if not srow:
                        return None
                    if int(srow["expires_at"]) < now or (now - int(srow["last_activity_at"])) > HUB_SESSION_IDLE_TIMEOUT:
                        c.execute("DELETE FROM maisp_hub_sessions WHERE sid = ?", (sid,))
                        c.commit()
                        return None
                    if (now - int(srow["last_activity_at"])) >= 60:
                        c.execute("UPDATE maisp_hub_sessions SET last_activity_at = ? WHERE sid = ?", (now, sid))
                        c.commit()
                else:
                    # Legacy stateless cookie issued before idle-timeout rollout: enforce idle window from issuance
                    issued = int(data.get("iat") or (int(data.get("exp", 0)) - HUB_SESSION_TTL))
                    if (now - issued) > HUB_SESSION_IDLE_TIMEOUT:
                        return None
                row = c.execute("SELECT * FROM maisp_accounts WHERE id = ? AND active = 1", (int(data["aid"]),)).fetchone()
                return self._acct_dict(row) if row else None
        except Exception:
            return None

    # --- Self-Service User API Keys ---
    def list_user_keys(self, account_id: int) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM maisp_user_api_keys WHERE account_id = ? AND revoked = 0 ORDER BY id DESC",
                (int(account_id),),
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "name": r["name"],
                    "key_prefix": r["key_prefix"],
                    "trust_tier": r["trust_tier"],
                    "issued_at": int(r["issued_at"]),
                    "last_used_at": int(r["last_used_at"] or 0),
                    "revoked": bool(r["revoked"]),
                }
                for r in rows
            ]

    def issue_user_key(self, account_id: int, name: str = "Personal Hub Key", *, key_prefix_tag: str = "maitx_usr_") -> dict[str, Any]:
        clean = (name or "").strip() or "Personal Hub Key"
        now = int(time.time())
        with self._conn() as c:
            acct = c.execute("SELECT * FROM maisp_accounts WHERE id = ? AND active = 1", (int(account_id),)).fetchone()
            if not acct:
                return {"ok": False, "error": "Account not found."}
            active_cnt = int(c.execute("SELECT COUNT(*) FROM maisp_user_api_keys WHERE account_id = ? AND revoked = 0", (int(account_id),)).fetchone()[0])
            if active_cnt >= MAX_ACTIVE_KEYS_PER_USER:
                return {"ok": False, "error": "Public hub accounts are limited to 1 active API key. Revoke your existing key to generate a new one."}
            raw_key = key_prefix_tag + secrets.token_urlsafe(24)
            prefix = raw_key[:18] + "..."
            khash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
            cur = c.execute(
                """INSERT INTO maisp_user_api_keys (account_id, name, key_prefix, key_hash, trust_tier, issued_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (int(account_id), clean, prefix, khash, acct["trust_tier"], now),
            )
            c.commit()
            kid = int(cur.lastrowid)
        return {
            "ok": True,
            "api_key": raw_key,
            "key": {"id": kid, "name": clean, "key_prefix": prefix, "trust_tier": acct["trust_tier"], "issued_at": now, "last_used_at": 0, "revoked": False},
        }

    def revoke_user_key(self, account_id: int, key_id: int) -> dict[str, Any]:
        with self._conn() as c:
            cur = c.execute("DELETE FROM maisp_user_api_keys WHERE id = ? AND account_id = ?", (int(key_id), int(account_id)))
            c.commit()
            if cur.rowcount == 0:
                return {"ok": False, "error": "API key not found."}
        return {"ok": True}

    def verify_user_api_key(self, raw_key: str) -> dict[str, Any] | None:
        key = (raw_key or "").strip()
        if not key:
            return None
        khash = hashlib.sha256(key.encode("utf-8")).hexdigest()
        now = int(time.time())
        with self._conn() as c:
            row = c.execute(
                """SELECT k.*, a.email, a.org_name, a.active AS acct_active, a.trust_tier AS live_trust_tier
                   FROM maisp_user_api_keys k
                   JOIN maisp_accounts a ON a.id = k.account_id
                   WHERE k.key_hash = ? AND k.revoked = 0 AND a.active = 1""",
                (khash,),
            ).fetchone()
            if not row:
                return None
            if now - int(row["last_used_at"] or 0) >= 60:
                c.execute("UPDATE maisp_user_api_keys SET last_used_at = ? WHERE id = ?", (now, int(row["id"])))
                c.commit()
            # SECURITY: Always enforce live account trust_tier (not stale key-creation snapshot)
            tier = row["live_trust_tier"]
            return {
                "account_id": int(row["account_id"]),
                "email": row["email"],
                "org_name": row["org_name"] or row["email"],
                "trust_tier": tier,
                "can_promote": tier in ("sensor", "verified_org"),
            }

    def provision_jelsoar_dedicated_key(self, org_name: str, license_id: str, node_name: str = "jelsoar-node") -> dict[str, Any]:
        """Issue a cryptographically separate, dedicated MAISP API key for a jelSOAR instance."""
        clean_org = (org_name or "jelSOAR Organization").strip()
        clean_lic = (license_id or "local").strip()
        acct_email = f"jelsoar-{hashlib.sha256(clean_lic.encode()).hexdigest()[:10]}@nodes.jelsoar.local"
        now = int(time.time())
        with self._conn() as c:
            row = c.execute("SELECT * FROM maisp_accounts WHERE email = ?", (acct_email,)).fetchone()
            if not row:
                cur = c.execute(
                    """INSERT INTO maisp_accounts (email, display_name, org_name, provider, password_hash, trust_tier, active, created_at, last_login)
                       VALUES (?, ?, ?, 'jelsoar_node', '', 'verified_org', 1, ?, ?)""",
                    (acct_email, f"{clean_org} ({node_name})", clean_org, now, now),
                )
                c.commit()
                aid = int(cur.lastrowid)
            else:
                aid = int(row["id"])
        return self.issue_user_key(aid, f"jelSOAR Node ({node_name})", key_prefix_tag="maitx_soar_")
