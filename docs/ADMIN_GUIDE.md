# MAITX Administrator Guide

This guide covers deployment hardening, identity and access management, API key governance, sync architecture, external OSINT connectors, and operations for **Admin** accounts on a self-hosted MAITX node.

---

## 1. Production Hardening Checklist

Before allowing users or SIEMs onto a new MAITX instance:

1. **Disable demo accounts**: Set `MAISP_SEED_DEMO=false` in `.env` before first boot (or delete `editor@maitx.local` and `analyst@maitx.local` in **Admin -> Users**).
2. **Rotate default admin password**: Set a strong `MAISP_ADMIN_PASSWORD` and enable **TOTP MFA** on `admin@maitx.local` immediately.
3. **Set a dedicated session secret**: Configure a 64-character random hex string in `MAISP_SESSION_SECRET`.
4. **Terminate TLS at a reverse proxy**: Bind MAITX to `127.0.0.1:8090` and expose only HTTPS (443) via Nginx, Caddy, or a corporate load balancer. MAITX automatically sets `Secure` cookies and HSTS when `X-Forwarded-Proto: https` is present.
5. **Keep `require_login=true`**: Enabled by default. Only enable `public_feeds=true` if your internal network allows unauthenticated firewall/SIEM polling of EDL/TAXII endpoints (recommended: keep `public_feeds=false` and issue dedicated API keys instead).

---

## 2. User Management & RBAC

Navigate to **Admin -> Users** to manage accounts:

| Role | Permissions |
|---|---|
| `user` | Browse, search, inspect, and export verified threats; manage own MFA. |
| `editor` | All `user` permissions + submit threats, append indicators, corroborate sightings, approve/reject Quarantine Review Queue, run Sync Now, import `.kpkg`. |
| `admin` | All `editor` permissions + create/edit/disable/delete users, enforce MFA, configure SAML/OIDC SSO, issue/revoke API keys, configure Sync & Peers and External Connectors. |

- Admins cannot delete their own active account (safety guard against accidental lockout).
- Failed logins are rate-limited to **10 attempts per 15 minutes** per IP and per account.

---

## 3. Enterprise Authentication (MFA, SAML 2.0 & OIDC)

Configure under **Admin -> Auth & SSO**:

- **Enforce MFA (`enforce_mfa`)**: Requires all password-based users to enroll RFC 6238 TOTP MFA.
- **SAML 2.0 SSO**:
  - Download SP Metadata from `GET /api/v1/maitx/auth/saml/metadata`.
  - Configure your IdP's **SSO URL**, **Entity ID**, **Role Attribute**, and **X.509 Signing Certificate**.
  - **Cryptographic Verification Requirement**: MAITX fails closed on unsigned SAML assertions. Install `signxml` and `lxml` in your container/venv when enabling SAML 2.0 in production so assertions are cryptographically verified against the configured IdP X.509 certificate and `NotOnOrAfter` window.
- **OIDC SSO**: Configure Issuer URL, Client ID, Client Secret, and Role Claim.

---

## 4. API Key Lifecycle

Navigate to **Integrations -> API Keys** (Admin-only):

- **Issuing Keys**: Every key requires a descriptive **Name** (e.g., `prod-sentinel-taxii`, `panos-edl-fw01`). The plaintext key (`maitx_live_...`) is displayed once upon creation and stored only as a SHA-256 hash.
- **Auditing**: View key prefix, issuer email, issue timestamp, and last-used timestamp.
- **Revocation**: Click **Revoke** to invalidate a key immediately (takes effect on the next request).

---

## 5. Sync Modes & Watermark Delta Scheduling

Configure under **Sync & Peers**:

- **Sharing Mode**:
  - `pull_only` *(default)*: Pulls verified intel from `upstream_url` and configured `peer_urls`; never pushes local intel out.
  - `bidirectional`: Pulls upstream/peer feeds and allows opt-in sharing of sanitized TLP:CLEAR/GREEN records.
  - `airgapped`: Disables all outbound sync requests; use `.kpkg` export/import exclusively.
- **Recurring Schedule**: Controlled by `sync_interval_hours` (default `6`, range `0–168`; `0` disables automatic sync).
- **Watermark Delta Behavior**:
  - First sync (`last_sync_at = 0`) performs a full bootstrap pull (`?until=<now>`).
  - Subsequent syncs send `?since=<last_sync - 5s>&until=<now>` and advance `last_sync_at` only if all configured sources succeed.
- **Internal Peer Nodes**: By default, SSRF protection blocks outbound sync/connector requests to RFC1918 and loopback addresses (and always blocks cloud metadata `169.254.169.254`). To sync with an internal RFC1918 MAITX peer, explicitly set `MAITX_ALLOW_PRIVATE_PEERS=true`.

---

## 6. Outbound External OSINT Connectors

Under **Integrations -> External API Connectors**, admins can connect external threat feeds where the remote provider issues the API key (for example: URLhaus, Feodo Tracker, CISA KEV, VirusTotal, AlienVault OTX, AbuseIPDB, Shodan, or Custom REST):

- Choose authentication type (`None`, `Header`, `Bearer Token`, or `Query Parameter`).
- All outbound connector URLs pass through DNS-resolving SSRF protection before any HTTP request is issued.
- Trigger pulls on demand via **Sync** and monitor last-sync status and imported record counts.

---

## 7. Backup & Recovery

All persistent state lives inside `MAITX_DATA_DIR` (`/data` in Docker):
- `maisp_hub.db`: Threat intelligence records, sighting log, and correlation history (SQLite WAL mode).
- `maisp_auth.db`: Local users, RBAC roles, MFA secrets, API key hashes, SSO settings, sync watermarks, and external connectors.

### Online Backup (Zero Downtime)
```bash
docker exec maitx-node python -c "
import sqlite3
for name in ('maisp_hub.db', 'maisp_auth.db'):
    src = sqlite3.connect(f'/data/{name}')
    dst = sqlite3.connect(f'/data/{name}.bak')
    src.backup(dst)
    dst.close(); src.close()
"
```
Copy `/data/*.bak` to your encrypted backup store. To restore, stop the container, replace the `.db` files in the volume, and restart `docker compose up -d`.
