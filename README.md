# MAITX â€” Malware & AI Threat Exchange

MAITX is an open, self-hostable threat intelligence platform unifying classic Malware IOCs (IPs, domains, URLs, file hashes, CVEs, Sigma rules) with **MITRE ATLAS** AI/LLM attack patterns (`ai_attack`) and autonomous AI-driven / swarm threats (`ai_driven`).

Built on a flat, plain-English `maitx/1.0` schema, MAITX is designed for direct API integration with modern SIEMs, SOARs, firewalls, and AI SOC agents without legacy MISP nesting or jargon.

---

## Key Capabilities

- **Plain-English `maitx/1.0` Schema**: Flat JSON records covering `category` (`malware`, `ai_attack`, `ai_driven`, `hybrid`), `severity`, `tlp`, `confidence`, `sightings`, `indicators`, `mitre.attack`, `mitre.atlas`, `detect`, and `respond`.
- **Native SIEM, SOAR & Firewall Exports**:
  - **Microsoft Sentinel**: TAXII 2.1 server (`/api/v1/maitx/taxii2/`) + live KQL `externaldata()` hunt query (`/api/v1/maitx/exports/sentinel-kql`)
  - **Firewalls (Palo Alto PAN-OS, Fortinet FortiGate, Cisco FTD)**: External Dynamic Lists (`/api/v1/maitx/exports/edl?type=ip|domain|url|all`)
  - **SIEM / TIP (Splunk, Elastic, QRadar, OpenCTI)**: STIX 2.1 Bundles, CSV lookup tables, and multi-document Sigma YAML
  - **Air-Gapped Environments**: Integrity-verified `.kpkg` export and import (`/exports/kpkg`, `/imports/kpkg`)
- **High-Throughput Local Bulk IOC Lookup**: Self-hosted nodes expose `POST /api/v1/maitx/check/bulk` for O(1) exact-match lookups of up to **10,000 IOCs per request** (JSON array or newline `text/plain`) entirely within your own network.
- **Watermark Delta Sync**: Initial installation performs a single bootstrap pull; subsequent scheduled syncs pull only new or updated records (`?since=<last_sync>&until=<now>`).
- **Enterprise Access Control**: 3-tier RBAC (`user`, `editor`, `admin`), RFC 6238 TOTP MFA, SAML 2.0 (cryptographically verified), OIDC SSO, and admin-managed API keys.
- **Defense-in-Depth Anti-Poisoning**: Server-side PII/secret/RFC1918 scrubbing, critical-infrastructure and SaaS safe-list (including CIDR and IPv4-mapped IPv6 protection), Unicode/prompt-injection neutralization, and quarantine review workflow.

---

## Production Deployment

### Prerequisites

- Linux host or VM (minimum 1 vCPU, 512 MB RAM, 5 GB disk)
- Docker Engine 24+ and Docker Compose v2 (recommended), or Python 3.10+
- A TLS-terminating reverse proxy (Nginx, Caddy, Traefik, or corporate load balancer) with a valid certificate for your internal or public hostname (e.g., `maitx.corp.example`)

### Option 1: Docker Compose (Recommended)

1. **Clone the repository onto your server:**
   ```bash
   git clone https://github.com/jelsoar/MAITX.git /opt/maitx
   cd /opt/maitx
   ```

2. **Create a `.env` file with production credentials and settings:**
   ```env
   PORT=8090
   MAITX_DATA_DIR=/data

   # Production security settings (required before exposing to users)
   MAISP_SEED_DEMO=false
   MAISP_ADMIN_PASSWORD=Replace-With-Strong-Unique-Admin-Password!
   MAISP_SESSION_SECRET=Replace-With-64-Char-Random-Hex-Secret

   # Watermark delta sync (set sharing_mode=airgapped in Admin UI for offline networks)
   MAITX_UPSTREAM_URL=https://jelsoar.com/api/v1/maitx/threats
   MAITX_SYNC_INTERVAL_HOURS=6
   MAITX_SYNC_ON_STARTUP=true
   ```

3. **Bind the container to loopback (`127.0.0.1:8090:8090`) in `docker-compose.yml` when running behind a reverse proxy, then start the service:**
   ```bash
   docker compose --env-file .env up -d --build
   ```

4. **Verify service health:**
   ```bash
   curl -s http://127.0.0.1:8090/healthz
   # Expected: {"status":"ok","service":"maitx-standalone","schema":"maitx/1.0"}
   ```

5. **Configure TLS Reverse Proxy (Example: Nginx):**
   ```nginx
   server {
       listen 443 ssl http2;
       server_name maitx.corp.example;

       ssl_certificate     /etc/ssl/certs/maitx.crt;
       ssl_certificate_key /etc/ssl/private/maitx.key;

       client_max_body_size 5m;

       location / {
           proxy_pass http://127.0.0.1:8090;
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto https;
       }
   }
   ```

### Option 2: Bare-Metal / Python Virtual Environment (`systemd`)

```bash
python3 -m venv /opt/maitx-venv
source /opt/maitx-venv/bin/activate
pip install git+https://github.com/jelsoar/MAITX.git

export HOST=127.0.0.1
export PORT=8090
export MAITX_DATA_DIR=/var/lib/maitx
export MAISP_SEED_DEMO=false
export MAISP_ADMIN_PASSWORD="Replace-With-Strong-Unique-Admin-Password!"
export MAISP_SESSION_SECRET="Replace-With-64-Char-Random-Hex-Secret"

maitx-server
```

---

## Configuration Reference

| Variable | Default | Description |
|---|---|---|
| `HOST` | `0.0.0.0` | Bind address inside container or host |
| `PORT` | `8090` | Listening HTTP port |
| `MAITX_DATA_DIR` | `./data` | Persistent directory for SQLite databases (`maisp_hub.db`, `maisp_auth.db`) |
| `MAISP_SEED_DEMO` | `true` | Set to `false` in production to prevent creating default demo editor/analyst accounts |
| `MAISP_ADMIN_PASSWORD` | `MAITX-Admin-2026!` | Initial password for `admin@maitx.local` on first boot (change immediately) |
| `MAISP_SESSION_SECRET` | Auto-generated | Signing secret for HttpOnly session cookies |
| `MAITX_UPSTREAM_URL` | `https://jelsoar.com/api/v1/maitx/threats` | Upstream MAITX hub feed URL |
| `MAITX_SYNC_INTERVAL_HOURS` | `6` | Recurring watermark delta sync interval in hours (`0` disables scheduled sync) |
| `MAITX_SYNC_ON_STARTUP` | `false` | Set `true` to run an initial bootstrap/delta sync automatically on container start |
| `MAITX_MAX_BODY_BYTES` | `5242880` (5 MB) | Maximum HTTP request payload size |
| `MAITX_ALLOW_PRIVATE_PEERS` | `false` | Set `true` only if syncing with internal RFC1918 peer MAITX nodes |

---

## API Quickstart (Self-Hosted Node)

Issue an API key from **Integrations -> API Keys** (Admin role), then query your instance:

```bash
# Query verified threats within a time window
curl -s "https://maitx.corp.example/api/v1/maitx/threats?category=ai_attack&since=2026-01-01" \
  -H "X-API-Key: maitx_live_<YOUR_KEY>"

# Local high-throughput bulk IOC lookup (up to 10,000 IOCs per call)
curl -s -X POST "https://maitx.corp.example/api/v1/maitx/check/bulk" \
  -H "Content-Type: application/json" \
  -H "X-API-Key: maitx_live_<YOUR_KEY>" \
  -d '{"indicators":["198.51.100.42","bad.example"],"compact":true}'

# Pull Palo Alto / FortiGate Firewall External Dynamic List (IPs only)
curl -s "https://maitx.corp.example/api/v1/maitx/exports/edl?type=ip" \
  -H "X-API-Key: maitx_live_<YOUR_KEY>"
```

---

## Role Documentation

- **[User / Analyst Guide](docs/USER_GUIDE.md)** â€” Searching threats, interpreting categories (`malware`, `ai_attack`, `ai_driven`, `hybrid`), exporting IOCs/rules, and managing account MFA.
- **[Editor Guide](docs/EDITOR_GUIDE.md)** â€” Submitting sanitized threats, appending indicators, working the Quarantine Review Queue, running delta syncs, and importing/exporting `.kpkg` offline packs.
- **[Administrator Guide](docs/ADMIN_GUIDE.md)** â€” Production hardening, RBAC user management, SAML 2.0 / OIDC SSO, API key lifecycle, external OSINT connectors, and backup/recovery.

---

## Public Community Hub

Browse verified threats or integrate directly with the public community hub at **https://jelsoar.com/maitx**.
