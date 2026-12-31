# MAITX User & Analyst Guide

This guide covers day-to-day operations for **User (Analyst)** accounts on a self-hosted MAITX node. Users have read-only access to verified threat intelligence, search/correlation tools, and all export formats.

---

## 1. Signing In & Account Security

1. Navigate to your organization's MAITX URL (for example, `https://maitx.corp.example`).
2. Sign in with your organization credentials or your enterprise **SAML 2.0 / OIDC SSO** button if enabled by your administrator.
3. **Enabling MFA (Recommended)**:
   - Click **Account & MFA** in the left navigation rail.
   - Click **Enable MFA**, scan or enter the generated TOTP secret into your authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Authy, etc.), and enter the 6-digit verification code to activate.
   - Each 6-digit code is single-use. Five consecutive failed MFA attempts trigger a 15-minute cooldown.

---

## 2. Navigating the Threat Feed

The main **Threat Feed** view lists all verified threats available on your node.

### Filtering & Pagination
- **Search bar**: Filter by threat title, IOC value (IP, domain, hash, CVE, AI pattern), or MITRE technique ID (`T1190`, `AML.T0051`).
- **Type filter**:
  - `Malware`: Traditional malware, botnet C2, ransomware, and actively exploited CVEs.
  - `AI Attacks (Targeting AI)`: Attacks directed *against* LLMs, MCP servers, RAG/vector stores, or ML clusters (prompt injection, model distillation, weight extraction, ShadowRay).
  - `AI-Driven (Agents / Swarms)`: Attacks *conducted by* autonomous AI agents or coordinated multi-IP AI swarms.
  - `Hybrid`: Campaigns combining traditional malware infrastructure with AI attack techniques.
- **Severity filter**: `Critical`, `High`, `Medium`, `Low`.
- **Date Range filter**: `All Time`, `Last 24h`, `Last 7d`, `Last 30d`, `Last 90d`.
- **Page size**: Switch between **50**, **100**, or **200** rows per page and use **Prev / Next** controls to browse large feeds.

---

## 3. Inspecting a Threat Record

Click any row in the Threat Feed to open the 4-tab Inspector Drawer:

1. **Overview**: Plain-English summary (`what_happened`), TLP classification, confidence score (80–99 based on verified corroborations), sighting count, and MITRE ATT&CK / MITRE ATLAS tags.
2. **Indicators**: All associated IOCs (`ip`, `domain`, `url`, `sha256`, `cve`, `ai_pattern`) with one-click copy.
3. **Detect & Respond**: Ready-to-use Sigma detection rules and recommended containment playbooks.
4. **Related**: Automatically correlated threats that share overlapping IOCs or MITRE ATT&CK/ATLAS techniques.

---

## 4. Exporting Threat Intelligence

Click **Export** in the top bar to download verified intelligence filtered by date range (`Last 24h`, `Last 7d`, `Last 30d`, `All`, or `Custom Start/End Date`):

- **STIX 2.1 Bundle (`.json`)**: For TIPs, Splunk Enterprise Security, Elastic, OpenCTI, and MISP.
- **External Dynamic List (`.txt`)**: Plain-text indicator list (1 per line) for Palo Alto PAN-OS, FortiGate, and Cisco FTD.
- **CSV Lookup (`.csv`)**: Formula-injection-safe flat table for Splunk lookups, Excel, or reporting.
- **Sigma YAML (`.yml`)**: Multi-document detection rule stream ready for SIEM conversion.
- **Sentinel KQL**: Ready-to-paste Microsoft Sentinel `externaldata()` hunting query.
- **Offline `.kpkg` Bundle**: Integrity-hashed JSON pack for air-gapped transfer.

---

## 5. Using the API (Read & Lookup)

If your administrator has issued you an API key (`maitx_live_...`), open the **Integrations** tab for copy-paste examples in **cURL**, **Python**, **JavaScript**, **PowerShell**, and **Go**, including:
- `GET /api/v1/maitx/threats` (filtered feed queries)
- `POST /api/v1/maitx/check` (single-incident lookup with substring/pattern matching)
- `POST /api/v1/maitx/check/bulk` (local high-throughput exact-match lookup of up to 10,000 IOCs per request)
