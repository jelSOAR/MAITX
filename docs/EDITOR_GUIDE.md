# MAITX Editor Guide

This guide covers workflows for **Editor** accounts on a self-hosted MAITX node. Editors inherit all User permissions and can submit new threats, attach newly discovered indicators, corroborate sightings, review quarantined submissions, and trigger feed syncs.

---

## 1. Sharing a New Threat

1. Click **+ Share Threat** in the top-right bar of the Threat Feed.
2. Fill in:
   - **Title**: Concise, descriptive threat name.
   - **Category**: `Malware`, `AI Attack (Targeting AI / MITRE ATLAS)`, `AI-Driven Attack (Autonomous Agents / Swarms)`, or `Hybrid`.
   - **Severity** and **TLP**: Only `TLP:CLEAR`, `TLP:GREEN`, and `TLP:AMBER` are shareable; `TLP:RED` is rejected by hub ingestion rules.
   - **What Happened (Summary)**, **Indicators** (up to 50 per submission), **MITRE ATT&CK / ATLAS IDs**, **Detection Rules**, and **Containment Playbook**.
3. **Privacy Scrubber Preview**: Click **Preview Scrubbing** before submitting to verify that internal RFC1918 IPs, emails, internal hostnames, API keys, and user file paths are automatically redacted.

### Built-In Safety Checks
- **Protected Infrastructure Safe-List**: Submissions containing only critical DNS/cloud/SaaS domains (`google.com`, `microsoft.com`, `okta.com`, `stripe.com`, etc.), private/loopback IPs, or overly broad CIDRs (`0.0.0.0/0`, `8.8.8.0/24`) are automatically rejected to prevent firewall EDL self-DoS.
- **Prompt-Injection Neutralization**: Narrative and playbook fields are normalized (stripping zero-width and invisible Unicode characters) and checked for adversarial LLM override directives; flagged submissions are neutralized and forced into quarantine.

---

## 2. Correlating & Appending New Indicators

When your SOC discovers new IOCs for an existing threat:
- Open the threat in the Inspector Drawer and use **Add Indicators** (or `POST /api/v1/maitx/threats/{id}/indicators`).
- Newly appended indicators are automatically scrubbed, validated against the critical-infrastructure safe-list, and deduplicated against existing indicators.
- Submitting a new threat with a matching title or overlapping IOC automatically correlates with the existing record when submitted by a trusted/editor identity.

---

## 3. Corroborating Sightings

- Open any threat record and click **Confirm Sighting** (`POST /api/v1/maitx/threats/{id}/sighting`).
- Sightings are deduplicated per actor/organization over a **24-hour** window.
- Verified sightings increase the record's confidence score (up to 99) and promote quarantined threats once the corroboration quorum is met.

---

## 4. Working the Quarantine Review Queue

1. Open the **Review Queue** tab in the left rail.
2. Inspect pending submissions that have not yet reached automatic verification quorum (or were held by anti-poisoning rules).
3. Verify that indicators are accurately typed and do not target benign infrastructure.
4. Click **Approve** to publish immediately into the verified feed and exports, or **Reject** to discard.

---

## 5. Triggering Sync & Offline `.kpkg` Transfers

### Online Nodes (Pull-Only or Bidirectional)
- Open **Sync & Peers** and click **Sync Now** (`POST /api/v1/maitx/sync`).
- After the initial bootstrap pull, every sync uses your stored **last sync watermark** (`?since=<last_sync>&until=<now>`) to pull only new or updated records.
- If a sync fails due to a transient network outage, the watermark is not advanced so the next run automatically recovers the missed window.

### Air-Gapped / Offline Nodes
1. On an internet-connected staging node, download a `.kpkg` bundle via **Export -> Offline .kpkg** (or `GET /api/v1/maitx/exports/kpkg?since=YYYY-MM-DD`).
2. Transfer the `.kpkg` file across your air gap.
3. Import it into the offline node via API:
   ```bash
   curl -s -X POST "https://maitx-offline.internal/api/v1/maitx/imports/kpkg" \
     -H "Content-Type: application/json" \
     -H "X-API-Key: maitx_live_<YOUR_KEY>" \
     --data-binary @maitx-offline-intel.kpkg
   ```
   MAITX verifies the bundle's `sha256` integrity digest before ingesting records and rejects tampered bundles with `HTTP 400`.
