# The Extension Auditor

Chrome extensions can be sold, hijacked, or silently updated to do things they never used to do. Most users have no idea when this happens. The Extension Auditor watches every extension installed in your browser and alerts you when something looks wrong.

## Why this exists

There have been many documented cases of popular Chrome extensions being bought by shady companies, then quietly updated to inject ads, harvest cookies, or send data to new servers. The users who had those extensions trusted them. Nothing warned them. This extension exists to be that warning.

## What it detects

- **Behavioral drift** — monitors the network traffic each extension makes and scores it against a learned baseline. An extension that normally talks to two or three known servers suddenly POSTing to an unknown domain gets flagged.
- **Permission changes** — alerts when an extension gains or loses API permissions across an update.
- **Host-access changes** — alerts when the set of websites an extension can read or modify changes (e.g. silently widening to all sites).
- **Data-exfiltration signal** — flags unusually large request *uploads* to brand-new domains.
- **Ownership signals** — heuristic checks on publisher-facing metadata (name, homepage, update URL, large version jumps). Chrome exposes no true developer-identity field, so these are heuristics, not proof of a sale.
- **Blocklist hits** — flags any extension that contacts a domain on your imported threat blocklist.

## How the risk scoring works

Every extension request is scored 0–10:

| Signal | Points |
|--------|--------|
| Domain on your blocklist | +6 |
| New domain (not in baseline) | +3 |
| Suspicious domain pattern (odd TLD, raw IP, random subdomain, tunnel host) | +3 |
| POST to a new domain | +2 |
| Large upload (>50 KB) | +2 |
| Burst (>10 requests to one domain in 60s) | +2 |
| Recognised infrastructure / CDN | −2 |
| Recognised analytics / ads domain | −1 |

A request scoring 3+ is a warning; 7+ is a danger alert.

Each extension also gets a holistic **0–100 risk score** combining behavior, high-risk permissions, host breadth, domain novelty, and blocklist hits — shown in the popup and dashboard.

## The dashboard

The popup shows a shield (yellow for warnings, red for threats), per-extension status dots, risk score, permission count, domains contacted, and version. You can enable/disable or **mute** extensions directly. Muted extensions stop producing alerts.

The full dashboard adds a live threat map, top domains per extension (tagged analytics / ads / infra / unknown / malicious), plain-language explanations on every alert, and a **JSON report export** for IT/security teams.

## Baseline collection

On install the auditor spends a configurable period (default 48h) learning normal behavior for each extension. Anomaly detection only runs after the baseline completes.

**Limitation:** an extension already malicious *during* the baseline window will have its bad domains learned as normal. Reset baselines from the options page if you suspect this.

## Threat blocklist

The options page has a local threat blocklist — paste known-bad domains, one per line. Any extension contacting one is flagged immediately. The list is stored on your device only.

## Behavioral signal log

The "Behavioral Signal Log" (formerly "community feed") records anonymized, domain-only sightings of new-domain contacts. **In this release it is entirely device-local — there is no server and no data leaves your machine.** A future release may aggregate these into a real community feed; until then it is a local log.

## How to install

Clone or download this repo, open `chrome://extensions`, turn on Developer Mode, click **Load unpacked**, and select this folder. Open the options page to configure baseline duration, alert thresholds, and the blocklist.

## Permissions

- `management` — read metadata about installed extensions.
- `webRequest` — observe (not block) outgoing network requests. No `webRequestBlocking`; the auditor never modifies traffic.
- `storage` — keep baselines, traffic logs, alerts, config.
- `alarms` — scheduled periodic checks.
- `notifications` — deliver alerts.
- `host_permissions: <all_urls>` — required to observe requests to any domain.

## Built with

Manifest V3, modular ES6 JavaScript, Chrome `webRequest` / `management` / `storage` / `alarms` / `notifications` APIs. No backend, no external services.

## Version

1.1.0 — correctness pass (atomic storage, real upload-size exfil detection, Public Suffix List, alert dedup, host-permission monitoring), plus risk scoring, domain classification, mute, blocklist, alert explanations, and report export.
