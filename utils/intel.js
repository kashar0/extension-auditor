/**
 * intel.js — Local threat intelligence & domain classification
 *
 * Fully client-side. No server. Two layers:
 *
 *  1. Classification — buckets a domain as analytics / ads / infra / unknown.
 *     Analytics and ad domains are extremely common destinations; treating a
 *     new ad domain with the same weight as a never-before-seen unknown host
 *     produces noise. Classification lets the analyzer down-weight expected
 *     traffic and up-weight the genuinely unexplained.
 *
 *  2. Blocklist — a user-importable set of known-bad domains. Empty by
 *     default (we do not ship accusations against real domains). The user or
 *     an org can paste a list in the options page; it is stored locally and
 *     loaded into memory at service-worker startup.
 */

// ─── Classification sets (curated, static) ───────────────────────────────────

const ANALYTICS = new Set([
  'google-analytics.com', 'googletagmanager.com', 'analytics.google.com',
  'segment.io', 'segment.com', 'mixpanel.com', 'amplitude.com',
  'hotjar.com', 'fullstory.com', 'heap.io', 'heapanalytics.com',
  'sentry.io', 'bugsnag.com', 'newrelic.com', 'nr-data.net',
  'datadoghq.com', 'logrocket.com', 'posthog.com', 'matomo.cloud',
]);

const ADS = new Set([
  'doubleclick.net', 'googlesyndication.com', 'googleadservices.com',
  'adnxs.com', 'adsrvr.org', 'criteo.com', 'criteo.net',
  'taboola.com', 'outbrain.com', 'moatads.com', 'scorecardresearch.com',
  'pubmatic.com', 'rubiconproject.com', 'casalemedia.com', '2mdn.net',
  'amazon-adsystem.com', 'adform.net', 'bidswitch.net',
]);

const INFRA = new Set([
  'googleapis.com', 'gstatic.com', 'google.com', 'chrome.google.com',
  'cloudflare.com', 'cloudflareinsights.com', 'cloudfront.net',
  'amazonaws.com', 'github.com', 'githubusercontent.com',
  'jsdelivr.net', 'unpkg.com', 'cdnjs.cloudflare.com', 'fastly.net',
  'akamaihd.net', 'akamaized.net', 'gvt1.com', 'gvt2.com',
]);

// ─── User-importable blocklist (in-memory, loaded from storage) ──────────────

let _blocklist = new Set();

/** Replace the in-memory blocklist (called at SW startup and on import). */
export function setBlocklist(domains) {
  _blocklist = new Set(
    (domains || [])
      .map(d => String(d).trim().toLowerCase())
      .filter(Boolean)
  );
}

export function getBlocklistArray() {
  return [..._blocklist];
}

export function isKnownBad(rootDomain) {
  return _blocklist.has(rootDomain);
}

// ─── Classification ──────────────────────────────────────────────────────────

/**
 * Classify a root domain.
 * @returns {'malicious'|'ads'|'analytics'|'infra'|'unknown'}
 */
export function classifyDomain(rootDomain) {
  if (!rootDomain) return 'unknown';
  if (_blocklist.has(rootDomain)) return 'malicious';
  if (ADS.has(rootDomain)) return 'ads';
  if (ANALYTICS.has(rootDomain)) return 'analytics';
  if (INFRA.has(rootDomain)) return 'infra';
  return 'unknown';
}

export function isInfraDomain(rootDomain) {
  return INFRA.has(rootDomain);
}
