/**
 * threatfeed.js — Community Threat Feed (Optional Opt-In)
 * Aggregates anonymized behavioral fingerprints from opted-in users.
 * When 50+ users see the same extension contact a new suspicious domain,
 * it triggers a fleet-wide alert.
 *
 * NOTE: In MVP this uses chrome.storage.local to simulate the feed.
 * Production would use a lightweight API endpoint for aggregation.
 * No personal data or browsing history is ever transmitted.
 */

import { getStore, setStore, getConfig } from './storage.js';

const FEED_KEY = 'community_threat_feed';
const LOCAL_SIGHTINGS_KEY = 'local_sightings';

/**
 * A behavioral fingerprint is an anonymized signal:
 * { extensionId (hashed), domain, method, timestamp, reportCount }
 *
 * We never transmit: user identity, URLs (only domains), page content, or IP.
 */

/**
 * Generate a one-way hash of an extension ID for anonymization
 */
async function hashExtensionId(extensionId) {
  const encoder = new TextEncoder();
  const data = encoder.encode(extensionId + '-auditor-salt-2026');
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
}

/**
 * Record a local sighting of a new domain contact
 * This stores anonymized data locally for potential sharing
 */
export async function recordSighting(extensionId, domain, method) {
  const config = await getConfig();
  if (!config.communityFeedOptIn) return;

  const sightings = await getStore(LOCAL_SIGHTINGS_KEY, []);
  const hashedId = await hashExtensionId(extensionId);

  // Deduplicate: one report per extension+domain per hour
  const oneHourAgo = Date.now() - 3600000;
  const alreadyReported = sightings.some(
    s => s.extensionHash === hashedId && s.domain === domain && s.timestamp > oneHourAgo
  );

  if (alreadyReported) return;

  sightings.push({
    extensionHash: hashedId,
    domain,
    method,
    timestamp: Date.now(),
  });

  // Keep last 1000 sightings
  if (sightings.length > 1000) {
    sightings.splice(0, sightings.length - 1000);
  }

  await setStore(LOCAL_SIGHTINGS_KEY, sightings);
}

/**
 * Get local sighting statistics for display
 */
export async function getSightingStats() {
  const sightings = await getStore(LOCAL_SIGHTINGS_KEY, []);
  const last24h = sightings.filter(s => s.timestamp > Date.now() - 86400000);

  const domainCounts = {};
  for (const s of last24h) {
    const key = `${s.extensionHash}:${s.domain}`;
    domainCounts[key] = (domainCounts[key] || 0) + 1;
  }

  return {
    totalSightings: last24h.length,
    uniqueDomains: new Set(last24h.map(s => s.domain)).size,
    topSuspicious: Object.entries(domainCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([key, count]) => ({
        domain: key.split(':')[1],
        count,
      })),
  };
}

/**
 * Check the community feed for known threats
 * In MVP, this checks against a local threat list.
 * Production: would call an API endpoint.
 */
export async function checkCommunityFeed(extensionId, domain) {
  const feed = await getStore(FEED_KEY, { threats: [], lastUpdated: null });

  // Check if this domain appears in the feed
  const threat = feed.threats.find(t => t.domain === domain);
  if (threat && threat.reportCount >= 50) {
    return {
      isThreat: true,
      domain,
      reportCount: threat.reportCount,
      firstSeen: threat.firstSeen,
      message: `Community alert: ${domain} reported by ${threat.reportCount}+ users`,
    };
  }

  return { isThreat: false };
}

/**
 * Simulate receiving community feed updates
 * In production, this would poll an API.
 * For MVP, we can seed known bad domains.
 */
export async function updateCommunityFeed() {
  const config = await getConfig();
  if (!config.communityFeedOptIn) return;

  // In production, this would be: fetch('https://api.extensionauditor.com/feed')
  // For MVP, we maintain a local feed that grows from sightings
  const sightings = await getStore(LOCAL_SIGHTINGS_KEY, []);
  const feed = await getStore(FEED_KEY, { threats: [], lastUpdated: null });

  // Aggregate sightings into feed entries
  const domainAgg = {};
  for (const s of sightings) {
    if (!domainAgg[s.domain]) {
      domainAgg[s.domain] = { count: 0, firstSeen: s.timestamp };
    }
    domainAgg[s.domain].count++;
    if (s.timestamp < domainAgg[s.domain].firstSeen) {
      domainAgg[s.domain].firstSeen = s.timestamp;
    }
  }

  feed.threats = Object.entries(domainAgg).map(([domain, data]) => ({
    domain,
    reportCount: data.count,
    firstSeen: data.firstSeen,
  }));
  feed.lastUpdated = Date.now();

  await setStore(FEED_KEY, feed);
  return feed;
}

/**
 * Get feed status for display in settings
 */
export async function getFeedStatus() {
  const config = await getConfig();
  const feed = await getStore(FEED_KEY, { threats: [], lastUpdated: null });
  const stats = await getSightingStats();

  return {
    enabled: config.communityFeedOptIn,
    threatCount: feed.threats.length,
    lastUpdated: feed.lastUpdated,
    ...stats,
  };
}
