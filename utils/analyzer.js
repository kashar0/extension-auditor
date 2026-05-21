/**
 * Analyzer — Behavioral drift detection and anomaly scoring
 * Compares current extension behavior against established baselines.
 */

import { getRootDomain } from './psl.js';
import { classifyDomain, isKnownBad, isInfraDomain } from './intel.js';

/**
 * Heuristic suspicious domain patterns. These are pattern-based (not a list of
 * named domains) so they never falsely accuse a specific real domain.
 */
const SUSPICIOUS_PATTERNS = [
  /\.(tk|ml|ga|cf|gq|buzz|top|xyz|pw|cc|click|rest|zip|mov)$/i,
  /^(\d{1,3}\.){3}\d{1,3}/,              // Raw IPv4 addresses
  /[a-z0-9]{20,}\./i,                     // Long random subdomains (DGA-style)
  /\.(onion|bit)$/i,                      // Tor / alt-DNS
  /free.*hosting|temp.*url|ngrok|trycloudflare/i,  // Temp hosting / tunnels
];

/**
 * Extract the registrable root domain. Delegates to the Public Suffix List
 * helper so multi-label suffixes (co.uk, github.io, …) resolve correctly.
 */
export function extractRootDomain(domain) {
  return getRootDomain(domain);
}

/** Known safe infrastructure / CDN domain. */
export function isSafeDomain(domain) {
  return isInfraDomain(getRootDomain(domain));
}

/** Heuristic: does this domain look suspicious? */
export function isSuspiciousDomain(domain) {
  return SUSPICIOUS_PATTERNS.some(p => p.test(domain));
}

/**
 * Score a single network request against a baseline.
 * @returns {{score:number, reasons:string[], classification:string}}
 */
export function scoreRequest(request, baseline) {
  let score = 0;
  const reasons = [];

  const domain = request.domain;
  const rootDomain = getRootDomain(domain);
  const classification = classifyDomain(rootDomain);
  const isNew = !!(baseline && baseline.domains && !baseline.domains[rootDomain]);

  // 1. Domain on the imported blocklist — strongest signal
  if (classification === 'malicious') {
    score += 6;
    reasons.push(`Blocklisted domain: ${domain}`);
  }

  // 2. New domain not seen during the baseline window
  if (isNew) {
    score += 3;
    reasons.push(`New domain: ${domain} (not in baseline)`);

    if (isSuspiciousDomain(domain)) {
      score += 3;
      reasons.push(`Suspicious domain pattern: ${domain}`);
    }
    if (classification === 'infra') {
      score -= 2;            // expected CDN / infrastructure
      reasons.push(`Known infrastructure: ${rootDomain}`);
    } else if (classification === 'analytics' || classification === 'ads') {
      score -= 1;            // common, lower-novelty destination
      reasons.push(`Recognised ${classification} domain: ${rootDomain}`);
    }

    // 3. POST to a new domain is higher risk than a GET
    if (request.method === 'POST') {
      score += 2;
      reasons.push(`POST to new domain: ${domain}`);
    }
  }

  // 4. Large upload body — the actual data-exfiltration signal (egress, not ingress)
  if (request.uploadSize && request.uploadSize > 50000) {
    score += 2;
    reasons.push(`Large upload: ${(request.uploadSize / 1024).toFixed(1)}KB`);
  }

  // 5. High request frequency to one domain (burst)
  if (request.burstCount && request.burstCount > 10) {
    score += 2;
    reasons.push(`High frequency: ${request.burstCount} requests in 60s`);
  }

  score = Math.max(0, Math.min(10, score));
  return { score, reasons, classification };
}

/**
 * Analyze an extension's traffic log against its baseline.
 * @returns {{riskLevel, score, alerts[], stats}}
 */
export function analyzeExtension(trafficEntries, baseline) {
  if (!trafficEntries || trafficEntries.length === 0) {
    return {
      riskLevel: 'safe', score: 0, alerts: [],
      stats: { domains: 0, requests: 0, newDomains: 0, newDomainsList: [], knownBad: 0, topDomains: [] },
    };
  }

  const alerts = [];
  let maxScore = 0;
  let knownBadHits = 0;
  const domainSet = new Set();
  const newDomains = new Set();
  const domainCounts = {};

  for (const entry of trafficEntries) {
    domainSet.add(entry.domain);
    domainCounts[entry.domain] = (domainCounts[entry.domain] || 0) + 1;

    // Burst count: same domain within the last 60s of this log
    const recentWindow = Date.now() - 60000;
    const burstCount = trafficEntries.filter(
      e => e.domain === entry.domain && e.timestamp > recentWindow
    ).length;

    const result = scoreRequest({ ...entry, burstCount }, baseline);
    if (result.score > maxScore) maxScore = result.score;
    if (result.classification === 'malicious') knownBadHits++;

    if (result.score >= 3) {
      const rootDomain = getRootDomain(entry.domain);
      if (baseline?.domains && !baseline.domains[rootDomain]) {
        newDomains.add(entry.domain);
      }
      alerts.push({
        domain: entry.domain,
        score: result.score,
        reasons: result.reasons,
        method: entry.method,
        timestamp: entry.timestamp,
        classification: result.classification,
      });
    }
  }

  let riskLevel = 'safe';
  if (maxScore >= 7) riskLevel = 'danger';
  else if (maxScore >= 3) riskLevel = 'warning';

  return {
    riskLevel,
    score: maxScore,
    alerts: alerts.slice(0, 20),
    stats: {
      domains: domainSet.size,
      newDomains: newDomains.size,
      newDomainsList: [...newDomains],
      knownBad: knownBadHits,
      requests: trafficEntries.length,
      topDomains: Object.entries(domainCounts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10)
        .map(([domain, count]) => ({
          domain, count, classification: classifyDomain(getRootDomain(domain)),
        })),
    },
  };
}

/** Detect API permission changes between two snapshots. */
export function diffPermissions(oldPerms, newPerms) {
  oldPerms = oldPerms || [];
  newPerms = newPerms || [];
  const added = newPerms.filter(p => !oldPerms.includes(p));
  const removed = oldPerms.filter(p => !newPerms.includes(p));
  return { added, removed, changed: added.length > 0 || removed.length > 0 };
}

/** Detect host-permission changes (which sites the extension can touch). */
export function diffHostPermissions(oldHosts, newHosts) {
  return diffPermissions(oldHosts, newHosts);
}

const HIGH_RISK_PERMS = [
  '<all_urls>', 'webRequest', 'cookies', 'history', 'bookmarks',
  'clipboardRead', 'tabs', 'debugger', 'scripting', 'proxy', 'webNavigation',
];

/**
 * Holistic per-extension classification for the dashboard.
 * Returns the behavioral analysis plus a composite 0–100 risk score and a
 * risk band that also reflects permissions, host breadth, and blocklist hits.
 */
export function classifyExtension(extensionInfo, baseline, trafficEntries) {
  const analysis = analyzeExtension(trafficEntries || [], baseline);

  const perms = extensionInfo.permissions || [];
  const hostPerms = extensionInfo.hostPermissions || [];
  const permRisk = perms.filter(p => HIGH_RISK_PERMS.includes(p)).length;
  const hasAllUrls = hostPerms.some(h => h === '<all_urls>' || h === '*://*/*');

  // Composite 0–100 risk score
  let riskScore = 0;
  riskScore += analysis.score * 4;                       // behavioral, 0–40
  riskScore += Math.min(permRisk, 4) * 5;                // permissions, 0–20
  if (hasAllUrls) riskScore += 15;                       // host breadth
  riskScore += Math.min(analysis.stats.newDomains, 5) * 3; // novelty, 0–15
  if (analysis.stats.knownBad > 0) riskScore += 30;      // blocklist hit
  riskScore = Math.max(0, Math.min(100, Math.round(riskScore)));

  // Risk band — escalates above the behavioral level when warranted
  let riskLevel = analysis.riskLevel;
  if (analysis.stats.knownBad > 0 || riskScore >= 65) riskLevel = 'danger';
  else if (riskScore >= 35 && riskLevel === 'safe') riskLevel = 'warning';

  return {
    ...analysis,
    riskLevel,
    riskScore,
    permissionRisk: permRisk,
    hasAllUrls,
    hostPermissionCount: hostPerms.length,
    permissionCount: perms.length,
  };
}
