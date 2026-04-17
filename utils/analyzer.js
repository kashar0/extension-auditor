/**
 * Analyzer — Behavioral drift detection and anomaly scoring
 * Compares current extension behavior against established baselines.
 */

/**
 * Known suspicious TLDs and domain patterns
 */
const SUSPICIOUS_PATTERNS = [
  /\.(tk|ml|ga|cf|gq|buzz|top|xyz|pw|cc)$/i,
  /^(\d{1,3}\.){3}\d{1,3}/,             // Raw IP addresses
  /[a-z0-9]{20,}\./i,                    // Long random subdomains
  /\.(onion|bit)$/i,                     // Tor / alt-DNS
  /free.*hosting|temp.*url|ngrok/i,      // Temp hosting
];

/**
 * Known CDN / safe infrastructure domains
 */
const SAFE_DOMAINS = new Set([
  'googleapis.com', 'gstatic.com', 'google.com', 'chrome.google.com',
  'cloudflare.com', 'cloudfront.net', 'amazonaws.com',
  'github.com', 'githubusercontent.com',
  'jsdelivr.net', 'unpkg.com', 'cdnjs.cloudflare.com',
  'sentry.io', 'bugsnag.com',
]);

/**
 * Extract root domain from a full domain string
 */
export function extractRootDomain(domain) {
  if (!domain) return '';
  const parts = domain.split('.');
  if (parts.length <= 2) return domain;
  return parts.slice(-2).join('.');
}

/**
 * Check if a domain matches known safe infrastructure
 */
export function isSafeDomain(domain) {
  const root = extractRootDomain(domain);
  return SAFE_DOMAINS.has(root);
}

/**
 * Check if a domain looks suspicious based on heuristics
 */
export function isSuspiciousDomain(domain) {
  return SUSPICIOUS_PATTERNS.some(p => p.test(domain));
}

/**
 * Score a single network request against a baseline
 * Returns { score: 0-10, reasons: string[] }
 */
export function scoreRequest(request, baseline) {
  let score = 0;
  const reasons = [];

  const domain = request.domain;
  const rootDomain = extractRootDomain(domain);

  // 1. New domain not seen in baseline
  if (baseline && baseline.domains && !baseline.domains[rootDomain]) {
    score += 3;
    reasons.push(`New domain: ${domain} (not in baseline)`);

    // Extra penalty for suspicious-looking new domains
    if (isSuspiciousDomain(domain)) {
      score += 3;
      reasons.push(`Suspicious domain pattern: ${domain}`);
    }

    // Less penalty for known safe infra
    if (isSafeDomain(domain)) {
      score -= 2;
      reasons.push(`Known safe infrastructure: ${rootDomain}`);
    }
  }

  // 2. POST requests to new endpoints are higher risk
  if (request.method === 'POST' && baseline?.domains && !baseline.domains[rootDomain]) {
    score += 2;
    reasons.push(`POST to new domain: ${domain}`);
  }

  // 3. Unusually large payloads suggest data exfiltration
  if (request.size && request.size > 50000) {
    score += 2;
    reasons.push(`Large payload: ${(request.size / 1024).toFixed(1)}KB`);
  }

  // 4. High frequency requests (burst detection)
  if (request.burstCount && request.burstCount > 10) {
    score += 2;
    reasons.push(`High frequency: ${request.burstCount} requests in 60s`);
  }

  // Clamp to 0-10
  score = Math.max(0, Math.min(10, score));

  return { score, reasons };
}

/**
 * Analyze an extension's full traffic log against its baseline
 * Returns { riskLevel: 'safe'|'warning'|'danger', score, alerts[], stats }
 */
export function analyzeExtension(trafficEntries, baseline) {
  if (!trafficEntries || trafficEntries.length === 0) {
    return { riskLevel: 'safe', score: 0, alerts: [], stats: { domains: 0, requests: 0 } };
  }

  const alerts = [];
  let maxScore = 0;
  const domainSet = new Set();
  const newDomains = new Set();
  const domainCounts = {};

  for (const entry of trafficEntries) {
    domainSet.add(entry.domain);
    domainCounts[entry.domain] = (domainCounts[entry.domain] || 0) + 1;

    // Compute burst count for this domain in last 60s
    const recentWindow = Date.now() - 60000;
    const burstCount = trafficEntries.filter(
      e => e.domain === entry.domain && e.timestamp > recentWindow
    ).length;

    const result = scoreRequest({ ...entry, burstCount }, baseline);
    if (result.score > maxScore) maxScore = result.score;

    if (result.score >= 3) {
      const rootDomain = extractRootDomain(entry.domain);
      if (baseline?.domains && !baseline.domains[rootDomain]) {
        newDomains.add(entry.domain);
      }
      alerts.push({
        domain: entry.domain,
        score: result.score,
        reasons: result.reasons,
        method: entry.method,
        timestamp: entry.timestamp,
      });
    }
  }

  // Determine risk level
  let riskLevel = 'safe';
  if (maxScore >= 7) riskLevel = 'danger';
  else if (maxScore >= 3) riskLevel = 'warning';

  return {
    riskLevel,
    score: maxScore,
    alerts: alerts.slice(0, 20), // Top 20 alerts
    stats: {
      domains: domainSet.size,
      newDomains: newDomains.size,
      newDomainsList: [...newDomains],
      requests: trafficEntries.length,
      topDomains: Object.entries(domainCounts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10)
        .map(([domain, count]) => ({ domain, count })),
    },
  };
}

/**
 * Detect permission changes between two snapshots
 */
export function diffPermissions(oldPerms, newPerms) {
  const added = newPerms.filter(p => !oldPerms.includes(p));
  const removed = oldPerms.filter(p => !newPerms.includes(p));
  return { added, removed, changed: added.length > 0 || removed.length > 0 };
}

/**
 * Classify an extension's overall health for the dashboard
 */
export function classifyExtension(extensionInfo, baseline, trafficEntries) {
  const analysis = analyzeExtension(trafficEntries || [], baseline);

  // Permission risk score
  const highRiskPerms = ['<all_urls>', 'webRequest', 'cookies', 'history', 'bookmarks', 'clipboardRead'];
  const permRisk = (extensionInfo.permissions || [])
    .filter(p => highRiskPerms.includes(p)).length;

  // Host permission breadth
  const hostPerms = extensionInfo.hostPermissions || [];
  const hasAllUrls = hostPerms.some(h => h === '<all_urls>' || h === '*://*/*');

  return {
    ...analysis,
    permissionRisk: permRisk,
    hasAllUrls,
    hostPermissionCount: hostPerms.length,
    permissionCount: (extensionInfo.permissions || []).length,
  };
}
