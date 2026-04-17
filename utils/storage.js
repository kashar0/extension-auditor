/**
 * Storage utility — typed wrappers for chrome.storage.local
 * All baseline, config, and alert data flows through here.
 */

const KEYS = {
  BASELINES: 'ext_baselines',
  ALERTS: 'ext_alerts',
  CONFIG: 'ext_config',
  TRAFFIC_LOG: 'ext_traffic_log',
  EXTENSION_META: 'ext_metadata',
  BASELINE_STATUS: 'baseline_status',
};

/** Default configuration */
const DEFAULT_CONFIG = {
  baselineDurationHours: 48,
  anomalyThreshold: 3,          // score 1-10, alerts above this
  maxTrafficLogEntries: 10000,
  alertsEnabled: true,
  communityFeedOptIn: false,
  monitoringEnabled: true,
};

/**
 * Get a value from storage with a default fallback
 */
export async function getStore(key, fallback = null) {
  const result = await chrome.storage.local.get(key);
  return result[key] ?? fallback;
}

/**
 * Set a value in storage
 */
export async function setStore(key, value) {
  await chrome.storage.local.set({ [key]: value });
}

/**
 * Get the full baselines map: { extensionId: { domains: {}, permissions: [], firstSeen, ... } }
 */
export async function getBaselines() {
  return await getStore(KEYS.BASELINES, {});
}

export async function setBaselines(baselines) {
  await setStore(KEYS.BASELINES, baselines);
}

/**
 * Get alerts array: [{ id, extensionId, extensionName, type, message, severity, timestamp, dismissed }]
 */
export async function getAlerts() {
  return await getStore(KEYS.ALERTS, []);
}

export async function addAlert(alert) {
  const alerts = await getAlerts();
  alerts.unshift({
    id: crypto.randomUUID(),
    dismissed: false,
    timestamp: Date.now(),
    ...alert,
  });
  // Keep last 500 alerts
  if (alerts.length > 500) alerts.length = 500;
  await setStore(KEYS.ALERTS, alerts);
  return alerts[0];
}

export async function dismissAlert(alertId) {
  const alerts = await getAlerts();
  const alert = alerts.find(a => a.id === alertId);
  if (alert) alert.dismissed = true;
  await setStore(KEYS.ALERTS, alerts);
}

/**
 * Get config merged with defaults
 */
export async function getConfig() {
  const saved = await getStore(KEYS.CONFIG, {});
  return { ...DEFAULT_CONFIG, ...saved };
}

export async function setConfig(partial) {
  const current = await getConfig();
  await setStore(KEYS.CONFIG, { ...current, ...partial });
}

/**
 * Traffic log: circular buffer of recent network requests per extension
 * { extensionId: [{ url, domain, method, timestamp, size, statusCode }] }
 */
export async function getTrafficLog() {
  return await getStore(KEYS.TRAFFIC_LOG, {});
}

export async function appendTraffic(extensionId, entry) {
  const log = await getTrafficLog();
  if (!log[extensionId]) log[extensionId] = [];
  log[extensionId].push(entry);
  // Keep last 200 entries per extension
  if (log[extensionId].length > 200) {
    log[extensionId] = log[extensionId].slice(-200);
  }
  await setStore(KEYS.TRAFFIC_LOG, log);
}

/**
 * Extension metadata cache (name, icon, version, etc.)
 */
export async function getExtensionMeta() {
  return await getStore(KEYS.EXTENSION_META, {});
}

export async function setExtensionMeta(meta) {
  await setStore(KEYS.EXTENSION_META, meta);
}

/**
 * Baseline collection status
 */
export async function getBaselineStatus() {
  return await getStore(KEYS.BASELINE_STATUS, {
    startedAt: null,
    completedAt: null,
    isCollecting: false,
  });
}

export async function setBaselineStatus(status) {
  await setStore(KEYS.BASELINE_STATUS, status);
}

export { KEYS, DEFAULT_CONFIG };
