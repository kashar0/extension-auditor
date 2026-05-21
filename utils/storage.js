/**
 * Storage utility — typed wrappers for chrome.storage.local
 * All baseline, config, and alert data flows through here.
 *
 * Concurrency: webRequest events fire concurrently and every handler does a
 * read-modify-write against chrome.storage. Without serialization, two
 * near-simultaneous events race and one write is lost. Every read-modify-write
 * here runs inside a per-key async lock so updates are atomic.
 */

const KEYS = {
  BASELINES: 'ext_baselines',
  ALERTS: 'ext_alerts',
  CONFIG: 'ext_config',
  TRAFFIC_LOG: 'ext_traffic_log',
  EXTENSION_META: 'ext_metadata',
  BASELINE_STATUS: 'baseline_status',
  ALLOWLIST: 'ext_allowlist',
  BLOCKLIST: 'ext_blocklist',
};

/** Default configuration */
const DEFAULT_CONFIG = {
  baselineDurationHours: 48,
  anomalyThreshold: 3,            // composite risk score, alerts at/above this
  trafficLogPerExtension: 300,    // entries kept per extension
  alertsEnabled: true,
  communityFeedOptIn: false,
  monitoringEnabled: true,
  alertDedupHours: 6,             // suppress repeat alerts of same type/ext
};

// ─── Per-key async lock ──────────────────────────────────────────────────────

const _locks = {};

/** Run `fn` with exclusive access to `key`. Serializes read-modify-write. */
async function withLock(key, fn) {
  const prev = _locks[key] || Promise.resolve();
  let release;
  const next = new Promise(r => { release = r; });
  _locks[key] = prev.then(() => next);
  await prev.catch(() => {});
  try {
    return await fn();
  } finally {
    release();
  }
}

// ─── Generic get/set ─────────────────────────────────────────────────────────

export async function getStore(key, fallback = null) {
  const result = await chrome.storage.local.get(key);
  return result[key] ?? fallback;
}

export async function setStore(key, value) {
  await chrome.storage.local.set({ [key]: value });
}

/** Atomic read-modify-write of a single key. */
export async function mutateStore(key, mutator, fallback = null) {
  return withLock(key, async () => {
    const current = await getStore(key, fallback);
    const next = await mutator(current);
    await setStore(key, next);
    return next;
  });
}

// ─── Baselines ───────────────────────────────────────────────────────────────

export async function getBaselines() {
  return await getStore(KEYS.BASELINES, {});
}

export async function setBaselines(baselines) {
  await setStore(KEYS.BASELINES, baselines);
}

/** Atomic mutation of the baselines map. `mutator` receives & returns the map. */
export async function mutateBaselines(mutator) {
  return mutateStore(KEYS.BASELINES, async (b) => (await mutator(b)) ?? b, {});
}

// ─── Alerts ──────────────────────────────────────────────────────────────────

export async function getAlerts() {
  return await getStore(KEYS.ALERTS, []);
}

/**
 * Add an alert. If `dedupWindowMs` is set, an existing non-dismissed alert of
 * the same type for the same extension within the window suppresses this one
 * (returns null) — prevents notification spam from a persistently drifting
 * extension flagged every monitoring cycle.
 */
export async function addAlert(alert) {
  return withLock(KEYS.ALERTS, async () => {
    const alerts = await getStore(KEYS.ALERTS, []);

    if (alert.dedupWindowMs) {
      const cutoff = Date.now() - alert.dedupWindowMs;
      const dup = alerts.find(a =>
        a.extensionId === alert.extensionId &&
        a.type === alert.type &&
        !a.dismissed &&
        a.timestamp > cutoff
      );
      if (dup) return null;
    }

    const entry = {
      id: crypto.randomUUID(),
      dismissed: false,
      timestamp: Date.now(),
      ...alert,
    };
    delete entry.dedupWindowMs;

    alerts.unshift(entry);
    if (alerts.length > 500) alerts.length = 500;
    await setStore(KEYS.ALERTS, alerts);
    return entry;
  });
}

export async function dismissAlert(alertId) {
  return withLock(KEYS.ALERTS, async () => {
    const alerts = await getStore(KEYS.ALERTS, []);
    const alert = alerts.find(a => a.id === alertId);
    if (alert) alert.dismissed = true;
    await setStore(KEYS.ALERTS, alerts);
  });
}

// ─── Config (cached) ─────────────────────────────────────────────────────────

let _configCache = null;

export async function getConfig() {
  if (_configCache) return _configCache;
  const saved = await getStore(KEYS.CONFIG, {});
  _configCache = { ...DEFAULT_CONFIG, ...saved };
  return _configCache;
}

export async function setConfig(partial) {
  return withLock(KEYS.CONFIG, async () => {
    const saved = await getStore(KEYS.CONFIG, {});
    const merged = { ...DEFAULT_CONFIG, ...saved, ...partial };
    await setStore(KEYS.CONFIG, merged);
    _configCache = merged;
    return merged;
  });
}

// Invalidate the cache when another context (options page) writes config.
if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes[KEYS.CONFIG]) _configCache = null;
  });
}

// ─── Traffic log ─────────────────────────────────────────────────────────────

export async function getTrafficLog() {
  return await getStore(KEYS.TRAFFIC_LOG, {});
}

/** Append a batch of traffic entries for one extension atomically. */
export async function appendTrafficBatch(extensionId, entries) {
  if (!entries || entries.length === 0) return;
  const cap = (await getConfig()).trafficLogPerExtension;
  return withLock(KEYS.TRAFFIC_LOG, async () => {
    const log = await getStore(KEYS.TRAFFIC_LOG, {});
    if (!log[extensionId]) log[extensionId] = [];
    log[extensionId].push(...entries);
    if (log[extensionId].length > cap) {
      log[extensionId] = log[extensionId].slice(-cap);
    }
    await setStore(KEYS.TRAFFIC_LOG, log);
  });
}

export async function appendTraffic(extensionId, entry) {
  return appendTrafficBatch(extensionId, [entry]);
}

// ─── Extension metadata ──────────────────────────────────────────────────────

export async function getExtensionMeta() {
  return await getStore(KEYS.EXTENSION_META, {});
}

export async function setExtensionMeta(meta) {
  await setStore(KEYS.EXTENSION_META, meta);
}

// ─── Baseline status ─────────────────────────────────────────────────────────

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

// ─── Allowlist (muted extensions) ────────────────────────────────────────────

export async function getAllowlist() {
  return await getStore(KEYS.ALLOWLIST, {});
}

export async function isMuted(extensionId) {
  const list = await getAllowlist();
  return !!list[extensionId];
}

export async function setMuted(extensionId, muted) {
  return mutateStore(KEYS.ALLOWLIST, (list) => {
    list = list || {};
    if (muted) list[extensionId] = { mutedAt: Date.now() };
    else delete list[extensionId];
    return list;
  }, {});
}

// ─── Blocklist (user-imported known-bad domains) ─────────────────────────────

export async function getBlocklist() {
  return await getStore(KEYS.BLOCKLIST, []);
}

export async function setBlocklist(domains) {
  await setStore(KEYS.BLOCKLIST, domains || []);
}

export { KEYS, DEFAULT_CONFIG };
