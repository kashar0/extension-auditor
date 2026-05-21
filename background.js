/**
 * background.js — The Extension Auditor Service Worker
 * Monitors installed extensions' network behavior, builds baselines,
 * detects anomalies, and fires alerts.
 */

import {
  getBaselines, mutateBaselines, getConfig, addAlert,
  appendTrafficBatch, getTrafficLog, getExtensionMeta, setExtensionMeta,
  getBaselineStatus, setBaselineStatus, getAlerts, dismissAlert,
  setConfig, getAllowlist, isMuted, setMuted, getBlocklist, setBlocklist,
} from './utils/storage.js';

import {
  extractRootDomain, analyzeExtension, diffPermissions,
  diffHostPermissions, classifyExtension,
} from './utils/analyzer.js';

import { setBlocklist as loadBlocklistIntoMemory } from './utils/intel.js';

import {
  snapshotOwnership, processOwnershipChanges
} from './utils/ownership.js';

import {
  recordSighting, checkCommunityFeed, updateCommunityFeed, getFeedStatus
} from './utils/threatfeed.js';

// ─── Constants ──────────────────────────────────────────────────────────────

const BASELINE_ALARM = 'baseline-check';
const MONITOR_ALARM = 'traffic-monitor';
const META_REFRESH_ALARM = 'meta-refresh';
const OWNERSHIP_ALARM = 'ownership-check';
const FEED_ALARM = 'feed-update';
const SELF_ID = chrome.runtime.id;

// ─── In-memory traffic buffer ───────────────────────────────────────────────
// webRequest fires constantly; writing storage per request thrashes the disk
// and serializes every page load. Buffer in memory, flush in batches.

let _trafficBuffer = {};      // { extensionId: [entry, ...] }
let _flushTimer = null;
const _uploadSizes = new Map(); // requestId -> { size, ts }  (correlates events)

function bufferTraffic(extensionId, entry) {
  if (!_trafficBuffer[extensionId]) _trafficBuffer[extensionId] = [];
  _trafficBuffer[extensionId].push(entry);
  if (!_flushTimer) _flushTimer = setTimeout(flushTraffic, 2000);
}

async function flushTraffic() {
  _flushTimer = null;
  const buffered = _trafficBuffer;
  _trafficBuffer = {};
  for (const [extensionId, entries] of Object.entries(buffered)) {
    await appendTrafficBatch(extensionId, entries);
  }
}

// ─── Installation & Startup ─────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(async (details) => {
  if (details.reason === 'install') {
    console.log('[Auditor] First install — starting baseline collection');
    await startBaselineCollection();
  }

  chrome.alarms.create(BASELINE_ALARM, { periodInMinutes: 60 });
  chrome.alarms.create(MONITOR_ALARM, { periodInMinutes: 5 });
  chrome.alarms.create(META_REFRESH_ALARM, { periodInMinutes: 360 });
  chrome.alarms.create(OWNERSHIP_ALARM, { periodInMinutes: 720 }); // Every 12h
  chrome.alarms.create(FEED_ALARM, { periodInMinutes: 60 });       // Hourly

  await loadBlocklist();
  await refreshExtensionMetadata();
  updateBadge();
});

chrome.runtime.onStartup.addListener(async () => {
  await loadBlocklist();
  await refreshExtensionMetadata();
  updateBadge();
});

/** Load the user's imported blocklist from storage into the intel module. */
async function loadBlocklist() {
  const list = await getBlocklist();
  loadBlocklistIntoMemory(list);
}

// ─── Alarm Handlers ─────────────────────────────────────────────────────────

chrome.alarms.onAlarm.addListener(async (alarm) => {
  await flushTraffic(); // ensure latest traffic is persisted before analysis
  if (alarm.name === BASELINE_ALARM) {
    await checkBaselineProgress();
  } else if (alarm.name === MONITOR_ALARM) {
    await runAnomalyDetection();
  } else if (alarm.name === META_REFRESH_ALARM) {
    await refreshExtensionMetadata();
  } else if (alarm.name === OWNERSHIP_ALARM) {
    await runOwnershipCheck();
  } else if (alarm.name === FEED_ALARM) {
    await updateCommunityFeed();
  }
});

// ─── Upload-size capture (data-exfiltration signal) ─────────────────────────

/** Estimate the byte size of an outgoing request body. */
function estimateUploadSize(requestBody) {
  if (!requestBody) return 0;
  let size = 0;
  if (requestBody.raw) {
    for (const chunk of requestBody.raw) {
      if (chunk.bytes) size += chunk.bytes.byteLength;
    }
  }
  if (requestBody.formData) {
    for (const [key, values] of Object.entries(requestBody.formData)) {
      size += key.length;
      for (const v of values) size += String(v).length;
    }
  }
  return size;
}

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!details.initiator || !details.initiator.startsWith('chrome-extension://')) return;
    const extensionId = details.initiator.replace('chrome-extension://', '');
    if (extensionId === SELF_ID) return;

    if (details.method === 'POST' || details.method === 'PUT') {
      const size = estimateUploadSize(details.requestBody);
      if (size > 0) {
        // Prune stale correlation entries
        if (_uploadSizes.size > 500) {
          const cutoff = Date.now() - 60000;
          for (const [id, v] of _uploadSizes) {
            if (v.ts < cutoff) _uploadSizes.delete(id);
          }
        }
        _uploadSizes.set(details.requestId, { size, ts: Date.now() });
      }
    }
  },
  { urls: ['<all_urls>'] },
  ['requestBody']
);

// ─── Completed-request monitoring ───────────────────────────────────────────

chrome.webRequest.onCompleted.addListener(
  async (details) => {
    if (!details.initiator || !details.initiator.startsWith('chrome-extension://')) return;
    const extensionId = details.initiator.replace('chrome-extension://', '');
    if (extensionId === SELF_ID) return;

    const config = await getConfig(); // cached — no storage round-trip
    if (!config.monitoringEnabled) return;

    let uploadSize = 0;
    const upload = _uploadSizes.get(details.requestId);
    if (upload) {
      uploadSize = upload.size;
      _uploadSizes.delete(details.requestId);
    }

    try {
      const url = new URL(details.url);
      const responseSize = details.responseHeaders
        ? parseInt(details.responseHeaders.find(h => h.name.toLowerCase() === 'content-length')?.value || '0')
        : 0;

      const entry = {
        url: details.url,
        domain: url.hostname,
        method: details.method,
        timestamp: Date.now(),
        statusCode: details.statusCode,
        type: details.type,
        size: responseSize,   // response (ingress) bytes
        uploadSize,            // request body (egress) bytes — the exfil signal
      };

      bufferTraffic(extensionId, entry);
      await updateBaselineDomains(extensionId, url.hostname);

      // Community threat feed + blocklist check on new (post-baseline) domains
      const baselines = await getBaselines();
      const baseline = baselines[extensionId];
      if (baseline?.baselineComplete) {
        const rootDomain = extractRootDomain(url.hostname);
        if (!baseline.domains[rootDomain]) {
          await recordSighting(extensionId, url.hostname, details.method);

          // Large upload to a brand-new domain — flag immediately
          if (uploadSize > 16384) {
            await fireAlert(extensionId, {
              type: 'exfiltration_suspect',
              severity: 'danger',
              message: `Large upload (${(uploadSize / 1024).toFixed(1)}KB) to new domain: ${url.hostname}`,
            });
          }

          const feedResult = await checkCommunityFeed(extensionId, url.hostname);
          if (feedResult.isThreat) {
            await fireAlert(extensionId, {
              type: 'community_threat',
              severity: 'danger',
              message: feedResult.message,
            });
          }
        }
      }
    } catch (e) {
      // Skip malformed URLs
    }
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders']
);

// Clean up correlation entries for failed requests
chrome.webRequest.onErrorOccurred.addListener(
  (details) => { _uploadSizes.delete(details.requestId); },
  { urls: ['<all_urls>'] }
);

// ─── Extension Install/Uninstall Tracking ───────────────────────────────────

chrome.management.onInstalled.addListener(async (ext) => {
  if (ext.id === SELF_ID) return;
  console.log(`[Auditor] New extension installed: ${ext.name}`);
  await refreshExtensionMetadata();

  await mutateBaselines((baselines) => {
    baselines[ext.id] = {
      domains: {},
      permissions: ext.permissions || [],
      hostPermissions: ext.hostPermissions || [],
      firstSeen: Date.now(),
      baselineStart: Date.now(),
      baselineComplete: false,
    };
    return baselines;
  });
  updateBadge();
});

chrome.management.onUninstalled.addListener(async (extId) => {
  console.log(`[Auditor] Extension uninstalled: ${extId}`);
  await refreshExtensionMetadata();
  updateBadge();
});

chrome.management.onEnabled.addListener(() => updateBadge());
chrome.management.onDisabled.addListener(() => updateBadge());

// ─── Baseline Collection ────────────────────────────────────────────────────

async function startBaselineCollection() {
  const extensions = await chrome.management.getAll();

  await mutateBaselines((baselines) => {
    for (const ext of extensions) {
      if (ext.id === SELF_ID || ext.type !== 'extension') continue;
      if (!baselines[ext.id]) {
        baselines[ext.id] = {
          domains: {},
          permissions: ext.permissions || [],
          hostPermissions: ext.hostPermissions || [],
          firstSeen: Date.now(),
          baselineStart: Date.now(),
          baselineComplete: false,
        };
      }
    }
    return baselines;
  });

  await setBaselineStatus({
    startedAt: Date.now(),
    completedAt: null,
    isCollecting: true,
  });
}

async function checkBaselineProgress() {
  const status = await getBaselineStatus();
  const config = await getConfig();

  if (!status.isCollecting) return;

  const elapsed = Date.now() - status.startedAt;
  const durationMs = config.baselineDurationHours * 60 * 60 * 1000;

  if (elapsed >= durationMs) {
    let count = 0;
    await mutateBaselines((baselines) => {
      for (const id of Object.keys(baselines)) {
        if (!baselines[id].baselineComplete) {
          baselines[id].baselineComplete = true;
          baselines[id].baselineEnd = Date.now();
        }
      }
      count = Object.keys(baselines).length;
      return baselines;
    });
    await setBaselineStatus({
      startedAt: status.startedAt,
      completedAt: Date.now(),
      isCollecting: false,
    });

    chrome.notifications.create('baseline-complete', {
      type: 'basic',
      iconUrl: 'icons/icon128.png',
      title: 'Extension Auditor',
      message: `Baseline collection complete. Now monitoring ${count} extensions for behavioral drift.`,
    });
  }
}

async function updateBaselineDomains(extensionId, domain) {
  const rootDomain = extractRootDomain(domain);
  await mutateBaselines((baselines) => {
    const baseline = baselines[extensionId];
    if (!baseline || baseline.baselineComplete) return baselines;
    if (!baseline.domains[rootDomain]) {
      baseline.domains[rootDomain] = { firstSeen: Date.now(), requestCount: 0 };
    }
    baseline.domains[rootDomain].requestCount++;
    return baselines;
  });
}

// ─── Anomaly Detection ──────────────────────────────────────────────────────

async function runAnomalyDetection() {
  const config = await getConfig();
  if (!config.monitoringEnabled) return;

  const baselines = await getBaselines();
  const trafficLog = await getTrafficLog();
  const extensions = await chrome.management.getAll();
  const dedupWindowMs = config.alertDedupHours * 3600000;

  for (const ext of extensions) {
    if (ext.id === SELF_ID || ext.type !== 'extension' || !ext.enabled) continue;

    const baseline = baselines[ext.id];
    if (!baseline || !baseline.baselineComplete) continue;

    const traffic = trafficLog[ext.id] || [];
    const recentTraffic = traffic.filter(t => t.timestamp > Date.now() - 1800000);
    const analysis = analyzeExtension(recentTraffic, baseline);

    if (analysis.score >= config.anomalyThreshold) {
      await fireAlert(ext.id, {
        type: 'behavioral_drift',
        severity: analysis.riskLevel,
        message: `${ext.name}: ${analysis.alerts[0]?.reasons?.join(', ') || 'Anomalous network behavior detected'}`,
        details: analysis,
        dedupWindowMs,
      });
    }

    // API permission changes
    const permDiff = diffPermissions(baseline.permissions, ext.permissions || []);
    if (permDiff.changed) {
      await fireAlert(ext.id, {
        type: 'permission_change',
        severity: 'warning',
        message: `${ext.name}: Permissions changed. Added: [${permDiff.added.join(', ')}] Removed: [${permDiff.removed.join(', ')}]`,
      });
    }

    // Host-permission changes (which sites the extension can read/modify)
    const hostDiff = diffHostPermissions(baseline.hostPermissions, ext.hostPermissions || []);
    if (hostDiff.changed) {
      const gainedAll = hostDiff.added.some(h => h === '<all_urls>' || h === '*://*/*');
      await fireAlert(ext.id, {
        type: 'host_permission_change',
        severity: gainedAll ? 'danger' : 'warning',
        message: `${ext.name}: Site access changed. Added: [${hostDiff.added.join(', ')}] Removed: [${hostDiff.removed.join(', ')}]`,
      });
    }

    // Persist updated permission baseline
    if (permDiff.changed || hostDiff.changed) {
      await mutateBaselines((b) => {
        if (b[ext.id]) {
          b[ext.id].permissions = ext.permissions || [];
          b[ext.id].hostPermissions = ext.hostPermissions || [];
        }
        return b;
      });
    }
  }

  updateBadge();
}

// ─── Ownership Transfer Detection ───────────────────────────────────────────

async function runOwnershipCheck() {
  const extensions = await chrome.management.getAll();
  const filtered = extensions.filter(e => e.id !== SELF_ID && e.type === 'extension');
  const changes = await snapshotOwnership(filtered);

  if (changes.length > 0) {
    await processOwnershipChanges(changes);
    updateBadge();
    console.log(`[Auditor] Ownership changes detected for ${changes.length} extension(s)`);
  }
}

// ─── Alert System ───────────────────────────────────────────────────────────

async function fireAlert(extensionId, alertData) {
  // Muted extensions are user-acknowledged — record nothing, notify nothing
  if (await isMuted(extensionId)) return;

  const meta = await getExtensionMeta();
  const extName = meta[extensionId]?.name || extensionId;
  const config = await getConfig();

  const alert = await addAlert({
    extensionId,
    extensionName: extName,
    ...alertData,
  });

  // addAlert returns null when the alert was deduplicated
  if (!alert) return;

  if (config.alertsEnabled && (alertData.severity === 'danger' || alertData.severity === 'warning')) {
    chrome.notifications.create(`alert-${alert.id}`, {
      type: 'basic',
      iconUrl: 'icons/icon128.png',
      title: `⚠️ Extension Auditor Alert`,
      message: alertData.message,
      buttons: [{ title: 'Disable Extension' }, { title: 'Dismiss' }],
      priority: alertData.severity === 'danger' ? 2 : 1,
    });
  }

  updateBadge();
}

chrome.notifications.onButtonClicked.addListener(async (notifId, buttonIndex) => {
  if (!notifId.startsWith('alert-')) return;
  const alertId = notifId.replace('alert-', '');

  if (buttonIndex === 0) {
    const alerts = await getAlerts();
    const alert = alerts.find(a => a.id === alertId);
    if (alert) {
      try {
        await chrome.management.setEnabled(alert.extensionId, false);
        chrome.notifications.create({
          type: 'basic',
          iconUrl: 'icons/icon128.png',
          title: 'Extension Disabled',
          message: `${alert.extensionName} has been disabled.`,
        });
      } catch (e) {
        console.error('[Auditor] Failed to disable extension:', e);
      }
    }
  } else {
    await dismissAlert(alertId);
  }
  chrome.notifications.clear(notifId);
});

// ─── Extension Metadata ─────────────────────────────────────────────────────

async function refreshExtensionMetadata() {
  const extensions = await chrome.management.getAll();
  const meta = {};

  for (const ext of extensions) {
    if (ext.type !== 'extension') continue;
    meta[ext.id] = {
      name: ext.name,
      version: ext.version,
      description: ext.description,
      enabled: ext.enabled,
      permissions: ext.permissions || [],
      hostPermissions: ext.hostPermissions || [],
      icons: ext.icons,
      homepageUrl: ext.homepageUrl || '',
      updateUrl: ext.updateUrl || '',
      installType: ext.installType,
      mayDisable: ext.mayDisable,
    };
  }

  await setExtensionMeta(meta);
  return meta;
}

// ─── Badge Status ───────────────────────────────────────────────────────────

async function updateBadge() {
  const alerts = await getAlerts();
  const activeAlerts = alerts.filter(a => !a.dismissed && Date.now() - a.timestamp < 86400000);
  const dangerCount = activeAlerts.filter(a => a.severity === 'danger').length;
  const warningCount = activeAlerts.filter(a => a.severity === 'warning').length;

  if (dangerCount > 0) {
    chrome.action.setBadgeBackgroundColor({ color: '#ef4444' });
    chrome.action.setBadgeText({ text: String(dangerCount) });
  } else if (warningCount > 0) {
    chrome.action.setBadgeBackgroundColor({ color: '#f59e0b' });
    chrome.action.setBadgeText({ text: String(warningCount) });
  } else {
    chrome.action.setBadgeBackgroundColor({ color: '#22c55e' });
    chrome.action.setBadgeText({ text: '' });
  }
}

// ─── Message Handler (from popup / dashboard / options) ─────────────────────

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handleMessage(msg).then(sendResponse).catch(err => {
    console.error('[Auditor] Message error:', err);
    sendResponse({ error: err.message });
  });
  return true; // Keep channel open for async
});

async function handleMessage(msg) {
  switch (msg.action) {
    case 'getStatus': {
      await flushTraffic(); // surface the latest buffered traffic

      const meta = await getExtensionMeta();
      const baselines = await getBaselines();
      const alerts = await getAlerts();
      const baselineStatus = await getBaselineStatus();
      const config = await getConfig();
      const trafficLog = await getTrafficLog();
      const allowlist = await getAllowlist();

      const extensions = Object.entries(meta)
        .filter(([id]) => id !== SELF_ID)
        .map(([id, info]) => ({
          id,
          ...info,
          muted: !!allowlist[id],
          baseline: baselines[id] || null,
          analysis: classifyExtension(info, baselines[id], trafficLog[id]),
        }));

      const activeAlerts = alerts.filter(a => !a.dismissed && Date.now() - a.timestamp < 86400000);

      return {
        extensions,
        alerts: activeAlerts,
        allAlerts: alerts.slice(0, 100),
        baselineStatus,
        config,
        summary: {
          total: extensions.length,
          safe: extensions.filter(e => e.analysis.riskLevel === 'safe').length,
          warning: extensions.filter(e => e.analysis.riskLevel === 'warning').length,
          danger: extensions.filter(e => e.analysis.riskLevel === 'danger').length,
        },
      };
    }

    case 'disableExtension': {
      await chrome.management.setEnabled(msg.extensionId, false);
      await refreshExtensionMetadata();
      return { success: true };
    }

    case 'enableExtension': {
      await chrome.management.setEnabled(msg.extensionId, true);
      await refreshExtensionMetadata();
      return { success: true };
    }

    case 'dismissAlert': {
      await dismissAlert(msg.alertId);
      updateBadge();
      return { success: true };
    }

    case 'setMuted': {
      await setMuted(msg.extensionId, msg.muted);
      return { success: true };
    }

    case 'getTrafficLog': {
      await flushTraffic();
      const log = await getTrafficLog();
      return { traffic: log[msg.extensionId] || [] };
    }

    case 'updateConfig': {
      await setConfig(msg.config);
      return { success: true };
    }

    case 'resetBaselines': {
      await startBaselineCollection();
      return { success: true };
    }

    case 'openDashboard': {
      chrome.tabs.create({ url: chrome.runtime.getURL('dashboard.html') });
      return { success: true };
    }

    case 'getFeedStatus': {
      return await getFeedStatus();
    }

    case 'getBlocklist': {
      return { blocklist: await getBlocklist() };
    }

    case 'setBlocklist': {
      const domains = (msg.blocklist || [])
        .map(d => String(d).trim().toLowerCase())
        .filter(Boolean);
      await setBlocklist(domains);
      loadBlocklistIntoMemory(domains);
      return { success: true, count: domains.length };
    }

    case 'runOwnershipCheck': {
      await runOwnershipCheck();
      return { success: true };
    }

    default:
      return { error: 'Unknown action' };
  }
}

// Load blocklist on service-worker (re)start
loadBlocklist();
