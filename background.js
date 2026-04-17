/**
 * background.js — The Extension Auditor Service Worker
 * Monitors installed extensions' network behavior, builds baselines,
 * detects anomalies, and fires alerts.
 */

import {
  getBaselines, setBaselines, getConfig, addAlert,
  appendTraffic, getTrafficLog, getExtensionMeta, setExtensionMeta,
  getBaselineStatus, setBaselineStatus, getAlerts, dismissAlert,
  setConfig
} from './utils/storage.js';

import {
  extractRootDomain, analyzeExtension, diffPermissions, classifyExtension
} from './utils/analyzer.js';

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

// ─── Installation & Startup ─────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(async (details) => {
  if (details.reason === 'install') {
    console.log('[Auditor] First install — starting baseline collection');
    await startBaselineCollection();
  }

  // Set up periodic alarms
  chrome.alarms.create(BASELINE_ALARM, { periodInMinutes: 60 });
  chrome.alarms.create(MONITOR_ALARM, { periodInMinutes: 5 });
  chrome.alarms.create(META_REFRESH_ALARM, { periodInMinutes: 360 });
  chrome.alarms.create(OWNERSHIP_ALARM, { periodInMinutes: 720 }); // Every 12h
  chrome.alarms.create(FEED_ALARM, { periodInMinutes: 60 });       // Hourly

  // Enumerate all extensions immediately
  await refreshExtensionMetadata();
  updateBadge();
});

chrome.runtime.onStartup.addListener(async () => {
  await refreshExtensionMetadata();
  updateBadge();
});

// ─── Alarm Handlers ─────────────────────────────────────────────────────────

chrome.alarms.onAlarm.addListener(async (alarm) => {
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

// ─── Network Request Monitoring ─────────────────────────────────────────────

chrome.webRequest.onCompleted.addListener(
  async (details) => {
    // Skip our own requests
    if (details.initiator && details.initiator.includes(SELF_ID)) return;

    const config = await getConfig();
    if (!config.monitoringEnabled) return;

    // Only track requests initiated by extensions
    if (!details.initiator || !details.initiator.startsWith('chrome-extension://')) return;

    const extensionId = details.initiator.replace('chrome-extension://', '');
    if (extensionId === SELF_ID) return;

    try {
      const url = new URL(details.url);
      const entry = {
        url: details.url,
        domain: url.hostname,
        method: details.method,
        timestamp: Date.now(),
        statusCode: details.statusCode,
        type: details.type,
        size: details.responseHeaders
          ? parseInt(details.responseHeaders.find(h => h.name.toLowerCase() === 'content-length')?.value || '0')
          : 0,
      };

      await appendTraffic(extensionId, entry);
      await updateBaselineDomains(extensionId, url.hostname);

      // Record sighting for community threat feed (if opted in)
      const baselines = await getBaselines();
      const baseline = baselines[extensionId];
      if (baseline?.baselineComplete) {
        const rootDomain = extractRootDomain(url.hostname);
        if (!baseline.domains[rootDomain]) {
          await recordSighting(extensionId, url.hostname, details.method);

          // Check community feed for known threats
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

// Also catch outbound POSTs before they complete (for data exfiltration detection)
chrome.webRequest.onBeforeRequest.addListener(
  async (details) => {
    if (!details.initiator || !details.initiator.startsWith('chrome-extension://')) return;
    const extensionId = details.initiator.replace('chrome-extension://', '');
    if (extensionId === SELF_ID) return;

    // Flag large POST bodies going to new domains
    if (details.method === 'POST' && details.requestBody) {
      const baselines = await getBaselines();
      const baseline = baselines[extensionId];
      if (baseline && baseline.baselineComplete) {
        try {
          const url = new URL(details.url);
          const rootDomain = extractRootDomain(url.hostname);
          if (!baseline.domains[rootDomain]) {
            const bodySize = JSON.stringify(details.requestBody).length;
            if (bodySize > 1000) {
              await fireAlert(extensionId, {
                type: 'exfiltration_suspect',
                severity: 'danger',
                message: `Large POST (${(bodySize / 1024).toFixed(1)}KB) to new domain: ${url.hostname}`,
              });
            }
          }
        } catch (e) { /* skip */ }
      }
    }
  },
  { urls: ['<all_urls>'] },
  ['requestBody']
);

// ─── Extension Install/Uninstall Tracking ───────────────────────────────────

chrome.management.onInstalled.addListener(async (ext) => {
  if (ext.id === SELF_ID) return;
  console.log(`[Auditor] New extension installed: ${ext.name}`);
  await refreshExtensionMetadata();

  // Start baseline for new extension
  const baselines = await getBaselines();
  baselines[ext.id] = {
    domains: {},
    permissions: ext.permissions || [],
    hostPermissions: ext.hostPermissions || [],
    firstSeen: Date.now(),
    baselineStart: Date.now(),
    baselineComplete: false,
  };
  await setBaselines(baselines);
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
  const baselines = await getBaselines();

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

  await setBaselines(baselines);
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
    // Mark all baselines as complete
    const baselines = await getBaselines();
    for (const id of Object.keys(baselines)) {
      if (!baselines[id].baselineComplete) {
        baselines[id].baselineComplete = true;
        baselines[id].baselineEnd = Date.now();
      }
    }
    await setBaselines(baselines);
    await setBaselineStatus({
      startedAt: status.startedAt,
      completedAt: Date.now(),
      isCollecting: false,
    });

    // Notify user
    chrome.notifications.create('baseline-complete', {
      type: 'basic',
      iconUrl: 'icons/icon128.png',
      title: 'Extension Auditor',
      message: `Baseline collection complete. Now monitoring ${Object.keys(baselines).length} extensions for behavioral drift.`,
    });
  }
}

async function updateBaselineDomains(extensionId, domain) {
  const baselines = await getBaselines();
  if (!baselines[extensionId]) return;

  const rootDomain = extractRootDomain(domain);

  if (!baselines[extensionId].baselineComplete) {
    // Still collecting — add to baseline
    if (!baselines[extensionId].domains[rootDomain]) {
      baselines[extensionId].domains[rootDomain] = {
        firstSeen: Date.now(),
        requestCount: 0,
      };
    }
    baselines[extensionId].domains[rootDomain].requestCount++;
    await setBaselines(baselines);
  }
}

// ─── Anomaly Detection ──────────────────────────────────────────────────────

async function runAnomalyDetection() {
  const config = await getConfig();
  if (!config.monitoringEnabled) return;

  const baselines = await getBaselines();
  const trafficLog = await getTrafficLog();
  const extensions = await chrome.management.getAll();

  for (const ext of extensions) {
    if (ext.id === SELF_ID || ext.type !== 'extension' || !ext.enabled) continue;

    const baseline = baselines[ext.id];
    if (!baseline || !baseline.baselineComplete) continue;

    const traffic = trafficLog[ext.id] || [];
    // Only analyze recent traffic (last 30 min)
    const recentTraffic = traffic.filter(t => t.timestamp > Date.now() - 1800000);

    const analysis = analyzeExtension(recentTraffic, baseline);

    if (analysis.score >= config.anomalyThreshold) {
      await fireAlert(ext.id, {
        type: 'behavioral_drift',
        severity: analysis.riskLevel,
        message: `${ext.name}: ${analysis.alerts[0]?.reasons?.join(', ') || 'Anomalous network behavior detected'}`,
        details: analysis,
      });
    }

    // Check permission changes
    const currentPerms = ext.permissions || [];
    const diff = diffPermissions(baseline.permissions, currentPerms);
    if (diff.changed) {
      await fireAlert(ext.id, {
        type: 'permission_change',
        severity: 'warning',
        message: `${ext.name}: Permissions changed. Added: [${diff.added.join(', ')}] Removed: [${diff.removed.join(', ')}]`,
      });
      // Update baseline permissions
      baselines[ext.id].permissions = currentPerms;
      await setBaselines(baselines);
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
  const meta = await getExtensionMeta();
  const extName = meta[extensionId]?.name || extensionId;
  const config = await getConfig();

  const alert = await addAlert({
    extensionId,
    extensionName: extName,
    ...alertData,
  });

  // Send Chrome notification for danger-level alerts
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

// Handle notification button clicks
chrome.notifications.onButtonClicked.addListener(async (notifId, buttonIndex) => {
  if (!notifId.startsWith('alert-')) return;
  const alertId = notifId.replace('alert-', '');

  if (buttonIndex === 0) {
    // Disable the extension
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

// ─── Message Handler (from popup / dashboard) ───────────────────────────────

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
      const meta = await getExtensionMeta();
      const baselines = await getBaselines();
      const alerts = await getAlerts();
      const baselineStatus = await getBaselineStatus();
      const config = await getConfig();
      const trafficLog = await getTrafficLog();

      const extensions = Object.entries(meta)
        .filter(([id]) => id !== SELF_ID)
        .map(([id, info]) => ({
          id,
          ...info,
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
      return { success: true };
    }

    case 'getTrafficLog': {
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

    case 'runOwnershipCheck': {
      await runOwnershipCheck();
      return { success: true };
    }

    default:
      return { error: 'Unknown action' };
  }
}
