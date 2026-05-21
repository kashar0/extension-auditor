/**
 * options.js — Extension Auditor Settings Page
 */

document.addEventListener('DOMContentLoaded', init);

async function init() {
  try {
    const data = await sendMessage({ action: 'getStatus' });
    loadConfig(data.config);
    await loadBlocklist();

    // Load feed status if opted in
    if (data.config.communityFeedOptIn) {
      await loadFeedStatus();
    }
  } catch (e) {
    console.error('[Options] Init error:', e);
    showBanner('Failed to load settings.', 'error');
  }

  bindEvents();
}

function sendMessage(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (response) => {
      if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
      else if (response?.error) reject(new Error(response.error));
      else resolve(response);
    });
  });
}

function loadConfig(config) {
  document.getElementById('opt-monitoring').checked = config.monitoringEnabled;
  document.getElementById('opt-baseline-hours').value = config.baselineDurationHours;
  document.getElementById('opt-threshold').value = config.anomalyThreshold;
  document.getElementById('opt-alerts').checked = config.alertsEnabled;
  document.getElementById('opt-feed').checked = config.communityFeedOptIn;

  toggleFeedInfo(config.communityFeedOptIn);
}

function bindEvents() {
  document.getElementById('btn-save').addEventListener('click', saveSettings);

  document.getElementById('btn-reset-baselines').addEventListener('click', async () => {
    if (confirm('This will restart baseline collection for all extensions. Continue?')) {
      try {
        await sendMessage({ action: 'resetBaselines' });
        showBanner('Baselines reset. Collection will take 48 hours.', 'success');
      } catch (e) {
        showBanner('Failed to reset baselines.', 'error');
      }
    }
  });

  document.getElementById('opt-feed').addEventListener('change', (e) => {
    toggleFeedInfo(e.target.checked);
    if (e.target.checked) loadFeedStatus();
  });
}

async function saveSettings() {
  const btn = document.getElementById('btn-save');
  btn.disabled = true;
  btn.textContent = 'Saving...';

  try {
    const config = {
      monitoringEnabled: document.getElementById('opt-monitoring').checked,
      baselineDurationHours: Math.max(1, Math.min(168, parseInt(document.getElementById('opt-baseline-hours').value) || 48)),
      anomalyThreshold: Math.max(1, Math.min(10, parseInt(document.getElementById('opt-threshold').value) || 3)),
      alertsEnabled: document.getElementById('opt-alerts').checked,
      communityFeedOptIn: document.getElementById('opt-feed').checked,
    };

    await sendMessage({ action: 'updateConfig', config });

    const blocklist = document.getElementById('opt-blocklist').value
      .split('\n')
      .map(d => d.trim().toLowerCase())
      .filter(Boolean);
    const res = await sendMessage({ action: 'setBlocklist', blocklist });

    showBanner(`Settings saved. Blocklist: ${res.count ?? blocklist.length} domain(s).`, 'success');
  } catch (e) {
    console.error('[Options] Save error:', e);
    showBanner('Failed to save settings.', 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Save Settings';
  }
}

async function loadBlocklist() {
  try {
    const res = await sendMessage({ action: 'getBlocklist' });
    document.getElementById('opt-blocklist').value = (res.blocklist || []).join('\n');
  } catch (e) {
    console.error('[Options] Blocklist load error:', e);
  }
}

async function loadFeedStatus() {
  try {
    const status = await sendMessage({ action: 'getFeedStatus' });
    document.getElementById('feed-sightings').textContent = status.totalSightings ?? '–';
    document.getElementById('feed-domains').textContent = status.uniqueDomains ?? '–';
    document.getElementById('feed-threats').textContent = status.threatCount ?? '–';
    document.getElementById('feed-updated').textContent = status.lastUpdated
      ? new Date(status.lastUpdated).toLocaleString()
      : 'Never';
  } catch (e) {
    console.error('[Options] Feed status error:', e);
  }
}

function toggleFeedInfo(show) {
  document.getElementById('feed-info').style.display = show ? 'block' : 'none';
}

function showBanner(msg, type) {
  const banner = document.getElementById('status-banner');
  banner.textContent = msg;
  banner.className = `status-banner ${type}`;
  setTimeout(() => {
    banner.className = 'status-banner';
  }, 4000);
}
