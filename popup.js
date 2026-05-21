/**
 * popup.js — Extension Auditor Popup UI
 * Displays shield status, extension health, and active alerts.
 */

document.addEventListener('DOMContentLoaded', init);

async function init() {
  bindStaticActions(); // bound once — never re-bound on refresh
  await load();
}

async function load() {
  try {
    const data = await sendMessage({ action: 'getStatus' });
    renderStatus(data);
    bindDynamicActions();
  } catch (err) {
    console.error('[Auditor Popup] Init error:', err);
    document.getElementById('status-text').textContent = 'Error loading data';
  }
}

function sendMessage(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else if (response?.error) {
        reject(new Error(response.error));
      } else {
        resolve(response);
      }
    });
  });
}

function renderStatus(data) {
  const { extensions, alerts, summary, baselineStatus, config } = data;

  // ── Shield Status ──
  const shield = document.querySelector('.shield-wrapper');
  const statusText = document.getElementById('status-text');

  if (summary.danger > 0) {
    shield.className = 'shield-wrapper danger';
    statusText.textContent = `${summary.danger} threat${summary.danger > 1 ? 's' : ''} detected`;
    statusText.style.color = 'var(--red)';
  } else if (summary.warning > 0) {
    shield.className = 'shield-wrapper warning';
    statusText.textContent = `${summary.warning} warning${summary.warning > 1 ? 's' : ''} — review recommended`;
    statusText.style.color = 'var(--yellow)';
  } else {
    shield.className = 'shield-wrapper';
    statusText.textContent = `All ${summary.total} extensions look clean`;
    statusText.style.color = 'var(--green)';
  }

  // ── Summary Cards ──
  document.getElementById('safe-count').textContent = summary.safe;
  document.getElementById('warning-count').textContent = summary.warning;
  document.getElementById('danger-count').textContent = summary.danger;

  // ── Baseline Progress ──
  const baselineBar = document.getElementById('baseline-bar');
  if (baselineStatus.isCollecting) {
    baselineBar.classList.remove('hidden');
    const elapsed = Date.now() - baselineStatus.startedAt;
    const total = config.baselineDurationHours * 3600000;
    const pct = Math.min(100, (elapsed / total) * 100);
    document.getElementById('baseline-progress').style.width = `${pct}%`;
    const hoursLeft = Math.max(0, ((total - elapsed) / 3600000)).toFixed(1);
    document.getElementById('baseline-time').textContent = `~${hoursLeft}h remaining`;
  } else {
    baselineBar.classList.add('hidden');
  }

  // ── Alerts ──
  const alertsSection = document.getElementById('alerts-section');
  const alertsList = document.getElementById('alerts-list');
  alertsList.innerHTML = '';

  if (alerts.length > 0) {
    alertsSection.classList.remove('hidden');
    for (const alert of alerts.slice(0, 5)) {
      const el = document.createElement('div');
      el.className = `alert-item ${alert.severity}`;
      el.innerHTML = `
        <span class="alert-dot"></span>
        <span class="alert-text">${escapeHtml(alert.message)}</span>
        <button class="alert-dismiss" data-alert-id="${alert.id}" aria-label="Dismiss alert">&times;</button>
      `;
      alertsList.appendChild(el);
    }
  } else {
    alertsSection.classList.add('hidden');
  }

  // ── Extensions List ──
  const extList = document.getElementById('extensions-list');
  extList.innerHTML = '';

  if (extensions.length === 0) {
    extList.innerHTML = '<div class="empty-state">No other extensions installed.</div>';
    return;
  }

  const order = { danger: 0, warning: 1, safe: 2 };
  const sorted = [...extensions].sort((a, b) =>
    (order[a.analysis.riskLevel] ?? 3) - (order[b.analysis.riskLevel] ?? 3)
  );

  for (const ext of sorted) {
    const iconUrl = ext.icons?.[ext.icons.length - 1]?.url || '';
    const domainCount = ext.analysis?.stats?.domains || 0;
    const permCount = ext.permissions?.length || 0;
    const risk = ext.analysis?.riskLevel || 'safe';
    const riskScore = ext.analysis?.riskScore ?? 0;
    const isEnabled = ext.enabled;
    const muted = ext.muted;

    const el = document.createElement('div');
    el.className = 'ext-item' + (muted ? ' muted' : '');
    el.innerHTML = `
      <div class="ext-icon">
        ${iconUrl ? `<img src="${escapeHtml(iconUrl)}" alt="">` : `<svg viewBox="0 0 24 24" width="18" height="18"><rect x="4" y="4" width="16" height="16" rx="3" fill="none" stroke="var(--text-dim)" stroke-width="1.5"/></svg>`}
      </div>
      <div class="ext-info">
        <div class="ext-name">${escapeHtml(ext.name)}</div>
        <div class="ext-meta">risk ${riskScore} · ${permCount} perms · ${domainCount} domain${domainCount !== 1 ? 's' : ''} · v${escapeHtml(ext.version)}</div>
      </div>
      <span class="ext-status ${risk}" title="${risk} — risk score ${riskScore}/100"></span>
      <button class="ext-mute" data-ext-id="${ext.id}" data-action="${muted ? 'unmute' : 'mute'}" title="${muted ? 'Muted — click to unmute alerts' : 'Mute alerts for this extension'}" aria-label="${muted ? 'Unmute' : 'Mute'} ${escapeHtml(ext.name)}">${muted ? '🔕' : '🔔'}</button>
      ${isEnabled && ext.mayDisable
        ? `<button class="ext-action disable" data-ext-id="${ext.id}" data-action="disable" aria-label="Disable ${escapeHtml(ext.name)}">Disable</button>`
        : !isEnabled
          ? `<button class="ext-action" data-ext-id="${ext.id}" data-action="enable" aria-label="Enable ${escapeHtml(ext.name)}">Enable</button>`
          : ''
      }
    `;
    extList.appendChild(el);
  }
}

/** Static elements — bound exactly once at startup. */
function bindStaticActions() {
  document.getElementById('btn-dashboard').addEventListener('click', () => {
    sendMessage({ action: 'openDashboard' });
    window.close();
  });

  document.getElementById('btn-refresh').addEventListener('click', async () => {
    const btn = document.getElementById('btn-refresh');
    btn.disabled = true;
    btn.style.opacity = '0.5';
    try {
      await load();
    } catch (e) {
      console.error(e);
    } finally {
      btn.disabled = false;
      btn.style.opacity = '1';
    }
  });
}

/** Per-row elements — re-bound after every render (fresh nodes each time). */
function bindDynamicActions() {
  document.querySelectorAll('.ext-action').forEach(btn => {
    btn.addEventListener('click', async () => {
      const extId = btn.dataset.extId;
      const action = btn.dataset.action === 'disable' ? 'disableExtension' : 'enableExtension';
      btn.disabled = true;
      btn.textContent = '...';
      try {
        await sendMessage({ action, extensionId: extId });
        await load();
      } catch (e) {
        console.error(e);
        btn.disabled = false;
        btn.textContent = btn.dataset.action === 'disable' ? 'Disable' : 'Enable';
      }
    });
  });

  document.querySelectorAll('.ext-mute').forEach(btn => {
    btn.addEventListener('click', async () => {
      const extId = btn.dataset.extId;
      const muted = btn.dataset.action === 'mute';
      btn.disabled = true;
      try {
        await sendMessage({ action: 'setMuted', extensionId: extId, muted });
        await load();
      } catch (e) {
        console.error(e);
        btn.disabled = false;
      }
    });
  });

  document.querySelectorAll('.alert-dismiss').forEach(btn => {
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      const alertId = btn.dataset.alertId;
      await sendMessage({ action: 'dismissAlert', alertId });
      await load();
    });
  });
}

function escapeHtml(str) {
  const div = document.createElement('span');
  div.textContent = str || '';
  return div.innerHTML;
}
