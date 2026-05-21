/**
 * dashboard.js — Extension Auditor Full Threat Dashboard
 * Renders the threat network map (canvas) and detailed extension info.
 */

import { explainAlert } from './utils/explain.js';

let appData = null;
let mapNodes = [];
let mapEdges = [];
let hoveredNode = null;
let animFrame = null;

// ─── Init ───────────────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', async () => {
  try {
    appData = await sendMessage({ action: 'getStatus' });
    render(appData);
    initThreatMap(appData);
    bindActions();
    document.getElementById('version-badge').textContent = 'v' + chrome.runtime.getManifest().version;
    document.getElementById('last-scan').textContent = `Last scan: ${formatTime(Date.now())}`;
  } catch (err) {
    console.error('[Dashboard] Init error:', err);
  }
});

function sendMessage(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (response) => {
      if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
      else if (response?.error) reject(new Error(response.error));
      else resolve(response);
    });
  });
}

// ─── Render Summary ─────────────────────────────────────────────────────────

function render(data) {
  const { summary, alerts, extensions } = data;

  setText('stat-total', summary.total, 'stat-value');
  setText('stat-safe', summary.safe, 'stat-value');
  setText('stat-warning', summary.warning, 'stat-value');
  setText('stat-danger', summary.danger, 'stat-value');
  setText('stat-alerts', alerts.length, 'stat-value');

  renderAlerts(alerts);
  renderExtensions(extensions);
}

function setText(id, value, childClass) {
  const el = document.getElementById(id);
  const child = el.querySelector(`.${childClass}`);
  if (child) child.textContent = value;
}

// ─── Alerts ─────────────────────────────────────────────────────────────────

function renderAlerts(alerts) {
  const container = document.getElementById('dash-alerts');
  container.innerHTML = '';

  if (alerts.length === 0) {
    container.innerHTML = '<div class="empty-state">All clear — no active alerts.</div>';
    return;
  }

  for (const alert of alerts.slice(0, 20)) {
    const el = document.createElement('div');
    el.className = `dash-alert ${alert.severity}`;
    const ago = timeAgo(alert.timestamp);
    const explain = explainAlert(alert.type);
    el.innerHTML = `
      <span class="dash-alert-text">${esc(alert.message)}</span>
      <span class="dash-alert-time">${ago}</span>
      ${explain ? `<div class="dash-alert-explain">
        <strong>What:</strong> ${esc(explain.what)}<br>
        <strong>Why it matters:</strong> ${esc(explain.why)}<br>
        <strong>Recommended:</strong> ${esc(explain.action)}
      </div>` : ''}
    `;
    container.appendChild(el);
  }
}

// ─── Extensions ─────────────────────────────────────────────────────────────

function renderExtensions(extensions) {
  const container = document.getElementById('dash-extensions');
  container.innerHTML = '';

  if (extensions.length === 0) {
    container.innerHTML = '<div class="empty-state">No extensions detected.</div>';
    return;
  }

  const order = { danger: 0, warning: 1, safe: 2 };
  const sorted = [...extensions].sort((a, b) =>
    (order[a.analysis.riskLevel] ?? 3) - (order[b.analysis.riskLevel] ?? 3)
  );

  for (const ext of sorted) {
    const iconUrl = ext.icons?.[ext.icons.length - 1]?.url || '';
    const risk = ext.analysis?.riskLevel || 'safe';
    const domains = ext.analysis?.stats?.domains || 0;

    const el = document.createElement('div');
    el.className = 'dash-ext';
    el.dataset.extId = ext.id;
    el.innerHTML = `
      <div class="dash-ext-icon">
        ${iconUrl ? `<img src="${esc(iconUrl)}" alt="">` : defaultIcon()}
      </div>
      <div class="dash-ext-info">
        <div class="dash-ext-name">${esc(ext.name)}</div>
        <div class="dash-ext-meta">${domains} domains · ${(ext.permissions || []).length} perms</div>
      </div>
      <span class="dash-ext-pill ${risk}">${risk}</span>
    `;
    el.addEventListener('click', () => openExtensionDetail(ext));
    container.appendChild(el);
  }
}

// ─── Extension Detail Modal ─────────────────────────────────────────────────

async function openExtensionDetail(ext) {
  const modal = document.getElementById('ext-modal');
  const body = document.getElementById('modal-body');

  // Fetch traffic log for this extension
  let traffic = [];
  try {
    const resp = await sendMessage({ action: 'getTrafficLog', extensionId: ext.id });
    traffic = resp.traffic || [];
  } catch (e) { /* ok */ }

  const highRiskPerms = new Set(['<all_urls>', 'webRequest', 'cookies', 'history', 'bookmarks', 'clipboardRead', 'tabs', 'debugger']);
  const risk = ext.analysis?.riskLevel || 'safe';
  const topDomains = ext.analysis?.stats?.topDomains || [];

  body.innerHTML = `
    <h3 class="modal-title">${esc(ext.name)}</h3>
    <p class="modal-version">v${esc(ext.version)} · ${ext.enabled ? 'Enabled' : 'Disabled'}${ext.muted ? ' · 🔕 Muted' : ''} · Risk: <strong style="color:var(--${risk === 'safe' ? 'green' : risk === 'warning' ? 'yellow' : 'red'})">${risk.toUpperCase()}</strong> · Score: ${ext.analysis?.riskScore ?? 0}/100</p>

    <div class="modal-section">
      <div class="modal-section-title">Permissions (${(ext.permissions || []).length})</div>
      <div class="perm-list">
        ${(ext.permissions || []).map(p =>
          `<span class="perm-tag ${highRiskPerms.has(p) ? 'risky' : ''}">${esc(p)}</span>`
        ).join('')}
        ${(ext.permissions || []).length === 0 ? '<span class="perm-tag">None</span>' : ''}
      </div>
    </div>

    <div class="modal-section">
      <div class="modal-section-title">Host Permissions</div>
      <div class="perm-list">
        ${(ext.hostPermissions || []).map(h =>
          `<span class="perm-tag ${h === '<all_urls>' || h === '*://*/*' ? 'risky' : ''}">${esc(h)}</span>`
        ).join('')}
        ${(ext.hostPermissions || []).length === 0 ? '<span class="perm-tag">None</span>' : ''}
      </div>
    </div>

    <div class="modal-section">
      <div class="modal-section-title">Top Domains Contacted (${topDomains.length})</div>
      <div class="domain-list">
        ${topDomains.map(d =>
          `<div class="domain-row"><span class="domain-name">${esc(d.domain)}</span><span class="domain-count">${d.count} req</span></div>`
        ).join('')}
        ${topDomains.length === 0 ? '<div class="empty-state">No network activity recorded yet.</div>' : ''}
      </div>
    </div>

    <div class="modal-section">
      <div class="modal-section-title">Recent Requests (${traffic.length})</div>
      <div class="domain-list" style="max-height:180px;overflow-y:auto;">
        ${traffic.slice(-15).reverse().map(t =>
          `<div class="domain-row">
            <span class="domain-name" style="font-size:10px;">${esc(t.method)} ${esc(t.domain)}</span>
            <span class="domain-count">${timeAgo(t.timestamp)}</span>
          </div>`
        ).join('')}
        ${traffic.length === 0 ? '<div class="empty-state">No traffic logged.</div>' : ''}
      </div>
    </div>

    <div class="modal-actions">
      ${ext.enabled && ext.mayDisable
        ? `<button class="btn-modal btn-modal-danger" id="modal-disable" data-ext-id="${ext.id}">Disable Extension</button>`
        : !ext.enabled
          ? `<button class="btn-modal btn-modal-ghost" id="modal-enable" data-ext-id="${ext.id}">Enable Extension</button>`
          : ''
      }
      <button class="btn-modal btn-modal-ghost" id="modal-dismiss">Close</button>
    </div>
  `;

  modal.classList.remove('hidden');

  // Bind modal actions
  document.getElementById('modal-dismiss')?.addEventListener('click', closeModal);
  document.getElementById('modal-disable')?.addEventListener('click', async function () {
    await sendMessage({ action: 'disableExtension', extensionId: this.dataset.extId });
    closeModal();
    await refresh();
  });
  document.getElementById('modal-enable')?.addEventListener('click', async function () {
    await sendMessage({ action: 'enableExtension', extensionId: this.dataset.extId });
    closeModal();
    await refresh();
  });
}

function closeModal() {
  document.getElementById('ext-modal').classList.add('hidden');
}

// ─── Threat Map (Canvas Network Graph) ──────────────────────────────────────

function initThreatMap(data) {
  const canvas = document.getElementById('threat-map');
  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;

  // Size canvas to container
  const rect = canvas.parentElement.getBoundingClientRect();
  canvas.width = rect.width * dpr;
  canvas.height = Math.max(450, rect.height - 60) * dpr;
  canvas.style.width = rect.width + 'px';
  canvas.style.height = Math.max(450, rect.height - 60) + 'px';
  ctx.scale(dpr, dpr);

  const W = rect.width;
  const H = Math.max(450, rect.height - 60);

  buildGraphData(data, W, H);
  animateGraph(ctx, W, H, canvas);
}

function buildGraphData(data, W, H) {
  mapNodes = [];
  mapEdges = [];

  const centerX = W / 2;
  const centerY = H / 2;

  // Center node = "Your Browser"
  mapNodes.push({
    id: 'browser',
    label: 'Your Browser',
    x: centerX,
    y: centerY,
    radius: 24,
    color: '#6366f1',
    type: 'browser',
    vx: 0,
    vy: 0,
  });

  const exts = data.extensions || [];
  const extCount = exts.length;
  if (extCount === 0) return;

  // Place extensions in a ring around center
  const ringRadius = Math.min(W, H) * 0.3;

  exts.forEach((ext, i) => {
    const angle = (2 * Math.PI * i) / extCount - Math.PI / 2;
    const risk = ext.analysis?.riskLevel || 'safe';
    const color = risk === 'danger' ? '#ef4444' : risk === 'warning' ? '#f59e0b' : '#22c55e';

    const nodeId = `ext-${ext.id}`;
    mapNodes.push({
      id: nodeId,
      label: ext.name,
      x: centerX + Math.cos(angle) * ringRadius + (Math.random() - 0.5) * 20,
      y: centerY + Math.sin(angle) * ringRadius + (Math.random() - 0.5) * 20,
      radius: 14,
      color,
      type: 'extension',
      risk,
      ext,
      vx: 0,
      vy: 0,
    });

    // Edge from browser to extension
    mapEdges.push({
      from: 'browser',
      to: nodeId,
      color: 'rgba(99, 102, 241, 0.15)',
    });

    // Domain nodes for this extension
    const topDomains = ext.analysis?.stats?.topDomains || [];
    const domainRing = 80;

    topDomains.slice(0, 5).forEach((d, di) => {
      const dAngle = angle + ((di - 2) * 0.3);
      const domainId = `domain-${ext.id}-${di}`;
      const isSuspicious = ext.analysis?.stats?.newDomainsList?.includes(d.domain);

      mapNodes.push({
        id: domainId,
        label: d.domain,
        x: centerX + Math.cos(dAngle) * (ringRadius + domainRing) + (Math.random() - 0.5) * 30,
        y: centerY + Math.sin(dAngle) * (ringRadius + domainRing) + (Math.random() - 0.5) * 30,
        radius: 5 + Math.min(d.count, 10),
        color: isSuspicious ? '#ef4444' : 'rgba(255,255,255,0.2)',
        type: 'domain',
        domain: d.domain,
        count: d.count,
        suspicious: isSuspicious,
        vx: 0,
        vy: 0,
      });

      mapEdges.push({
        from: nodeId,
        to: domainId,
        color: isSuspicious ? 'rgba(239, 68, 68, 0.3)' : 'rgba(255, 255, 255, 0.06)',
        suspicious: isSuspicious,
      });
    });
  });
}

function animateGraph(ctx, W, H, canvas) {
  const tooltip = document.getElementById('map-tooltip');
  let time = 0;

  // Mouse tracking for hover
  let mouseX = -1, mouseY = -1;

  canvas.addEventListener('mousemove', (e) => {
    const rect = canvas.getBoundingClientRect();
    mouseX = e.clientX - rect.left;
    mouseY = e.clientY - rect.top;

    // Find hovered node
    hoveredNode = null;
    for (const node of mapNodes) {
      const dx = mouseX - node.x;
      const dy = mouseY - node.y;
      if (Math.sqrt(dx * dx + dy * dy) < node.radius + 4) {
        hoveredNode = node;
        break;
      }
    }

    if (hoveredNode) {
      canvas.style.cursor = 'pointer';
      tooltip.classList.remove('hidden');
      tooltip.style.left = (e.clientX + 14) + 'px';
      tooltip.style.top = (e.clientY - 10) + 'px';

      if (hoveredNode.type === 'extension') {
        const domains = hoveredNode.ext?.analysis?.stats?.domains || 0;
        tooltip.innerHTML = `
          <div class="tt-name">${esc(hoveredNode.label)}</div>
          <div class="tt-count">${domains} domains · Risk: ${hoveredNode.risk}</div>
        `;
      } else if (hoveredNode.type === 'domain') {
        tooltip.innerHTML = `
          <div class="tt-domain">${esc(hoveredNode.domain)}</div>
          <div class="tt-count">${hoveredNode.count} requests${hoveredNode.suspicious ? ' · ⚠ Suspicious' : ''}</div>
        `;
      } else {
        tooltip.innerHTML = `<div class="tt-name">${esc(hoveredNode.label)}</div>`;
      }
    } else {
      canvas.style.cursor = 'crosshair';
      tooltip.classList.add('hidden');
    }
  });

  canvas.addEventListener('mouseleave', () => {
    tooltip.classList.add('hidden');
    hoveredNode = null;
  });

  canvas.addEventListener('click', () => {
    if (hoveredNode?.type === 'extension' && hoveredNode.ext) {
      openExtensionDetail(hoveredNode.ext);
    }
  });

  function draw() {
    time += 0.01;
    ctx.clearRect(0, 0, W, H);

    // Draw grid (subtle)
    ctx.strokeStyle = 'rgba(255,255,255,0.015)';
    ctx.lineWidth = 1;
    for (let x = 0; x < W; x += 40) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
    }
    for (let y = 0; y < H; y += 40) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
    }

    // Draw edges
    for (const edge of mapEdges) {
      const from = mapNodes.find(n => n.id === edge.from);
      const to = mapNodes.find(n => n.id === edge.to);
      if (!from || !to) continue;

      ctx.beginPath();
      ctx.moveTo(from.x, from.y);
      ctx.lineTo(to.x, to.y);
      ctx.strokeStyle = edge.color;
      ctx.lineWidth = edge.suspicious ? 1.5 : 0.8;
      ctx.stroke();

      // Animated packet dots on suspicious edges
      if (edge.suspicious) {
        const t = (time * 2) % 1;
        const px = from.x + (to.x - from.x) * t;
        const py = from.y + (to.y - from.y) * t;
        ctx.beginPath();
        ctx.arc(px, py, 2, 0, Math.PI * 2);
        ctx.fillStyle = '#ef4444';
        ctx.fill();
      }
    }

    // Draw nodes
    for (const node of mapNodes) {
      // Gentle floating
      node.x += Math.sin(time + node.x * 0.01) * 0.15;
      node.y += Math.cos(time + node.y * 0.01) * 0.1;

      const isHovered = hoveredNode === node;
      const r = isHovered ? node.radius + 3 : node.radius;

      // Glow for danger nodes
      if (node.risk === 'danger' || node.suspicious) {
        const pulse = Math.sin(time * 3) * 0.3 + 0.7;
        ctx.beginPath();
        ctx.arc(node.x, node.y, r + 8, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(239, 68, 68, ${0.1 * pulse})`;
        ctx.fill();
      }

      // Node circle
      ctx.beginPath();
      ctx.arc(node.x, node.y, r, 0, Math.PI * 2);
      ctx.fillStyle = node.color;
      ctx.fill();

      // Border
      if (isHovered) {
        ctx.strokeStyle = '#fff';
        ctx.lineWidth = 2;
        ctx.stroke();
      }

      // Label
      if (node.type === 'browser' || node.type === 'extension') {
        ctx.font = node.type === 'browser' ? 'bold 11px system-ui' : '10px system-ui';
        ctx.fillStyle = isHovered ? '#fff' : 'rgba(255,255,255,0.6)';
        ctx.textAlign = 'center';
        const label = node.label.length > 18 ? node.label.slice(0, 16) + '…' : node.label;
        ctx.fillText(label, node.x, node.y + r + 14);
      }
    }

    animFrame = requestAnimationFrame(draw);
  }

  draw();
}

// ─── Actions ────────────────────────────────────────────────────────────────

function bindActions() {
  document.getElementById('btn-scan').addEventListener('click', refresh);
  document.getElementById('btn-export').addEventListener('click', exportReport);
  document.getElementById('modal-close').addEventListener('click', closeModal);
  document.getElementById('ext-modal').addEventListener('click', (e) => {
    if (e.target.id === 'ext-modal') closeModal();
  });
  document.getElementById('btn-clear-alerts').addEventListener('click', async () => {
    if (!appData) return;
    for (const alert of appData.alerts) {
      await sendMessage({ action: 'dismissAlert', alertId: alert.id });
    }
    await refresh();
  });
}

async function refresh() {
  try {
    appData = await sendMessage({ action: 'getStatus' });
    render(appData);
    // Rebuild graph
    if (animFrame) cancelAnimationFrame(animFrame);
    initThreatMap(appData);
    document.getElementById('last-scan').textContent = `Last scan: ${formatTime(Date.now())}`;
  } catch (e) {
    console.error('[Dashboard] Refresh error:', e);
  }
}

// ─── Export Report ──────────────────────────────────────────────────────────

function exportReport() {
  if (!appData) return;

  const report = {
    tool: 'Extension Auditor',
    version: chrome.runtime.getManifest().version,
    generatedAt: new Date().toISOString(),
    summary: appData.summary,
    extensions: (appData.extensions || []).map(e => ({
      id: e.id,
      name: e.name,
      version: e.version,
      enabled: e.enabled,
      muted: e.muted,
      installType: e.installType,
      riskLevel: e.analysis?.riskLevel,
      riskScore: e.analysis?.riskScore,
      permissions: e.permissions,
      hostPermissions: e.hostPermissions,
      domainsContacted: e.analysis?.stats?.domains,
      newDomains: e.analysis?.stats?.newDomainsList,
      knownBadHits: e.analysis?.stats?.knownBad,
      topDomains: e.analysis?.stats?.topDomains,
    })),
    activeAlerts: (appData.alerts || []).map(a => ({
      extension: a.extensionName,
      type: a.type,
      severity: a.severity,
      message: a.message,
      timestamp: new Date(a.timestamp).toISOString(),
    })),
  };

  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `extension-auditor-report-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ─── Utilities ──────────────────────────────────────────────────────────────

function esc(str) {
  const el = document.createElement('span');
  el.textContent = str || '';
  return el.innerHTML;
}

function formatTime(ts) {
  return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function timeAgo(ts) {
  const diff = Date.now() - ts;
  if (diff < 60000) return 'just now';
  if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
  return `${Math.floor(diff / 86400000)}d ago`;
}

function defaultIcon() {
  return `<svg viewBox="0 0 24 24" width="18" height="18"><rect x="4" y="4" width="16" height="16" rx="3" fill="none" stroke="rgba(136,136,160,0.5)" stroke-width="1.5"/></svg>`;
}

// Handle window resize
window.addEventListener('resize', () => {
  if (!appData) return;
  if (animFrame) cancelAnimationFrame(animFrame);
  initThreatMap(appData);
});
