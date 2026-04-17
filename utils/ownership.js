/**
 * ownership.js — Ownership Transfer Detection
 * Monitors Chrome Web Store metadata for developer identity changes
 * between extension versions. Flags suspicious transfers.
 */

import { getStore, setStore, addAlert } from './storage.js';

const OWNERSHIP_KEY = 'ext_ownership_snapshots';

/**
 * Snapshot of developer metadata for comparison
 * { extensionId: { developer, updateUrl, version, homepageUrl, snapshotTime } }
 */
export async function getOwnershipSnapshots() {
  return await getStore(OWNERSHIP_KEY, {});
}

export async function setOwnershipSnapshots(snapshots) {
  await setStore(OWNERSHIP_KEY, snapshots);
}

/**
 * Take a snapshot of all extension metadata for ownership tracking.
 * Called periodically by background.js
 */
export async function snapshotOwnership(extensions) {
  const snapshots = await getOwnershipSnapshots();
  const changes = [];

  for (const ext of extensions) {
    const current = {
      name: ext.name,
      version: ext.version,
      homepageUrl: ext.homepageUrl || '',
      updateUrl: ext.updateUrl || '',
      description: ext.description || '',
      snapshotTime: Date.now(),
    };

    const previous = snapshots[ext.id];

    if (previous) {
      // Check for suspicious changes
      const flags = detectOwnershipChange(previous, current, ext.name);
      if (flags.length > 0) {
        changes.push({
          extensionId: ext.id,
          extensionName: ext.name,
          flags,
          previous,
          current,
        });
      }
    }

    // Update snapshot
    snapshots[ext.id] = current;
  }

  await setOwnershipSnapshots(snapshots);
  return changes;
}

/**
 * Compare two snapshots and detect suspicious ownership changes
 */
function detectOwnershipChange(prev, curr, name) {
  const flags = [];

  // Homepage URL changed (could indicate transfer)
  if (prev.homepageUrl && curr.homepageUrl && prev.homepageUrl !== curr.homepageUrl) {
    flags.push({
      type: 'homepage_changed',
      message: `Homepage URL changed from ${prev.homepageUrl} to ${curr.homepageUrl}`,
      severity: 'warning',
    });
  }

  // Update URL changed (highly suspicious)
  if (prev.updateUrl && curr.updateUrl && prev.updateUrl !== curr.updateUrl) {
    flags.push({
      type: 'update_url_changed',
      message: `Update URL changed — possible developer transfer`,
      severity: 'danger',
    });
  }

  // Major version jump (e.g. 1.x → 5.x could indicate new owner)
  const prevMajor = parseInt(prev.version?.split('.')[0] || '0');
  const currMajor = parseInt(curr.version?.split('.')[0] || '0');
  if (currMajor - prevMajor >= 3) {
    flags.push({
      type: 'major_version_jump',
      message: `Major version jump: ${prev.version} → ${curr.version}`,
      severity: 'warning',
    });
  }

  // Description completely changed (>80% different)
  if (prev.description && curr.description) {
    const similarity = computeSimilarity(prev.description, curr.description);
    if (similarity < 0.2) {
      flags.push({
        type: 'description_rewrite',
        message: `Extension description was completely rewritten`,
        severity: 'warning',
      });
    }
  }

  // Name changed
  if (prev.name && curr.name && prev.name !== curr.name) {
    flags.push({
      type: 'name_changed',
      message: `Extension name changed from "${prev.name}" to "${curr.name}"`,
      severity: 'warning',
    });
  }

  return flags;
}

/**
 * Simple Jaccard similarity for two strings (word-level)
 */
function computeSimilarity(a, b) {
  const setA = new Set(a.toLowerCase().split(/\s+/));
  const setB = new Set(b.toLowerCase().split(/\s+/));
  const intersection = new Set([...setA].filter(x => setB.has(x)));
  const union = new Set([...setA, ...setB]);
  return union.size === 0 ? 1 : intersection.size / union.size;
}

/**
 * Fire alerts for detected ownership changes
 */
export async function processOwnershipChanges(changes) {
  for (const change of changes) {
    for (const flag of change.flags) {
      await addAlert({
        extensionId: change.extensionId,
        extensionName: change.extensionName,
        type: `ownership_${flag.type}`,
        severity: flag.severity,
        message: `${change.extensionName}: ${flag.message}`,
        details: {
          previous: change.previous,
          current: change.current,
        },
      });
    }
  }
}
