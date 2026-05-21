/**
 * explain.js — Plain-language explanations for each alert type.
 * Used by popup/dashboard so users understand what an alert means
 * and what to do about it. Fully static, no server.
 */

const EXPLANATIONS = {
  behavioral_drift: {
    what: 'This extension started contacting servers it never used during the learning period.',
    why: 'Compromised or sold extensions often add new servers to inject ads or exfiltrate data.',
    action: 'Review the new domains in the dashboard. If you do not recognise them, disable the extension.',
  },
  permission_change: {
    what: 'The extension gained or lost API permissions after an update.',
    why: 'A silent permission grab (clipboard, history, cookies) is a classic sign of an abusive update.',
    action: 'Check what the new permission allows. Disable if the extension has no reason to need it.',
  },
  host_permission_change: {
    what: 'The set of websites this extension can read or modify changed.',
    why: 'Expanding to "all sites" lets an extension touch your banking, email, and crypto pages.',
    action: 'If the host access widened without a feature you asked for, disable the extension.',
  },
  exfiltration_suspect: {
    what: 'The extension uploaded an unusually large request body to a brand-new domain.',
    why: 'Large uploads to unknown servers are the signature of data theft (cookies, history, form data).',
    action: 'Disable the extension now and review its recent requests before re-enabling.',
  },
  community_threat: {
    what: 'A domain this extension contacted matches your imported blocklist.',
    why: 'The domain was flagged as malicious by the threat list you or your organisation loaded.',
    action: 'Disable the extension and report it.',
  },
  ownership: {
    what: 'Publisher-facing metadata for this extension changed (name, homepage, update URL, or a large version jump).',
    why: 'These changes frequently accompany an extension being sold to a new, untrusted owner.',
    action: 'Verify the change is expected. If the developer changed, re-evaluate whether you still trust it.',
  },
};

/**
 * Get the explanation for an alert type.
 * Ownership alerts use the type prefix `ownership_*`.
 */
export function explainAlert(type) {
  if (!type) return null;
  if (type.startsWith('ownership_')) return EXPLANATIONS.ownership;
  return EXPLANATIONS[type] || null;
}

/** One-line summary for compact UI (tooltips). */
export function explainShort(type) {
  const e = explainAlert(type);
  return e ? `${e.what} ${e.action}` : '';
}
