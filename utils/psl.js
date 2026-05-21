/**
 * psl.js — Minimal Public Suffix List
 * Correctly extracts the registrable (root) domain from a hostname.
 *
 * The old slice(-2) approach collapsed `app.github.io` -> `github.io`,
 * treating every *.github.io site as one domain. This list covers the
 * common multi-label public suffixes plus hosting providers where each
 * subdomain is an independent "site" worth tracking separately.
 *
 * Fully bundled — no network, no server.
 */

const MULTI_PART_SUFFIXES = new Set([
  // ccTLD second-level registries
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'net.nz', 'org.nz',
  'co.za', 'org.za',
  'co.jp', 'ne.jp', 'or.jp', 'go.jp',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.mx', 'com.tr', 'com.sg', 'com.hk', 'com.tw',
  'co.in', 'net.in', 'org.in',
  'co.kr', 'or.kr',
  'co.il', 'org.il',
  // Hosting / app-platform suffixes — each subdomain is its own site
  'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'web.app',
  'firebaseapp.com', 'herokuapp.com', 'netlify.app', 'vercel.app',
  'glitch.me', 'repl.co', 'ngrok.io', 'ngrok-free.app', 'r2.dev',
  'amazonaws.com', 'cloudfront.net', 'azurewebsites.net', 'appspot.com',
  'azureedge.net', 'blob.core.windows.net',
]);

/**
 * Extract the registrable root domain from a hostname.
 * Raw IPs and IPv6 literals are returned unchanged.
 */
export function getRootDomain(hostname) {
  if (!hostname) return '';
  hostname = String(hostname).toLowerCase().replace(/\.$/, '');

  // Raw IPv4 / IPv6 — no concept of a "root domain"
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
    return hostname;
  }

  const parts = hostname.split('.');
  if (parts.length <= 2) return hostname;

  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_SUFFIXES.has(lastTwo)) {
    // Public suffix is 2 labels — registrable name needs 3
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}
