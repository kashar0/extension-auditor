/**
 * Unit tests for the Extension Auditor pure-logic modules.
 * No browser, no server — run with:  node test/run.mjs
 */

import assert from 'node:assert/strict';
import { getRootDomain } from '../utils/psl.js';
import { classifyDomain, setBlocklist, isKnownBad } from '../utils/intel.js';
import {
  scoreRequest, analyzeExtension, diffPermissions,
  diffHostPermissions, classifyExtension, isSuspiciousDomain,
} from '../utils/analyzer.js';
import { explainAlert } from '../utils/explain.js';

let passed = 0, failed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log(`  ok  ${name}`); }
  catch (e) { failed++; console.log(`FAIL  ${name}\n      ${e.message}`); }
}

// ─── psl ─────────────────────────────────────────────────────────────────────

test('getRootDomain — simple', () => {
  assert.equal(getRootDomain('a.b.example.com'), 'example.com');
  assert.equal(getRootDomain('example.com'), 'example.com');
  assert.equal(getRootDomain('sub.example.com'), 'example.com');
});

test('getRootDomain — multi-label ccTLD', () => {
  assert.equal(getRootDomain('foo.co.uk'), 'foo.co.uk');
  assert.equal(getRootDomain('a.b.foo.co.uk'), 'foo.co.uk');
});

test('getRootDomain — hosting suffixes are per-site', () => {
  assert.equal(getRootDomain('app.github.io'), 'app.github.io');
  assert.equal(getRootDomain('myproj.vercel.app'), 'myproj.vercel.app');
});

test('getRootDomain — raw IP returned unchanged', () => {
  assert.equal(getRootDomain('1.2.3.4'), '1.2.3.4');
  assert.equal(getRootDomain(''), '');
});

// ─── intel ───────────────────────────────────────────────────────────────────

test('classifyDomain — buckets', () => {
  assert.equal(classifyDomain('doubleclick.net'), 'ads');
  assert.equal(classifyDomain('google-analytics.com'), 'analytics');
  assert.equal(classifyDomain('cloudflare.com'), 'infra');
  assert.equal(classifyDomain('totally-unknown.example'), 'unknown');
});

test('blocklist — import & match', () => {
  setBlocklist(['Evil.Example', ' bad-host.test ']);
  assert.equal(isKnownBad('evil.example'), true);
  assert.equal(isKnownBad('bad-host.test'), true);
  assert.equal(classifyDomain('evil.example'), 'malicious');
  setBlocklist([]); // reset for later tests
  assert.equal(isKnownBad('evil.example'), false);
});

// ─── analyzer ────────────────────────────────────────────────────────────────

test('isSuspiciousDomain — patterns', () => {
  assert.equal(isSuspiciousDomain('weird.tk'), true);
  assert.equal(isSuspiciousDomain('10.0.0.5'), true);
  assert.equal(isSuspiciousDomain('example.com'), false);
});

test('scoreRequest — new domain flagged', () => {
  const baseline = { domains: { 'known.com': {} } };
  const r = scoreRequest({ domain: 'newsite.com', method: 'GET' }, baseline);
  assert.ok(r.score >= 3, `expected >=3, got ${r.score}`);
});

test('scoreRequest — known baseline domain is quiet', () => {
  const baseline = { domains: { 'known.com': {} } };
  const r = scoreRequest({ domain: 'known.com', method: 'GET' }, baseline);
  assert.equal(r.score, 0);
});

test('scoreRequest — blocklisted domain scores high', () => {
  setBlocklist(['evil.example']);
  const baseline = { domains: { 'known.com': {} } };
  const r = scoreRequest({ domain: 'evil.example', method: 'GET' }, baseline);
  assert.ok(r.score >= 7, `expected >=7, got ${r.score}`);
  setBlocklist([]);
});

test('scoreRequest — large upload scores', () => {
  const baseline = { domains: { 'known.com': {} } };
  const r = scoreRequest({ domain: 'known.com', method: 'POST', uploadSize: 80000 }, baseline);
  assert.ok(r.score >= 2, `expected >=2, got ${r.score}`);
});

test('diffPermissions — detects added/removed', () => {
  const d = diffPermissions(['tabs'], ['tabs', 'cookies']);
  assert.deepEqual(d.added, ['cookies']);
  assert.equal(d.changed, true);
  assert.equal(diffHostPermissions([], []).changed, false);
});

test('analyzeExtension — empty traffic is safe', () => {
  const a = analyzeExtension([], { domains: {} });
  assert.equal(a.riskLevel, 'safe');
  assert.equal(a.score, 0);
});

test('classifyExtension — composite risk score', () => {
  const info = { permissions: ['<all_urls>', 'cookies'], hostPermissions: ['<all_urls>'] };
  const c = classifyExtension(info, { domains: {} }, []);
  assert.ok(c.riskScore > 0, 'permissions should raise risk score');
  assert.equal(typeof c.riskLevel, 'string');
});

// ─── explain ─────────────────────────────────────────────────────────────────

test('explainAlert — known + ownership prefix', () => {
  assert.ok(explainAlert('behavioral_drift').action);
  assert.ok(explainAlert('ownership_update_url_changed').what);
  assert.equal(explainAlert('nonexistent_type'), null);
});

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
