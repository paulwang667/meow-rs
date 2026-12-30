// Run with: node --test crates/meow-controller/tests/console_ui_test.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync(`${__dirname}/../static/console.html`, 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

test('inline script parses', () => {
  assert.doesNotThrow(() => new vm.Script(script));
});

test('shell ships every operator tab and an empty token input', () => {
  for (const tab of ['overview', 'invites', 'accounts', 'user-accounts', 'appeals', 'edges', 'risk', 'compliance', 'rates', 'reports', 'announcements']) {
    assert.match(html, new RegExp(`data-tab="${tab}"`), `missing tab ${tab}`);
    assert.match(html, new RegExp(`id="panel-${tab}"`), `missing panel ${tab}`);
  }
  assert.match(html, /<input id="gate-secret" type="password"[^>]*>/);
  assert.doesNotMatch(html, /<input id="gate-secret"[^>]*value=/);
});

test('token travels only in a Bearer header from sessionStorage', () => {
  assert.match(script, /sessionStorage/);
  assert.match(script, /"Authorization"\] = "Bearer " \+ state\.token/);
  // Never persist the token to localStorage or place it in a URL/query.
  assert.doesNotMatch(script, /storageSet\(localStorage,\s*TOKEN_KEY/);
  assert.doesNotMatch(script, /[?&]token=/);
  assert.doesNotMatch(script, /state\.token\s*\+/);
});

test('page loads no external assets and uses no inline event handlers', () => {
  assert.doesNotMatch(html, /<script[^>]+src=/i);
  assert.doesNotMatch(html, /<link[^>]+rel="stylesheet"[^>]+href="https?:/i);
  assert.doesNotMatch(html, /\son(?:click|submit|change|input)=/i);
});

test('write actions call the existing billing endpoints with encoded path segments', () => {
  assert.match(script, /api\(billingPath\("invites"\), \{ method: "POST", body: body \}\)/);
  assert.match(script, /billingPath\("invites\/" \+ encodeURIComponent\(hash\) \+ "\/revoke"\)/);
  assert.match(script, /billingPath\("accounts\/" \+ encodeURIComponent\(acc\.id\) \+ "\/adjust"\)/);
  assert.match(script, /billingPath\("edges\/" \+ encodeURIComponent\(edgeId\) \+ "\/owner"\)/);
  assert.match(script, /billingPath\("edges\/" \+ encodeURIComponent\(edgeId\) \+ "\/revoke"\)/);
  assert.match(script, /billingPath\("risk\/identities"\)/);
  assert.match(script, /billingPath\("risk\/identities\/unlink"\)/);
  assert.match(script, /billingPath\("compliance\/edges\/" \+ encodeURIComponent\(edgeId\) \+ "\/terms"\)/);
  assert.match(script, /billingPath\("compliance\/edges\/" \+ encodeURIComponent\(edgeId\) \+ "\/terms\/revoke"\)/);
  assert.match(script, /billingPath\("compliance\/edges\/" \+ encodeURIComponent\(edgeId\) \+ "\/review"\)/);
  assert.match(script, /billingPath\("reconcile"\)/);
  assert.match(script, /billingPath\("user-accounts\?limit=200"\)/);
  assert.match(script, /billingPath\("appeals\?limit=200"\)/);
  assert.match(script, /billingPath\("appeals\/" \+ encodeURIComponent\(ticketId\) \+ "\/resolve"\)/);
  assert.match(script, /billingPath\("user-accounts\/" \+ encodeURIComponent\(accountId\) \+ "\/devices\/"/);
  assert.match(script, /billingPath\("announcements"\)/);
  assert.match(script, /billingPath\("announcements\/" \+ encodeURIComponent\(version\) \+ "\/activate"\)/);
});

test('natural-person views show masked contacts only and invite form supports direct account attribution', () => {
  assert.match(html, /id="invite-account"/);
  assert.match(script, /if \(accountId\) body\.account_id = accountId/);
  assert.match(script, /safeArray\(a\.contacts\)\.map\(function \(c\)/);
  assert.match(script, /esc\(c\.masked \|\| "\\u2014"\)/);
  assert.doesNotMatch(script, /contact_hash|token_hash/);
  assert.match(script, /"device_not_found": "设备凭证不存在或已吊销"/);
});

test('billing errors are surfaced from the API error field', () => {
  assert.match(script, /payload\.error \|\| payload\.message/);
  assert.match(script, /"forbidden": "权限不足/);
});

test('operator shell registers bootstrap without touching unmounted panels', () => {
  let boot;
  const document = {
    readyState: 'loading',
    addEventListener(type, fn) { if (type === 'DOMContentLoaded') boot = fn; }
  };
  vm.runInNewContext(script, { document });
  assert.equal(typeof boot, 'function');
});
