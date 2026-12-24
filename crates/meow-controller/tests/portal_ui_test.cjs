// Run with: node --test crates/meow-controller/tests/portal_ui_test.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync(`${__dirname}/../static/portal.html`, 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

test('inline script parses', () => {
  assert.doesNotThrow(() => new vm.Script(script));
});

test('shell ships every contributor panel and an empty token input', () => {
  assert.match(html, /<title>喵节点 · 贡献者门户<\/title>/);
  for (const tab of ['overview', 'devices', 'ledger']) {
    assert.match(html, new RegExp(`data-tab="${tab}"`), `missing tab ${tab}`);
    assert.match(html, new RegExp(`id="panel-${tab}"`), `missing panel ${tab}`);
  }
  assert.match(html, /<input id="gate-token" type="password"[^>]*>/);
  assert.doesNotMatch(html, /<input id="gate-token"[^>]*value=/);
  // The desktop token comes from the join flow; the portal only accepts wlt- tokens.
  assert.match(script, /indexOf\("wlt-"\) !== 0/);
});

test('wallet token travels only in a Bearer header from sessionStorage', () => {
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

test('calls only wallet-scoped billing endpoints with encoded segments', () => {
  assert.match(script, /function walletPath\(suffix\) \{\s*return "\/api\/v1\/billing\/wallet\/" \+ suffix;/);
  for (const call of ['walletPath("summary")', 'walletPath("edges")', 'walletPath("entries")', 'walletPath("revoke")']) {
    assert.ok(script.includes(call), `missing ${call}`);
  }
  assert.match(script, /walletPath\("entries"\) \+ "\?limit=" \+ encodeURIComponent\(state\.limit\)/);
  assert.match(script, /api\(walletPath\("revoke"\), \{ method: "POST", body: body \}\)/);
  // Operator-only surfaces must never be referenced by the portal shell.
  for (const forbidden of ['billing/invites', 'billing/accounts', 'billing/edges', 'billing/risk', 'billing/compliance', 'billing/reports', 'billing/rates']) {
    assert.ok(!script.includes(forbidden), `portal references operator API ${forbidden}`);
  }
});

test('billing errors are surfaced from the API error field', () => {
  assert.match(script, /payload\.error \|\| payload\.message/);
  assert.match(script, /"edge belongs to another owner": "该设备不属于当前令牌对应的账户"/);
  assert.match(script, /令牌无效或已失效/);
});
