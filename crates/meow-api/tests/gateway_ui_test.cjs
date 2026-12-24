// Run with: node --test crates/meow-api/tests/gateway_ui_test.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync(`${__dirname}/../static/gateway.html`, 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

test('inline script parses', () => {
  assert.doesNotThrow(() => new vm.Script(script));
});

test('shell ships every operator tab and an empty secret input', () => {
  for (const tab of ['overview', 'edges', 'sticky', 'audit', 'meters', 'alerts', 'egress']) {
    assert.match(html, new RegExp(`data-tab="${tab}"`), `missing tab ${tab}`);
    assert.match(html, new RegExp(`id="panel-${tab}"`), `missing panel ${tab}`);
  }
  assert.match(html, /<input id="gate-secret" type="password"[^>]*>/);
  assert.doesNotMatch(html, /<input id="gate-secret"[^>]*value=/);
});

test('secret travels only in a Bearer header from sessionStorage', () => {
  assert.match(script, /sessionStorage/);
  assert.match(script, /"Authorization"\] = "Bearer " \+ state\.token/);
  // Never persist the secret to localStorage or place it in a URL/query.
  assert.doesNotMatch(script, /storageSet\(localStorage,\s*TOKEN_KEY/);
  assert.doesNotMatch(script, /[?&]token=/);
  assert.doesNotMatch(script, /state\.token\s*\+/);
});

test('page loads no external assets and uses no inline event handlers', () => {
  assert.doesNotMatch(html, /<script[^>]+src=/i);
  assert.doesNotMatch(html, /<link[^>]+rel="stylesheet"[^>]+href="https?:/i);
  assert.doesNotMatch(html, /\son(?:click|submit|change|input)=/i);
});

test('write actions call the existing gateway endpoints with encoded path segments', () => {
  assert.match(script, /"\/api\/iroh\/edges\/allow"/);
  assert.match(script, /\/api\/iroh\/edges\/" \+ encodeURIComponent\(kid\) \+ "\/kick"/);
  assert.match(script, /api\("\/api\/iroh\/edges\/" \+ encodeURIComponent\(rid\), \{ method: "DELETE" \}\)/);
  assert.match(script, /\/api\/iroh\/sticky\/" \+ encodeURIComponent\(group\)/);
});

test('tabs and confirmation dialog implement the accessibility contract', () => {
  assert.match(html, /id="tabs"[^>]*role="tablist"/);
  for (const tab of ['overview', 'edges', 'sticky', 'audit', 'meters', 'alerts', 'egress']) {
    assert.match(
      html,
      new RegExp(`role="tab"[^>]*id="tab-${tab}"[^>]*aria-controls="panel-${tab}"[^>]*aria-selected="(true|false)"`),
      `tab ${tab} missing role/aria-controls/aria-selected`,
    );
    assert.match(
      html,
      new RegExp(`id="panel-${tab}"[^>]*role="tabpanel"[^>]*aria-labelledby="tab-${tab}"`),
      `panel ${tab} missing role/aria-labelledby`,
    );
  }
  assert.match(script, /setAttribute\("aria-selected"/);
  assert.match(script, /ArrowRight/);
  assert.match(script, /e\.key !== "Tab"/);
  assert.match(script, /previous\.isConnected/);
  assert.match(html, /role="dialog" aria-modal="true" aria-labelledby="modal-title"/);
});

test('console renders the full admission list and acknowledges alerts by id', () => {
  assert.match(script, /admission: "\/api\/iroh\/admission"/);
  assert.match(script, /\/api\/iroh\/alerts\/" \+ encodeURIComponent\(String\(aid\)\) \+ "\/ack"/);
  assert.match(script, /admission_enabled !== false/);
  assert.doesNotMatch(html, /准入名单全量不在现有 API 中暴露/);
});
