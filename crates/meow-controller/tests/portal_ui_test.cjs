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

test('shell ships the mobile overview and nine panels and a pairing gate without OTP or password inputs', () => {
  assert.match(html, /<title>MewEdge · 贡献者门户<\/title>/);
  for (const tab of ['home', 'pair', 'ledger', 'eligibility', 'devices', 'account', 'connect', 'notifications', 'statements', 'appeals']) {
    assert.match(html, new RegExp(`data-tab="${tab}"`), `missing tab ${tab}`);
    assert.match(html, new RegExp(`id="panel-${tab}"`), `missing panel ${tab}`);
    assert.match(html, new RegExp(`aria-controls="panel-${tab}"`), `missing aria-controls for ${tab}`);
  }
  assert.doesNotMatch(html, /data-tab="overview"|id="panel-overview"/);
  assert.match(html, /<input id="gate-token" type="text"[^>]*>/);
  assert.doesNotMatch(html, /<input id="gate-token"[^>]*value=/);
  assert.doesNotMatch(html, /type="password"|otp\/|account\/otp/i);
  assert.doesNotMatch(script, /account\/otp|type:\s*"password"/i);
  // Gate accepts pair- codes and legacy dev-/wlt- device credentials.
  assert.match(script, /value\.indexOf\("pair-"\) !== 0 && value\.indexOf\("dev-"\) !== 0 && value\.indexOf\("wlt-"\) !== 0/);
});

test('access token lives in sessionStorage and travels only in a Bearer header', () => {
  assert.match(script, /sessionStorage/);
  assert.match(script, /if \(token\) headers\["Authorization"\] = "Bearer " \+ token;/);
  assert.match(script, /credentials: "same-origin"/);
  assert.doesNotMatch(script, /storageSet\(localStorage,\s*TOKEN_KEY/);
  assert.doesNotMatch(script, /[?&]token=/);
});

test('pairing, refresh, logout and terms flows are wired', () => {
  assert.match(script, /accountPath\("pair"\)/);
  assert.match(script, /accountPath\("pairing-codes"\), \{ method: "POST", body: \{\} \}/);
  assert.match(script, /accountPath\("refresh"\), \{ method: "POST", token: "" \}/);
  assert.match(script, /accountPath\("logout"\)/);
  assert.match(script, /accountPath\("terms\/accept"\)/);
  assert.match(script, /payload\.must_accept_terms != null/);
  assert.match(script, /state\.termsBlocked = termsMissing \|\| !!\(\s*state\.me && state\.me\.must_accept_terms\s*\)/);
  assert.match(script, /"terms_required": "请先同意当前平台条款"/);
  assert.match(script, /"invalid_pairing_code": "配对码无效、已使用或已过期"/);
});

test('calls only user-scoped account and wallet endpoints with encoded segments', () => {
  for (const call of [
    'walletPath("summary")',
    'walletPath("edges")',
    'walletPath("entries") + "?limit=" + encodeURIComponent(state.limit)',
    'accountPath("wallet") + "?limit=" + encodeURIComponent(state.limit)',
    'accountPath("credentials")',
    'accountPath("me")',
    'accountPath("terms")',
    'accountPath("devices")',
    'accountPath("sessions")',
    'accountPath("appeals")',
    'accountPath("contacts")',
    'accountPath("claim")',
    'accountPath("close")',
    'accountPath("contacts") + "/" + encodeURIComponent(contactId)',
    'accountPath("devices") + "/" + encodeURIComponent(deviceId)',
    'accountPath("sessions") + "/" + encodeURIComponent(sessionId)',
  ]) {
    assert.ok(script.includes(call), `missing ${call}`);
  }
  // Owner-only edge controls require explicit confirmation for destructive changes.
  assert.match(script, /controls: accountPath\("edge-control"\)/);
  assert.ok(script.includes('revoke ? walletPath("revoke") : accountPath("edge-control")'));
  assert.ok(script.includes('okLabel: revoke ? "确认撤销" : "确认恢复"'));
  assert.ok(script.includes('if (!ok || session !== state.session) return;'));
  for (const forbidden of ['billing/invites', 'billing/accounts', 'billing/edges', 'billing/risk', 'billing/compliance', 'billing/reports', 'billing/rates']) {
    assert.ok(!script.includes(forbidden), `portal references operator API ${forbidden}`);
  }
});

test('unified subject wallet and self-service consumer credentials are wired', () => {
  assert.match(html, /id="unified-summary"/);
  assert.match(html, /id="account-credentials"/);
  assert.match(html, /id="credential-form"/);
  assert.match(script, /renderUnifiedSummary/);
  assert.match(script, /e\.side === "consumer"/);
  assert.match(script, /form\.id === "credential-form"/);
  assert.match(script, /"credential_subject_conflict":/);
});

test('login session list and single-session revocation are wired', () => {
  assert.match(script, /sessions: null,/);
  assert.match(script, /sessions: accountPath\("sessions"\)/);
  assert.match(script, /key === "sessions"\) state\.sessions = payload/);
  assert.match(script, /"session_not_found": "登录会话不存在或已吊销"/);
  assert.match(script, /data-action="revoke-session"/);
  assert.match(script, /function revokeSession\(sessionId\)/);
  assert.match(script, /if \(action === "revoke-session"\)/);
  assert.match(script, /s\.current \? badge\("info", "当前会话"\)/);
  assert.match(script, /key === "sessions" \|\|[\s\S]*?err\.status === 404/);
});

test('P0-3 connection/usage and P1 notifications/statements/invites are wired', () => {
  for (const tab of ['connect', 'notifications', 'statements']) {
    assert.match(html, new RegExp(`data-tab="${tab}"`), `missing tab ${tab}`);
    assert.match(html, new RegExp(`id="panel-${tab}"`), `missing panel ${tab}`);
  }
  assert.match(html, /id="tb-notifications"/);
  assert.match(html, /id="pair-invite"/);
  assert.match(script, /connection: accountPath\("connection"\)/);
  assert.match(script, /usage: accountPath\("usage"\) \+ "\?days=7"/);
  assert.match(script, /notifications: accountPath\("notifications"\) \+ "\?limit=50"/);
  assert.match(script, /notificationPrefs: accountPath\("notifications\/preferences"\)/);
  assert.match(script, /announcements: accountPath\("announcements"\)/);
  assert.match(script, /statements: accountPath\("statements"\) \+ "\?days=30"/);
  assert.match(script, /inviteLimits: accountPath\("invites"\)/);
  assert.match(script, /function showSecretModal\(/);
  assert.match(script, /data-action="rotate-credential"/);
  assert.match(script, /data-action="revoke-consumer"/);
  assert.match(html, /id="statement-dispute-card"/);
  assert.match(script, /form\.id === "statement-dispute-form"/);
  assert.match(script, /data-action="self-invite"/);
});

test('tabs support keyboard navigation and dialogs trap focus', () => {
  assert.match(html, /role="tablist"/);
  assert.match(script, /e\.key === "ArrowRight"/);
  assert.match(script, /e\.key === "ArrowLeft"/);
  assert.match(script, /function trapTab\(container, e\)/);
  assert.match(script, /if \(e\.key !== "Tab"\) return;/);
});

test('page loads no external assets and uses no inline event handlers', () => {
  assert.doesNotMatch(html, /<script[^>]+src=/i);
  assert.doesNotMatch(html, /<link[^>]+rel="stylesheet"[^>]+href="https?:/i);
  assert.doesNotMatch(html, /\son(?:click|submit|change|input)=/i);
});
