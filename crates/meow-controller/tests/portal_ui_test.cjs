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

// Exercise the real device renderer, confirmation dialog and authenticated POST
// without booting the polling loop or contacting a controller.
function pilotPortal() {
  const edge = { edge_id: 'edge-x', accepted_ts_ms: 1234, active: true, eligibility: { status: 'ineligible' } };
  const geo = { version: 'geo-pilot-v1', revision: 'initial', consented: false, country: 'SG', kind: 'datacenter',
    verified_at: Math.floor(Date.now()/1000), available: false, credit_enabled: false };
  const item = { ...edge, geo, online: true, paused: false, status: { connected: true, uptime_secs: 80, active_streams: 0 } };
  const requests = [], root = {}, form = {}, cancel = { focus() { root.cancelFocused = true; } };
  root.querySelector = () => ({
    parentNode: { addEventListener() {} },
    querySelector(selector) {
      if (selector === '.dialog-form') return form;
      if (selector === '[data-dialog="cancel"]') return cancel;
      return null;
    }
  });
  const ctx = vm.createContext({
    document: { getElementById: () => root, addEventListener() {}, removeEventListener() {} },
    fetch: async (path, init) => {
      requests.push({ path, method: init.method, auth: init.headers.Authorization, body: JSON.parse(init.body) });
      return { ok: true, headers: { get: () => 'application/json' }, json: async () => ({ enabled: JSON.parse(init.body).enabled }) };
    }
  });
  vm.runInContext(script.slice(script.indexOf('"use strict";'), script.indexOf('  if (document.readyState')), ctx);
  ctx.toast = () => {};
  ctx.refreshAll = async () => {};
  Object.assign(ctx.state, { token: 'session', accessExpiresAt: Date.now() + 300000,
    controlReadAt: Date.now(), controls: { edges: [item] }, edges: { edges: [edge] } });
  function click(action) {
    const button = ctx.deviceBlock(edge, true).match(new RegExp('<button [^>]*data-action="' + action + '"[^>]*>'));
    assert.ok(button, 'missing ' + action);
    assert.doesNotMatch(button[0], /disabled/);
    const dataset = Object.fromEntries(Array.from(button[0].matchAll(/data-(\w+)="([^"]*)"/g), m => [m[1], m[2]]));
    return ctx.handleAction({ dataset });
  }
  return { edge, geo, item, root, requests, ctx, click, render: () => ctx.deviceBlock(edge, true),
    confirm: () => form.onsubmit({ preventDefault() {} }), cancel: () => cancel.onclick() };
}

test('pilot status separates verified country, network type and residential eligibility', () => {
  const { render, edge, item, ctx, geo } = pilotPortal();
  assert.match(render(), /不满足住宅筛选/);
  assert.doesNotMatch(render(), /住宅资格异常/);
  assert.match(render(), /SG.*数据中心/);
  assert.ok(render().includes(ctx.fmtTime(geo.verified_at * 1000)));
  assert.match(render(), /未加入.*不计积分/);
  Object.assign(geo, { kind: 'unknown', available: true, consented: true });
  assert.match(render(), /SG.*类型未识别.*可参与受控测试/);
  item.paused = true;
  assert.doesNotMatch(render(), /可参与受控测试/);
  item.paused = false;
  Object.assign(geo, { country: null, verified_at: null });
  assert.match(render(), /地区待核验/);
  assert.doesNotMatch(render(), /可参与受控测试/);
  edge.active = false;
  assert.doesNotMatch(render(), /geo-consent/);
});

test('old controllers, mismatched bindings and unsupported pilots keep the original controls', () => {
  const { render, geo, item } = pilotPortal();
  for (const value of [null, undefined, { ...geo, version: 'future' }, { ...geo, credit_enabled: true }]) {
    item.geo = value;
    assert.doesNotMatch(render(), /地区出口|geo-consent/);
    assert.match(render(), /暂停贡献/);
  }
  item.geo = geo;
  item.accepted_ts_ms++;
  assert.doesNotMatch(render(), /geo-consent/);
});

test('joining needs informed confirmation for this device and does not resume contribution', async () => {
  const p = pilotPortal();
  p.item.paused = true;
  const aborted = p.click('geo-consent');
  assert.ok(p.root.cancelFocused);
  for (const phrase of ['edge-x', 'SG', '数据中心', '网络授权', '云主机', '费用', '受控', '不计积分', '住宅', '暂停']) {
    assert.ok(p.root.innerHTML.includes(phrase), 'missing ' + phrase);
  }
  p.cancel();
  await aborted;
  assert.equal(p.requests.length, 0);
  const accepted = p.click('geo-consent');
  p.confirm();
  await accepted;
  assert.deepEqual(p.requests, [{ path: '/api/v1/account/geo-consent', method: 'POST', auth: 'Bearer session',
    body: { edge_id: 'edge-x', accepted_ts_ms: 1234, version: 'geo-pilot-v1', revision: 'initial', enabled: true } }]);
  assert.equal(p.item.paused, true);
});

test('pilot withdrawal stays available offline and while terms or contribution are on hold', async () => {
  const p = pilotPortal();
  p.geo.consented = true;
  p.geo.revision = 'a'.repeat(32);
  p.ctx.state.termsBlocked = true;
  Object.assign(p.item, { online: false, paused: true, status: null });
  assert.match(p.render(), /撤回同意/);
  const pending = p.click('geo-consent');
  p.confirm();
  await pending;
  assert.deepEqual(p.requests.map(r => [r.path, r.body]), [['/api/v1/account/geo-consent',
    { edge_id: 'edge-x', accepted_ts_ms: 1234, version: 'geo-pilot-v1', revision: 'a'.repeat(32), enabled: false }]]);
});

test('a consent revision is mandatory only for joining', async () => {
  const p = pilotPortal();
  for (const revision of [undefined, null, '', 'initial ', '0'.repeat(31), 'g'.repeat(32), ['initial']]) {
    p.geo.revision = revision;
    assert.match(p.render(), /data-action="geo-consent"[^>]*disabled/);
  }
  delete p.geo.revision;
  p.geo.consented = true;
  const pending = p.click('geo-consent');
  p.confirm();
  await pending;
  assert.equal(p.requests[0].body.enabled, false);
  assert.ok(!('revision' in p.requests[0].body));
});

test('an intervening grant and withdrawal invalidates the old confirmation even if still opted out', async () => {
  const p = pilotPortal();
  const old = p.click('geo-consent');
  p.geo.revision = '0123456789abcdef0123456789abcdef';
  p.confirm();
  await old;
  assert.equal(p.requests.length, 0);
  // An old click event queued before the controls refreshed must not adopt the new revision.
  await p.ctx.handleAction({ dataset: { action: 'geo-consent', id: 'edge-x', agreement: '1234',
    enabled: 'true', revision: 'initial' } });
  assert.equal(p.root.innerHTML, '');
  const fresh = p.click('geo-consent');
  p.confirm();
  await fresh;
  assert.deepEqual(p.requests.map(r => r.body.revision), [p.geo.revision]);
});

test('a rejected grant is never replayed with a refreshed revision', async () => {
  const p = pilotPortal();
  const sent = [];
  p.ctx.fetch = async (path, init) => {
    sent.push(JSON.parse(init.body).revision);
    p.geo.revision = 'b'.repeat(32);
    return { ok: false, status: 409, headers: { get: () => 'application/json' }, json: async () => ({ error: 'geo_version' }) };
  };
  const pending = p.click('geo-consent');
  p.confirm();
  await assert.rejects(pending, { status: 409 });
  assert.deepEqual(sent, ['initial']);
});

test('an open pilot confirmation cannot carry across a session or binding change', async () => {
  for (const change of [p => p.ctx.state.session++, p => p.item.accepted_ts_ms++, p => p.ctx.state.termsBlocked = true]) {
    const p = pilotPortal();
    const pending = p.click('geo-consent');
    change(p);
    p.confirm();
    await pending;
    assert.equal(p.requests.length, 0);
  }
});

test('resume dialog names the current network and risk without modifying pilot consent', async () => {
  const p = pilotPortal();
  p.item.paused = true;
  const pending = p.click('hold-edge');
  assert.match(p.root.innerHTML, /SG.*数据中心.*费用/);
  assert.doesNotMatch(p.root.innerHTML, /家庭宽带/);
  p.confirm();
  await pending;
  assert.deepEqual(p.requests[0].body, { edge_id: 'edge-x', accepted_ts_ms: 1234, paused: false });
});

test('pilot checks network and availability again when the controller snapshot changes', async () => {
  const p = pilotPortal();
  const pending = p.click('geo-consent');
  p.geo.kind = 'business';
  p.confirm();
  await pending;
  assert.equal(p.requests.length, 0);
  Object.assign(p.geo, { available: true, consented: true, country: '<SG>' });
  assert.doesNotMatch(p.render(), /<SG>|可参与受控测试/);
  p.geo.country = 'SG';
  p.ctx.state.controlReadAt = 0;
  assert.doesNotMatch(p.render(), /可参与受控测试/);
  assert.match(p.render(), /撤回同意/);
});

test('no success message on an inconsistent consent response', async () => {
  const p = pilotPortal();
  const notices = [];
  p.ctx.toast = (message, kind) => notices.push(kind);
  p.ctx.fetch = async () => ({ ok: true, headers: { get: () => 'application/json' }, json: async () => ({ enabled: false }) });
  const pending = p.click('geo-consent');
  p.confirm();
  await pending;
  assert.deepEqual(notices, ['error']);
  assert.equal(p.geo.consented, false);
});

test('device details show pilot pause and consent independently, even before opting in', () => {
  const p = pilotPortal();
  p.item.paused = true;
  assert.match(p.render(), /未加入.*暂停状态.*远程已暂停/);
  assert.match(p.render(), /出口地区.*SG.*网络类型.*数据中心/);
  p.item.pending = true;
  assert.match(p.render(), /暂停状态.*等待设备确认/);
});

test('regional display keeps a closed pilot distinct from residential matching, consent and credit', () => {
  const { render, geo, ctx, edge, item } = pilotPortal();
  Object.assign(geo, { admission:'closed', valid_until:Math.floor(Date.now()/1000)+20 });
  assert.match(render(), /地区试点未开放/);
  assert.match(render(), /不满足住宅筛选/);
  assert.doesNotMatch(ctx.deviceBlock(edge, false), /资格异常/);
  assert.match(ctx.deviceBlock(edge, false), /SG.*数据中心/);
  Object.assign(geo, { available:true, consented:true });
  assert.doesNotMatch(render(), /可参与受控测试/);
  geo.admission = 'ready';
  assert.match(render(), /可参与受控测试/);
  item.status.local_paused = true;
  assert.doesNotMatch(render(), /可参与受控测试/);
  item.status.local_paused = false;
  geo.valid_until = 1;
  assert.match(render(), /地区待核验/);
  assert.doesNotMatch(render(), /可参与受控测试|>SG</);
  assert.match(render(), /撤回同意/);
});
