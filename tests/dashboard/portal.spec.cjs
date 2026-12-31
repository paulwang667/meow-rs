const { test, expect } = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const html = fs.readFileSync(path.join(__dirname, '../../crates/meow-controller/static/portal.html'), 'utf8');

for (const width of [320, 390, 1280]) {
  test('paired contributor dashboard and confirmed remote controls at ' + width, async ({page}) => {
    await page.setViewportSize({ width, height: 844 });
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const edge = {edge_id: 'a'.repeat(64), accepted_ts_ms: 1, active: true, eligibility:{status:'eligible'}};
    const status = {connected:true,local_paused:false,remote_paused:false,uptime_secs:4300,bytes_relayed:1234567890,active_streams:0};
    let paused = false, online = true;
    const changes = [];
    await page.route('**/*', async route => {
      const req = route.request(), url = new URL(req.url());
      expect(url.origin).toBe('https://portal.test');
      const name = url.pathname.split('/').pop();
      if (name === 'portal') return route.fulfill({contentType:'text/html',body:html});
      let json = {};
      if (name === 'pair') json = {access_token:'acc-test',expires_in_ms:900000};
      if (name === 'summary') json = {available:12345, pending:345, today_contributed:128};
      if (name === 'edges') json = {edges:[edge]};
      if (name === 'usage') json = {total_billable_bytes:2097152, total_points:36};
      if (name === 'connection') json = {credentials:[{available_points:1800, can_dial:true}]};
      if (name === 'edge-control') {
        if (req.method() === 'POST') {
          expect(req.headers().authorization).toBe('Bearer acc-test');
          const body = req.postDataJSON();
          expect(body.edge_id).toBe(edge.edge_id);
          expect(body.accepted_ts_ms).toBe(1);
          paused = body.paused;
          changes.push(paused);
        }
        json = {edges:[{...edge, status, online, seen_ts_ms:Date.now(), paused, pending:paused!==status.remote_paused}]};
      }
      if (name === 'revoke') { edge.active=false; changes.push('revoked'); }
      if (name === 'invites') json = req.method()==='POST'
        ? {invite_code:'inv-test',invite_url:'https://www.ai4opc.com.cn/join/inv-test',qr_rows:['101','010','101']}
        : {eligible:true,daily_limit:3,used_today:0,total_limit:20,used_total:0};
      return route.fulfill({json});
    });
    await page.goto('https://portal.test/portal');
    await page.fill('#gate-token','pair-demo');
    await page.click('#gate-form [type=submit]');
    const home = page.locator('#panel-home');
    await expect(home).toContainText('12,345');
    await expect(home).toContainText('运行中');
    expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
    await home.locator('[data-action="hold-edge"]').click();
    await expect(home).toContainText('等待设备确认');
    status.remote_paused = true;
    await page.click('#btn-refresh');
    await expect(home).toContainText('远程已暂停');
    await home.locator('[data-action="hold-edge"]').click();
    await page.click('.modal [type=submit]');
    await expect.poll(()=>changes).toEqual([true,false]);
    status.remote_paused = false;
    online = false;
    await page.click('#btn-refresh');
    await expect(home).toContainText('离线');
    await home.getByRole('button',{name:/管理设备/}).click();
    await page.click('[data-action="revoke-edge"]');
    await page.click('[data-dialog="cancel"]');
    expect(changes).toEqual([true,false]);
    await page.click('[data-action="revoke-edge"]');
    await page.click('.modal [type=submit]');
    await expect.poll(()=>changes).toEqual([true,false,'revoked']);
    await page.click('#tabs [data-tab="pair"]');
    await page.click('[data-action="self-invite"]');
    await expect(page.locator('.modal svg.qr')).toBeVisible();
    expect(errors).toEqual([]);
  });
}

test('scan a pairing code locally, stop the camera and wait for explicit submit', async ({page}) => {
  await page.addInitScript(() => {
    window.BarcodeDetector = class {
      async detect() { return [{rawValue:'inv-other'}, {rawValue:'pair-' + 'a'.repeat(36)}]; }
    };
    navigator.mediaDevices.getUserMedia = async () => new MediaStream();
    HTMLMediaElement.prototype.play = async () => {};
  });
  const urls = [];
  await page.route('**/*', route => {
    const url = route.request().url();
    urls.push(url);
    return route.fulfill(url.endsWith('/portal') ? {contentType:'text/html', body:html} : {json:{}});
  });
  await page.goto('https://portal.test/portal');
  await page.click('#scan-pair');
  await expect(page.locator('#gate-token')).toHaveValue('pair-' + 'a'.repeat(36));
  await expect(page.locator('video')).toHaveCount(0);
  expect(urls.every(url => !url.includes('pair-') && !url.endsWith('/pair'))).toBe(true);
});

for (const [width, colorScheme] of [[320,'dark'], [390,'light']]) {
  test('camera fallback, slow pairing, Android ID and expiry at ' + width, async ({page}) => {
    await page.setViewportSize({width, height:720});
    await page.emulateMedia({colorScheme});
    await page.addInitScript(() => {
      window.BarcodeDetector = class {};
      navigator.mediaDevices.getUserMedia = async () => { throw new DOMException('Denied','NotAllowedError'); };
    });
    let pairs = 0, expired = false;
    const invites = [];
    await page.route('**/*', async route => {
      const request = route.request(), url = new URL(request.url());
      expect(url.origin).toBe('https://portal.test');
      const name = url.pathname.split('/').pop();
      if (name === 'portal') return route.fulfill({contentType:'text/html',body:html});
      if (expired) return route.fulfill({status:401,json:{error:'unauthorized'}});
      if (name === 'pair') {
        pairs++;
        await new Promise(resolve=>setTimeout(resolve,350));
        return route.fulfill({json:{access_token:'acc-mobile',expires_in_ms:900000}});
      }
      if (name === 'summary') return route.fulfill({json:{available:12345}});
      if (name === 'device-invite') {
        invites.push(request.postDataJSON());
        return route.fulfill({json:{invite_code:'inv-'+'a'.repeat(36)}});
      }
      return route.fulfill({json:{}});
    });
    await page.goto('https://portal.test/portal');
    const fits = async () => expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
    await page.click('#scan-pair');
    await expect(page.locator('#gate-error')).toContainText('请粘贴');
    await fits();
    await page.fill('#gate-token','pair-demo');
    await page.locator('#gate-form').evaluate(form=>{form.requestSubmit();form.requestSubmit();});
    await expect(page.locator('#panel-home')).toContainText('12,345');
    expect(pairs).toBe(1);
    await page.click('#tabs [data-tab=devices]');
    await page.click('[data-action=add-device]');
    await page.selectOption('[name=platform]','android');
    const submit = page.locator('[role=dialog] button[type=submit]');
    for (const bad of ['a'.repeat(65), 'a'.repeat(63), 'z'.repeat(64)]) {
      await page.fill('[name=edge_id]',bad);
      await submit.click();
      await expect(page.locator('[data-dialog-error]')).toContainText('64');
      expect(invites).toHaveLength(0);
    }
    await page.fill('[name=edge_id]','  '+'b'.repeat(64)+'  ');
    await submit.click();
    await expect(page.locator('#personal-code')).toBeVisible();
    expect(invites).toEqual([{platform:'android', edge_id:'b'.repeat(64)}]);
    await fits();
    expired = true;
    await page.locator('#btn-refresh').evaluate(el=>el.click());
    await expect(page.locator('#gate-error')).toContainText('失效');
    await expect(page.locator('#gate-token')).toHaveValue('');
    await expect(page.locator('#personal-code')).toHaveCount(0);
    await expect(page.locator('#panel-home')).not.toContainText('12,345');
    await expect(page.locator('#gate-form button[type=submit]')).toBeEnabled();
  });
}
