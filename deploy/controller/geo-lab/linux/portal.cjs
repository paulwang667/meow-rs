// Real portal and controller. Only the local test origin may receive requests.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const readline = require('node:readline')
const {chromium} = require('playwright-core')
const {setTimeout: sleep} = require('node:timers/promises')
const fixture = JSON.parse(fs.readFileSync('fixture.json'))
assert.match(fixture.addr, /^127\.0\.0\.1:\d+$/)
const origin = 'http://' + fixture.addr
const reply = data => console.log(JSON.stringify(data))

async function run() {
  const browser = await chromium.launch({executablePath:process.env.CHROME_BIN, headless:true,
    args:['--disable-background-networking','--no-proxy-server']})
  try {
    const context = await browser.newContext({isMobile:true, hasTouch:true,
      viewport:{width:390,height:844}, serviceWorkers:'block'})
    await context.route('**/*', r => new URL(r.request().url()).origin === origin ? r.continue() : r.abort())
    const page = await context.newPage()
    page.setDefaultTimeout(5000)
    const errors = []
    page.on('response',r=>{ if(r.status() >= 400) console.error('portal response',r.status(),new URL(r.url()).pathname.split('/').slice(0,5).join('/')) })
    page.on('pageerror', () => errors.push('portal runtime error'))
    await page.goto(origin+'/portal')
    await page.fill('#gate-token', fixture.pair)
    await page.tap('#gate-form button[type=submit]')
    await page.tap('[role=tab][data-tab=devices]')
    await page.locator('#auto-refresh').evaluate(el => {if (el.checked) el.click()})
    const hold = '#panel-devices [data-action=hold-edge]'
    await page.waitForSelector(hold)
    assert.equal(await page.locator(hold).count(), 1)
    await page.tap('#device-control [data-action=edit-edge]')
    await page.fill('[name=daily_mib]','12')
    await page.fill('[name=download_kib]','2048')
    const saved = page.waitForResponse(r => r.url() === origin+'/api/v1/account/edge-profile')
    await page.tap('[role=dialog] button[type=submit]')
    assert((await saved).ok())
    const confirmed = page.locator('#device-control .hint').filter({hasText:'已生效'})
    for (let i=0; i<32 && !await confirmed.count(); i++) {
      await sleep(500)
      await page.tap('#btn-refresh')
    }
    assert.match(await confirmed.innerText(), /12 MiB.*2048 KiB/)
    reply({paired:true})
    for await (const action of readline.createInterface({input:process.stdin})) {
      if (action === 'finish') break
      if (action === 'pause' || action === 'resume') {
        const accepted = page.waitForResponse(r => r.url() === origin+'/api/v1/account/edge-control' &&
          r.request().method() === 'POST', {timeout:6000})
        const at = Date.now()
        await page.tap(hold)
        if (action === 'resume') await page.tap('[role=dialog] button[type=submit]')
        const res = await accepted
        assert(res.ok())
        const data = res.request().postDataJSON()
        assert.equal(data.paused, action === 'pause')
        assert.equal(data.edge_id, JSON.parse(fs.readFileSync('identities.json'))[0])
        reply({at, code:res.status()})
      } else {
        assert(['held','verified'].includes(action))
        const held = action === 'held'
        const labels = [held ? '远程已暂停' : '未暂停',held ? '地区待核验' : 'SG', '不计积分']
        if (!held) {
          const {verified_at} = JSON.parse(fs.readFileSync('display.json')).paths[0]
          const at = new Date(verified_at * 1000)
          labels.push(new Date(+at - at.getTimezoneOffset()*60000).toISOString().slice(0,19).replace('T',' '))
        }
        let matched = false
        for (let i=0; i<18; i++) {
          await page.tap('#btn-refresh')
          await sleep(300)
          const text = await page.locator('#panel-devices .geo-pilot').innerText()
          if (labels.every(l=>text.includes(l))) {matched=true; break}
        }
        assert(matched,'incorrect mobile region or hold state')
        reply({matched})
      }
    }
    assert.deepEqual(errors, [])
    await context.close()
  } finally {
    await browser.close()
  }
  assert(!browser.isConnected())
  reply({closed:true})
}
run().catch(e => {console.error(e.message);process.exitCode=1})
