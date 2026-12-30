// Isolated browser -> controller -> actual heartbeat -> desktop detail screen.
// Cargo builds before the disposable device is created, so build time cannot
// consume the pairing code or the 45-second observation window.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const {spawn, execFileSync} = require('node:child_process')
const {setTimeout: sleep} = require('node:timers/promises')
const {chromium} = require('playwright-core')

process.chdir(path.join(__dirname, '..'))
process.umask(0o077)
function build(pkg, target) {
  const args = ['test', '--offline', '--locked', '--no-run', '--message-format=json-render-diagnostics',
    '-p', pkg, ...(target ? ['--test', target] : ['--lib'])]
  const output = execFileSync('cargo', args, {encoding:'utf8', maxBuffer:32*1024*1024})
  const files = output.trim().split('\n').map(line => JSON.parse(line))
    .filter(r => r.executable && r.profile.test && r.target.name === (target || pkg.replaceAll('-', '_')))
  assert.equal(files.length, 1)
  return files[0].executable
}
const controller = build('meow-controller', 'e2e_accounts')
const heartbeat = build('meow-iroh')
const gui = build('meow-edge-gui', 'shell')
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'geo-clients-'))
const file = name => path.join(root, name)
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(meow_|.*proxy$)/i.test(k)))
Object.assign(env, {NO_PROXY:'*', MEOW_TEST_CLIENTS:root, MEOW_IROH_CONTROL_DIR:root,
  MEOW_GEO_PILOT_DIR:root, MEOW_GEO_PATHS_FILE:file('paths.json')})
const children = []
function start(bin, name) {
  const child = spawn(bin, ['--ignored','--exact',name], {env:{...env, TMPDIR:root}, stdio:'inherit'})
  children.push(child)
  return new Promise(resolve => child.once('exit', resolve))
}
function read(name) {
  if (fs.existsSync(file(name))) return JSON.parse(fs.readFileSync(file(name)))
}
async function until(label, test) {
  for (let i=0; i<100; i++) {
    assert(children.every(c => c.exitCode === null && !c.signalCode), 'fixture stopped')
    if (await test()) return
    await sleep(200)
  }
  throw Error('timeout: '+label)
}
const ios = process.env.GEO_IOS_LAB
const udid = process.env.GEO_IOS_UDID
function sim(args, extra={}) {
  return execFileSync('xcrun', ['simctl','--set',path.join(ios,'devices'),...args],
    {encoding:'utf8',env:{...env,...extra},timeout:60000}).trim()
}
let browser
async function run() {
  if (ios) {
    assert.match(udid,/^[A-F0-9-]{36}$/)
    assert(fs.statSync(path.join(ios,'devices',udid)).isDirectory())
  }
  const server = start(controller, 'regional_clients_controller')
  await until('controller', () => read('fixture.json'))
  const {addr, pair} = read('fixture.json')
  assert.match(addr, /^127\.0\.0\.1:\d+$/)
  const origin = 'http://'+addr
  const policy = read('policy.json')
  assert.equal(policy.geo_dispatch, false)
  assert.equal(policy.geo_credit, false)
  let verifiedAt
  function observe(country, kind, stale=false) {
    const now = Math.floor(Date.now()/1000) - (stale ? 60 : 0)
    verifiedAt = stale ? null : now
    const proof = {...policy.devices[0], country, kind, egress_ip:'203.0.113.11',
      epoch:'fixture-'+country, evidence_id:'sample-'+now, verified_at:now, valid_until:now+300}
    fs.writeFileSync(file('temp'), JSON.stringify({gateway_id:policy.gateway_id, at:now, paths:[proof]}))
    fs.renameSync(file('temp'), file('paths.json'))
  }
  browser = await chromium.launch({executablePath:process.env.CHROME_BIN, headless:true,
    args:['--disable-background-networking','--no-proxy-server']})
  const context = await browser.newContext({isMobile:true, hasTouch:true, viewport:{width:390,height:844}})
  await context.route('**/*', r => new URL(r.request().url()).origin === origin ? r.continue() : r.abort())
  const page = await context.newPage()
  page.setDefaultTimeout(6000)
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  observe('SG','datacenter')
  const agent = start(heartbeat, 'control::tests::regional_clients_heartbeat')
  await page.goto(origin+'/portal')
  await page.fill('#gate-token', pair)
  await page.tap('#gate-form button[type=submit]')
  await page.tap('[role=tab][data-tab=devices]')
  // This browser uses explicit refresh after each device acknowledgement.
  await page.locator('#auto-refresh').evaluate(input => { if (input.checked) input.click() })
  let iosCard
  if (ios) {
    const id = 'org.meow.fixture.GeoLab'
    sim(['launch','--terminate-running-process',udid,id], {
      SIMCTL_CHILD_LAB_PORT:new URL(origin).port, SIMCTL_CHILD_LAB_DEVICE:read('fixture.json').device_token
    })
    iosCard = path.join(sim(['get_app_container',udid,id,'data']),'Documents','card.txt')
  }
  observe('SG','datacenter')
  const card = page.locator('#panel-devices .geo-pilot')
  async function check(stage, country, kind, consent, paused=false) {
    const labels = ['通用地区出口试点',country || '地区待核验',
      {residential:'家庭宽带',datacenter:'数据中心',unknown:'类型未识别'}[kind],
      kind==='residential'?'类型匹配，资格另审':'不满足住宅筛选',
      consent?'已同意':'未加入',paused?'已暂停':'地区试点未开放','不计积分',
      '核验时间','暂停状态',paused?'远程已暂停':'未暂停']
    // The portal formats the instant locally. The desktop labels UTC.
    // Wait for the exact same evidence generation even if the region is unchanged.
    const instant = new Date(verifiedAt*1000)
    const time = d => d.toISOString().slice(0,19).replace('T',' ')
    const mobileTime = country ? time(new Date(+instant - instant.getTimezoneOffset()*60000)) : '—'
    const desktopTime = country ? time(instant)+' UTC' : '—'
    await until(stage+' heartbeat', () => {
      const s = read('edge-status.json')
      if (!s?.geo) return false
      assert.equal(s.geo.credit_enabled,false)
      assert.equal(s.geo.admission,'closed')
      assert(!('revision' in s.geo || 'egress_ip' in s.geo))
      return (s.geo.verified_at ?? null)===verifiedAt && (s.geo.country ?? null)===country && s.geo.kind===kind &&
        s.geo.consented===consent && s.remote_paused===paused && s.paused===paused
    })
    await until(stage+' mobile', async () => {
      await page.tap('#btn-refresh')
      await sleep(300)
      const text = await card.innerText()
      assert(!/可参与受控测试|203\.0\.113/.test(text))
      return text.includes(mobileTime) && labels.every(l => text.includes(l))
    })
    if (ios) {
      await until(stage+' iOS WebKit', () => {
        if (!fs.existsSync(iosCard)) return false
        const text = fs.readFileSync(iosCard, 'utf8')
        assert(!/overflow|可参与受控测试|203\.0\.113/.test(text))
        return text.includes(mobileTime) && labels.every(l => text.includes(l))
      })
      if (process.env.GEO_SCREENSHOTS) {
        await sleep(1000) // allow WebKit to paint after the DOM update
        sim(['io',udid,'screenshot',file('ios.png')])
      }
    }
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
    if (process.env.GEO_SCREENSHOTS) {
      await card.evaluate(el => el.scrollIntoView({block:'center'}))
      await page.screenshot({path:file('mobile.png')})
    }
    const desktopLabels = [...labels, desktopTime]
    const result = execFileSync(gui, ['--ignored','--exact','regional_clients_desktop'],
      {env:{...env, MEOW_TEST_LABELS:JSON.stringify(desktopLabels)}, encoding:'utf8', timeout:25000})
    assert.match(result,/1 passed/)
    if (process.env.GEO_SCREENSHOTS) {
      for (const view of (ios ? ['mobile','desktop','ios'] : ['mobile','desktop'])) fs.copyFileSync(file(view+'.png'),
        path.join(process.env.GEO_SCREENSHOTS,stage+'-'+view+'.png'), fs.constants.COPYFILE_EXCL)
    }
    console.log('PASS',ios?'Chrome+iOS+desktop':'Chrome+desktop',stage, desktopTime, ...labels.slice(1))
  }
  async function act(action, confirm=true) {
    await page.tap('#panel-devices [data-action='+action+']')
    if (confirm) await page.tap('[role=dialog] button[type=submit]')
  }
  await check('initial','SG','datacenter',false)
  observe('SG','datacenter')
  await act('geo-consent')
  await check('consent','SG','datacenter',true)
  observe('SG','datacenter')
  await act('hold-edge',false)
  await check('pause','SG','datacenter',true,true)
  observe('JP','unknown')
  await act('hold-edge')
  await check('resume','JP','unknown',true)
  observe('JP','residential')
  await act('geo-consent')
  await check('withdraw','JP','residential',false)
  observe('JP','residential',true)
  await check('expired',null,'unknown',false)
  assert.deepEqual(errors,[])
  await browser.close()
  fs.writeFileSync(file('done'),'')
  assert.deepEqual(await Promise.all([server,agent]),[0,0])
  console.log('PASS dispatch=false credit=false ledger unchanged')
}
run().catch(e => { console.error(e); process.exitCode=1 }).finally(async () => {
  for (const c of children) if (c.exitCode===null) c.kill()
  await browser?.close()
  fs.rmSync(root,{recursive:true,force:true})
})
