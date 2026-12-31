// Browser acceptance against the existing disposable account controller.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const {spawn, execFileSync} = require('node:child_process')
const {setTimeout: sleep} = require('node:timers/promises')
const {chromium} = require('playwright-core')
process.chdir(path.join(__dirname, '..'))
const out = execFileSync('cargo', ['test','--locked','--offline','--no-run','-p','meow-controller',
  '--test','e2e_accounts','--message-format=json-render-diagnostics'], {encoding:'utf8',maxBuffer:32*1024*1024})
const resident = execFileSync('cargo',['build','-p','meow-resident','--locked','--offline','--message-format=json-render-diagnostics'],
  {encoding:'utf8'}).trim().split('\n').map(JSON.parse).find(x=>x.executable && x.target.name==='meow-resident').executable
const server = out.trim().split('\n').map(JSON.parse).find(x=>x.executable && x.target.name==='e2e_accounts').executable
process.umask(0o077)
const root = fs.mkdtempSync(path.join(os.tmpdir(),'geo-products-'))
const file = name=>path.join(root,name)
const env = Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^(meow_|.*proxy$)/i.test(k)))
Object.assign(env,{TMPDIR:root,MEOW_TEST_CLIENTS:root,MEOW_GEO_PILOT_DIR:root,MEOW_GEO_PATHS_FILE:file('display.json')})
fs.writeFileSync(file('product-test'),'')
const child = spawn(server,['--ignored','--exact','regional_clients_controller'],{env,stdio:'inherit'})
const done = new Promise(resolve=>child.once('exit',resolve))
let browser
// Private TLS listener forwards only the standby endpoint to the loopback fixture.
async function reportResident(origin, token, id){
  execFileSync('openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
    '-nodes','-days','1','-subj','/CN=standby','-addext','subjectAltName=IP:127.0.0.1',
    '-addext','extendedKeyUsage=serverAuth','-out',file('cert'),'-keyout',file('key')],{stdio:'ignore'})
  const cert=fs.readFileSync(file('cert'),'utf8')
  const tls=require('node:https').createServer({cert,key:fs.readFileSync(file('key'))},(req,res)=>{
    if(req.method!=='POST' || req.url!=='/api/v1/account/resident-heartbeat') return res.writeHead(404).end()
    const forward=require('node:http').request(origin+req.url,{method:'POST',headers:req.headers},r=>{
      res.writeHead(r.statusCode,r.headers)
      r.pipe(res)
    })
    req.pipe(forward)
  })
  await new Promise(resolve=>tls.listen(0,'127.0.0.1',resolve))
  try {
    fs.writeFileSync(file('edge.json'),JSON.stringify({version:1,edge_id:id,device_token:token,
      agreement_version:'test',terms_version:'test',ca_cert_pem:cert,controller_url:'https://127.0.0.1:'+tls.address().port}))
    const proc=spawn(resident,['once',file('edge.json')],{env,stdio:'inherit'})
    assert.equal(await new Promise(resolve=>proc.once('exit',resolve)),0)
  } finally {tls.close()}
}
async function run(){
  for(let n=0; n<100 && !fs.existsSync(file('fixture.json')); n++) await sleep(100)
  const {addr,pair,device_token} = JSON.parse(fs.readFileSync(file('fixture.json')))
  assert.match(addr,/^127\.0\.0\.1:\d+$/)
  const origin='http://'+addr
  browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN,
    args:['--disable-background-networking','--no-proxy-server']})
  const ctx=await browser.newContext({viewport:{width:390,height:844},isMobile:true,hasTouch:true})
  await ctx.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort())
  const page=await ctx.newPage()
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(4500)
  const tap = sel=>page.tap(sel)
  const submit=()=>tap('[role=dialog] button[type=submit]')
  const tab=key=>tap('[role=tab][data-tab='+key+']')
  const action=key=>tap('#panel-devices [data-action='+key+']')
  async function save(endpoint){
    const result=page.waitForResponse(r=>r.url()===origin+'/api/v1/account/'+endpoint && r.request().method()==='POST')
    await submit()
    const r=await result
    assert(r.ok(),endpoint+' '+r.status())
    return r.json()
  }
  async function heartbeat(token, limits, remote=false, blocked=false){
    const res=await ctx.request.post(origin+'/api/v1/account/edge-heartbeat',{headers:{
      Authorization:'Bearer '+token, ...(limits?{'x-meow-contribution':JSON.stringify({applied:limits,daily_bytes:0,monthly_bytes:0,blocked})}:{})},
      data:{connected:true,local_paused:false,remote_paused:remote,bytes_relayed:0,active_streams:0,uptime_secs:20}})
    assert(res.ok())
    return res.json()
  }
  const empty={start_minute:0,end_minute:0,daily_mib:0,monthly_mib:0,upload_kib:0,download_kib:0}
  await heartbeat(device_token,empty)
  await page.goto(origin+'/portal')
  await page.fill('#gate-token',pair)
  await tap('#gate-form button[type=submit]')
  await tab('devices')
  await action('add-device')
  await page.fill('[name=edge_id]','c'.repeat(64))
  const issued=await save('device-invite')
  await page.waitForSelector('#personal-code')
  const res=await ctx.request.post(origin+'/api/v1/billing/join',{data:{invite_code:issued.invite_code,
    endpoint_id:'c'.repeat(64),owner_consent:'owned',accepts_tos:true,egress_ip:'203.0.113.12'}})
  assert.equal(res.status(),200)
  const second=(await res.json()).device_token
  await heartbeat(second,empty)
  await submit()
  await tap('#btn-refresh')
  const devices=page.locator('#device-control [data-action=edit-edge]')
  await devices.nth(1).waitFor()
  for (const [id,name] of [['ab'.repeat(32),'书房电脑'],['c'.repeat(64),'客厅主机']]){
    await tap('#device-control [data-action=edit-edge][data-id="'+id+'"]')
    await page.fill('[name=name]',name)
    await page.fill('[name=group]','家庭')
    await page.fill('[name=daily_mib]','120')
    await page.fill('[name=start]','20:00')
    await page.fill('[name=end]','08:00')
    await save('edge-profile')
    await page.getByText(name,{exact:true}).last().waitFor()
  }
  const legacy=await heartbeat(second,null)
  assert.equal(legacy.paused,true)
  assert.equal(legacy.limits,undefined)
  await tap('#btn-refresh')
  await page.waitForSelector('#device-control:has-text("请升级设备")')
  for (const token of [device_token,second]){
    const {limits}=await heartbeat(token,empty)
    assert.deepEqual(limits,{...empty,start_minute:1200,end_minute:480,daily_mib:120})
    await heartbeat(token,limits,false,token===device_token)
  }
  await tap('#btn-refresh')
  await page.waitForSelector('#device-control .geo-pilot:has-text("贡献限制暂停")')
  await page.waitForSelector('#device-control [data-action=hold-group]')
  await action('hold-group')
  assert.equal((await save('edge-group')).updated,2)
  for(const t of [device_token,second]) assert.equal((await heartbeat(t,empty,true)).paused,true)
  await page.waitForSelector('[data-action=hold-group][data-paused=true]')
  await action('hold-group')
  await save('edge-group')
  for(const t of [device_token,second]) assert.equal((await heartbeat(t,empty)).paused,false)
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
  const primary='ab'.repeat(32), standby='c'.repeat(64)
  const view=async()=>{
    const next=page.waitForResponse(r=>r.url()===origin+'/api/v1/account/edge-control' && r.request().method()==='GET')
    await tap('#btn-refresh')
    return (await next).json()
  }
  const current=await view()
  assert.equal(current.edges.length,2)
  await action('create-household')
  await page.selectOption('[name=primary]',primary)
  await page.selectOption('[name=standby]',standby)
  await save('household')
  await page.waitForSelector('#household:has-text("待核验")')
  // Two independent synthetic observations for the same home. Never use a P1 policy.
  const policy=JSON.parse(fs.readFileSync(file('policy.json')))
  assert(!policy.geo_dispatch && !policy.geo_credit)
  policy.devices=current.edges.map(({edge_id,accepted_ts_ms})=>({owner_id:'owner-e2e',edge_id,accepted_ts_ms}))
  fs.writeFileSync(file('policy.json'),JSON.stringify(policy))
  const at=Math.floor(Date.now()/1000)
  const paths=policy.devices.map((binding,i)=>({...binding,kind:'residential',country:'JP',
    egress_ip:'203.0.113.42',epoch:'test'+i,evidence_id:'proof'+i,verified_at:at,valid_until:at+120}))
  const publish=entries=>fs.writeFileSync(file('display.json'),JSON.stringify({gateway_id:policy.gateway_id,at,paths:entries}))
  for(const token of [device_token,second]) {
    const {limits}=await heartbeat(token,empty)
    await heartbeat(token,limits)
  }
  publish([...paths,{...paths[0],owner_id:'foreign',edge_id:'d'.repeat(64)}])
  assert.equal((await view()).household.holder,null)
  for (const change of [{kind:'datacenter'},{country:'SG'},{egress_ip:'203.0.113.111'},
      {evidence_id:paths[0].evidence_id},{accepted_ts_ms:0},{valid_until:at-1}]){
    publish([paths[0],{...paths[1],...change}])
    assert.equal((await view()).household.holder,null,'invalid household evidence '+Object.keys(change)[0])
  }
  publish(paths)
  const initial=(await view()).household
  assert.equal(initial.holder,primary)
  assert(!initial.dispatch && !initial.credit)
  await page.waitForSelector('#household:has-text("影子主机")')
  await action('pause-household')
  await save('household')
  for(const t of [device_token,second]) assert.equal((await heartbeat(t,empty,true)).paused,true)
  assert.equal((await view()).household.holder,null)
  await page.waitForSelector('#household:has-text("恢复家庭")')
  await action('resume-household')
  await save('household')
  for(const t of [device_token,second]) assert.equal((await heartbeat(t,empty)).paused,false)
  await page.waitForSelector('#household:has-text("解除主备")')
  await action('remove-household')
  await save('household')
  await page.waitForSelector('#household:has-text("设置家庭主备")')
  await reportResident(origin,second,standby)
  const appliance=(await view()).edges.find(e=>e.edge_id===standby)
  assert.equal(appliance.resident.online,true)
  assert.equal(appliance.status.bytes_relayed,0)
  await page.waitForSelector('#device-control:has-text("常驻监测")')
  const statusText=await page.locator('#device-control').innerText()
  assert.ok(statusText.includes('独立健康心跳') && !statusText.includes('仅监测，不转发'))
  console.log('PASS household preview, third-party conflict, pause/resume, removal and real standby client')
  await tab('connect')
  await tap('[data-action=choose-region]')
  await page.selectOption('[name=country]','JP')
  await page.selectOption('[name=network]','residential')
  await page.selectOption('[name=session]','sticky')
  const pref=await save('region')
  assert.deepEqual(pref.preference,{country:'JP',residential:true,sticky:true})
  await page.reload()
  await tab('connect')
  await page.waitForSelector('#region-preference:has-text("JP")')
  const card=await page.innerText('#region-preference')
  for(const text of ['仅住宅','保持会话','未开放','未核验']) assert(card.includes(text),text)
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
  // Log in with a fresh, independent session paired from the second device.
  const code=await ctx.request.post(origin+'/api/v1/account/pairing-codes',{
    headers:{Authorization:'Bearer '+second},data:{}})
  assert(code.ok())
  const fresh=await browser.newContext({viewport:{width:390,height:844},isMobile:true,hasTouch:true})
  await fresh.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort())
  const other=await fresh.newPage()
  other.setDefaultTimeout(4500)
  other.on('pageerror',e=>errors.push(e.message))
  await other.goto(origin+'/portal')
  await other.fill('#gate-token',(await code.json()).pairing_code)
  await other.tap('#gate-form button[type=submit]')
  await other.tap('[role=tab][data-tab=connect]')
  await other.waitForSelector('#region-preference:has-text("JP")')
  await other.tap('[role=tab][data-tab=devices]')
  await other.waitForSelector('#device-control:has-text("家庭 · 2 台")')
  await fresh.close()
  await tap('[data-action=clear-region]')
  await save('region')
  await page.waitForSelector('#region-preference:has-text("未选择")')
  assert.deepEqual(errors,[])
  console.log('PASS owner binding, two profiles and limits, group pause/resume, region save/reload/reset')
}
run().finally(async()=>{
  await browser?.close()
  fs.writeFileSync(file('done'),'')
  assert.equal(await done,0)
  fs.rmSync(root,{recursive:true,force:true})
}).catch(e=>{console.error(e);process.exitCode=1})
