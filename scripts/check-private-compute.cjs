// Two isolated browser sessions, actual account endpoints, local WebRTC and a real worker.
const {chromium} = require('playwright-core')
const {spawn,execFileSync} = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const assert = require('node:assert/strict')
const {setTimeout:sleep} = require('node:timers/promises')
process.chdir(path.join(__dirname,'..'))
const out=execFileSync('cargo',['test','--locked','--offline','--no-run','-p','meow-controller',
  '--features','private-compute','--test','e2e_accounts','--message-format=json-render-diagnostics'],
  {encoding:'utf8',maxBuffer:32*1024*1024})
const bin=out.trim().split('\n').map(JSON.parse).find(r=>r.executable && r.target.name==='e2e_accounts').executable
process.umask(0o077)
const root=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'private-compute-'))
const file=name=>path.join(root,name)
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^(meow_|.*proxy$)/i.test(k)))
Object.assign(env,{TMPDIR:root,MEOW_TEST_CLIENTS:root,MEOW_GEO_PILOT_DIR:root,MEOW_GEO_PATHS_FILE:file('display.json')})
const child=spawn(bin,['--ignored','--exact','regional_clients_controller'],{env,stdio:'inherit'})
const done=new Promise(resolve=>child.once('exit',resolve))
let browser
const errors=[],signals=[]
async function run(){
  for(let n=0;n<100 && !fs.existsSync(file('fixture.json'));n++) await sleep(100)
  const fixture=JSON.parse(fs.readFileSync(file('fixture.json')))
  assert.match(fixture.addr,/^127\.0\.0\.1:\d+$/)
  const origin='http://'+fixture.addr
  browser=await chromium.launch({executablePath:process.env.CHROME_BIN,headless:true,
    args:['--disable-background-networking','--no-proxy-server']})
  async function login(width,pair){
    const ctx=await browser.newContext({viewport:{width,height:840},hasTouch:true,isMobile:true,serviceWorkers:'block'})
    await ctx.route('**/*',route=>{
      const req=route.request(),url=new URL(req.url())
      if(url.origin!==origin){ errors.push('unexpected external request');return route.abort() }
      if(req.method()==='POST'){
        const body=req.postData()||''
        if(body.includes('private-name') || body.length>12288 || /data:image/.test(body)) errors.push('unexpected upload')
        if(url.pathname.endsWith('/private-compute')) signals.push(JSON.parse(body).action)
      }
      return route.continue()
    })
    const page=await ctx.newPage()
    page.on('pageerror',e=>errors.push(e.message))
    page.setDefaultTimeout(11000)
    await page.goto(origin+'/portal')
    if(!pair){
      const issue=await ctx.request.post(origin+'/api/v1/account/pairing-codes',
        {data:{},headers:{Authorization:'Bearer '+fixture.device_token}})
      assert(issue.ok())
      pair=(await issue.json()).pairing_code
    }
    await page.fill('#gate-token',pair)
    await page.tap('#gate-form button[type=submit]')
    await page.tap('[role=tab][data-tab=devices]')
    assert.equal(await page.locator('#compute').count(),1,'missing private compute entry')
    await page.tap('#compute summary')
    return page
  }
  const pc=await login(1200,fixture.pair),phone=await login(320)
  assert.deepEqual(signals,[])
  async function connect(){
    await pc.tap('#compute-host')
    await pc.waitForSelector('#compute-code:text-matches("[0-9]{10}")')
    const code=await pc.innerText('#compute-code')
    await phone.fill('#compute-pin',code)
    await phone.tap('#compute-join')
    await phone.waitForSelector('#compute-files:visible',{timeout:22000})
  }
  try {
    await connect()
    const batch=await phone.evaluate(()=>['#007a55','#dd5522'].map((color,i)=>{
      const c=document.createElement('canvas')
      c.width=i?480:960;c.height=i?960:480
      const ctx=c.getContext('2d')
      ctx.fillStyle=color;ctx.fillRect(0,0,c.width,c.height)
      return c.toDataURL(i?'image/jpeg':'image/png').split(',')[1]
    }))
    const files=batch.map((data,i)=>({name:'private-name.'+(i?'jpg':'png'),mimeType:i?'image/jpeg':'image/png',buffer:Buffer.from(data,'base64')}))
    await phone.setInputFiles('#compute-files',files)
    await phone.tap('#compute-send')
    await pc.waitForSelector('#compute-approve:visible')
    assert.equal(await phone.locator('#compute-results a').count(),0)
    await pc.tap('#compute-approve')
    await phone.waitForSelector('#compute-results a:nth-child(2)')
    const imgs=await phone.locator('#compute-results img').evaluateAll(async imgs=>Promise.all(imgs.map(async img=>{
      await img.decode()
      const ctx=document.createElement('canvas').getContext('2d')
      ctx.drawImage(img,0,0)
      return [img.naturalWidth,img.naturalHeight,...ctx.getImageData(1,1,1,1).data.slice(0,3)]
    })))
    assert.deepEqual(imgs.map(x=>x.slice(0,2)),[[320,160],[160,320]])
    assert(imgs[0][3]>110 && imgs[0][2]<10 && imgs[1][2]>200 && imgs[1][4]<50)
    assert.equal(await phone.evaluate(()=>document.documentElement.scrollWidth),320)
    const dl=phone.waitForEvent('download')
    await phone.locator('#compute-results a').first().click()
    assert.equal((await dl).suggestedFilename(),'thumbnail-1.jpg')
    console.log('PASS 2 browsers / PNG + JPEG / aspect ratio, color, mobile download')
    await phone.tap('#compute-clear')
    assert.equal(await phone.locator('#compute-results img').count(),0)
    await pc.waitForSelector('#compute-host:visible')
    await connect()
    await phone.setInputFiles('#compute-files',files)
    await phone.tap('#compute-send')
    await pc.waitForSelector('#compute-approve:visible')
    await pc.tap('#compute-stop')
    await phone.waitForSelector('#compute-join:visible')
    assert.equal(await phone.locator('#compute-results img').count(),0)
    assert.deepEqual(errors,[])
    console.log('PASS desktop cancellation, no result, no external requests')
    await connect()
    await phone.setInputFiles('#compute-files',Array(9).fill(files[0]))
    await phone.tap('#compute-send')
    await phone.waitForSelector('#compute-status:has-text("请选择")')
    assert(!(await pc.isVisible('#compute-approve')))
    await phone.setInputFiles('#compute-files',{name:'invalid.png',mimeType:'image/png',buffer:Buffer.from('invalid')})
    await phone.tap('#compute-send')
    await pc.tap('#compute-approve')
    await pc.waitForSelector('#compute-status:has-text("无效")')
    await phone.waitForSelector('#compute-join:visible')
    assert.equal(await phone.locator('#compute-results img').count(),0)
    assert.deepEqual(errors,[])
    console.log('PASS oversize batch blocked, malformed image stopped, no fallback')
    await connect()
    await phone.setInputFiles('#compute-files',files)
    await phone.tap('#compute-send')
    await pc.waitForSelector('#compute-approve:visible')
    await phone.tap('#tabs [data-tab=home]')
    await pc.waitForSelector('#compute-host:visible')
    assert.deepEqual(errors,[])
    console.log('PASS leaving device controls cancels outstanding request')
  } catch(e){
    for(const p of [pc,phone])console.log('status',await p.locator('#compute-status').textContent())
    console.log('actions',signals.slice(-12),errors)
    throw e
  }
}
run().catch(e=>{console.error(e.message);process.exitCode=1}).finally(async()=>{
  fs.writeFileSync(file('done'),'')
  try {
    if(await done!==0)process.exitCode=1
  } finally {
    fs.rmSync(root,{recursive:true,force:true})
    if(browser){
      const limit=setTimeout(()=>{console.error('browser cleanup timed out');process.exit(1)},15000)
      await browser.close()
      clearTimeout(limit)
    }
  }
})
