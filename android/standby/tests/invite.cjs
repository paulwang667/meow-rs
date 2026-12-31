// Standalone test portal on the local throwaway account controller.
const {chromium}=require("playwright-core")
const fs=require("node:fs")
const assert=require("node:assert/strict")
const fixture=JSON.parse(fs.readFileSync("fixture.json"))
const id=fs.readFileSync("peer","utf8")
assert.match(fixture.addr,/^127\.0\.0\.1:\d+$/)
const origin="http://"+fixture.addr
async function controlTrial(page){
  const delay=()=>new Promise(r=>setTimeout(r,150))
  for(const action of ["pause","resume"]){
    const deadline=Date.now()+150000
    while(!fs.existsSync(action)){
      if(fs.existsSync("done")) return
      if(Date.now()>deadline) throw Error("trial control timeout")
      await delay()
    }
    const pause=action==="pause"
    const button='#device-control [data-action=hold-edge][data-id="'+id+'"]'
    await page.tap("#btn-refresh")
    await page.waitForSelector(button+'[data-paused="'+!pause+'"]:enabled')
    const reply=page.waitForResponse(r=>r.url()===origin+"/api/v1/account/edge-control" &&
      r.request().method()==="POST")
    fs.writeFileSync(action+".tap","")
    await page.tap(button)
    if(!pause) await page.tap('[role=dialog] button[type=submit]')
    const res=await reply
    const body=res.request().postDataJSON()
    assert(res.ok() && body.edge_id===id && body.paused===pause)
    fs.writeFileSync(action+".accepted","")
    await page.waitForSelector(button+'[data-paused="'+pause+'"]:enabled',{timeout:35000})
    fs.writeFileSync(action+".confirmed","")
  }
}
async function main(){
  const browser=await chromium.launch({executablePath:process.env.CHROME_BIN,headless:true,
    args:["--disable-background-networking","--no-proxy-server"]})
  try {
    const ctx=await browser.newContext({isMobile:true,hasTouch:true,viewport:{width:390,height:844},serviceWorkers:"block"})
    await ctx.route("**/*",r=>new URL(r.request().url()).origin===origin?r.continue():r.abort())
    const page=await ctx.newPage()
    page.setDefaultTimeout(7000)
    await page.goto(origin+"/portal")
    await page.fill("#gate-token",fixture.pair)
    await page.tap("#gate-form button[type=submit]")
    await page.tap("[role=tab][data-tab=devices]")
    await page.tap("[data-action=add-device]")
    await page.selectOption("[name=platform]","android")
    await page.fill("[name=edge_id]",id)
    await page.tap("[role=dialog] button[type=submit]")
    const code=(await page.locator("#personal-code").innerText()).trim()
    assert(/^inv-[a-f0-9]{36}$/i.test(code))
    fs.writeFileSync("invite",code,{mode:0o600})
    for(let i=0;i<130;i++){
      if(fs.existsSync("done")) return
      if(fs.existsSync("joined")){
        await page.reload()
        await page.tap("[role=tab][data-tab=devices]")
        await page.waitForSelector('#device-control [data-action=edit-edge][data-id="'+id+'"]')
        fs.writeFileSync("paired","")
        if(fs.existsSync("physical")) await controlTrial(page)
        return
      }
      await new Promise(r=>setTimeout(r,500))
    }
    throw Error("binding timeout")
  }finally{await browser.close()}
}
main().catch(e=>{console.error(e.message);process.exitCode=1})
