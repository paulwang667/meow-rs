// Isolated account controller; no production credentials. Physical tests
// expose only scoped link grants through a dedicated device loopback mapping.
const {spawn,execFileSync}=require('node:child_process');
const {once}=require('node:events');
const {createServer}=require('node:http');
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const {setTimeout:delay}=require('node:timers/promises');

module.exports=async function controller(browser,physical) {
  const root=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'collab-directory-'));
  const file=name=>path.join(root,name);
  const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^(meow_|.*proxy$)/i.test(k)));
  Object.assign(env,{TMPDIR:root,MEOW_TEST_CLIENTS:root,MEOW_GEO_PILOT_DIR:root,MEOW_GEO_PATHS_FILE:file('unused.json')});
  const child=spawn(process.env.COLLAB_FIXTURE,['--ignored','--exact','regional_clients_controller'],{env,stdio:'inherit'});
  const done=once(child,'exit');
  let relay,port;
  const adb=(...args)=>execFileSync('adb',['-s',process.env.COLLAB_SERIAL,...args],{encoding:'utf8'}).trim();
  async function close(){
    let cleanupError;
    if(port){
      try{adb('reverse','--remove','tcp:'+port);}
      catch{cleanupError=Error('check trial reverse port '+port);}
    }
    relay?.close();
    fs.writeFileSync(file('done'),'');
    const [status]=await done;
    fs.rmSync(root,{recursive:true,force:true});
    assert.equal(status,0,'isolated ledger check failed');
    if(cleanupError)throw cleanupError;
  }
  try{
    for(let i=0;i<100&&!fs.existsSync(file('fixture.json'));i++)await delay(100);
    const fixture=JSON.parse(fs.readFileSync(file('fixture.json')));
    assert.match(fixture.addr,/^127\.0\.0\.1:\d+$/);
    const origin='http://'+fixture.addr;
    let mobileOrigin=origin;
    const pilot=process.env.COLLAB_PILOT_PORT;
    let desktopOrigin=origin;
    if(physical || pilot){
      if(physical)assert.equal(adb('shell','getprop','ro.product.model'),'22101317C');
      relay=createServer(async(req,res)=>{
        const auth=req.headers.authorization||'';
        if(req.method!=='POST'||req.url!=='/api/v1/account/collab-directory'||!/^Bearer link-[a-f0-9]{48}$/.test(auth))
          return res.writeHead(403).end();
        try{
          let body='';
          for await(const chunk of req){body+=chunk;if(body.length>1024)throw Error('limit');}
          const remote=await fetch(origin+req.url,{method:'POST',headers:{Authorization:auth,'Content-Type':'application/json'},body});
          res.writeHead(remote.status,{'Content-Type':'application/json'}).end(await remote.text());
        }catch{res.writeHead(400).end();}
      });
      relay.listen(Number(pilot||0),'127.0.0.1');
      await once(relay,'listening');
      if(pilot){
        desktopOrigin=mobileOrigin='https://cp.ai4opc.com.cn/collab-pilot';
      }else{
      const allocated=adb('reverse','--no-rebind','tcp:0','tcp:'+relay.address().port);
      assert.match(allocated,/^\d+$/);
      port=allocated;
      mobileOrigin='http://127.0.0.1:'+port;
      }
    }
    const pages=[];
    async function issue(pair){
      const page=await browser.newPage();
      page.setDefaultTimeout(9000);
      await page.goto(origin+'/portal');
      if(!pair){
        const r=await page.request.post(origin+'/api/v1/account/pairing-codes',{headers:{Authorization:'Bearer '+fixture.device_token},data:{}});
        assert(r.ok());
        pair=(await r.json()).pairing_code;
      }
      await page.fill('#gate-token',pair);
      await page.click('#gate-form button[type=submit]');
      await page.click('[role=tab][data-tab=devices]');
      await page.click('#collab-directory summary');
      pages.push(page);
      return renew(page);
    }
    async function renew(page){
      await page.click('#issue-collab');
      await page.waitForFunction(()=>document.querySelector('#collab-code').textContent.startsWith('link-'));
      return page.textContent('#collab-code');
    }
    const tickets=[await issue(fixture.pair),await issue()];
    return {close,tickets,origins:[desktopOrigin,mobileOrigin],async renew(){
      this.tickets=await Promise.all(pages.map(renew));
    }};
  }catch(e){await close();throw e;}
};
