// Node 22+ and Playwright. Defaults to two isolated desktop processes.
// For a physical run, forward only the trial WebView's process-specific socket.
'use strict';
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');
const {setTimeout:delay} = require('node:timers/promises');
const {COLLAB_BIN, CHROME_BIN, COLLAB_WIFI, COLLAB_WEBVIEW} = process.env;
const children = [];
const fs=require('node:fs');
const restart=process.env.COLLAB_RESTART==='1';
const profile=restart?fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'meow-restart-')):null;
let browser, socket;

async function desktop(mobile) {
  const child=spawn(COLLAB_BIN || 'target/debug/meow-collab',['--bind',(COLLAB_WIFI||'127.0.0.1')+':0','panel',...(restart?['--profile',profile+(mobile?'/phone':'/desktop')]:[])],{stdio:['ignore','pipe','inherit']});
  children.push(child);
  const [url]=await once(createInterface({input:child.stdout}),'line');
  const page=await browser.newPage({viewport:mobile?{width:360,height:800}:{width:1190,height:860}});
  page.on('pageerror',err=>console.error(err.message));
  await page.goto(url);
  assert.equal(await page.evaluate(async()=> (await fetch('/api',{method:'POST'})).status),403);
  const evaluate=expr=>page.evaluate(expr);evaluate.close=()=>page.close();return evaluate;
}

async function phone(){
  assert(/^\d+$/.test(COLLAB_WEBVIEW) && COLLAB_WIFI);
  const url='http://127.0.0.1:'+COLLAB_WEBVIEW;
  const targets=await (await fetch(url+'/json/list')).json();
  assert.equal(targets.length,1);
  const target=targets[0];
  assert.equal(target.title,'MewEdge · 设备协同');
  assert.match(target.url,/^http:\/\/127\.0\.0\.1:\d+\/#[a-f0-9]{32}$/);
  const dest=new URL(target.webSocketDebuggerUrl);
  assert.equal(dest.hostname,'127.0.0.1');
  socket=new WebSocket('ws://127.0.0.1:'+COLLAB_WEBVIEW+dest.pathname);
  await once(socket,'open');
  let i=0;
  const pending=new Map();
  socket.onclose=()=>{
    for(const {reject} of pending.values()) reject(Error('trial WebView disconnected'));
    pending.clear();
  };
  socket.onmessage=e=>{
    const {id,result,error}=JSON.parse(e.data);
    if(!pending.has(id))return;
    const {resolve,reject}=pending.get(id);
    pending.delete(id);
    if(error || result.exceptionDetails) reject(Error(error?.message||result.exceptionDetails.exception?.description||'WebView error'));
    else resolve(result.result.value);
  };
  return expression=>new Promise((resolve,reject)=>{
    if(socket.readyState!==WebSocket.OPEN)return reject(Error("trial WebView offline"));
    const id=++i;
    pending.set(id,{resolve,reject});
    socket.send(JSON.stringify({id,method:'Runtime.evaluate',params:{expression,awaitPromise:true,returnByValue:true,userGesture:true}}));
  });
}

async function until(page,expr,label,ms=16000){
  for(const end=Date.now()+ms;Date.now()<end;){
    const value=await page(expr);
    if(value)return value;
    await delay(100);
  }
  throw Error(label+': '+await page('el("notice").textContent'));
}
async function pair(page,code,name,run){
  await page('el("peer").value='+JSON.stringify(code)+';el("name").value='+JSON.stringify(name)+';el("add").click()');
  await page('el("files").checked=true;el("compute").checked='+run+';el("pair").click()');
  await until(page,'!!session','pair');
  assert(await page('document.documentElement.scrollWidth<=innerWidth'));
}
async function file(page,text){
  await page('('+function(value){
    const dt=new DataTransfer();
    dt.items.add(new File([value],"collab.bin",{type:"application/octet-stream"}));
    el("upload").files=dt.files;
    el("upload").onchange();
    el("send").click();
  }.toString()+')('+JSON.stringify(text)+')');
}
async function checkFile(page,text){
  const id=await until(page,'el("history").querySelector(".item button")?.closest(".item").dataset.id','file receipt');
  const actual=await page('call("file","'+id+'").then(b=>b.text())');
  assert(actual===text,'received file mismatch');
  console.log('verified file bytes',Buffer.byteLength(text));
}
async function task(page,large){
  await page('('+ (async function(big){
    const c=document.createElement("canvas");
    c.width=big?4000:960;
    c.height=big?4000:540;
    const ctx=c.getContext("2d");
    ctx.fillStyle="#13786d";
    ctx.fillRect(0,0,c.width,c.height);
    const blob=await new Promise(resolve=>c.toBlob(resolve,"image/png"));
    if(!blob || blob.size>4194304)throw Error('invalid fixture size');
    const dt=new DataTransfer();
    dt.items.add(new File([blob],"sample.png",{type:"image/png"}));
    el("upload").files=dt.files;
    el("upload").onchange();
    el("submit").click();
  }).toString()+')('+large+')');
}
async function associate(view,ticket,origin,alias){
  const registration=JSON.stringify({ticket,origin,alias});
  await view('Object.entries('+registration+').forEach(([k,v])=>el(k).value=v);el("associate").click()');
  try { await until(view,'linked','associate',16000); }
  catch {throw Error('association: '+await view('el("accountStatus").textContent'));}
}

async function accountPair(fixture,mac,mobile,restored=false){
  for(const [n,page] of [mac,mobile].entries()){
    if(await page('linked')){
      await page('el("leave").click()');
      await until(page,'!linked','clear association');
    }
    await associate(page,fixture.tickets[n],fixture.origins[n],n?'测试手机':'测试电脑');
  }
  for(const view of [mac,mobile]){
    if(restored)continue;
    await until(view,'el("trusted").children.length===1','automatic association');
    const fingerprint=await (view===mac?mobile:mac)('el("identity").value.slice(0,12)');
    assert(await view('el("trusted").firstChild.querySelector("small").textContent.startsWith('+JSON.stringify(fingerprint)+')'));
    assert.equal(await view('deviceIds.size'),0);
    await view('el("trusted").querySelector("button").click()');
    await until(view,'el("trusted").firstChild.dataset.trusted==="true"','trust');
  }
  for(const view of [mac,mobile]){
    const expected=await (view===mac?mobile:mac)('el("identity").value');
    await until(view,'deviceIds.size===1 && deviceIds.has('+JSON.stringify(expected)+')','mutual trust on fresh endpoints',22000);
    await view('el("devices").selectedIndex=1;el("devices").onchange();el("relay").checked='+(process.env.COLLAB_RELAY==='1')+';el("files").checked=true;el("compute").checked='+(view===mac)+';el("pair").click()');
    await until(view,'!!session','select trusted peer');
    assert(await view('document.documentElement.scrollWidth<=innerWidth'));
  }
  console.log('two independent portal tickets, automatic discovery and mutual trust OK');
}

async function extended(mac,mobile){
  await mobile('('+function(){
    const bytes=new Uint8Array(4194337);
    for(let i=0;i<bytes.length;i++)bytes[i]=i%251;
    const dt=new DataTransfer();
    dt.items.add(new File([bytes],'resume.bin'));
    el('upload').files=dt.files;
    el('upload').onchange();
    const timer=setInterval(()=>{
      if(el('progress').value>=262144 && el('progress').value<bytes.length){
        clearInterval(timer);el('pause').click();
      }
    },5);
    el('send').click();
  }.toString()+')()');
  const offset=await until(mobile,'!busy && el("send").textContent==="继续传输" && el("progress").value','pause');
  assert(offset>0 && offset<4194337);
  assert(await mac('call("snapshot").then(s=>s.transfers.some(t=>t.offset==='+offset+') && s.files.every(f=>f.bytes!==4194337))'));
  await mobile('el("send").click()');
  await until(mobile,'!busy && el("progress").value===4194337','resume',35000);
  assert.equal(await mobile('Number(el("progress").dataset.start)'),offset);
  const correct=await mac('('+ (async function(){
    const data=await call('snapshot');
    const match=data.files.filter(f=>f.bytes===4194337);
    if(match.length!==1)return false;
    const bytes=new Uint8Array(await (await call('file',match[0].id)).arrayBuffer());
    return bytes.length===4194337 && bytes.every((v,i)=>v===i%251);
  }).toString()+')()');
  assert(correct);
  console.log('paused, resumed at',offset,'verified 4194337 bytes once');
  // Drop the *local* HTTP reply after the app received the real iroh
  // commit receipt. No changes to Wi-Fi or to unrelated device traffic.
  await mac('('+function(){
    const original=window.fetch;
    window.fetch=async(...args)=>{
      const response=await original(...args);
      if(args[1]?.headers?.['X-Op']==='append'){
        window.fetch=original;
        if((await response.clone().json()).kind!=='saved')throw Error('unexpected ack');
        throw Error('lost final receipt');
      }
      return response;
    };
  }.toString()+')()');
  await file(mac,'confirmed-once'.repeat(1024));
  await until(mac,'!busy && el("notice").textContent.includes("lost final receipt")','lost receipt');
  await mac('el("send").click()');
  await until(mac,'!busy && el("notice").textContent.includes("已接收")','retry');
  assert(await mobile('call("snapshot").then(s=>s.files.filter(f=>f.bytes===14336).length===1)'));
  console.log('injected local receipt loss, one file after retry');
  await mobile('('+ (async function(){
    const dt=new DataTransfer();
    for(let i=0;i<5;i++){
      const c=document.createElement('canvas');
      c.width=360+i*12;c.height=180+i*6;
      dt.items.add(new File([await new Promise(r=>c.toBlob(r))],'sample'+i+'.png',{type:'image/png'}));
    }
    el('upload').files=dt.files;
    el('upload').onchange();
    el('submit').click();
  }).toString()+')()');
  for(const page of [mobile,mac]){
    await until(page,'[...el("jobs").querySelectorAll("img")].filter(i=>i.naturalWidth===320&&i.naturalHeight===160).length===5','batch previews',24000);
  }
  await until(mobile,'el("archive").children.length===7','history');
  const history=await mobile('call("snapshot").then(s=>s.history.map(t=>t.state))');
  assert.deepEqual(history,['completed','cancelled',...Array(5).fill('completed')]);
  console.log('five batch previews, seven task history entries OK');
  await mac('el("trusted").querySelector("button").click()');
  for(const view of [mac,mobile]){
    await until(view,'!session && !deviceIds.size && !jobs.size && !files.size','trust revocation');
    await view('el("leave").click()');
    await until(view,'!linked','unlink');
  }
  console.log('revocation disconnected both and cleared temporary data');
}

async function run(){
  let fixture;
  const limit=setTimeout(()=>{console.error('verification timeout');socket?.close();for(const c of children)c.kill('SIGINT');process.exit(1);},510000);
  try {
    browser=await chromium.launch({executablePath:CHROME_BIN,headless:true});
    const mac=await desktop(false);
    const mobile=COLLAB_WEBVIEW?await phone():await desktop(true);
    if(await mobile('!!session')){
      await mobile('el("disconnect").click()');
      await until(mobile,'!session','clear previous test');
    }
    const a=await until(mac,'el("identity").value','desktop code');
    const b=await until(mobile,'el("identity").value','mobile code');
    assert.notEqual(a,b);
    if(COLLAB_WEBVIEW)assert(!b.includes('@127.')&&!a.includes('@127.'));
    console.log('ready',COLLAB_WEBVIEW?'physical Wi-Fi':'loopback',await mobile('innerWidth'));
    if(process.env.COLLAB_P1){
      fixture=await require('./collab-p1.cjs')(browser);
      await accountPair(fixture,mac,mobile);
    }else if(process.env.COLLAB_FIXTURE){
      fixture=await require('./collab-directory-fixture.cjs')(browser,!!COLLAB_WEBVIEW);
      await accountPair(fixture,mac,mobile);
    }else{
    await pair(mac,b,'测试手机',true);
    await pair(mobile,a,'测试电脑',false);
    }
    console.log('mutual selection OK');
    if(process.env.COLLAB_RELAY==='1'){
      try {
        await require('./collab-relay.cjs')({mac,mobile,task,file,checkFile,until});
      } finally {
        for (const view of [mac,mobile]) {
          try {
            const expected=await (view===mac?mobile:mac)('el("identity").value.slice(0,12)');
            await view('('+ (async function(fingerprint){
              const data=await call('directory');
              const peer=data.devices.find(d=>d.trusted && d.fingerprint===fingerprint);
              if(peer)await call('untrust',peer.id);
            }).toString()+')('+JSON.stringify(expected)+')');
          } catch {console.error('check remaining pilot trust');}
        }
        for(const view of [mac,mobile])await view('call("leave")').catch(()=>{});
      }
      return;
    }
    if(restart){
      await require('./collab-restart.cjs')({fixture,mac,mobile,desktop,phone,task,file,accountPair,children,until,closeSocket:()=>socket?.close()});
      return;
    }
    const up='Android to Mac\0'.repeat(4096), down='Mac to Android\0'.repeat(8192);
    await file(mobile,up);
    await checkFile(mac,up);
    await file(mac,down);
    await checkFile(mobile,down);
    await task(mobile,false);
    for(const view of [mobile,mac]) {
      const size=await until(view,'el("jobs").querySelector("img")?.naturalWidth && [el("jobs").querySelector("img").naturalWidth,el("jobs").querySelector("img").naturalHeight]','preview');
      assert.deepEqual(size,[320,180]);
    }
    console.log('both previews 320x180');
    await task(mobile,true);
    const id=await until(mobile,'el("jobs").querySelector(".item[data-state=queued],.item[data-state=running]")?.dataset.id','cancellable job');
    const status=await mobile('call("status","'+id+'").then(r=>r.state)');
    assert.equal(status,'running');
    await mobile('jobs.get("'+id+'").row.querySelector("button").click()');
    for(const view of [mobile,mac]){
      await until(view,'jobs.get("'+id+'")?.state==="cancelled"','cancel');
      assert(await view('!jobs.get("'+id+'").item.querySelector("img")'));
    }
    assert(await mobile('call("fetch","'+id+'").then(()=>false,()=>true)'));
    console.log('running -> cancelled; no result');
    if(fixture){await extended(mac,mobile);return;}
    for(const view of [mobile,mac]){
      await view('el("disconnect").click()');
      await until(view,'!session && !files.size && !jobs.size','disconnect');
    }
    console.log('disconnected OK');
  } catch(e) {
    console.error('before cleanup:',String(e.message).replace(/(?:dev|wlt|pair|link|acc|rfr)-[a-f0-9]{16,}/gi,'[redacted]').slice(0,180));
    throw e;
  } finally {
    clearTimeout(limit);
    socket?.close();
    for(const child of children)child.kill('SIGINT');
    try {
      await fixture?.close();
    } finally {
      await browser?.close();
      if(profile)fs.rmSync(profile,{recursive:true,force:true});
    }
  }
}
run().catch(e=>{
  const message=String(e.message).replace(/(?:dev|wlt|pair|link|acc|rfr)-[a-f0-9]{16,}/gi,'[redacted]');
  console.error(message);
  process.exitCode=1;
});
