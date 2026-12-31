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
let browser, socket;

async function desktop(mobile) {
  const child=spawn(COLLAB_BIN || 'target/debug/meow-collab',['--bind',(COLLAB_WIFI||'127.0.0.1')+':0','panel'],{stdio:['ignore','pipe','inherit']});
  children.push(child);
  const [url]=await once(createInterface({input:child.stdout}),'line');
  const page=await browser.newPage({viewport:mobile?{width:360,height:800}:{width:1190,height:860}});
  page.on('pageerror',err=>console.error(err.message));
  await page.goto(url);
  assert.equal(await page.evaluate(async()=> (await fetch('/api',{method:'POST'})).status),403);
  return expr=>page.evaluate(expr);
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
  socket.onmessage=e=>{
    const {id,result,error}=JSON.parse(e.data);
    if(!pending.has(id))return;
    const {resolve,reject}=pending.get(id);
    pending.delete(id);
    if(error || result.exceptionDetails) reject(Error(error?.message||result.exceptionDetails.exception?.description||'WebView error'));
    else resolve(result.result.value);
  };
  return expression=>new Promise((resolve,reject)=>{
    const id=++i;
    pending.set(id,{resolve,reject});
    socket.send(JSON.stringify({id,method:'Runtime.evaluate',params:{expression,awaitPromise:true,returnByValue:true}}));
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
async function run(){
  const limit=setTimeout(()=>{console.error('verification timeout');socket?.close();for(const c of children)c.kill('SIGINT');process.exit(1);},120000);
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
    await pair(mac,b,'测试手机',true);
    await pair(mobile,a,'测试电脑',false);
    console.log('mutual selection OK');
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
    for(const view of [mobile,mac]){
      await view('el("disconnect").click()');
      await until(view,'!session && !files.size && !jobs.size','disconnect');
    }
    console.log('disconnected OK');
  } finally {
    clearTimeout(limit);
    socket?.close();
    for(const child of children)child.kill('SIGINT');
    await browser?.close();
  }
}
run().catch(e=>{console.error(e.message);process.exitCode=1;});
