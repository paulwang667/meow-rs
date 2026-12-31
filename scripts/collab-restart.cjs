// Runs only with a fresh test account and a private per-process profile.
const assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const {once}=require('node:events');
const {setTimeout:delay}=require('node:timers/promises');

module.exports=async function recover({fixture,mac,mobile,desktop,phone,task,file,accountPair,children,until,closeSocket}){
  assert(fixture);
  const physical=!!process.env.COLLAB_WEBVIEW;
  const pkg='org.mewedge.collab.trial';
  const adb=(...args)=>execFileSync('adb',['-s',process.env.COLLAB_SERIAL,...args],{encoding:'utf8',timeout:15000}).trim();
  const key=page=>page('el("identity").value.split("@")[0]');
  const before=[await key(mac),await key(mobile)];
  await task(mobile,false);
  await until(mobile,'el("jobs").querySelector("img")?.naturalWidth===320','thumbnail');
  const prior=await until(mobile,'call("snapshot").then(s=>s.history.find(t=>t.state==="completed")?.id)','recorded task');
  async function transfer(page,seed,pause){
    await page('('+function(seed,pause){
      const bytes=new Uint8Array(2097187);
      for(let i=0;i<bytes.length;i++)bytes[i]=(i+seed)%251;
      const dt=new DataTransfer();
      dt.items.add(new File([bytes],'restart.bin'));
      el('upload').files=dt.files;
      el('upload').onchange();
      if(pause){
        const timer=setInterval(()=>{
          if(el('progress').value>=262144 && el('progress').value<bytes.length){
            clearInterval(timer);el('pause').click();
          }
        },4);
      }
      el('send').click();
    }.toString()+')('+seed+','+pause+')');
    if(pause){
      const n=await until(page,'!busy && el("send").textContent==="继续传输" && el("progress").value','pause checkpoint',45000);
      assert(n>0 && n<2097187);return n;
    }
    await until(page,'!busy && el("progress").value===2097187','resume',60000);
    return page('Number(el("progress").dataset.start)');
  }
  const offsets=[await transfer(mac,1,true),await transfer(mobile,2,true)];
  console.log('durable offsets',offsets);
  await mac.close();
  if(physical){
    assert.equal(adb('shell','getprop','ro.product.model'),'22101317C');
    closeSocket();
    adb('forward','--remove','tcp:'+process.env.COLLAB_WEBVIEW);
    adb('shell','am','force-stop',pkg);
  }else await mobile.close();
  await Promise.all(children.map(async c=>{
    const done=once(c,'exit');c.kill('SIGKILL');await done;
  }));
  mac=await desktop(false);
  if(physical){
    adb('shell','am','start','-W','-n',pkg+'/.Main');
    await delay(1800);
    const pid=adb('shell','pidof',pkg);
    assert(/^\d+$/.test(pid));
    adb('forward','--no-rebind','tcp:'+process.env.COLLAB_WEBVIEW,'localabstract:webview_devtools_remote_'+pid);
    mobile=await phone();
  }else mobile=await desktop(true);
  for(const p of [mac,mobile])await until(p,'el("identity").value','restarted');
  assert.deepEqual([await key(mac),await key(mobile)],before);
  assert(!await mobile('!!session||linked'));
  await fixture.renew();
  await accountPair(fixture,mac,mobile,true);
  assert(await mobile('call("snapshot").then(s=>s.history.some(t=>t.id==="'+prior+'" && t.archived && t.state==="completed"))'));
  console.log('both processes restarted; identity, mutual trust and archived task restored');
  const resumed=[await transfer(mac,1,false),await transfer(mobile,2,false)];
  assert.deepEqual(resumed,offsets);
  for(const [page,seed] of [[mac,2],[mobile,1]]){
    assert(await page('('+(async function(seed){
      const s=await call('snapshot');
      if(s.files.length!==1 || s.transfers.length)return false;
      const bytes=new Uint8Array(await (await call('file',s.files[0].id)).arrayBuffer());
      return bytes.length===2097187 && bytes.every((v,i)=>v===(i+seed)%251);
    }).toString()+')('+seed+')'));
  }
  console.log('both files resumed and byte-verified',resumed);
  if(physical && process.env.COLLAB_SAF==='1'){
    console.log('SAF OPEN: choose MewEdge-test.png in MewEdge Trial');
    await mobile('delete document.body.dataset.exported;el("upload").value="";el("upload").click()');
    await until(mobile,'el("upload").files.length===1 && el("upload").files[0].name==="MewEdge-test.png"','system picker',155000);
    await mobile('el("submit").click()');
    await until(mobile,'el("jobs").querySelector("img")?.naturalWidth===320','picked image result',30000);
    const sum=await mobile('('+(async function(){
      const id=el('jobs').querySelector('img').closest('.item').dataset.id;
      const blob=await call('fetch',id);
      const digest=await crypto.subtle.digest('SHA-256',await blob.arrayBuffer());
      return blob.size+'-'+Array.from(new Uint8Array(digest),v=>v.toString(16).padStart(2,'0')).join('');
    }).toString()+')()');
    console.log('SAF CREATE: save in MewEdge Trial');
    await mobile('el("jobs").querySelector("button").click()');
    assert.equal(await until(mobile,'document.body.dataset.exported','export readback',115000),sum);
    console.log('SAF readback bytes and digest verified',sum.split('-')[0]);
  }
  await mac('el("trusted").querySelector("button").click()');
  for(const view of [mobile,mac]){
    await until(view,'!session && !deviceIds.size','untrust',20000);
    if(view===mobile){
      await view('el("trusted").firstChild.querySelector("button").click()');
      await until(view,'el("trusted").firstChild?.dataset.trusted==="false"','revoke reverse grant');
    }
    await view('el("leave").click()');
    await until(view,'!linked','unlink');
  }
  console.log('revoked after restart');
};
