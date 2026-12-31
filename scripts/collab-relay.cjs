// Explicit two-sided relay test. The optional marker is created externally
// after the operator has verified the independent directory restart.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const {setTimeout:delay}=require('node:timers/promises');
module.exports=async function({mac,mobile,task,file,checkFile,until}){
  const peers=[mac,mobile];
  const sessions=await Promise.all(peers.map(view=>view('session')));
  for(const view of peers){
    await until(view,'call("snapshot").then(s=>s.relay && s.verified)','authenticated relay probe',75000);
  }
  console.log('both iroh relay paths verified, no direct transport');
  const marker=process.env.COLLAB_AFTER_RESTART;
  if(marker){
    assert(!fs.existsSync(marker));
    console.log('ready for directory-only restart');
    const deadline=Date.now()+105000;
    while(!fs.existsSync(marker) && Date.now()<deadline)await delay(400);
    assert(fs.existsSync(marker),'restart marker timeout');
    await delay(8500);
    assert.deepEqual(await Promise.all(peers.map(view=>view('session'))),sessions);
    for(const view of peers) assert(await view('linked && deviceIds.size===1'));
    console.log('same active sessions after directory restart');
  }
  await task(mobile,false);
  await until(mobile,'el("jobs").querySelector("img")?.naturalWidth===320','relay task result',60000);
  console.log('phone to Mac thumbnail and result verified');
  const upload='redmi-to-mac'.repeat(4096);
  await file(mobile,upload);
  await until(mobile,'!busy && el("progress").value==='+upload.length,'phone upload',60000);
  await checkFile(mac,upload);
  const size=2097187;
  await mac('('+function(size){
    const bytes=Uint8Array.from({length:size},(_,i)=>i%251);
    const dt=new DataTransfer();
    dt.items.add(new File([bytes],'interruption.bin'));
    el('upload').files=dt.files;
    el('upload').onchange();
    el('send').click();
  }.toString()+')('+size+')');
  const start=Date.now();
  let prev=-1;
  while(await mac('busy')){
    const progress=await mac('el("progress").value');
    if(progress!==prev){console.log('confirmed byte offset',progress);prev=progress;}
    if(Date.now()-start>225000)throw Error('Mac upload timeout');
    await delay(750);
  }
  if(!await mac('!!session'))throw Error('Mac lost its account lease');
  if(!await mobile('!!session'))throw Error('Android lost its account lease');
  const retries=await mac('call("snapshot").then(s=>s.retries)');
  console.log('Mac automatic retries',retries,await mac('el("progress").value'),await mac('el("notice").textContent'));
  if(process.env.COLLAB_DROP_ONCE==='yes')assert(retries>=1);
  assert.equal(await mac('el("progress").value'),size);
  assert(await mobile('('+(async function(size){
    const s=await call('snapshot');
    if(s.files.length!==1 || s.transfers.length || !s.verified)return false;
    const bytes=new Uint8Array(await (await call('file',s.files[0].id)).arrayBuffer());
    return bytes.length===size && bytes.every((n,i)=>n===i%251);
  }).toString()+')('+size+')'));
  console.log('one file, no partials, byte-verified',size);
};
