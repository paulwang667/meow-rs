'use strict';
const el = id => document.getElementById(id);
const token = location.hash.slice(1);
const contacts = new Map(), jobs = new Map(), files = new Set(), urls = new Set();
const states = {unknown:'状态待核对',queued:'排队中',running:'执行中',cancelling:'正在取消',cancelled:'已取消',failed:'处理失败',completed:'已完成'};
let session = '', pending = false;
function say(message, error = false) {
  el('notice').textContent = message;
  el('notice').className = error ? 'error' : '';
}
function action(fn) {
  return async function() {
    this.disabled = true;
    try { await fn(); } catch (e) { say(e.message, true); }
    finally { this.disabled = false; }
  };
}
async function call(op, id = '', body = null, extra = {}) {
  const old = session;
  const res = await fetch('/api', {method:'POST',body,headers:{
    'X-Panel':token,'X-Session':old,'X-Op':op,'X-Id':id,...extra
  }});
  if (old !== session) throw Error('会话已更换');
  if (!res.ok) throw Error((await res.json()).error || '请核对双方设备码及接收权限');
  return ['file','fetch','result'].includes(op) ? res.blob() : res.json();
}
function node(tag, text, cls) {
  const n = document.createElement(tag);
  n.textContent = text || '';
  if (cls) n.className = cls;
  return n;
}
function button(text,fn) {
  const b = node('button',text);
  b.onclick = action(fn);
  return b;
}
function blobUrl(blob) {
  const url = URL.createObjectURL(blob);
  urls.add(url);
  return url;
}
async function save(op,id) {
  if (window.MewExport) {
    window.MewExport.save(op,id,session);
    return;
  }
  const link = node('a');
  link.download = id + (op === 'file' ? '.bin' : '.jpg');
  link.href = blobUrl(await call(op,id));
  link.click();
  setTimeout(()=>{URL.revokeObjectURL(link.href);urls.delete(link.href);},1500);
}
function record(file, incoming, name) {
  if (files.has(file.id)) return;
  files.add(file.id);
  const item = node('div','','item');
  item.dataset.id = file.id;
  item.dataset.sha256 = file.sha256;
  const row = node('div','','line');
  row.append(node('b',incoming ? '已接收 · '+file.id.slice(0,8) : '已发送 · '+name));
  if (incoming) row.append(button('保存文件',()=>save('file',file.id)));
  item.append(row,node('small',file.bytes.toLocaleString()+' 字节 · SHA-256 '+file.sha256));
  el('history').prepend(item);
  el('empty').hidden = true;
}
function showTask(task,local) {
  const {id,state} = task;
  let job = jobs.get(id);
  if (!job) {
    const item = node('div','','item');
    item.dataset.id = id;
    const row = node('div','','line');
    item.append(row);
    job = {item,row,local,id};
    jobs.set(id,job);
    el('jobs').prepend(item);
    el('count').textContent = jobs.size;
    el('noJobs').hidden = true;
  }
  if (state === job.state || ['completed','failed','cancelled'].includes(job.state)) return;
  job.state = state;
  job.item.dataset.state = state;
  job.row.replaceChildren(node('b',(local?'本机处理':'已提交')+' · '+id.slice(0,8)),node('span',states[state],'pill'));
  if (['queued','running'].includes(state)) {
    job.row.append(button('取消任务',async()=>showTask(await call(local?'stop':'cancel',id),local)));
  } else if (state === 'completed') {
    const op = local?'result':'fetch';
    const preview = async()=>{
      const img = node('img');
      img.src = blobUrl(await call(op,id));
      img.alt = '缩略图结果';
      job.item.append(img);
      job.row.append(button('保存结果',()=>save(op,id)));
    };
    preview().catch(()=>job.row.append(button('重新取回',preview)));
  }
}
async function refresh() {
  if (!session || pending) return;
  pending = true;
  try {
    const snap = await call('snapshot');
    el('route').textContent=(snap.relay?(snap.verified?'跨网络 · 已验证 iroh 中继':'跨网络 · 等待双方中继连通'):'局域网直连')+(snap.retries?' · 断线重试 '+snap.retries+' 次':'');
    el('incoming').replaceChildren(...snap.transfers.map(t=>node('small','接收中 · '+t.id.slice(0,8)+' · '+t.offset+' / '+t.bytes+' 字节')));
    el('archive').replaceChildren(...[...snap.history].reverse().map(t=>{
      const row=node('div',new Date(t.time).toLocaleTimeString()+' · '+t.id.slice(0,8)+' · '+states[t.state],'item');
      row.dataset.id=t.id;
      row.append(node('small','  批次 '+t.batch+(t.archived?' · 历史记录':'')));
      return row;
    }));
    for (const task of snap.history) if (!task.archived) showTask(task,false);
    for (const file of snap.files) record(file,true);
    for (const task of snap.tasks) showTask(task,true);
    await Promise.all([...jobs.values()].filter(job=>!job.local && ['queued','running','cancelling'].includes(job.state))
      .map(async job=>showTask(await call('status',job.id),false)));
  } catch (e) { if (session) say(e.message,true); }
  finally { pending = false; }
}
function activate(code,nonce) {
  session = nonce;
  el('selected').textContent = contacts.get(code) || code.slice(0,12);
  el('badge').textContent = '已选择 · '+el('selected').textContent;
  el('permissions').textContent = code.slice(0,12)+'… · '+code.split('@')[1];
  el('setup').hidden = true;
  el('active').hidden = false;
  el('upload').disabled = false;
  say('请确认对方也已选择本机。');
  refresh();
}
el('copy').onclick = action(async()=>{
  const code = el('identity');
  if (window.MewExport) window.MewExport.copyCode(code.value);
  else if (navigator.clipboard) await navigator.clipboard.writeText(code.value);
  else { code.select(); document.execCommand('copy'); }
  el('copy').textContent = '已复制';
  setTimeout(()=>el('copy').textContent='复制',1400);
});
el('devices').onchange = ()=>{
  const code = el('devices').value;
  el('newDevice').hidden = linked || !!code;
  el('verify').textContent = code;
  el('pair').disabled = !code;
  el('relayOption').hidden=el('relayHint').hidden=!deviceIds.has(code);
  el('relay').checked=false;
  el('compute').checked = el('files').checked = false;
};
el('add').onclick = action(()=>{
  const code = el('peer').value.trim();
  if (!/^[a-f0-9]{64}@[\d.]+:\d{1,5}$/.test(code) || code===el('identity').value)
    throw Error('请填写对方的完整设备码');
  const name = el('name').value.trim() || code.slice(0,10);
  if (!contacts.has(code)) {
    contacts.set(code,name);
    el('devices').add(new Option(name+' · '+code.slice(0,8),code));
  }
  el('devices').value = code;
  el('devices').onchange();
  el('peer').value = el('name').value = '';
  say('');
});
el('pair').onclick = action(async()=>{
  const code = el('devices').value;
  const reply = await call('pair',deviceIds.get(code)||'',null,{'X-Peer':code,'X-Relay':+el('relay').checked,'X-Files':+el('files').checked,'X-Compute':+el('compute').checked});
  activate(code,reply.session);
});
function resetSession() {
  session = '';
  urls.forEach(u=>URL.revokeObjectURL(u));
  urls.clear(); jobs.clear(); files.clear();
  el('archive').replaceChildren(); el('incoming').replaceChildren();
  el('history').replaceChildren(); el('jobs').replaceChildren();
  el('noJobs').hidden = el('empty').hidden = el('setup').hidden = false;
  el('active').hidden = true;
  el('count').textContent = '0';
  el('upload').disabled = true;
  el('upload').value = '';
  el('upload').onchange();
  el('devices').onchange();
  el('badge').textContent = '等待选择设备';
  say('已断开，临时收件和结果已清除。');
}
el('disconnect').onclick = action(async()=>{
  await call('disconnect');
  resetSession();
});

const deviceIds=new Map();
let linked=false, lastList='', syncing=false;
function renderDirectory(data) {
  if (linked && !data.linked && session) resetSession();
  if (data.linked && !data.active && session) resetSession();
  const signature=JSON.stringify(data.devices);
  if (data.linked===linked && signature===lastList) return;
  linked=data.linked;
  lastList=signature;
  el('manual').hidden=linked;
  el('registration').hidden=linked;
  el('leave').hidden=!linked;
  el('accountStatus').textContent=linked ? '本机指纹 '+el('identity').value.slice(0,12)+' · '+(data.devices.length?'核对公钥指纹，双方均信任后可选择。':'已关联，等待其他设备上线。'):'';
  const previous=el('devices').value;
  el('devices').replaceChildren(new Option(linked?'选择互信设备':'添加新设备',''));
  contacts.clear();deviceIds.clear();
  el('trusted').replaceChildren();
  for (const d of data.devices){
    const item=node('div','','item');
    item.dataset.trusted=String(d.trusted);
    item.dataset.mutual=String(!!d.code);
    item.append(node('b',d.name),node('small',d.fingerprint+' · '+(!d.online?'可撤销已保存的信任':d.code?'已互信':d.trusted?'等待对方确认':d.requested?'对方已信任本机':'尚未信任')));
    item.append(button(d.trusted?'撤销信任':'信任此设备',async()=>{
      renderDirectory(await call(d.trusted?'untrust':'trust',d.id));
    }));
    el('trusted').append(item);
    if (d.code) {
      deviceIds.set(d.code,d.id); contacts.set(d.code,d.name);
      el('devices').add(new Option(d.name+' · '+d.fingerprint,d.code));
    }
  }
  el('devices').value=contacts.has(previous)?previous:'';
  el('devices').onchange();
}
async function directory(){
  if (syncing) return;
  syncing=true;
  try { renderDirectory(await call('directory')); }
  catch(e){ if(linked) el('accountStatus').textContent='同步失败，请检查会话'; }
  finally{syncing=false;}
}
el('associate').onclick=action(async()=>{
  const ticket=el('ticket').value.trim();
  el('ticket').value='';
  try {
    await call('associate','',JSON.stringify({origin:el('origin').value.trim(),ticket,name:el('alias').value.trim()}));
    await directory();
  } catch(e) {el('accountStatus').textContent=e.message;}
});
el('leave').onclick=action(async()=>{
  await call('leave');
  if (session) resetSession();
  await directory();
});

let stopping=false,busy=false;
function ready(){
  const list=[...el('upload').files];
  const invalid=busy || !session || !list.length || list.length>8;
  el('send').disabled=invalid || list.some(f=>f.size>32*1024*1024);
  el('submit').disabled=invalid || list.some(f=>f.size>4*1024*1024);
  el('upload').disabled=busy||!session;
}
el('upload').onchange=()=>{
  el('progressBox').hidden=true;
  el('send').textContent='发送文件';
  ready();
  say(el('upload').files.length && el('send').disabled?'请选择最多 8 个文件，每个文件不超过 32 MiB。':'');
};
el('pause').onclick=()=>{
  stopping=true;
  el('pause').disabled=true;
};
async function transfer(file,index,total,current){
  const hash=await crypto.subtle.digest('SHA-256',await file.arrayBuffer());
  const digest=Array.from(new Uint8Array(hash),v=>v.toString(16).padStart(2,'0')).join('');
  if(current!==session) throw Error('会话已更换');
  const meta={'X-Sha256':digest,'X-Length':file.size};
  let ack=await call('resume','',null,meta);
  el('progress').dataset.start=ack.offset||0;
  for(;;){
    const done=ack.kind==='saved', offset=done?file.size:ack.offset;
    el('progress').max=file.size||1;
    el('progress').value=done?(file.size||1):offset;
    el('progressText').textContent=(index+1)+' / '+total+' · '+file.name+' · '+offset+' / '+file.size+' 字节';
    if(done){record({...ack.file,id:ack.id},false,file.name);return true;}
    if(stopping || current!==session)return false;
    const bytes=file.slice(offset,offset+262144);
    ack=await call('append','',bytes,{...meta,'X-Offset':offset});
    if (ack.kind==='progress' && ack.offset!==offset+bytes.size)throw Error('进度不一致，请继续传输');
  }
}
async function batch(op){
  const list=[...el('upload').files], current=session;
  if(!current || busy || !list.length || list.length>8)return;
  busy=true;stopping=false;ready();
  const batchId=Date.now().toString(36);
  el('progressBox').hidden=op!=='send';
  el('pause').disabled=false;
  let ok=0;
  try{
    for(const [i,file] of list.entries()){
      if(current!==session || stopping)break;
      if(op==='send'){
        if(!await transfer(file,i,list.length,current))break;
      } else {
        // The receiver admits at most four unfinished jobs. Keep a slot for
        // independent requests and let the user cancel individual items.
        const waitUntil=Date.now()+60000;
        while([...jobs.values()].filter(j=>!j.local && ['queued','running','cancelling'].includes(j.state)).length>=3){
          if(current!==session)return;
          if(Date.now()>waitUntil)throw Error('等待队列超时，请核对任务状态后再提交剩余图片');
          await new Promise(resolve=>setTimeout(resolve,300));
        }
        if(current!==session)return;
        const reply=await call('submit','',file,{'X-Batch':batchId+'-'+(i+1)+'/'+list.length});
        showTask(reply,false);
        refresh();
      }
      ok++;
    }
    if(current===session){
      const partial=op==='send' && ok<list.length;
      el('send').textContent=partial?'继续传输':'发送文件';
      say(partial?'传输已暂停，已确认部分保留。':(op==='send'?'已接收 ':'已提交 ')+ok+' / '+list.length);
    }
  } catch(e) {
    if(current===session) {
      if(op==='send')el('send').textContent='继续传输';
      say('已完成 '+ok+' / '+list.length+'。'+e.message,true);
    }
  } finally {busy=false;el('pause').disabled=true;ready();}
}
for(const op of ['send','submit'])el(op).onclick=()=>batch(op);
call('info').then(async info=>{
  el('identity').value = info.code;
  el('computeOption').hidden = !info.compute;
  await directory();
  if (info.session) activate(info.peer,info.session);
  setInterval(refresh,900);
  setInterval(directory,1600);
}).catch(()=>say('会话已失效，请重新打开协同面板。',true));
