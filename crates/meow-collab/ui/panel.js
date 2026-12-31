'use strict';
const el = id => document.getElementById(id);
const token = location.hash.slice(1);
const contacts = new Map(), jobs = new Map(), files = new Set(), urls = new Set();
const states = {queued:'排队中',running:'执行中',cancelling:'正在取消',cancelled:'已取消',failed:'处理失败',completed:'已完成'};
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
  el('newDevice').hidden = !!code;
  el('verify').textContent = code;
  el('pair').disabled = !code;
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
  const reply = await call('pair','',null,{'X-Peer':code,'X-Files':+el('files').checked,'X-Compute':+el('compute').checked});
  activate(code,reply.session);
});
el('disconnect').onclick = action(async()=>{
  await call('disconnect');
  session = '';
  urls.forEach(u=>URL.revokeObjectURL(u));
  urls.clear(); jobs.clear(); files.clear();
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
});
el('upload').onchange = ()=>{
  const file = el('upload').files[0];
  el('send').disabled = !file || file.size > 32*1024*1024;
  el('submit').disabled = !file || file.size > 4*1024*1024;
  say(file && el('send').disabled?'文件超过 32 MiB':'');
};
for (const op of ['send','submit']) {
  el(op).onclick = action(async()=>{
    const file = el('upload').files[0];
    if (!file || !session) return;
    say('正在通过 iroh 传输…');
    const reply = await call(op,'',file);
    if (op === 'send') record({...reply.file,id:reply.id},false,file.name);
    else showTask(reply,false);
    say(op === 'send'?'对方已校验并接收文件。':'已提交，等待处理。');
    refresh();
  });
}
call('info').then(info=>{
  el('identity').value = info.code;
  el('computeOption').hidden = !info.compute;
  if (info.session) activate(info.peer,info.session);
  setInterval(refresh,900);
}).catch(()=>say('会话已失效，请重新打开协同面板。',true));
