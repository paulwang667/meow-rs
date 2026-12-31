// Optional owner-only thumbnail trial. The controller exchanges session descriptions only.
resetCompute = (function () {
  const el = name => $("compute-" + name);
  const mib = 1024 * 1024, chunk = 16384;
  const hint = text => { el("status").textContent = text; };
  const show = (key, visible) => { el(key).hidden = !visible; };
  const urls = [];
  let live = null;

  // Fixed local worker. Never interpret data from a peer as a script or a URL.
  function thumbnailWorker() {
    function dimensions(data) {
      const v = new DataView(data);
      if (v.getUint32(0) === 0x89504e47 && v.getUint32(4) === 0x0d0a1a0a &&
          v.getUint32(12) === 0x49484452) return [v.getUint32(16),v.getUint32(20)];
      if (v.getUint16(0) !== 0xffd8) throw Error();
      for (let p=2; p+9<data.byteLength;) {
        if (v.getUint8(p++) !== 255) break;
        const marker = v.getUint8(p++), length = v.getUint16(p);
        if (length<2 || marker===0xda) break;
        if ([0xc0,0xc1,0xc2].includes(marker)) return [v.getUint16(p+5),v.getUint16(p+3)];
        p += length;
      }
      throw Error();
    }
    self.onmessage = async ({data}) => {
      try {
        const [w,h] = dimensions(data);
        if (!w || !h || w*h > 16000000 || Math.max(w,h)>16384) throw Error();
        const image = await createImageBitmap(new Blob([data]));
        if (image.width*image.height !== w*h) throw Error();
        const scale = Math.min(1,320/Math.max(w,h));
        const canvas = new OffscreenCanvas(Math.max(1,Math.round(image.width*scale)),
                                           Math.max(1,Math.round(image.height*scale)));
        const ctx = canvas.getContext("2d");
        ctx.fillStyle = "#ffffff";
        ctx.fillRect(0,0,canvas.width,canvas.height);
        ctx.drawImage(image,0,0,canvas.width,canvas.height);
        image.close();
        const result = await (await canvas.convertToBlob({type:"image/jpeg",quality:0.82})).arrayBuffer();
        self.postMessage(result,[result]);
      } catch (_) { self.postMessage(null); }
    };
  }

  function clearResults() {
    urls.splice(0).forEach(url => URL.revokeObjectURL(url));
    el("results").replaceChildren();
    show("clear",false);
  }

  function signal(data) {
    return accountApi(accountPath("private-compute"),{method:"POST",body:data});
  }

  function reset(text="", keep=false) {
    const s = live;
    live = null;
    if (s) {
      clearTimeout(s.timer);
      clearTimeout(s.deadline);
      clearTimeout(s.watchdog);
      if (s.worker) s.worker.terminate();
      if (s.channel) s.channel.close();
      s.peer.close();
      if (s.code && state.token) signal({action:"stop",code:s.code}).catch(()=>{});
    }
    if (!keep) clearResults();
    el("pin").value = el("files").value = el("code").textContent = "";
    for (const key of ["code","approve","select","stop"]) show(key,false);
    show("setup",true);
    hint(text);
  }

  function fail(s, reason="连接中断或授权已失效，请重新配对。") {
    if (s===live) reset(reason);
  }
  function check(ok) { if (!ok) throw Error(); }

  async function sendBytes(s,buf) {
    const c=s.channel;
    for(let pos=0;pos<buf.byteLength;pos+=chunk){
      while(live===s && c.bufferedAmount>256*1024) await new Promise(done=>setTimeout(done,10));
      check(s===live && c.readyState==="open");
      c.send(buf.slice(pos,pos+chunk));
    }
  }

  function sendFile(s) {
    const index=s.index;
    s.phase="result";
    hint("电脑正在处理第 "+(index+1)+" / "+s.sizes.length+" 张");
    s.files[index].arrayBuffer().then(buf=>sendBytes(s,buf)).catch(()=>fail(s));
  }

  function receive(s,data) {
    if (s!==live) return;
    if (s.phase==="batch") {
      check(typeof data==="string" && data.length<=128);
      const sizes=JSON.parse(data);
      check(Array.isArray(sizes) && sizes.length>0 && sizes.length<=8 &&
        sizes.every(n=>Number.isSafeInteger(n) && n>0 && n<=4*mib));
      const total=sizes.reduce((a,b)=>a+b,0);
      check(total<=12*mib);
      s.sizes=sizes;
      s.phase="approval";
      hint("本人设备请求生成 "+sizes.length+" 张缩略图，共 "+(total/mib).toFixed(2)+" MiB。仅在此页面处理本批原图。");
      show("approve",true);
    } else if (s.phase==="pending") {
      check(data==="approved");
      sendFile(s);
    } else if (s.phase==="result") {
      check(typeof data==="string" && /^[1-9][0-9]{0,5}$/.test(data) && Number(data)<=512*1024);
      s.expected=Number(data);
      s.phase="bytes";
    } else if (s.phase==="bytes") {
      check(data instanceof ArrayBuffer && data.byteLength>0 && data.byteLength<=chunk);
      const size=s.host?s.sizes[s.index]:s.expected;
      check(data.byteLength===Math.min(chunk,size-s.offset));
      if (!s.offset) s.buffer=new Uint8Array(size);
      s.buffer.set(new Uint8Array(data),s.offset);
      s.offset+=data.byteLength;
      if(s.offset<size) return;
      const buf=s.buffer.buffer;
      s.offset=0;
      s.buffer=null;
      if(s.host) {
        s.phase="working";
        hint("本机正在处理第 "+(s.index+1)+" / "+s.sizes.length+" 张");
        s.worker.postMessage(buf,[buf]);
      } else {
        check(new DataView(buf).getUint16(0)===0xffd8);
        const image=new Image(), link=document.createElement("a");
        link.href=image.src=URL.createObjectURL(new Blob([buf],{type:"image/jpeg"}));
        urls.push(link.href);
        image.alt="缩略图 "+(s.index+1);
        link.download="thumbnail-"+(++s.index)+".jpg";
        link.append(image,"下载第 "+s.index+" 张");
        el("results").append(link);
        if(s.index<s.sizes.length) sendFile(s);
        else {
          reset("已完成 "+s.index+" 张。连接已关闭，请在离开前下载。",true);
          show("clear",true);
        }
      }
    } else throw Error();
  }

  function attach(s,channel) {
    if(s!==live || s.channel || channel.label!=="thumbnail-v1") return channel.close();
    s.channel=channel;
    channel.binaryType="arraybuffer";
    channel.onmessage=e=>{try {receive(s,e.data);} catch(_){fail(s,"文件格式或传输数据不符合要求，已停止。");}};
    channel.onclose=()=>fail(s,s.phase==="sent"?"已完成本批处理，连接已关闭。":"对端已停止或连接已断开。");
    channel.onerror=()=>fail(s);
    channel.onopen=()=>{
      if(s!==live) return;
      show("code",false);
      el("code").textContent="";
      s.phase=s.host?"batch":"select";
      show("select",!s.host);
      hint(s.host?"本人设备已连接，等待确认照片数量。":"电脑已连接。仅发送本次选中的原图。");
    };
  }

  async function describe(s,desc) {
    await s.peer.setLocalDescription(desc);
    const limit=Date.now()+6000;
    while(s.peer.iceGatheringState!=="complete") {
      check(live===s && Date.now()<limit);
      await new Promise(done=>setTimeout(done,80));
    }
    check(live===s);
    return s.peer.localDescription.sdp;
  }

  async function poll(s) {
    if(live!==s) return;
    try {
      s.watchdog=setTimeout(()=>fail(s),12000);
      const res=await signal({action:"poll",code:s.code});
      clearTimeout(s.watchdog);
      if(live!==s) return;
      if(s.host && res.answer && !s.peer.remoteDescription)
        await s.peer.setRemoteDescription({type:"answer",sdp:res.answer});
      if(live===s) s.timer=setTimeout(()=>poll(s),s.channel?.readyState==="open"?5000:900);
    } catch (_) { fail(s); }
  }

  async function start(host) {
    if(live) return;
    const pin=el("pin").value.trim();
    if(!host && !/^[0-9]{10}$/.test(pin)) return hint("请输入电脑显示的 10 位协同码。");
    if(!window.isSecureContext || !window.RTCPeerConnection ||
      (host && (!window.OffscreenCanvas || !window.Worker || !window.createImageBitmap)))
      return hint("当前浏览器不支持安全直连或本机处理，请使用支持该功能的 HTTPS 浏览器。");
    reset();
    show("setup",false);
    show("stop",true);
    hint("正在建立直连，请保持两端页面打开…");
    let peer;
    try { peer=new RTCPeerConnection({iceServers:[]}); }
    catch (_) { return reset("当前环境不允许直连。"); }
    const s=live={host,index:0,offset:0,phase:"connecting",peer};
    s.deadline=setTimeout(()=>fail(s,"本次协同已超时，请重新连接。"),600000);
    s.peer.onconnectionstatechange=()=>{if(["disconnected","failed"].includes(s.peer.connectionState))fail(s);};
    try {
      if(host) {
        attach(s,s.peer.createDataChannel("thumbnail-v1"));
        const offer=await describe(s,await s.peer.createOffer());
        const {code}=await signal({action:"open",consent:"thumbnail-v1",offer});
        if(s!==live) return;
        s.code=code;
        el("code").textContent=code;
        show("code",true);
        hint("在本人手机上输入下方协同码，2 分钟内有效，仅可使用一次。");
      } else {
        const {offer}=await signal({action:"join",consent:"thumbnail-v1",code:pin});
        if(s!==live)return;
        s.code=pin;
        s.peer.ondatachannel=e=>attach(s,e.channel);
        await s.peer.setRemoteDescription({type:"offer",sdp:offer});
        const answer=await describe(s,await s.peer.createAnswer());
        await signal({action:"answer",code:pin,answer});
      }
      poll(s);
    } catch (_) {fail(s,"无法连接。请检查是否同一账号、协同码有效且处于可直连网络。");}
  }

  el("host").onclick=()=>start(true);
  el("join").onclick=()=>start(false);
  el("stop").onclick=()=>reset("已停止协同并清除本次数据。");
  el("clear").onclick=()=>reset();
  el("send").onclick=()=>{
    const s=live;
    if(!s || s.phase!=="select")return;
    const files=Array.from(el("files").files);
    if(!files.length || files.length>8 || files.some(f=>!["image/png","image/jpeg"].includes(f.type) || !f.size || f.size>4*mib) ||
       files.reduce((n,f)=>n+f.size,0)>12*mib) return hint("请选择 1–8 张符合格式和大小限制的照片。");
    s.files=files;
    s.sizes=files.map(f=>f.size);
    s.phase="pending";
    show("select",false);
    hint("等待电脑确认，原图尚未发送。");
    try {s.channel.send(JSON.stringify(s.sizes));} catch(_){fail(s);}
  };
  el("approve").onclick=()=>{
    const s=live;
    if(!s || s.phase!=="approval")return;
    show("approve",false);
    try {
      const url=URL.createObjectURL(new Blob(["("+thumbnailWorker.toString()+")()"],{type:"text/javascript"}));
      try {s.worker=new Worker(url);} finally {URL.revokeObjectURL(url);}
      s.worker.onerror=()=>fail(s,"本机无法处理，已停止协同。");
      s.worker.onmessage=async ({data})=>{
        if(s!==live)return;
        if(!data)return fail(s,"图片格式无效或尺寸超限，已停止协同。");
        try {
          s.channel.send(String(data.byteLength));
          await sendBytes(s,data);
          if(s!==live)return;
          s.phase=++s.index===s.sizes.length?"sent":"bytes";
          hint("已处理 "+s.index+" / "+s.sizes.length+" 张");
        } catch(_){fail(s);}
      };
      s.phase="bytes";
      hint("已同意，等待原图传输。");
      s.channel.send("approved");
    } catch(_){fail(s);}
  };
  $("compute").addEventListener("toggle",()=>{
    if (!$("compute").open && live) reset("已停止协同。");
  });
  window.addEventListener("pagehide",()=>reset());
  return reset;
})();
