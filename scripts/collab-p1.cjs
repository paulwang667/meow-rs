// Explicit P1 smoke. No synthetic account, reverse port or server tunnel.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const origin = 'https://cp.ai4opc.com.cn';
const api = origin + '/api/v1/account/';

module.exports = async function p1(browser) {
  if (process.env.COLLAB_P1 !== 'paired-owner' || process.env.COLLAB_FIXTURE ||
      process.env.COLLAB_PILOT_PORT || process.env.COLLAB_RESTART !== '1')
    throw Error('select only P1 with isolated restart profiles');
  const mac = JSON.parse(fs.readFileSync(path.join(os.homedir(), '.meow', 'edge.json')));
  if (new URL(mac.controller_url).origin !== origin || !/^dev-[a-f0-9]+$/.test(mac.device_token))
    throw Error('no local P1 device');
  const pages = [];
  async function login() {
    const page = await browser.newPage();
    page.setDefaultTimeout(25000);
    await page.route('**/*', route => new URL(route.request().url()).origin === origin ?
      route.continue() : route.abort());
    const shell = await page.goto(origin+'/portal/collab');
    if (!shell.ok() || page.url() !== origin+'/portal/collab') throw Error('unexpected portal');
    const response = await page.request.post(api+'pairing-codes', {
      headers:{Authorization:'Bearer '+mac.device_token},data:{},maxRedirects:0,timeout:15000
    }).catch(()=>{throw Error('pairing request failed')});
    if(!response.ok())throw Error('device pairing refused '+response.status());
    const {pairing_code} = await response.json();
    if(!/^pair-[a-f0-9]+$/.test(pairing_code))throw Error('pairing code missing');
    pages.push(page);
    await page.fill('#gate-token',pairing_code);
    const [paired] = await Promise.all([
      page.waitForResponse(api+'pair'),page.click('#gate-form button[type=submit]')
    ]);
    if(!paired.ok())throw Error('portal pairing refused '+paired.status());
    const session=await paired.json();
    if(session.owner_id!==mac.owner_id || session.must_accept_terms)
      throw Error('check account owner and terms');
    await page.click('[role=tab][data-tab=devices]');
    await page.click('#collab-directory summary');
    return page;
  }
  async function ticket(page) {
    const [res]=await Promise.all([page.waitForResponse(api+'collab-directory'),page.click('#issue-collab')]);
    if(!res.ok())throw Error('P1 directory ticket failed '+res.status());
    await page.waitForFunction(()=>/^link-[a-f0-9]{48}$/.test(document.querySelector('#collab-code').textContent));
    return page.textContent('#collab-code');
  }
  async function close() {
    const results=await Promise.allSettled(pages.map(async page=>{
      const old=await page.evaluate(()=>sessionStorage.getItem('meow-portal-token'));
      const options={headers:{Authorization:'Bearer '+old},maxRedirects:0,timeout:12000};
      for(let i=0;i<3;i++){
        try{
          const res=await page.request.post(api+'logout',{headers:{Origin:origin},maxRedirects:0,timeout:12000});
          if(!res.ok())continue;
          if(!old)return;
          const check=await page.request.get(api+'sessions',options);
          if(check.status()===401)return;
          if(!check.ok())continue;
          const current=(await check.json()).sessions.find(s=>s.current && !s.revoked);
          if(current)await page.request.delete(api+'sessions/'+encodeURIComponent(current.session_id),options);
        }catch{ /* Recheck only this isolated session on the next attempt. */ }
      }
      throw Error('access not revoked');
    }));
    if(results.some(r=>r.status==='rejected'))throw Error('verify pilot session revocation');
    console.log('P1 portal sessions revoked', pages.length);
  }
  try {
    await login();
    await login();
    const tickets=await Promise.all(pages.map(ticket));
    console.log('P1 browser pairing and owner confirmed, two scoped tickets');
    return {tickets,origins:[origin,origin],close,async renew(){
      this.tickets=await Promise.all(pages.map(ticket));
    }};
  } catch(e) {await close();throw e;}
};
