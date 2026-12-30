'use strict'
const by = id => document.getElementById(id)
const make = (tag, text, cls) => {
  const node=document.createElement(tag)
  if (text !== undefined) node.textContent=text
  if (cls) node.className=cls
  return node
}
const fmt = n => n.toLocaleString('zh-CN')
const utc = n => n==null ? '—' : new Date(n).toISOString().slice(0,19).replace('T',' ')
const labels={
  open:'预扣中',expired:'超时释放',released:'主动释放',revoked:'已撤回',frozen:'风险冻结',
  waiting:'待同意',approved:'审批通过',pending:'待审批',consent:'协议同意',approve:'业务审批',
  revoke:'撤回同意',freeze:'冻结',thaw:'解冻',reserve:'预扣',release:'释放',expire:'到期'
}
const tone = s => ['frozen','freeze','revoked','revoke'].includes(s)?'rust':
  ['waiting','pending','open'].includes(s)?'amber':['expire','expired'].includes(s)?'blue':'green'
const actor = name => ({gateway:'测试网关',risk:'风控',clock:'到期任务',approver:'审批员'})[name] || name
const amounts = ['可用积分','预扣积分','冻结积分']
const colors={green:'#159766',amber:'#d9972f',blue:'#5883b8',rust:'#c06443'}
const mark=code=>make('span',undefined,'dot '+code)
let key='',tab='holds',data=null,report=null,page=0,filtered=[],session=0
const error=message=>{by('error').textContent=message;by('error').hidden=!message}
function logout(){
  session++
  key='';data=null;report=null;filtered=[]
  by('login').reset()
  by('file').value=''
  by('login').hidden=false
  by('panel').hidden=by('logout').hidden=true
  by('detail').close()
  for (const id of ['grid','report','facts','figures','legend','ring','strip']) by(id).replaceChildren()
  error('')
  by('token').focus()
}
async function request(path,body){
  const generation=session
  const options={headers:{Authorization:'Bearer '+key}}
  if(body){options.method='POST';options.headers['Content-Type']='application/json';options.body=JSON.stringify(body)}
  const res=await fetch(path,options)
  const result=await res.json().catch(()=>null)
  if(generation!==session)throw Error('会话已结束')
  if(res.status===401||res.status===403){logout();throw Error('请使用本次演练的 viewer 凭证。')}
  if(!res.ok||!result) throw Error('无法核对，请检查输入文件或服务状态。 '+(result?.error||res.status))
  return result
}
async function task(button,work){
  error('');button.disabled=true
  try{await work()}catch(e){error(e.message);by('error').scrollIntoView({block:'nearest'})}
  finally{button.disabled=false}
}
function svg(tag,props){
  const el=document.createElementNS('http://www.w3.org/2000/svg',tag)
  for(const [name,value] of Object.entries(props))el.setAttribute(name,value)
  return el
}
function summary(){
  const accounts=data.accounts
  by('asof').textContent='本机测试账本   ·   '+utc(data.at)+' UTC'
  const nums=['available','hold','locked'].map(k=>accounts.reduce((sum,a)=>sum+(k==='locked'?(a.frozen?a.balance:0):a[k]),0))
  const total=nums.reduce((a,b)=>a+b,0)
  for (const id of ['figures','strip','ring','legend']) by(id).replaceChildren()
  let x=0
  nums.forEach((n,i)=>{
    const code=['green','amber','rust'][i]
    const box=make('div')
    box.append(mark(code),amounts[i],make('b',fmt(n)))
    by('figures').append(box)
    const width=1000*n/(total||1)
    by('strip').append(svg('rect',{x,y:0,width,height:8,fill:colors[code]}))
    x+=width
  })
  const count=data.holds.length
  by('num').textContent='共 '+count+' 笔'
  const ring=by('ring')
  const base={cx:22,cy:22,r:17,fill:'none','stroke-width':6,pathLength:100}
  ring.append(svg('circle',{...base,stroke:'#edf2ef'}))
  let at=0
  for(const [title,states,code] of [['主动释放',['released'],'green'],['超时释放',['expired'],'blue'],['冻结或撤回',['frozen','revoked'],'rust'],['预扣中',['open'],'amber']]){
    const n=data.holds.filter(r=>states.includes(r.status)).length
    const size=100*n/(count||1)
    if(n) ring.append(svg('circle',{...base,stroke:colors[code],'stroke-dasharray':size+' '+(100-size),'stroke-dashoffset':-at}))
    const line=make('div');line.append(mark(code),title,make('b',n))
    by('legend').append(line);at+=size
  }
}
const accountStatus=a=>a.frozen?'frozen':a.approval?'approved':a.consent?'pending':'waiting'
function showDetail(row){
  const entries=by('facts');entries.replaceChildren()
  function field(label,value){entries.append(make('dt',label),make('dd',value??'—'))}
  by('heading').textContent=({holds:'预扣详情',events:'存证详情',accounts:'账户详情'})[tab]
  if(tab==='holds'){
    field('追踪号',row.trace);field('账户',row.account);field('金额',row.points)
    field('审批序号',row.approval);field('预扣时间',utc(row.start));field('到期时间',utc(row.expires))
    field('释放时间',utc(row.closed));field('状态',labels[row.status])
  }else if(tab==='accounts'){
    field('账户',row.account);field('总积分',row.balance);field('可用',row.available)
    field('预扣',row.hold);field('冻结工单',row.frozen);field('同意序号',row.consent);field('审批序号',row.approval)
  }else{
    const e=row.event
    field('事件序号',e.seq);field('操作时间',utc(e.at));field('账户',e.account);field('操作人',actor(e.actor))
    field('操作',labels[e.command.op])
    for(const [name,title] of Object.entries({case_id:'冻结工单',digest:'协议摘要',consent:'同意序号',trace:'追踪号',points:'积分',approval:'审批序号'})){
      if(name in e.command)field(title,e.command[name])
    }
    field('前序校验码',e.prev);field('记录校验码',row.mac)
  }
  by('detail').showModal()
}
function grid(head,rows,source){
  const root=by('grid');root.replaceChildren()
  if(!rows.length){root.append(make('div','没有符合条件的记录','empty'));return}
  const table=make('table'),thead=table.createTHead().insertRow(),tbody=table.createTBody()
  head.forEach(h=>thead.append(make('th',h)))
  rows.forEach((cells,i)=>{
    const tr=tbody.insertRow()
    cells.forEach((v,j)=>{
      const td=tr.insertCell();td.dataset.name=head[j]
      if(v instanceof Node)td.append(v)
      else td.textContent=v
    })
    if(source){
      const btn=make('button','详情','link')
      btn.onclick=()=>showDetail(source[i]);tr.insertCell().append(btn)
    }
  })
  root.append(table)
}
const reasons={statement_mismatch:'逐笔核对差异',missing_statement:'对账单缺失',extra_statement:'对账单多余',duplicate_statement:'对账单重复',
  unclosed_hold:'预扣未关闭',carry_invalid:'跨日证据失效',no_rated_traffic:'没有可计价交付',trace_reused_in_window:'跨日追踪号重复',
  rate_version_changed:'同版本费率变更',invalid_delivery:'交付证据异常',limit:'额度不足',over_hold:'交付金额超过预扣',unverified_path:'未核验的出口',
  no_events:'缺少事件',invalid_or_duplicate_trace:'追踪号无效或重复',ineligible:'缺少授权',unmatched_close:'关闭事件无对应预扣',
  partial_delivery_needs_review:'部分交付待核验',unmatched_dispute:'异议未关联',disputed:'异议待复核',duplicate_dispute:'重复异议'}
const fields={country:'地区',exit:'出口',epoch:'代次',evidence:'证据',rate_version:'费率版本',hold:'预扣',debit:'消费积分',credit:'供给积分',fee:'平台差额',release:'释放积分',rated_bytes:'计价字节'}
function reviewView(){
  const wrap=by('report');wrap.replaceChildren();by('grid').replaceChildren()
  if(!report){
    wrap.append(make('h2','核对独立对账单'),make('p','选择单日 JSON 文件，或按日期顺序合并为七日数组。文件只发往本机服务，最大 8 MiB。'))
    const sample=make('button','试用单日样本');sample.id='sample'
    sample.onclick=()=>task(sample,async()=>runReview(await (await fetch('/sample.json')).json()))
    wrap.append(sample);return
  }
  wrap.append(make('span',report.status==='matched'?'核对一致':'需复核','pill '+(report.status==='matched'?'green':'rust')))
  const rows=[]
  for(const day of report.days||[report]){
    const date=utc(day.day_start_ms).slice(0,10)
    const issues=Object.entries(day.issues).map(([k,n])=>(reasons[k]||k)+' × '+n)
    if(issues.length)wrap.append(make('p',date+' · '+issues.join('，')))
    for(const diff of day.differences.slice(0,50)){
      if(!diff.fields)wrap.append(make('p',diff.trace+' · '+reasons[diff.reason]))
      for(const [k,[expected,actual]] of Object.entries(diff.fields||{})){
        wrap.append(make('p',diff.trace+' · '+(fields[k]||k)+' · 试算 '+expected+' / 对账单 '+actual))
      }
    }
    if(day.differences.length>50)wrap.append(make('p','仅显示前 50 条差异，完整清单请导出报告。'))
    for(const [cc,r] of Object.entries(day.regions)){
      rows.push([date,cc,r.fulfilled+' / '+r.requests,fmt(r.consumer_points),fmt(r.provider_points),
        (r.exit_ms/3600000).toFixed(2),day.carry_in??0,day.carry_out??0,r.complaints])
    }
  }
  if(report.open_holds)for(const [id,n] of Object.entries(report.open_holds))wrap.append(make('p','未释放预扣 · '+id+' · '+n+' 分'))
  const save=make('button','导出核对报告');save.onclick=()=>download(report)
  wrap.append(document.createElement('br'),save)
  grid(['日期','地区','交付 / 请求','消费','供给','出口小时','转入','转出','异议'],rows)
}
async function runReview(input){
  report=await request('/api/review',input);switchTab('report')
}
function download(value){
  const a=make('a')
  a.download='mewedge-'+tab+'.json'
  a.href=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'}))
  a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}
const meta={
  holds:{head:['追踪号','测试账户','预扣积分','预扣时间','释放时间','状态'],status:r=>r.status,
    cells:r=>[r.trace,r.account,fmt(r.points),utc(r.start),utc(r.closed)]},
  accounts:{head:['测试账户','总积分','可用积分','预扣积分','冻结工单','状态'],status:accountStatus,
    cells:r=>[r.account,fmt(r.balance),fmt(r.available),fmt(r.hold),r.frozen||'—']},
  events:{head:['序号','测试账户','记录时间','操作人','关联编号','操作'],status:r=>r.event.command.op,
    cells:({event:e})=>['#'+e.seq,e.account,utc(e.at),actor(e.actor),e.command.trace||e.command.case_id||e.command.consent||'—']}
}
function draw(){
  const result=tab==='report'
  by('filters').hidden=by('pages').hidden=result;by('report').hidden=!result
  if(result){reviewView();return}
  const m=meta[tab],q=by('query').value.toLowerCase().trim(),filter=by('status').value
  filtered=data[tab].filter(r=>(!filter||filter===m.status(r))&&m.cells(r).join(' ').toLowerCase().includes(q))
  const n=filtered.length
  page=Math.max(0,Math.min(page,Math.ceil(n/10)-1))
  const part=filtered.slice(page*10,page*10+10)
  const rows=part.map(r=>[...m.cells(r),make('span',labels[m.status(r)],'pill '+tone(m.status(r)))])
  grid([...m.head,'操作详情'],rows,part)
  by('count').textContent='共 '+n+' 条  ·  '+(page+1)+' / '+Math.max(1,Math.ceil(n/10))+' 页'
  by('prev').disabled=!page;by('next').disabled=(page+1)*10>=n;by('export').disabled=!n
}
function switchTab(name){
  tab=name;page=0
  document.querySelectorAll('[data-tab]').forEach(btn=>btn.setAttribute('aria-pressed',String(btn.dataset.tab===tab)))
  by('query').value=''
  by('status').replaceChildren(new Option('全部状态',''))
  if(tab!=='report')for(const s of new Set(data[tab].map(meta[tab].status)))by('status').add(new Option(labels[s],s))
  draw()
}
async function load(){
  data=await request('/api/overview')
  by('login').hidden=true;by('panel').hidden=by('logout').hidden=false
  by('token').value='';summary();switchTab(tab)
}
by('login').onsubmit=e=>{
  e.preventDefault();key=by('token').value.trim();tab='holds'
  task(e.submitter||by('login').querySelector('button'),load)
}
by('logout').onclick=logout
by('reload').onclick=e=>task(e.currentTarget,load)
by('upload').onclick=()=>by('file').click()
by('file').onchange=()=>task(by('upload'),async()=>{
  const file=by('file').files[0];by('file').value=''
  if(!file)return
  if(file.size>8388608)throw Error('文件超过 8 MiB。')
  report=null;switchTab('report')
  let value
  try{value=JSON.parse(await file.text())}catch{throw Error('无法解析 JSON 文件。')}
  await runReview(value)
})
by('export').onclick=()=>download(filtered)
by('prev').onclick=()=>{page--;draw()}
by('next').onclick=()=>{page++;draw()}
by('query').oninput=by('status').onchange=()=>{page=0;draw()}
document.querySelectorAll('[data-tab]').forEach(btn=>btn.onclick=()=>switchTab(btn.dataset.tab))
