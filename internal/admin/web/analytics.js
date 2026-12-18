'use strict';
const $ = id => document.getElementById(id);
const labels = {provider:'Provider / server',model:'Model',target:'Requested target',identity:'Identity',token_id:'Key ID',app:'Application',gateway:'Gateway',portal:'Portal',tool:'Tool',operation:'Operation',transport:'Transport',policy:'Policy',tier:'Auto tier',profile:'Auto profile',auth_mode:'Upstream auth',issuer:'Issuer',cache:'Cache',status:'Status',error:'Error code',outcome:'Outcome',dlp:'DLP finding',code_mode:'Code Mode',stream:'Stream',approval_mode:'Approval mode',approval_state:'Approval state',approval_id:'Approval ID',usage_source:'Usage source',plane:'Plane'};
$('dimension').add(new Option('Trace ID','trace_id'));
for(const [key,text] of Object.entries(labels)){
  $('group').add(new Option(text,key));
  $('dimension').add(new Option(text,key));
}
let credential='', plane='', filters={}, report, pending;
const num = n => n.toLocaleString();
const usd = n => n.toLocaleString('en-US',{style:'currency',currency:'USD',maximumFractionDigits:6});
const date = t => t ? new Date(t).toLocaleString(undefined,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit'}) : '—';
const ms = n => num(n)+' ms';
const ratio = (x,n) => n ? (x*100/n).toFixed(1)+'%' : '—';
const tokens = m => m.tokens_in+m.tokens_out;
const node = (tag,text,cls) => {
  const el=document.createElement(tag);
  if(text!=null) el.textContent=text;
  if(cls) el.className=cls;
  return el;
};
function note(message=''){
  $('error').textContent=message;
  $('error').hidden=!message;
}
function logout(){
  credential=''; pending?.abort(); report=null;
  $('detail').close(); $('token').value=''; $('live').checked=false;
  // Clear all operator data, including event listeners that hold old rows.
  location.replace(location.pathname);
}
function range(){
  if($('range').value!=='custom'){
    const until=new Date();
    return {until:until.toISOString(),since:new Date(+until-Number($('range').value)*3600000).toISOString()};
  }
  const start=new Date($('from').value), end=new Date($('until').value);
  if(!(start<end)||end-start>31*86400000) throw Error('Choose a start and end up to 31 days apart.');
  return {since:start.toISOString(),until:end.toISOString()};
}
async function load(){
  if(!credential) return;
  pending?.abort(); const controller=new AbortController(); pending=controller;
  note(); $('asof').textContent='Loading…';$('download').disabled=true;
  try {
    const {trace_id,...rest}=filters;
    const query={...range(),trace_id,plane,filters:rest,outcome:$('outcome').value,group_by:$('group').value,rank_by:$('rank').value,include_nested:$('nested').checked,limit:50};
    const response=await fetch('/admin/v1/analytics',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+credential},body:JSON.stringify(query),redirect:'error',credentials:'omit',cache:'no-store',signal:controller.signal});
    if(response.status===401||response.status===403){
      if(!$('workspace').hidden){logout();return;}
      credential='';throw Error('Sign-in failed. Use a valid admin-scoped token for this gateway.');
    }
    if(!response.ok) throw Error('Could not load the report. Try a shorter range or a more specific filter.');
    const data=await response.json();
    if(controller!==pending) return;
    report=data;
    $('login').hidden=true; $('logout').hidden=false; $('workspace').hidden=false;
    $('asof').textContent='Updated '+new Date().toLocaleTimeString();
    render();
  } catch(err) {
    if(controller!==pending)return;
    $('asof').textContent='Not updated';note(err instanceof TypeError?'Connection failed. Check the admin listener.':err.message);
    for(const id of ['cards','groups','graph','events','deliveries','groupNote','legend','point','start','end']) $(id).replaceChildren();
    report=null; $('empty').hidden=true;
  } finally {if(controller===pending)pending=null;}
}
function card(label,value,hint,warn=false){
  const div=node('div',null,'card'+(warn?' warn':''));
  div.append(node('span',label),node('strong',value),node('small',hint));$('cards').append(div);
}
function summary(){
  const m=report.total,prev=report.previous;
  $('cards').replaceChildren();
  $('empty').hidden=m.requests!==0;
  const diff=m.requests-prev.requests;
  card('Activity',num(m.requests),`${diff>0?'+':''}${num(diff)} vs previous period`);
  card('Successful',ratio(m.successful,m.requests),`${m.errors} errors · ${m.denied} denied · ${m.limited} limited`,m.errors>0);
  card('P95 duration',m.requests?ms(m.duration_p95_ms):'—',`P50 ${m.requests?ms(m.duration_p50_ms):'—'} · TTFT ${m.ttft_samples?ms(m.ttft_p50_ms):'—'}`);
  card('Cache hit rate',ratio(m.cache_hits,m.cache_hits+m.cache_misses),`${m.cache_hits} hits · ${m.cache_misses} misses`);
  if(plane!=='mcp_portal'){
    card('Model spend',usd(m.cost_usd),tokens(m)?`${usd(m.cost_usd*1e6/tokens(m))} / 1M tokens`:'No token usage');
    card('Tokens',num(tokens(m)),`${num(m.tokens_in)} in · ${num(m.tokens_out)} out`);
    if(plane==='ai_gateway'){
      card('AI routing',num(m.fallbacks)+' fallback'+(m.fallbacks===1?'':'s'),`${m.attempts} attempts · ${usd(m.estimated_savings_usd)} estimated savings`);
      card('Token details',num(m.cached_tokens)+' cached',`${num(m.reasoning_tokens)} reasoning · ${m.streams} streams`);
    }
  }
  if(plane!=='ai_gateway'){
    card('MCP tool calls',num(m.tool_calls),`${m.code_mode} Code Mode events · ${m.pending} review requests`);
    if(plane==='mcp_portal')card('Human review requests',num(m.pending),'Historical attempts, not an inbox');
  }
  if(plane==='mcp_portal')card('Nested tool calls',$('nested').checked?num(m.nested):'Excluded','Inside Code Mode executions');
  if(plane!=='ai_gateway')card('DLP findings',num(m.dlp),`${m.blocked} blocked events`,m.blocked>0);
}
function chart(){
  if(!report)return;
  const key=$('metric').value,values=report.series.map(m=>key==='tokens'?tokens(m):m[key]);
  const peak=Math.max(...values)||1;
  const legend=$('legend');legend.replaceChildren();
  if(key==='requests')legend.append(node('i',null,'ai'),'AI Gateway',node('i',null,'mcp'),'MCP Portal');
  const format=n=>key==='cost_usd'?usd(n):key.endsWith('_ms')?ms(n):num(n);
  $('graph').replaceChildren();
  $('start').textContent=date(report.since);$('end').textContent=date(report.until);$('point').textContent='Peak '+format(Math.max(...values));
  report.series.forEach((m,i)=>{
    const bin=node('button',null,'bin');
    const label=date(m.start)+' · '+(key==='requests'?`${m.ai} AI / ${m.mcp} MCP`:format(values[i]));
    bin.title=label;bin.setAttribute('aria-label',label);
    bin.onclick=bin.onfocus=bin.onmouseenter=()=>{$('point').textContent=label;};
    function segment(n,cls){if(n>0){const bar=node('span',null,cls);bar.style.height=(100*n/peak)+'%';bin.append(bar);}}
    if(key==='requests'){segment(m.ai,'ai');segment(m.mcp,'mcp');}else segment(values[i],'ai');
    $('graph').append(bin);
  });
}
function table(id,headers,rows){
  const area=$(id);area.replaceChildren();
  if(!rows.length){area.append(node('p',id==='deliveries'?'No export sinks configured. Audit history is stored locally.':'No matching records.'));return;}
  const t=node('table'),head=t.createTHead().insertRow();
  for(const h of headers)head.append(node('th',h));
  const body=t.createTBody();
  for(const [cells,click] of rows){
    const row=body.insertRow();
    if(click){row.className='clickable';row.onclick=click;}
    cells.forEach((v,i)=>{
      const td=row.insertCell();
      if(v instanceof Node)td.append(v);
      else if(i===0&&click)td.append(node('button',v));
      else td.textContent=v;
      td.title=td.textContent;
    });
  }
  area.append(t);
}
function breakdown(){
  const key=report.group_by;
  table('groups',[labels[key],'Events','Spend','Input','Output','P95','P50 TTFT','Hits','DLP','Errors','Denied','Blocked','Limited','Review requests'],report.groups.map(g=>[
    [g.key||'Not recorded',num(g.requests),usd(g.cost_usd),num(g.tokens_in),num(g.tokens_out),ms(g.duration_p95_ms),g.ttft_samples?ms(g.ttft_p50_ms):'—',g.cache_hits,g.dlp,g.errors,g.denied,g.blocked,g.limited,g.pending],
    ()=>filter(key,g.key)
  ]));
  $('groupNote').textContent=`${report.groups.length} of ${report.group_count} groups · Select a row to filter · CSV includes displayed groups`;
  $('download').disabled=!report.groups.length;
}
function showEvent(e){
  const what=e.tool||e.actual_model||e.requested_target||e.operation||'request';
  $('description').textContent=`${e.identity||'Unknown caller'} · ${what} · ${e.outcome} (${e.status})${e.error_code?' · '+e.error_code:''}`;
  $('metadata').textContent=JSON.stringify(e,null,2);
  $('trace').onclick=()=>{$('detail').close();reset(false);$('nested').checked=true;filter('trace_id',e.trace_id);};
  $('detail').showModal();
}
function render(){
  summary();chart();breakdown();
  table('events',['Time','Plane','Caller','Operation','Target','Provider / server','Outcome','Duration','Spend'],report.recent.map(e=>[
    [date(e.time),e.plane==='ai_gateway'?'AI':'MCP',e.identity||'—',e.operation||'—',e.tool||e.actual_model||e.requested_target||'—',e.actual_provider_or_server||'—',node('span',e.outcome,'badge '+e.outcome),ms(e.duration_ms),usd(e.cost_usd)],()=>showEvent(e)
  ]));
  table('deliveries',['Sink','Queued','Delivered','Retries','Failed','Dropped','Last HTTP','Last success','Last failure'],report.deliveries.map(d=>[[`${d.index} · ${d.type}`,d.queued,d.delivered,d.retries,d.failed,d.dropped,d.last_status||'—',date(d.last_success),date(d.last_failure)]]));
  $('chips').replaceChildren();
  for(const [k,v] of Object.entries(filters)){
    const button=node('button',`${labels[k]||'Trace ID'}: ${v||'Not recorded'} ×`);
    button.onclick=()=>{delete filters[k];load();};$('chips').append(button);
  }
}
function filter(k,v){filters[k]=v;load();}
function setPlane(name){
  plane=name;
  for(const b of $('planes').children)b.setAttribute('aria-pressed',String(b.dataset.plane===plane));
  $('group').value=plane==='mcp_portal'?'tool':plane==='ai_gateway'?'model':'provider';
}
function reset(dates){
  filters={};$('value').value='';$('outcome').value='';$('nested').checked=false;setPlane('');
  if(dates){$('custom').hidden=true;$('range').value='24';$('metric').value='requests';$('rank').value='requests';}
}
$('download').onclick=()=>{
  if(!report?.groups.length)return;
  const columns=Object.keys(report.groups[0]);
  function cell(v){let s=String(v);if(typeof v==='string'&&/^[\s]*[=+@-]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"';}
  const csv=[columns.join(','),...report.groups.map(g=>columns.map(k=>cell(g[k])).join(','))].join('\r\n');
  const url=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}));
  const link=node('a');link.href=url;link.download=`gateway-${report.group_by}.csv`;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
};
$('login').onsubmit=e=>{e.preventDefault();credential=$('token').value.trim();$('token').value='';load();};
$('filters').onsubmit=e=>{e.preventDefault();filter($('dimension').value,$('value').value.trim());$('value').value='';};
$('range').onchange=()=>{$('custom').hidden=$('range').value!=='custom';if($('custom').hidden)load();};
for(const b of $('planes').children)b.onclick=()=>{setPlane(b.dataset.plane);load();};
for(const id of ['group','rank','nested','outcome'])$(id).onchange=load;
$('metric').onchange=chart;
$('clear').onclick=()=>{reset(true);load();};
$('refresh').onclick=$('apply').onclick=load;
$('logout').onclick=logout;
$('close').onclick=()=>$('detail').close();
setInterval(()=>{if(credential&&$('live').checked&&!document.hidden&&!pending&&!$('detail').open)load();},30000);
