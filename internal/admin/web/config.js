'use strict';
const $ = id => document.getElementById(id);
const sections = {
  ai_gateway: ['AI Gateway', 'Providers, routes and selection rules. Configured providers are not a connectivity check.'],
  mcp_portal: ['MCP Portal', 'Configured access and approval rules. Use Live catalog to check current tool decisions.'],
  catalog: ['Live catalog', 'Current catalog status by portal and server. Identity, policy and action approvals still apply.'],
  auth: ['Identity', 'Configured authentication methods and access rules. Issued and revoked token state is available to admins only.'],
  protection: ['Data controls', 'Content inspection, retention and log delivery settings.'],
  system: ['System', 'Listeners, storage, configuration version and operator interfaces.']
};
const titles = {auto:'Automatic routing',dlp:'DLP',admin_mcp:'Admin MCP',idps:'Identity providers',oidc:'OIDC',mtls:'mTLS',ip_keys:'IP bindings',rpm:'Requests per minute',tpm:'Tokens per minute',sync_interval:'Catalog sync interval',cache_ttl:'Cache TTL',budget_usd:'Budget (USD)',pricing:'Pricing · USD per million tokens',auth_mode:'Authentication',config_portal:'Configuration portal'};
let token='', snapshot, active='ai_gateway', json=false;
const label = key => Object.hasOwn(titles,key) ? titles[key] : key.replaceAll('_',' ').replace(/^./,c=>c.toUpperCase());
const scalar = value => value===true?'Yes':value===false?'No':value==null||value===''?'—':String(value);
const count = value => Object.keys(value||{}).length;
const amount = (n,word) => `${n} ${word}${n===1?'':'s'}`;
function element(tag,text,cls){
  const n=document.createElement(tag);
  if(text!=null)n.textContent=text;
  if(cls)n.className=cls;
  return n;
}
function group(name){
  switch(name){
    case 'protection': return {dlp:snapshot.dlp,telemetry:snapshot.telemetry};
    case 'system': return {server:snapshot.server,storage:snapshot.storage,admin_mcp:snapshot.admin_mcp,version:snapshot.version};
    default:return snapshot[name];
  }
}
function summary(){
  const ai=snapshot.ai_gateway, mcp=snapshot.mcp_portal, tools=snapshot.catalog.filter(t=>t.kind==='tools');
  const data=[['Providers',count(ai.providers),amount(count(ai.models),'catalog model'),'ai_gateway'],['Route aliases',count(ai.routes),`Auto routing ${ai.auto?.enabled?'on':'off'}`,'ai_gateway'],['MCP servers',count(mcp.servers),amount(count(mcp.portals),'portal'),'mcp_portal'],['Approved tools',tools.filter(t=>t.status==='approved').length,`${tools.length} ${tools.length===1?'entry':'entries'} across portals`,'catalog']];
  $('summary').replaceChildren();
  for(const [name,n,detail,section] of data){
    const card=element('button',null,'card');
    card.append(element('span',name),element('strong',n),element('small',detail));
    card.onclick=()=>select(section);
    $('summary').append(card);
  }
}
function fields(obj,depth=0){
  if(obj===null||typeof obj!=='object')return element('span',scalar(obj));
  if(!count(obj))return element('span','None');
  if(Array.isArray(obj)&&obj.every(item=>typeof item!=='object'))return element('span',obj.join(', '));
  const list=element('dl');
  for(const [name,value] of Object.entries(obj)){
    const dt=element('dt',Array.isArray(obj)?`#${+name+1}`:label(name));dt.title=name;
    const dd=element('dd');
    if(value&&typeof value==='object'&&count(value)&&(!Array.isArray(value)||typeof value[0]==='object')){
      const details=element('details');details.open=depth<1&&count(value)<6;
      details.append(element('summary',`${count(value)} ${Array.isArray(value)?'items':'settings'}`),fields(value,depth+1));dd.append(details);
    }else if(name==='synced_at'&&typeof value==='number')dd.textContent=new Date(value*1000).toLocaleString();
    else dd.append(fields(value,depth+1));
    list.append(dt,dd);
  }
  return list;
}
const records=new Set(['providers','routes','models','pricing','policies','servers','portals','tokens','users','clients','idps','sinks','mtls','ip_keys','catalog']);
function description(key,v){
  switch(key){
    case 'providers':return [v.preset||v.type,v.auth_mode,v.base_origin].filter(Boolean).join(' · ');
    case 'routes':return (v.targets||[]).map(t=>`${t.provider}/${t.model}`).join(' · ');
    case 'servers':return [v.transport,v.auth_mode,v.url_origin].filter(Boolean).join(' · ');
    case 'portals':return [v.servers?.join(', '),`Code Mode: ${v.code_mode||'disabled'}`].filter(Boolean).join(' · ');
    case 'catalog':return `${v.portal} / ${v.server} · ${v.kind}`;
    case 'policies':return (v.models||v.tools||[]).join(', ');
    default:return '';
  }
}
function renderGroup(section,key,value,query){
  const panel=element('article',null,'panel');
  const head=element('h3',(query?sections[section][0]+' / ':'')+label(key));panel.append(head);
  const matches=(text,v)=>!query||`${key} ${label(key)} ${text} ${JSON.stringify(v)}`.toLowerCase().includes(query);
  if(records.has(key)){
    let shown=0;
    for(const [name,v] of Object.entries(value||{})){
      const title=Array.isArray(value)?(v.alias||v.name||v.id||v.subject||v.type||`#${+name+1}`):name;
      if(!matches(title,v))continue;
      const details=element('details'),row=element('summary');
      if(key==='catalog')row.append(element('span',v.status,'badge '+v.status));
      row.append(document.createTextNode(title));
      const desc=description(key,v);if(desc)row.append(element('small',desc));
      details.append(row);details.ontoggle=()=>{if(details.open&&details.childElementCount===1)details.append(fields(v));};
      panel.append(details);shown++;
    }
    if(!shown&&query)return null;
    head.append(element('small',shown));
    if(!shown)panel.append(element('p','None configured','empty'));
  }else{
    if(!matches('',value))return null;
    if(typeof value==='object')panel.append(fields(value));else head.append(element('small',scalar(value)));
  }
  return panel;
}
function render(){
  if(!snapshot)return;
  const query=$('search').value.trim().toLowerCase();
  $('title').textContent=query?'Search results':sections[active][0];
  $('hint').textContent=query?'Matching entries and sections across all settings.':sections[active][1];
  $('format').hidden=!!query;
  $('format').textContent=json?'View settings':'View JSON';$('format').setAttribute('aria-pressed',String(json));
  for(const b of $('nav').children)b.setAttribute('aria-current',!query&&active===b.dataset.section?'page':'false');
  const content=$('content');content.replaceChildren();
  if(json&&!query){content.append(element('pre',JSON.stringify(group(active),null,2),'panel'));return;}
  for(const section of query?Object.keys(sections):[active]){
    // Put actionable routing and access settings before advanced defaults.
    const values=section==='catalog'?{catalog:snapshot.catalog}:
      section==='ai_gateway'?{providers:null,routes:null,policies:null,...group(section)}:
      section==='mcp_portal'?{portals:null,servers:null,policies:null,...group(section)}:group(section);
    for(const [key,v] of Object.entries(values)){
      const panel=renderGroup(section,key,v,query);if(panel)content.append(panel);
    }
  }
  if(!content.childElementCount)content.append(element('p','No matching settings. Try a provider, route or tool name.','empty'));
}
function select(name){active=name;json=false;$('search').value='';render();}
function clear(){
  token='';snapshot=null;active='ai_gateway';json=false;
  $('login').reset();$('login').hidden=false;$('workspace').hidden=true;$('logout').hidden=true;
  $('search').value='';$('summary').replaceChildren();$('content').replaceChildren();$('error').hidden=true;
}
let request;
async function load(){
  request?.abort();const current=new AbortController();request=current;
  $('error').hidden=true;$('refresh').disabled=true;$('login').querySelector('button').disabled=true;
  try{
    const response=await fetch('/admin/v1/config',{headers:{Authorization:'Bearer '+token},signal:current.signal,cache:'no-store',credentials:'omit',redirect:'error'});
    if(!response.ok)throw Error([401,403].includes(response.status)?'Use a valid token with config:read or admin scope.':'Could not load configuration. Check the admin listener.');
    const data=await response.json();if(current.signal.aborted)return;
    snapshot=data;summary();render();
    $('updated').textContent='Loaded '+new Date().toLocaleTimeString();
    $('workspace').hidden=false;$('login').hidden=true;$('logout').hidden=false;
  }catch(error){
    if(current.signal.aborted)return;
    clear();$('error').textContent=error.message;$('error').hidden=false;
  }finally{if(request===current){$('refresh').disabled=false;$('login').querySelector('button').disabled=false;}}
}
for(const [name,[title]] of Object.entries(sections)){
  const button=element('button',title);button.dataset.section=name;button.onclick=()=>select(name);$('nav').append(button);
}
$('login').onsubmit=event=>{event.preventDefault();token=$('token').value.trim();$('token').value='';load();};
$('search').oninput=render;
$('format').onclick=()=>{json=!json;render();};
$('refresh').onclick=load;
$('logout').onclick=()=>{request?.abort();clear();};
window.addEventListener('pagehide',()=>{request?.abort();clear();});
