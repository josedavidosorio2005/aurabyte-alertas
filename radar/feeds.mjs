export const feeds = ['CISA KEV', 'GitHub Advisory Database', 'NVD'];
const [KEV, GH, NVD] = feeds;
const minute = 60_000;
const day = 86_400_000;
const clean = (value, max) => String(value || '').replace(/\s+/g, ' ').trim().slice(0, max);
const iso = v => new Date(/T.*[0-9]$/.test(v) ? v+'Z' : v).toISOString();
const valid = /^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]{14})$/i;
const severity = n => ['critical','high','medium','low'].includes(n?.toLowerCase()) ? n.toLowerCase() : 'unknown';
export function normalize(source, input) {
  let id, updated, title, summary, level, url, version;
  if (source === KEV) {
    id=input.cveID; updated=iso(input.dateAdded); title=input.vulnerabilityName; summary=input.shortDescription; level='unknown';
    url='https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search='+encodeURIComponent(id);
    version=JSON.stringify([title,summary,input.requiredAction,input.knownRansomwareCampaignUse]);
  } else if (source === GH) {
    id=input.cve_id || input.ghsa_id; updated=iso(input.updated_at); title=input.summary;
    summary=clean(input.description,700); level=severity(input.severity); url='https://github.com/advisories/'+input.ghsa_id; version=updated;
    if(input.withdrawn_at){title='Aviso retirado por GitHub · '+title;level='unknown'}
  } else {
    const c=input.cve; id=c.id; updated=iso(c.lastModified); version=updated;
    const desc=c.descriptions?.find(d=>d.lang==='es') || c.descriptions?.find(d=>d.lang==='en');
    summary=desc?.value || 'La fuente aún no incluye una descripción.'; title=clean(summary,118);
    const m=c.metrics || {}; const scores=m.cvssMetricV40||m.cvssMetricV31||m.cvssMetricV30||m.cvssMetricV2||[];
    const metric=scores.find(s=>s.type==='Primary') || scores[0]; level=severity(metric?.cvssData?.baseSeverity || metric?.baseSeverity);
    url='https://nvd.nist.gov/vuln/detail/'+id;
    if(c.vulnStatus==='Rejected'){title='CVE rechazado por la fuente · '+id;level='unknown'}
  }
  return valid.test(id) ? {source,id,updated,version,title:clean(title,230),summary:clean(summary,720),severity:level,url} : null;
}
async function getJson(url,headers={}) {
  const res=await fetch(url,{headers:{Accept:'application/json','User-Agent':'Aurabyte-Radar/1.0',...headers},signal:AbortSignal.timeout(15000)});
  if(!res.ok)throw Error('HTTP '+res.status);
  return res.json();
}
function githubWindow(state,now){
  const start=state.start || new Date(now-2*day).toISOString();
  const end=state.end || new Date(Math.min(Date.parse(start)+7*day,now)).toISOString();
  const ghDate=value=>value.replace(/\.\d{3}Z$/, 'Z');
  const query=new URLSearchParams({type:'reviewed',sort:'updated',direction:'asc',per_page:'100',page:String((state.offset||0)+1),modified:ghDate(start)+'..'+ghDate(end)});
  return {start,end,url:'https://api.github.com/advisories?'+query};
}
export async function githubPlan(env) {
  const row=await env.DB.prepare('SELECT cursor,due,lease FROM feeds WHERE name=?').bind(GH).first();
  if(row && (row.due>Date.now()||row.lease>Date.now()))return null;
  return githubWindow(JSON.parse(row?.cursor||'{}'),Date.now());
}
export async function readSourcePage(source,state,env,now,provided) {
  if(source===KEV){
    let catalog;
    try {catalog=await getJson('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json')}
    catch {catalog=await getJson('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json')}
    if(!Array.isArray(catalog.vulnerabilities)||!catalog.vulnerabilities.length)throw Error('Formato del catálogo');
    const since=state.version, version=catalog.catalogVersion;
    return {rows:since===version?[]:catalog.vulnerabilities, state:{version},done:true};
  }
  const start=state.start || new Date(now-2*day).toISOString();
  const end=state.end || new Date(Math.min(Date.parse(start)+7*day,now)).toISOString();
  const offset=state.offset || 0;
  let rows,hasNext;
  if(source===GH){
    let useProvided=false;
    if(provided && Array.isArray(provided.rows) && provided.rows.length<=100){
      const epoch=Date.parse(provided.end);
      if(Number.isFinite(epoch) && epoch<=now+5000 && (epoch>=now-5*minute || provided.end===state.end || (state.start && epoch===Date.parse(state.start)+7*day))){
        const expected=githubWindow(state,epoch);
        useProvided=expected.url===provided.url && expected.start===provided.start;
      }
    }
    if(useProvided){
      rows=provided.rows;
      const offset=state.offset||0,hasNext=rows.length===100;
      const next=hasNext?{start:provided.start,end:provided.end,offset:offset+1,initialized:state.initialized}:{start:new Date(Date.parse(provided.end)-1000).toISOString(),initialized:true};
      return {rows,done:!hasNext,state:next};
    }
    const {url}=githubWindow(state,now);
    rows=await getJson(url,env.GITHUB_READ_TOKEN?{Authorization:'Bearer '+env.GITHUB_READ_TOKEN}:{});
    if(!Array.isArray(rows))throw Error('Formato de GitHub');
    hasNext=rows.length===100;
  }else{
    const query=new URLSearchParams({lastModStartDate:start,lastModEndDate:end,startIndex:String(offset*100),resultsPerPage:'100'});
    const result=await getJson('https://services.nvd.nist.gov/rest/json/cves/2.0?'+query,env.NVD_API_KEY?{apiKey:env.NVD_API_KEY}:{});
    rows=result.vulnerabilities;
    if(!Array.isArray(rows)||!Number.isInteger(result.totalResults))throw Error('Formato de NVD');
    hasNext=(offset*100+rows.length)<result.totalResults;
    if(hasNext&&!rows.length)throw Error('Página vacía');
  }
  return {rows,done:!hasNext,state:hasNext?{start,end,offset:offset+1,initialized:state.initialized}:{start:new Date(Date.parse(end)-1000).toISOString(),initialized:true}};
}
export async function refresh(env, source, provided) {
  const db=env.DB, now=Date.now(), lock=now+90_000;
  const acquired=await db.prepare('INSERT INTO feeds(name,lease) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET lease=excluded.lease WHERE feeds.lease<=? AND feeds.due<=? RETURNING *').bind(source,lock,now,now).first();
  if(!acquired)return;
  try {
    const state=JSON.parse(acquired.cursor || '{}');
    const {rows,state:next,done}=await readSourcePage(source,state,env,now,provided);
    const notify=!!(source===KEV?state.version:state.initialized);
    const events=rows.map(v=>normalize(source,v)).filter(Boolean);
    // JSON batches keep D1 parameter counts bounded and allow safe replay after partial writes.
    for(let i=0;i<events.length;i+=90){
      await db.prepare(`INSERT OR IGNORE INTO events(source,id,version,updated,title,summary,severity,url,notify)
        SELECT value->>'$.source',value->>'$.id',value->>'$.version',value->>'$.updated',value->>'$.title',
        value->>'$.summary',value->>'$.severity',value->>'$.url',? FROM json_each(?)`).bind(+notify,JSON.stringify(events.slice(i,i+90))).run();
    }
    const nextDue=done?(source===NVD?120:5)*minute:minute;
    await db.prepare('UPDATE feeds SET cursor=?,lastSuccess=?,due=?,lease=0,error=NULL WHERE name=? AND lease=?').bind(JSON.stringify(next),new Date(now).toISOString(),now+nextDue,source,lock).run();
  }catch(err){
    const message=/^HTTP \d+$/.test(err.message)?err.message:'Consulta temporalmente fallida';
    await db.prepare('UPDATE feeds SET error=?,lease=0,due=? WHERE name=? AND lease=?').bind(message,now+5*minute,source,lock).run();
  }
}
export function merge(rows) {
  const byId=new Map();
  for(const r of rows){
    let item=byId.get(r.id);
    if(!item){item={id:r.id,updated:r.updated,severity:'unknown',kev:false,sources:[],rank:-1};byId.set(r.id,item)}
    const rank=r.source===KEV?3:r.source===GH?2:1;
    if(rank>item.rank){Object.assign(item,{title:r.title,summary:r.summary,rank})}
    if(r.updated>item.updated)item.updated=r.updated;
    if(r.source===KEV)item.kev=true;
    if(['unknown','low','medium','high','critical'].indexOf(r.severity)>['unknown','low','medium','high','critical'].indexOf(item.severity))item.severity=r.severity;
    if(!item.sources.some(s=>s.name===r.source))item.sources.push({name:r.source,url:r.url});
  }
  return [...byId.values()].sort((a,b)=>b.updated.localeCompare(a.updated)||a.id.localeCompare(b.id)).map(({rank,...item})=>item);
}
export async function readRadar(db) {
  const q=`WITH recent AS (SELECT id,MAX(updated) AS latest FROM events GROUP BY id ORDER BY latest DESC,id LIMIT 180),
    exploited AS (SELECT id,MAX(updated) AS latest FROM events WHERE source='CISA KEV' GROUP BY id ORDER BY latest DESC,id LIMIT 30),
    picked AS (SELECT id FROM recent UNION SELECT id FROM exploited)
    SELECT e.* FROM events e JOIN (SELECT id,source,MAX(seq) AS seq FROM events WHERE id IN picked GROUP BY id,source) x ON e.seq=x.seq`;
  const [{results:rows},{results:states}]=await db.batch([db.prepare(q),db.prepare('SELECT name,lastSuccess,error FROM feeds')]);
  return {items:merge(rows),sources:feeds.map(name=>states.find(s=>s.name===name)||{name,lastSuccess:null,error:null})};
}
