import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {webcrypto,randomBytes} from 'node:crypto';
import {handleApi} from '../radar/api.mjs';
import {manage,subscribe,dispatch} from '../radar/channels.mjs';
import {token,unseal} from '../radar/crypto.mjs';
import {normalize,merge,feeds,readRadar} from '../radar/feeds.mjs';
if (!globalThis.crypto) globalThis.crypto=webcrypto;
function setup(){
 const sql=new DatabaseSync(':memory:');sql.exec(readFileSync(new URL('../drizzle/0000_next_sphinx.sql',import.meta.url),'utf8'));
 sql.exec(readFileSync(new URL('../drizzle/0001_glamorous_oracle.sql',import.meta.url),'utf8'));
 function stmt(query,args=[]){const s=sql.prepare(query);return{bind:(...args)=>stmt(query,args),first:async()=>s.get(...args),all:async()=>({results:s.all(...args)}),run:async()=>s.run(...args)}}
 return {sql,env:{DB:{prepare:stmt,batch:async arr=>Promise.all(arr.map(a=>a.all()))},RADAR_KEY:randomBytes(32).toString('base64'),PUBLIC_ORIGIN:'https://test.invalid'}};
}
const body={channel:'email',destination:'example@example.org',consent:true,frequency:'instant'};
const request=new Request('https://test.invalid/api/subscribe',{method:'POST',headers:{Origin:'https://test.invalid'}});
test('La lista de espera cifra y deduplica, sin activar envíos',async()=>{
 const {env,sql}=setup();await subscribe(request,env,body);await subscribe(request,env,body);
 const rows=sql.prepare('select * from people').all();assert.equal(rows.length,1);assert.equal(rows[0].active,-1);assert.ok(!rows[0].address.includes('example'));assert.equal(await unseal(env,rows[0].address),body.destination);
 await assert.rejects(subscribe(request,env,{...body,consent:false}));await assert.rejects(subscribe(request,env,{...body,channel:'telegram'}));
});
test('El alta, la entrega y la baja verifican tokens y contactos',async()=>{
 const {env,sql}=setup();Object.assign(env,{EMAIL_FROM:'radar@example.org',RESEND_API_KEY:'mock'});
 const old=globalThis.fetch, sent=[];globalThis.fetch=async(u,c)=>{sent.push(JSON.parse(c.body));return Response.json({id:'mock'})};
 try{
  await subscribe(request,env,body);const p=sql.prepare('select * from people').get();assert.equal(sent.length,1);
  const conf=await token(env,p.id,'confirm');await assert.rejects(manage(env,{action:'stop',token:conf}));await manage(env,{action:'confirm',token:conf});
  sql.prepare('INSERT INTO events(source,id,version,updated,title,summary,severity,url,notify) VALUES(?,?,?,?,?,?,?,?,1)').run(feeds[0],'CVE-2026-10000','v1','2026-12-01','Title','Summary','unknown','https://www.cisa.gov/');
  await dispatch(env);await dispatch(env);assert.equal(sent.length,2);assert.match(sent[1].text,/CVE-2026-10000/);
  await manage(env,{action:'stop',token:await token(env,p.id,'stop')});assert.equal(sql.prepare('SELECT COUNT(*) AS n FROM people').get().n,0);
 }finally{globalThis.fetch=old}
});
test('El radar reúne fuentes, conserva KEV y valida los trabajos',async()=>{
 const {env}=setup();const k=normalize(feeds[0],{cveID:'CVE-2026-10000',dateAdded:'2026-12-01',vulnerabilityName:'Nombre',shortDescription:'Aviso'});
 const g=normalize(feeds[1],{cve_id:k.id,ghsa_id:'GHSA-xxxx-yyyy-zzzz',updated_at:'2026-12-02T00:00:00Z',summary:'Paquete',severity:'high'});
 const [item]=merge([g,k]);assert.equal(item.sources.length,2);assert.equal(item.kev,true);assert.equal(item.severity,'high');assert.equal((await readRadar(env.DB)).items.length,0);
 const denied=await handleApi(new Request('https://test.invalid/api/jobs',{method:'POST'}),env,{});assert.equal(denied.status,403);
});
test('GitHub ingiere el intervalo de Actions y conserva su cursor sin usar la cuota anónima',async()=>{
 const {env,sql}=setup();
 const {githubPlan,refresh}=await import('../radar/feeds.mjs');
 const plan=await githubPlan(env);
 const item={ghsa_id:'GHSA-2222-3333-4444',cve_id:'CVE-2026-10001',updated_at:plan.end,summary:'Aviso',severity:'high'};
 const previous=globalThis.fetch;globalThis.fetch=async()=>{throw Error('Consulta anónima inesperada')};
 try {
  await refresh(env,feeds[1],{...plan,rows:[item]});
  const row=sql.prepare('SELECT * FROM feeds WHERE name=?').get(feeds[1]);
  assert.equal(row.error,null);assert.ok(row.lastSuccess);
  assert.equal(sql.prepare('SELECT COUNT(*) AS n FROM events').get().n,1);
  assert.equal(await githubPlan(env),null);
 }finally{globalThis.fetch=previous}
});
test('Pages accede al formulario sin permiso para ajustar los proveedores',async()=>{
 const {env}=setup(), origin='https://josedavidosorio2005.github.io';
 const pre=await handleApi(new Request('https://test.invalid/api/subscribe',{method:'OPTIONS',headers:{Origin:origin}}),env,{});
 assert.equal(pre.status,204);assert.equal(pre.headers.get('Access-Control-Allow-Origin'),origin);
 const bad=await handleApi(new Request('https://test.invalid/api/configure',{method:'POST',headers:{Origin:origin}}),env,{});
 assert.equal(bad.status,403);assert.equal(bad.headers.get('Access-Control-Allow-Origin'),null);
});
