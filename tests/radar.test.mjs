import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {webcrypto,randomBytes} from 'node:crypto';
import {handleApi} from '../radar/api.mjs';
import {manage,subscribe,telegramUpdates,dispatch} from '../radar/channels.mjs';
import {token,unseal} from '../radar/crypto.mjs';
import {normalize,merge,feeds,readRadar} from '../radar/feeds.mjs';
if (!globalThis.crypto) globalThis.crypto=webcrypto;
function setup(){
 const sql=new DatabaseSync(':memory:');sql.exec(readFileSync(new URL('../drizzle/0000_next_sphinx.sql',import.meta.url),'utf8'));
 sql.exec(readFileSync(new URL('../drizzle/0001_glamorous_oracle.sql',import.meta.url),'utf8'));
 function stmt(query,args=[]){const s=sql.prepare(query);return{bind:(...args)=>stmt(query,args),first:async()=>s.get(...args),all:async()=>({results:s.all(...args)}),run:async()=>s.run(...args)}}
 return {sql,env:{DB:{prepare:stmt,batch:async arr=>Promise.all(arr.map(a=>a.all()))},RADAR_KEY:randomBytes(32).toString('base64'),PUBLIC_ORIGIN:'https://test.invalid'}};
}
const body={channel:'telegram',consent:true,frequency:'instant'};
const request=new Request('https://test.invalid/api/subscribe',{method:'POST',headers:{Origin:'https://test.invalid'}});
test('Solo permite altas por Telegram cuando el bot está disponible',async()=>{
 const {env,sql}=setup();
 for(const channel of ['email','whatsapp','telegram']) await assert.rejects(subscribe(request,env,{...body,channel}));
 assert.equal(sql.prepare('SELECT count(*) AS n FROM people').get().n,0);
});
test('El alta, la entrega y la baja verifican tokens y contactos',async()=>{
 const {env,sql}=setup();Object.assign(env,{TELEGRAM_BOT_NAME:'PruebaBot',TELEGRAM_BOT_TOKEN:'mock'});
 const old=globalThis.fetch, sent=[];let start;
 globalThis.fetch=async(u,c)=>{
  if(u.endsWith('/getUpdates'))return Response.json({result:[{update_id:1,message:{text:'/start '+start,from:{id:123},chat:{id:123,type:'private'}}}]});
  sent.push(JSON.parse(c.body));return Response.json({ok:true});
 };
 try{
  const signup=await subscribe(request,env,body);
  start=new URL(signup.url).searchParams.get('start');
  await telegramUpdates(env);
  const p=sql.prepare('select * from people').get();
  assert.equal(p.active,1);assert.equal(await unseal(env,p.address),'123');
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

test('Telegram entrega la prueba, las novedades y el resumen diario, y respeta la baja',async()=>{
 const {cycle,encode,decode}=await import('../scripts/telegram-alertas.mjs');
 let state={offset:0,seen:{},subscribers:{},initialized:false};
 const messages=[];
 const send=async(chat,text)=>{messages.push({chat,text});return true};
 const command=(id,chat,text)=>({update_id:id,message:{text,chat:{id:chat,type:'private'},from:{id:chat}}});
 const one=[{id:'CVE-A',updated:'1'}],two=[...one,{id:'CVE-B',updated:'2'}];
 const morning=new Date('2026-12-07T12:00:00Z'),afternoon=new Date('2026-12-07T14:00:00Z');
 const first=await cycle(state,one,[command(1,1,'/start instant'),command(2,2,'/start daily'),command(3,3,'/prueba')],send,morning);
 assert.equal(first.tests,1);assert.equal(first.subscriptions,2);assert.equal(first.alerts,0);
 const encrypted=encode(state,'secret');assert.throws(()=>decode(encrypted,'wrong'));state=decode(encrypted,'secret');
 assert.equal((await cycle(state,two,[],send,morning)).alerts,1);
 assert.equal(messages.at(-1).chat,'1');assert.match(messages.at(-1).text,/CVE-B/);
 assert.equal((await cycle(state,two,[],send,afternoon)).alerts,1);assert.equal(messages.at(-1).chat,'2');
 assert.equal((await cycle(state,two,[command(4,1,'/stop')],send,afternoon)).cancellations,1);
 assert.equal(state.subscribers['1'],undefined);assert.equal(state.offset,5);
});

test('Los avisos conservan producto, criticidad y descripción y sobreviven a fallos y lotes grandes',async()=>{
 const {cycle,productsFromCve}=await import('../scripts/telegram-alertas.mjs');
 assert.deepEqual(productsFromCve({containers:{cna:{affected:[{vendor:'Aurabyte',product:'Radar'},{product:'n/a'}]}}}),['Aurabyte Radar']);
 const subscriber=()=>({frequency:'instant',pending:[],lastDay:''});
 const state={offset:0,initialized:true,seen:{},subscribers:{uno:subscriber(),dos:subscriber()}};
 const items=Array.from({length:31},(_,i)=>({id:'CVE-TEST-'+i,title:'Aviso de prueba',summary:'Descripción del efecto. '.repeat(12),products:['Producto de prueba'],severity:i?'high':'unknown',updated:'2026-12-07'}));
 const first=[];
 const report=await cycle(state,items,[],async(chat,text)=>{
   if(chat==='uno') throw Error('temporal');
   first.push(text);return true;
 });
 assert.equal(report.alerts,1);assert.equal(state.subscribers.uno.pending.length,31);
 assert.ok(state.subscribers.dos.pending.length>0);
 assert.match(first[0],/Criticidad: sin calificar/);assert.match(first[0],/Afecta a: Producto de prueba/);assert.match(first[0],/Descripción del efecto/);
 const recovered=[];
 while(state.subscribers.uno.pending.length || state.subscribers.dos.pending.length)
  await cycle(state,[],[],async(chat,text)=>{if(chat==='uno') recovered.push(text);assert.ok(text.length<4096);return true});
 assert.deepEqual(recovered.join('\n').match(/CVE-TEST-\d+/g),items.map(i=>i.id));
});

test('El historial retoma la página tras un fallo y recupera un aviso ausente del panel',async()=>{
 const {recoveredNotices}=await import('../scripts/telegram-history.mjs');
 const state={seen:{}}, start=Date.parse('2026-12-07T12:00Z');
 const cve={cve:{id:'CVE-2026-12345',lastModified:'2026-12-07T12:05:00Z',descriptions:[{lang:'es',value:'Producto de prueba'}]}};
 let attempts=0;
 async function read(source,cursor){
  if(source==='NVD'){
    attempts++;
    if(attempts===1)throw Error('temporal');
    assert.equal(cursor.start,new Date(start).toISOString());
    return {rows:[cve],state:{start:'2026-12-07T12:10:00Z'},done:true};
  }
  return {rows:[],state:{...cursor,version:'v1'},done:true};
 }
 await recoveredNotices(state,[],{},start,read);
 const failed=await recoveredNotices(state,[],{},start+600000,read);
 assert.deepEqual(failed.failures,['NVD']);
 const resumed=await recoveredNotices(state,[],{},start+960000,read);
 assert.equal(resumed.items[0].id,cve.cve.id);
 assert.equal(state.history.NVD.cursor.start,'2026-12-07T12:10:00Z');
 const next=await recoveredNotices(state,[],{},start+970000,read);
 assert.deepEqual(next.items,[]);
});

test('Estado responde con o sin barra, con mención, y orienta al escribir un comando desconocido', async()=>{
 const {cycle}=await import('../scripts/telegram-alertas.mjs');
 const state={offset:0,seen:{},subscribers:{'7':{frequency:'instant',pending:[]}},initialized:true};
 const updates=['/estado','estado','/Estado@AuraByteAlertasBot','/estdo'].map((text,i)=>({update_id:i+1,message:{chat:{id:7,type:'private'},from:{id:7},text}}));
 const replies=[];
 const result=await cycle(state,[],updates,async(chat,text)=>{replies.push(text);return true});
 assert.equal(result.statusReplies,3);assert.match(replies[0],/al detectar novedades/);
 assert.match(replies[3],/No reconozco/);
});
