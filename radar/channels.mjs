import {sign, seal, unseal, token, verify} from './crypto.mjs';
const HOUR=3600000, DAY=24*HOUR;
const revision='2026-12-04/v1';
export const channels=env=>({
  telegram:!!(env.RADAR_KEY && env.TELEGRAM_BOT_TOKEN && /^[A-Za-z0-9_]{5,32}$/.test(env.TELEGRAM_BOT_NAME || ''))
});
export class PublicError extends Error{constructor(status,message){super(message);this.status=status}}
function fail(status,msg){throw new PublicError(status,msg)}
async function api(url,body,headers={}){
  const res=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(body),signal:AbortSignal.timeout(12000)});
  if(!res.ok)throw Error('Provider '+res.status);
  const data=await res.json();
  if(data.ok===false)throw Error('Provider refused');
  return data;
}
function telegram(env,method,params){return api('https://api.telegram.org/bot'+env.TELEGRAM_BOT_TOKEN+'/'+method,params)}
async function limit(env,key,max,window=HOUR){
  const ident=await sign(env,'limit/'+key), now=Date.now();
  const row=await env.DB.prepare('INSERT INTO limits(key,total,expires) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET total=CASE WHEN expires<=? THEN 1 ELSE total+1 END, expires=CASE WHEN expires<=? THEN excluded.expires ELSE expires END RETURNING total').bind(ident,now+window,now,now).first();
  if(row.total>max)fail(429,'Has alcanzado el límite de solicitudes. Inténtalo más tarde.');
}
const managedLink=(env,action,value)=>env.PUBLIC_ORIGIN+'/?action='+action+'#'+value;
export async function subscribe(req,env,b) {
  const {channel,frequency}=b;
  if(!Object.hasOwn(channels(env),channel)||!['instant','daily'].includes(frequency)||b.consent!==true)fail(400,'Elige un canal, una frecuencia y confirma tu consentimiento.');
  if(!channels(env).telegram)fail(503,'Telegram está pendiente de activación.');
  await limit(env,'ip/'+(req.headers.get('CF-Connecting-IP')||'shared'),12);
  const id=crypto.randomUUID(), now=Date.now(), expires=now+DAY;
  const consent=JSON.stringify({revision,at:new Date(now).toISOString(),channel,frequency});
  await env.DB.prepare('INSERT INTO people(id,channel,frequency,consent,expires) VALUES(?,?,?,?,?)').bind(id,channel,frequency,consent,expires).run();
  return {message:'Abre Telegram y pulsa Iniciar para confirmar tu suscripción.',url:'https://t.me/'+env.TELEGRAM_BOT_NAME+'?start='+id};

}
async function activate(env,id){
  return env.DB.prepare(`UPDATE people SET active=1,expires=0,cursor=COALESCE((SELECT MAX(seq) FROM events),0)
    WHERE id=? AND active=0 AND expires>? RETURNING id`).bind(id,Date.now()).first();
}
export async function manage(env,b){
  const action=b.action;
  if(!['confirm','stop'].includes(action))fail(400,'Acción desconocida.');
  const id=await verify(env,b.token,action);if(!id)fail(400,'El enlace es inválido.');
  if(action==='stop'){await env.DB.prepare('DELETE FROM people WHERE id=?').bind(id).run();return {message:'La suscripción quedó cancelada.'}}
  const activated=await activate(env,id);
  if(!activated && !(await env.DB.prepare('SELECT id FROM people WHERE id=? AND active=1').bind(id).first()))fail(410,'El enlace venció. Solicita uno nuevo.');
  return {message:'Suscripción confirmada. Recibirás las próximas novedades.'};
}
export async function telegramUpdates(env){
  if(!channels(env).telegram)return;
  const now=Date.now(),lock=now+65000;
  const state=await env.DB.prepare("INSERT INTO feeds(name,lease) VALUES('telegram-in',?) ON CONFLICT(name) DO UPDATE SET lease=excluded.lease WHERE lease<=? AND due<=? RETURNING cursor").bind(lock,now,now).first();
  if(!state)return;
  let cursor=Number(state.cursor)||0;
  try{
    const result=await telegram(env,'getUpdates',{offset:cursor,limit:25,timeout:0,allowed_updates:['message']});
    for(const update of result.result){
      const m=update.message;
      if(m?.chat?.type==='private' && m.from?.id===m.chat.id){
        const dest=String(m.chat.id),fp=await sign(env,'telegram/'+dest);
        const start=/^\/start ([\da-f-]{36})$/i.exec(m.text||'');
        if(start){
          const pending=await env.DB.prepare("SELECT id FROM people WHERE id=? AND channel='telegram' AND active=0 AND expires>?").bind(start[1],now).first();
          if(pending){
            const encrypted=await seal(env,dest);
            await env.DB.batch([
              env.DB.prepare("DELETE FROM people WHERE channel='telegram' AND fingerprint=? AND id!=? AND EXISTS(SELECT 1 FROM people WHERE id=? AND active=0 AND expires>?)").bind(fp,pending.id,pending.id,now),
              env.DB.prepare("UPDATE people SET active=1,expires=0,address=?,fingerprint=?,cursor=COALESCE((SELECT MAX(seq) FROM events),0) WHERE id=? AND active=0 AND expires>?").bind(encrypted,fp,pending.id,now)
            ]);
            await telegram(env,'sendMessage',{chat_id:dest,text:'Tu suscripción a Aurabyte Radar está activa. Usa /stop para darte de baja.'});
          }
        }else if(/^\/(stop|baja)$/.test(m.text||'')){
          await env.DB.prepare("DELETE FROM people WHERE channel='telegram' AND fingerprint=?").bind(fp).run();
          await telegram(env,'sendMessage',{chat_id:dest,text:'La suscripción quedó cancelada.'});
        }
      }
      cursor=update.update_id+1;
    }
  }finally{await env.DB.prepare("UPDATE feeds SET lease=0,due=?,cursor=? WHERE name='telegram-in' AND lease=?").bind(now+60000,String(cursor),lock).run()}
}
const localDay=ms=>new Date(ms-5*HOUR).toISOString();
export async function dispatch(env) {
  const now=Date.now(),local=localDay(now),day=local.slice(0,10),daily=local.slice(11,13)>='08';
  const ready=Object.entries(channels(env)).filter(([,v])=>v).map(([k])=>k);
  if(!ready.length)return;
  const max=(await env.DB.prepare('SELECT MAX(seq) AS n FROM events WHERE notify=1').first()).n || 0;
  const {results}=await env.DB.prepare(`SELECT id FROM people WHERE active=1 AND lease<=? AND cursor<? AND channel IN (SELECT value FROM json_each(?))
    AND (frequency='instant' OR (?=1 AND COALESCE(lastDay,'')!=?)) ORDER BY cursor,id LIMIT 12`).bind(now,max,JSON.stringify(ready),+daily,day).all();
  for(const {id} of results){
    const lock=Date.now()+90_000;
    const p=await env.DB.prepare('UPDATE people SET lease=?,untilSeq=COALESCE(untilSeq,?) WHERE id=? AND active=1 AND lease<=? RETURNING *').bind(lock,max,id,Date.now()).first();
    if(!p)continue;
    try{
      const {results:changes}=await env.DB.prepare("SELECT id,MAX(updated) AS updated, MAX(source='CISA KEV') AS kev FROM events WHERE notify=1 AND seq>? AND seq<=? GROUP BY id ORDER BY kev DESC,updated DESC,id LIMIT 4").bind(p.cursor,p.untilSeq).all();
      const names=changes.map(e=>e.id+(e.kev?' (CISA KEV)':'')).join(', ');
      const count=await env.DB.prepare('SELECT COUNT(DISTINCT id) AS n FROM events WHERE notify=1 AND seq>? AND seq<=?').bind(p.cursor,p.untilSeq).first();
      const subject=p.frequency==='daily'?'Resumen diario de seguridad':'Novedades de seguridad';
      const body=subject+' · '+count.n+' avisos nuevos o actualizados. '+names+'. Consulta los detalles en '+env.PUBLIC_ORIGIN;
      await telegram(env,'sendMessage',{
        chat_id:await unseal(env,p.address),
        text:[subject,body,managedLink(env,'stop',await token(env,id,'stop'))].join('\n\n'),
        link_preview_options:{is_disabled:true}
      });
      await env.DB.prepare('UPDATE people SET cursor=untilSeq,untilSeq=NULL,tries=0,lease=0,lastDay=? WHERE id=? AND lease=?').bind(day,id,lock).run();
    }catch{
      const delay=Math.min(12*HOUR,60000*2**Math.min(p.tries,10));
      await env.DB.prepare('UPDATE people SET tries=tries+1,lease=? WHERE id=? AND lease=?').bind(Date.now()+delay,id,lock).run();
    }
  }
}
