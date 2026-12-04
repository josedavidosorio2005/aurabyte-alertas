import {withProviders,configure} from './provider-config.mjs';
import {githubJob} from './github-job.mjs';
import {feeds, refresh, readRadar, githubPlan} from './feeds.mjs';
import {channels, subscribe, manage, dispatch, telegramUpdates, inviteWaiting, PublicError} from './channels.mjs';
import snapshot from './snapshot.json' with {type:'json'};

const response=(body,status=200)=>Response.json(body,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'}});
const xml=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[c]));
export async function tick(env,ghPage){
  await Promise.all(feeds.map(s=>refresh(env,s,ghPage)));
  await env.DB.batch([env.DB.prepare('DELETE FROM people WHERE active<=0 AND expires<=?').bind(Date.now()),env.DB.prepare('DELETE FROM limits WHERE expires<=?').bind(Date.now())]);
  await Promise.all([telegramUpdates(env),inviteWaiting(env),dispatch(env)]);
  return (await readRadar(env.DB)).sources;
}
async function authorizedJob(request,env){
  if(!env.RADAR_JOB_KEY)return false;
  const stamp=request.headers.get('X-Radar-Time'), mac=request.headers.get('X-Radar-Signature');
  if(!/^\d{13}$/.test(stamp||'') || Math.abs(Date.now()-Number(stamp))>300000 || !/^[0-9a-f]{64}$/.test(mac||''))return false;
  const enc=new TextEncoder(),key=await crypto.subtle.importKey('raw',enc.encode(env.RADAR_JOB_KEY),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  return crypto.subtle.verify('HMAC',key,Uint8Array.from(mac.match(/../g),x=>parseInt(x,16)),enc.encode('tick:'+stamp));
}
async function read(env){
  const data=await readRadar(env.DB);
  if(!data.items.length){
    data.items=snapshot.items;
    data.sources=data.sources.map(s=>({...s,lastSuccess:s.lastSuccess || snapshot.sources.find(f=>f.name===s.name)?.lastSuccess || null}));
  }
  return {...data,channels:channels(env),waitlist:!!env.RADAR_KEY,now:new Date().toISOString()};
}
const pagesOrigin='https://josedavidosorio2005.github.io';
const forms=new Set(['/api/subscribe','/api/manage']);
export async function handleApi(request,env,ctx){
  const {pathname}=new URL(request.url);
  const cors=request.headers.get('Origin')===pagesOrigin && (forms.has(pathname)||['/api/radar','/api/feed.xml'].includes(pathname));
  if(cors && request.method==='OPTIONS')return new Response(null,{status:204,headers:{'Access-Control-Allow-Origin':pagesOrigin,'Access-Control-Allow-Methods':'GET,POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type','Vary':'Origin'}});
  const result=await route(request,env,ctx);
  if(cors){result.headers.set('Access-Control-Allow-Origin',pagesOrigin);result.headers.append('Vary','Origin')}
  return result;
}
async function route(request,env,ctx){
  const url=new URL(request.url);
  try{
    if(!env.DB)return response({message:'Almacenamiento no disponible.'},503);
    if(url.pathname==='/api/configure'){
      if(request.method!=='POST' || !await githubJob(request,env,'canales'))return response({message:'Acceso denegado.'},403);
      try{return response(await configure(request,env))}catch{return response({message:'Revisa los secretos del canal y sus permisos en el proveedor.'},400)}
    }
    env=await withProviders(env);
    if(request.method==='GET' && ['/api/radar','/api/feed.xml'].includes(url.pathname)){
      const data=await read(env);
      if(data.sources.some(s=>!s.lastSuccess || Date.now()-Date.parse(s.lastSuccess)>15*60000))
        ctx.waitUntil(Promise.allSettled(feeds.map(s=>refresh(env,s))));
      if(url.pathname==='/api/radar')return response(data);
      const origin=env.PUBLIC_ORIGIN||url.origin;
      const entries=data.items.slice(0,100).map(i=>'<item><title>'+xml(i.id+' · '+i.title)+'</title><description>'+xml(i.summary)+'</description><link>'+xml(i.sources[0].url)+'</link><guid isPermaLink="false">'+xml(i.id+'/'+i.updated)+'</guid><pubDate>'+new Date(i.updated).toUTCString()+'</pubDate></item>');
      return new Response('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Aurabyte Radar</title><link>'+xml(origin)+'</link><description>Avisos recientes de seguridad</description>'+entries.join('')+'</channel></rss>',{headers:{'Content-Type':'application/rss+xml; charset=utf-8','Cache-Control':'public,max-age=60'}});
    }
    if(request.method==='GET' && url.pathname==='/api/github-window'){
      if(!await githubJob(request,env))return response({message:'Credencial no válida.'},403);
      return response({plan:await githubPlan(env)});
    }
    if(url.pathname==='/api/jobs'){
      if(request.method!=='POST')return response({message:'Método no permitido.'},405);
      const github=await githubJob(request,env);
      if(!github && !await authorizedJob(request,env))return response({message:'Credencial no válida.'},403);
      const page=github && request.headers.get('Content-Type')==='application/json' ? await request.json() : null;
      return response({sources:await tick(env,page)});
    }
    if(!['/api/subscribe','/api/manage'].includes(url.pathname))return response({message:'Ruta desconocida.'},404);
    if(request.method!=='POST')return response({message:'Método no permitido.'},405);
    if(![url.origin,pagesOrigin].includes(request.headers.get('Origin')))return response({message:'Origen no válido.'},403);
    if(!request.headers.get('Content-Type')?.includes('application/json'))return response({message:'Se requiere JSON.'},415);
    const reader=request.body?.getReader(),chunks=[];let size=0;
    if(!reader)return response({message:'Falta la solicitud.'},400);
    for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>2048){await reader.cancel();return response({message:'Solicitud demasiado larga.'},413)}chunks.push(value)}
    let b;try{b=JSON.parse(await new Blob(chunks).text());if(!b||Array.isArray(b)||typeof b!=='object')throw Error()}catch{return response({message:'JSON inválido.'},400)}
    return response(url.pathname==='/api/subscribe'?await subscribe(request,env,b):await manage(env,b));
  }catch(e){if(e instanceof PublicError)return response({message:e.message},e.status);return response({message:'No se pudo completar la operación. Inténtalo más tarde.'},503)}
}
