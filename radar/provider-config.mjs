import {seal,unseal} from './crypto.mjs';
export const fields={
  email:['RESEND_API_KEY','EMAIL_FROM'],
  telegram:['TELEGRAM_BOT_TOKEN','TELEGRAM_BOT_NAME'],
  whatsapp:['WA_ACCESS_TOKEN','WA_PHONE_ID','WA_CONFIRM_TEMPLATE','WA_ALERT_TEMPLATE']
};
export async function withProviders(env){
  const {results}=await env.DB.prepare('SELECT channel,encrypted FROM channel_config').all();
  if(!results.length)return env;
  const settings={};
  for(const row of results){
    if(!Object.hasOwn(fields,row.channel))continue;
    const values=JSON.parse(await unseal(env,row.encrypted));
    for(const k of fields[row.channel])settings[k]=values[k];
    if(row.channel==='whatsapp' && values.WA_LANGUAGE)settings.WA_LANGUAGE=values.WA_LANGUAGE;
  }
  return Object.assign(Object.create(env),settings);
}
export async function configure(request,env){
  const payload=await request.json(), channel=payload?.channel;
  if(!Object.hasOwn(fields,channel))throw Error('Canal desconocido');
  const keys=fields[channel],v={};
  for(const k of keys){
    if(typeof payload[k]!=='string' || !payload[k].trim() || payload[k].length>4096)throw Error('Secreto incompleto');
    v[k]=payload[k].trim();
  }
  if(channel==='email'){
    if(!v.RESEND_API_KEY.startsWith('re_') || !/^[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+$/.test(v.EMAIL_FROM))throw Error('Remitente o clave inválida');
  }else if(channel==='telegram'){
    if(!/^[0-9]+:[A-Za-z0-9_-]+$/.test(v.TELEGRAM_BOT_TOKEN))throw Error('Token inválido');
    const base='https://api.telegram.org/bot'+v.TELEGRAM_BOT_TOKEN;
    const [me,webhook]=await Promise.all(['getMe','getWebhookInfo'].map(async m=>(await fetch(base+'/'+m,{redirect:'error',signal:AbortSignal.timeout(10000)})).json()));
    v.TELEGRAM_BOT_NAME=v.TELEGRAM_BOT_NAME.replace(/^@/,'');
    if(!me.ok||!webhook.ok||webhook.result.url||me.result.username.toLowerCase()!==v.TELEGRAM_BOT_NAME.toLowerCase())throw Error('Comprueba el bot y que use polling');
  }else {
    if(!/^\d+$/.test(v.WA_PHONE_ID)||![v.WA_CONFIRM_TEMPLATE,v.WA_ALERT_TEMPLATE].every(s=>/^[a-z0-9_]+$/.test(s)))throw Error('Número o plantilla inválidos');
    const lang=payload.WA_LANGUAGE||'es';if(!/^[a-z]{2}(?:_[A-Z]{2})?$/.test(lang))throw Error('Idioma inválido');
    v.WA_LANGUAGE=lang;
    const check=await fetch('https://graph.facebook.com/v27.0/'+v.WA_PHONE_ID+'?fields=id',{headers:{Authorization:'Bearer '+v.WA_ACCESS_TOKEN},redirect:'error',signal:AbortSignal.timeout(10000)});
    if(!check.ok||(await check.json()).id!==v.WA_PHONE_ID)throw Error('Revisa el número y los permisos en Meta');
  }
  const encrypted=await seal(env,JSON.stringify(v));
  await env.DB.prepare('INSERT INTO channel_config(channel,encrypted) VALUES(?,?) ON CONFLICT(channel) DO UPDATE SET encrypted=excluded.encrypted').bind(channel,encrypted).run();
  return {message:'Configuración guardada. Verifica la entrega con un suscriptor de prueba.',channel};
}
