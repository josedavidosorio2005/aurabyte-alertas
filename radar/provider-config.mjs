import {seal,unseal} from './crypto.mjs';
export const fields={
  telegram:['TELEGRAM_BOT_TOKEN','TELEGRAM_BOT_NAME'],
};
export async function withProviders(env){
  const {results}=await env.DB.prepare('SELECT channel,encrypted FROM channel_config').all();
  if(!results.length)return env;
  const settings={};
  for(const row of results){
    if(!Object.hasOwn(fields,row.channel))continue;
    const values=JSON.parse(await unseal(env,row.encrypted));
    for(const k of fields[row.channel])settings[k]=values[k];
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
  if(!/^[0-9]+:[A-Za-z0-9_-]+$/.test(v.TELEGRAM_BOT_TOKEN))throw Error('Token inválido');
  const base='https://api.telegram.org/bot'+v.TELEGRAM_BOT_TOKEN;
  const [me,webhook]=await Promise.all(['getMe','getWebhookInfo'].map(async m=>(await fetch(base+'/'+m,{redirect:'error',signal:AbortSignal.timeout(10000)})).json()));
  v.TELEGRAM_BOT_NAME=v.TELEGRAM_BOT_NAME.replace(/^@/,'');
  if(!me.ok||!webhook.ok||webhook.result.url||me.result.username.toLowerCase()!==v.TELEGRAM_BOT_NAME.toLowerCase())throw Error('Comprueba el bot y que use polling');
  const encrypted=await seal(env,JSON.stringify(v));
  await env.DB.prepare('INSERT INTO channel_config(channel,encrypted) VALUES(?,?) ON CONFLICT(channel) DO UPDATE SET encrypted=excluded.encrypted').bind(channel,encrypted).run();
  return {message:'Configuración guardada. Verifica la entrega con un suscriptor de prueba.',channel};
}
