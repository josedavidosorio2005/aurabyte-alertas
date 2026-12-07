import { createHmac, createHash, createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import { matches,unpack,describe } from '../shared/telegram-profile.mjs';
import { recoveredNotices } from './telegram-history.mjs';
import { pathToFileURL } from 'node:url';

const site = 'https://josedavidosorio2005.github.io/aurabyte-alertas/';
const feed = 'https://aurabyte-radar-alertas.helenbasil-8530.chatgpt.site/api/radar';
const stateFile = 'telegram-state.bin';
const initialState = () => ({ offset: 0, seen: {}, subscribers: {}, initialized: false });

export function encode(state, secret) {
  const key = hkdfSync('sha256', secret, 'aurabyte-alertas', 'estado-telegram-v1', 32);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(state), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]);
}

export function decode(blob, secret) {
  const key = hkdfSync('sha256', secret, 'aurabyte-alertas', 'estado-telegram-v1', 32);
  const cipher = createDecipheriv('aes-256-gcm', key, blob.subarray(0, 12));
  cipher.setAuthTag(blob.subarray(12, 28));
  return JSON.parse(Buffer.concat([cipher.update(blob.subarray(28)), cipher.final()]));
}

const severityNames = {critical:'Crítica', high:'Alta', medium:'Media', low:'Baja'};
function excerpt(value, limit) {
  const text = String(value || '').replace(/\s+/g,' ').trim();
  return text.length > limit ? text.slice(0,limit - 1).replace(/\s+\S*$/, '') + '…' : text;
}
export function productsFromCve(record) {
  const affected = record?.containers?.cna?.affected || [];
  const names = new Set();
  for (const entry of affected) {
    const product = entry.product || entry.packageName;
    if (!product || /^(?:n\/?a|unknown|unspecified|none|\*)$/i.test(product)) continue;
    const vendor = entry.vendor || '';
    const prefix = vendor && !/^(?:n\/?a|unknown|unspecified|none|\*)$/i.test(vendor) &&
      !product.toLowerCase().includes(vendor.toLowerCase()) ? vendor + ' ' : '';
    names.add(excerpt(prefix + product,90));
  }
  return [...names];
}

export function cveAdvice(record) {
  const cna=record?.containers?.cna || {};
  const ranges=[];
  for (const product of cna.affected || []) {
    const label=product.product || product.packageName;
    if(!label || /^(n\/a|unknown|unspecified)$/i.test(label)) continue;
    for(const v of product.versions || []) {
      if(v.status!=='affected'||!v.version||v.version==='n/a'||v.changes?.length) continue;
      const bounded=v.lessThan && v.lessThan!=='*' ? ' a < '+v.lessThan : v.lessThanOrEqual && v.lessThanOrEqual!=='*' ? ' a ≤ '+v.lessThanOrEqual : '';
      if(v.version!=='*' || bounded) ranges.push(label+' '+v.version+bounded);
    }
  }
  const advisoryText=entries=>excerpt(entries?.find(x=>x.lang==='es')?.value || entries?.find(x=>x.lang==='en')?.value,230);
  return {ranges:excerpt(ranges.join('; '),220),solution:advisoryText(cna.solutions),workaround:advisoryText(cna.workarounds)};
}

async function addProducts(state, items, updates) {
  state.products ??= {};
  const latest = items || [];
  const pending = new Set(Object.values(state.subscribers).flatMap(s => s.pending));
  const test = updates.some(u=>/^(?:\/prueba|\/start prueba)$/i.test(u.message?.text?.trim() || ''));
  const needed = latest.filter((item,index) => {
    const prior = state.seen[item.id];
    return pending.has(item.id) || (index===0 && test) ||
      (state.initialized && Object.keys(state.subscribers).length && prior !== item.updated && prior?.split('/')[0] !== item.updated);
  });
  const lookup = needed.filter(i => /^CVE-\d{4}-\d{4,}$/.test(i.id) && state.products[i.id]?.updated !== i.updated).slice(0,60);
  for (let start=0;start<lookup.length;start+=10) {
    await Promise.all(lookup.slice(start,start+10).map(async item=>{
      const [,year,number]=item.id.split('-');
      const url='https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/'+year+'/'+number.slice(0,-3)+'xxx/'+item.id+'.json';
      try {
        const res=await fetch(url,{signal:AbortSignal.timeout(3500)});
        if (!res.ok) return;
        const record=await res.json();
        if (record.cveMetadata?.cveId===item.id && record.cveMetadata.state==='PUBLISHED')
          state.products[item.id]={updated:item.updated,names:productsFromCve(record),advice:cveAdvice(record)};
      } catch { /* El aviso original sigue disponible si falla el enriquecimiento. */ }
    }));
  }
  const keep=new Set(latest.map(i=>i.id));
  for (const id of Object.keys(state.products)) if (!keep.has(id) && !pending.has(id) && latest.length) delete state.products[id];
  for (const item of latest) {
    const cached=state.products[item.id];
    if(cached?.updated===item.updated){item.products=cached.names;item.advice=cached.advice;}
  }
}
function notice(item) {
  const summary = excerpt(item.summary || item.title, 320);
  const linux = /^In the Linux kernel, the following vulnerability has been resolved:\s*/i;
  const component = item.products?.length ? excerpt(item.products.join(', '), 170) : linux.test(summary) ? 'Kernel de Linux' : '';
  const detail = summary.replace(linux, '');
  const source = item.sources?.find(s => {
    try {const url=new URL(s.url);return url.protocol==='https:' && ['www.cisa.gov','github.com','nvd.nist.gov'].includes(url.hostname) && s.url.length < 350} catch {return false}
  });
  return [item.id + ' · Criticidad: ' + (severityNames[item.severity] || 'sin calificar'),
    component ? 'Afecta a: ' + component : 'Alcance según la fuente: ' + (excerpt(item.title,160) || 'sin especificar'),
    detail && detail !== component && 'Descripción: ' + detail,
    !detail && !component && 'La fuente aún no detalla el alcance.',
    item.advice?.ranges && 'Versiones afectadas: '+item.advice.ranges,
    item.fixed && 'Versión con corrección publicada: '+item.fixed,
    item.advice?.solution && 'Solución publicada: '+item.advice.solution,
    item.advice?.workaround && 'Mitigación publicada: '+item.advice.workaround,
    item.kev && 'CISA confirma explotación conocida.',
    source?.url || site].filter(Boolean).join('\n');
}

const menu = [
  ['estado','Ver mi suscripción y mis avisos pendientes'],
  ['prueba','Comprobar que llegan los mensajes'],
  ['inmediatas','Recibir alertas al detectar novedades'],
  ['diario','Recibir el resumen diario'],
  ['stop','Cancelar mi suscripción']
].map(([command, description]) => ({command, description}));

export async function cycle(state, items, updates, send, now = new Date()) {
  const report = { statusReplies: 0, tests: 0, subscriptions: 0, alerts: 0, cancellations: 0 };
  const local = new Date(now.getTime() - 5 * 3600000).toISOString();
  state.notices ??= {};
  state.replies ??= {};
  if (items?.length) {
    const changes = [];
    for (const item of items) {
      const latestKnown = state.seen[item.id]?.split('/')[0];
      if (latestKnown && item.updated < latestKnown) continue;
      const formatted = notice(item);
      const revision = item.updated + '/' + createHash('sha256').update(JSON.stringify([item.title,item.summary,item.kev,item.severity,item.sources])).digest('hex').slice(0,20);
      const previous = state.seen[item.id];
      if (state.initialized && previous !== revision && previous !== item.updated) changes.push(item);
      state.seen[item.id] = revision;
      state.notices[item.id] = formatted;
    }
    for (const sub of Object.values(state.subscribers)) {
      sub.pending = [...new Set([...sub.pending, ...changes.filter(item => matches(item,sub.profile)).map(item => item.id)])];
    }
    state.initialized = true;
  }
  for (const update of updates) {
    if (update.update_id < state.offset) continue;
    const m = update.message;
    if (m?.chat?.type === 'private' && m.from?.id === m.chat.id) {
      const chat = String(m.chat.id);
      const input = String(m.text || '').trim().toLowerCase();
      let command = input.replace(/^\/([a-z]+)@aurabytealertasbot(?=\s|$)/, '/$1').replace(/\s+/g,' ');
      if (command === 'estado') command = '/estado';
      const encoded = /^\/start(?:@aurabytealertasbot)?\s+(\S+)$/i.exec(String(m.text || '').trim())?.[1];
      const profile = encoded && unpack(encoded);
      let reply;
      if (['/prueba','/start prueba'].includes(command)) {
        reply = 'Prueba de AuraByte recibida. El bot puede enviarte mensajes en este chat.';
        if (items?.length) reply += '\n\nEjemplo del radar\n' + notice(items[0]);
      } else if (profile || ['/start instant','/start daily','/inmediatas','/diario'].includes(command)) {
        const daily = ['/start daily','/diario'].includes(command);
        const sub = state.subscribers[chat] ?? { pending: [], lastDay: '' };
        if(profile){sub.profile=profile;sub.pending=[];}
        sub.frequency = profile ? profile.frequency : daily ? 'daily' : 'instant';
        state.subscribers[chat] = sub;
        sub.remaining = 0;
        reply = profile ? 'Suscripción activa. '+describe(profile)+'. Baja: /stop.' : 'Suscripción activa. ' + (daily ? 'Recibirás el resumen diario cuando haya novedades.' : 'Recibirás alertas cuando el radar detecte novedades.') + ' Usa /stop para darte de baja.';
      } else if (command === '/estado') {
        const sub = state.subscribers[chat];
        reply = sub ? 'Tu suscripción está activa. Frecuencia: ' +
          (sub.frequency === 'daily' ? 'resumen diario' : 'al detectar novedades') +
          (sub.profile ? ' · '+describe({...sub.profile,frequency:sub.frequency}) : '') + '. Avisos pendientes: ' + sub.pending.length + '.' :
          'Todavía no estás suscrito. Elige /inmediatas o /diario.';
      } else if (['/stop','/baja'].includes(command)) {
        delete state.subscribers[chat];
        delete state.replies[chat];
        reply = 'Tu suscripción está cancelada.';
      } else if (['/start','/help','/ayuda'].includes(command)) {
        reply = 'AuraByte Radar. Elige /inmediatas o /diario para suscribirte. Consulta /estado, comprueba la entrega con /prueba o usa /stop para darte de baja.';
      }
      if (!reply && input) reply = 'No reconozco ese mensaje. Toca Menú y elige /estado para consultar tu suscripción o /prueba para comprobar la entrega.';
      if (reply) {
        (state.replies[chat] ??= []).push(reply);
      }
    }
    state.offset = update.update_id + 1;
  }
  async function deliver(chat, message) {
    try { return await send(chat, message); }
    catch { report.deferred = (report.deferred || 0) + 1; return null; }
  }
  for (const [chat, replies] of Object.entries(state.replies)) {
    while (replies.length) {
      const reply = replies[0];
      const delivered = await deliver(chat, reply);
      if (delivered === null) break;
      if (!delivered) { delete state.subscribers[chat]; replies.length = 0; break; }
      replies.shift();
      if (reply.startsWith('Tu suscripción está activa.') || reply.startsWith('Todavía no estás suscrito.')) report.statusReplies++;
      if (reply.startsWith('Prueba')) report.tests++;
      else if (reply.startsWith('Suscripción')) report.subscriptions++;
      else if (reply.includes('cancelada')) report.cancellations++;
    }
    if (!replies.length) delete state.replies[chat];
  }
  const subscribers = Object.entries(state.subscribers);
  const next = subscribers.findIndex(([chat]) => chat === state.lastDeliveredChat) + 1;
  for (const [chat, sub] of [...subscribers.slice(next), ...subscribers.slice(0,next)]) {
    if (!sub.pending.length || state.replies[chat]) continue;
    const day = local.slice(0, 10);
    const daily = sub.frequency === 'daily';
    if (daily && !sub.remaining && (local.slice(11, 13) < '08' || sub.lastDay === day)) continue;
    if (daily && !sub.remaining) sub.remaining = sub.pending.length;
    const count = daily ? sub.remaining : sub.pending.length;
    const lines = [daily ? 'Resumen diario de AuraByte' : 'Novedades de AuraByte'];
    for (const id of sub.pending.slice(0, count)) {
      const entry = state.notices[id] || notice({id});
      if (lines.join('\n\n').length + entry.length > 3850) break;
      lines.push(entry);
    }
    const sent = lines.length - 1;
    const delivered = await deliver(chat, lines.join('\n\n') + '\n\nBaja: /stop');
    if (delivered === null) continue;
    if (!delivered) { delete state.subscribers[chat]; continue; }
    state.lastDeliveredChat = chat;
    sub.pending.splice(0, sent);
    sub.remaining = daily ? count - sent : 0;
    sub.lastDay = day;
    report.alerts++;
  }
  const keep = new Set(Object.values(state.subscribers).flatMap(sub => sub.pending));
  for (const id of Object.keys(state.notices)) if (!keep.has(id)) delete state.notices[id];
  return report;
}

async function main() {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  const expected = process.env.TELEGRAM_BOT_NAME?.trim().replace(/^@/, '').toLowerCase();
  if (!token || expected !== 'aurabytealertasbot') throw Error('Revisa los secretos de Telegram.');
  for(const role of ['webhook','sync']) {
    const bearer=createHmac('sha256',token).update('aurabyte-bridge-v1/'+role).digest('hex');
    console.log('Verificador '+role+': '+createHash('sha256').update(bearer).digest('hex'));
  }
  let pauseUntil = 0;
  const deadline = Date.now() + 5 * 60000;
  async function telegram(method, body = {}) {
    if (method === 'sendMessage' && (Date.now() < pauseUntil || Date.now() > deadline)) throw Error('Entrega aplazada');
    const res = await fetch('https://api.telegram.org/bot' + token + '/' + method, {
      method: 'POST', redirect:'error', headers: {'Content-Type':'application/json'},
      body: JSON.stringify(body), signal: AbortSignal.timeout(20000)
    });
    if (method === 'sendMessage' && res.status === 403) return null;
    if (res.status === 429) {
      const retry = (await res.json()).parameters?.retry_after || 60;
      pauseUntil = Date.now() + retry * 1000;
    }
    if (!res.ok) throw Error('Telegram ' + method + ': HTTP ' + res.status);
    const data = await res.json();
    if (!data.ok) throw Error('Telegram rechazó ' + method);
    return data.result;
  }
  if ((await telegram('getMe')).username.toLowerCase() !== expected) throw Error('Bot inesperado.');
  if ((await telegram('getWebhookInfo')).url) throw Error('El bot tiene un webhook activo.');
  const state = existsSync(stateFile) ? decode(readFileSync(stateFile), token) : initialState();
  if (state.commandMenuVersion !== 1) {
    try {
      await telegram('setMyCommands', {commands:menu, scope:{type:'all_private_chats'}});
      state.commandMenuVersion = 1;
      console.log('Menú de comandos registrado en Telegram.');
    } catch { console.warn('::warning::El registro del menú se reintentará en otro ciclo.'); }
  }
  let items;
  try {
    const res = await fetch(feed, { signal:AbortSignal.timeout(20000) });
    if (res.ok) items = (await res.json()).items?.filter(i => typeof i.id === 'string' && typeof i.updated === 'string');
  } catch { /* Los comandos de Telegram también funcionan durante una caída del radar. */ }
  let commandError = false;
  let updates = [];
  try { updates = await telegram('getUpdates', {offset:state.offset, limit:100, allowed_updates:['message']}); }
  catch { commandError = true; console.warn('::warning::No se pudieron consultar los comandos. Se reintentará.'); }
  const snapshotAvailable = !!items?.length;
  const recovered = await recoveredNotices(state,items,{GITHUB_READ_TOKEN:process.env.GITHUB_TOKEN,NVD_API_KEY:process.env.NVD_API_KEY});
  items = recovered.items;
  for (const source of recovered.failures) console.warn('::warning::Recuperación pendiente para ' + source);
  await addProducts(state, items, updates);
  const report = await cycle(state, items, updates, async (chat_id, text) => {
    const result = await telegram('sendMessage', {chat_id, text, link_preview_options:{is_disabled:true}});
    return !!result?.message_id;
  });
  writeFileSync(stateFile, encode(state, token), { mode:0o600 });
  console.log('Respuestas de estado aceptadas:', report.statusReplies);
  console.log('Bot conectado. Avisos consultados:', items?.length ?? 0);
  console.log('Mensajes de prueba entregados:', report.tests, '| Altas confirmadas:', report.subscriptions, '| Alertas entregadas:', report.alerts);
  if (report.deferred) console.warn('::warning::Hay mensajes pendientes de reintento.');
  if (process.env.GITHUB_OUTPUT && (commandError || !snapshotAvailable || report.deferred))
    appendFileSync(process.env.GITHUB_OUTPUT, 'degraded=true\n');
  if (!snapshotAvailable) console.warn('::warning::El radar no devolvió avisos en este ciclo.');
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(err => { console.error(err.message); process.exitCode = 1; });
}
