import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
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

export async function cycle(state, items, updates, send, now = new Date()) {
  const report = { tests: 0, subscriptions: 0, alerts: 0, cancellations: 0 };
  const local = new Date(now.getTime() - 5 * 3600000).toISOString();
  if (items?.length) {
    const changes = items.filter(item => state.initialized && state.seen[item.id] !== item.updated);
    for (const sub of Object.values(state.subscribers)) {
      sub.pending = [...new Set([...sub.pending, ...changes.map(item => item.id)])];
    }
    for (const item of items) state.seen[item.id] = item.updated;
    state.initialized = true;
  }
  for (const update of updates) {
    if (update.update_id < state.offset) continue;
    const m = update.message;
    if (m?.chat?.type === 'private' && m.from?.id === m.chat.id) {
      const chat = String(m.chat.id);
      const command = String(m.text || '').trim().toLowerCase();
      let reply;
      if (['/prueba','/start prueba'].includes(command)) {
        reply = 'Prueba de AuraByte recibida. El bot puede enviarte mensajes en este chat.';
        if (items?.length) reply += '\nAviso del radar: ' + items[0].id + '\n' + site;
      } else if (['/start instant','/start daily','/inmediatas','/diario'].includes(command)) {
        const daily = ['/start daily','/diario'].includes(command);
        const sub = state.subscribers[chat] ?? { pending: [], lastDay: '' };
        sub.frequency = daily ? 'daily' : 'instant';
        state.subscribers[chat] = sub;
        reply = 'Suscripción activa. ' + (daily ? 'Recibirás el resumen diario cuando haya novedades.' : 'Recibirás alertas cuando el radar detecte novedades.') + ' Usa /stop para darte de baja.';
      } else if (['/stop','/baja'].includes(command)) {
        delete state.subscribers[chat];
        reply = 'Tu suscripción está cancelada.';
      } else if (['/start','/help','/ayuda'].includes(command)) {
        reply = 'AuraByte Radar. Elige /inmediatas o /diario para suscribirte. Usa /prueba para comprobar la entrega o /stop para darte de baja.';
      }
      if (reply) {
        const delivered = await send(chat, reply);
        if (!delivered) delete state.subscribers[chat];
        else if (command.includes('prueba')) report.tests++;
        else if (reply.startsWith('Suscripción')) report.subscriptions++;
        else if (reply.includes('cancelada')) report.cancellations++;
      }
    }
    state.offset = update.update_id + 1;
  }
  for (const [chat, sub] of Object.entries(state.subscribers)) {
    if (!sub.pending.length) continue;
    const day = local.slice(0, 10);
    if (sub.frequency === 'daily' && (local.slice(11, 13) < '08' || sub.lastDay === day)) continue;
    const title = sub.frequency === 'daily' ? 'Resumen diario de AuraByte' : 'Alerta de AuraByte';
    const message = title + ' · ' + sub.pending.length + ' avisos nuevos o actualizados\n' +
      sub.pending.slice(0, 10).join(', ') + '\n' + site + '\nBaja: /stop';
    if (await send(chat, message)) {
      sub.pending = [];
      sub.lastDay = day;
      report.alerts++;
    } else delete state.subscribers[chat];
  }
  return report;
}

async function main() {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  const expected = process.env.TELEGRAM_BOT_NAME?.trim().replace(/^@/, '').toLowerCase();
  if (!token || expected !== 'aurabytealertasbot') throw Error('Revisa los secretos de Telegram.');
  async function telegram(method, body = {}) {
    const res = await fetch('https://api.telegram.org/bot' + token + '/' + method, {
      method: 'POST', redirect:'error', headers: {'Content-Type':'application/json'},
      body: JSON.stringify(body), signal: AbortSignal.timeout(20000)
    });
    if (method === 'sendMessage' && res.status === 403) return null;
    if (!res.ok) throw Error('Telegram ' + method + ': HTTP ' + res.status);
    const data = await res.json();
    if (!data.ok) throw Error('Telegram rechazó ' + method);
    return data.result;
  }
  if ((await telegram('getMe')).username.toLowerCase() !== expected) throw Error('Bot inesperado.');
  if ((await telegram('getWebhookInfo')).url) throw Error('El bot tiene un webhook activo.');
  const state = existsSync(stateFile) ? decode(readFileSync(stateFile), token) : initialState();
  let items;
  try {
    const res = await fetch(feed, { signal:AbortSignal.timeout(20000) });
    if (res.ok) items = (await res.json()).items?.filter(i => typeof i.id === 'string' && typeof i.updated === 'string');
  } catch { /* Los comandos de Telegram también funcionan durante una caída del radar. */ }
  const updates = await telegram('getUpdates', {offset:state.offset, limit:100, allowed_updates:['message']});
  const report = await cycle(state, items, updates, async (chat_id, text) => {
    const result = await telegram('sendMessage', {chat_id, text, link_preview_options:{is_disabled:true}});
    return !!result?.message_id;
  });
  writeFileSync(stateFile, encode(state, token), { mode:0o600 });
  console.log('Bot conectado. Avisos consultados:', items?.length ?? 0);
  console.log('Mensajes de prueba entregados:', report.tests, '| Altas confirmadas:', report.subscriptions, '| Alertas entregadas:', report.alerts);
  if (!items?.length) console.warn('::warning::El radar no devolvió avisos en este ciclo.');
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(err => { console.error(err.message); process.exitCode = 1; });
}
