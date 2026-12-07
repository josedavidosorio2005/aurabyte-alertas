import { createHash } from 'node:crypto';
import { feeds, normalize, merge, readSourcePage } from '../radar/feeds.mjs';

const interval = 15 * 60000;
// Keep each source's cursor in the same encrypted checkpoint as its pending deliveries.
export async function recoveredNotices(state, visible, env, now = Date.now(), read = readSourcePage) {
  state.history ??= {};
  const rows = [], failures = [];
  await Promise.all(feeds.map(async source => {
    const kev = source === 'CISA KEV';
    const history = state.history[source] ??= {
      cursor: kev ? {} : {start:new Date(now).toISOString()}, due:0, versions:{}
    };
    if (now < history.due) return;
    try {
      // A new installation starts at its first observation, without sending old advisories.
      if (!kev && history.cursor.start === new Date(now).toISOString()) return;
      const page = await read(source, history.cursor, env, now);
      const changed = [], revisions = {};
      for (const raw of page.rows) {
        const event = normalize(source, raw);
        if (!event) continue;
        const revision = kev ? createHash('sha256').update(event.version).digest('hex') : event.version;
        if (history.versions[event.id] !== revision && (!kev || history.cursor.version)) changed.push(event);
        revisions[event.id] = revision;
      }
      Object.assign(history.versions, revisions);
      history.cursor = page.state;
      history.due = page.done ? now + interval : 0;
      rows.push(...changed);
    } catch {
      failures.push(source);
      history.due = now + 5 * 60000;
    }
  }));
  const current = new Map((visible || []).map(item => [item.id,item]));
  const recovered = merge(rows).filter(item => {
    if (current.has(item.id)) return item.updated > current.get(item.id).updated || (item.kev && !current.get(item.id).kev);
    const last = state.seen[item.id]?.split('/')[0];
    return !last || item.updated > last || item.kev;
  });
  for (const item of recovered) {
    const snapshot = current.get(item.id);
    if (!snapshot) { current.set(item.id, item); continue; }
    const latest = item.updated > snapshot.updated ? item : snapshot;
    current.set(item.id, {...latest, kev:item.kev || snapshot.kev,
      sources:[...new Map([...snapshot.sources,...item.sources].map(s=>[s.name,s])).values()]});
  }
  return {items:[...current.values()], failures};
}
