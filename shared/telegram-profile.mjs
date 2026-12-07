export const levels = ['all','low','medium','high','critical','unknown'];
const names = ['todas','baja o superior','media o superior','alta o superior','crítica','sin calificar'];
const clean = value => String(value || '').toLocaleLowerCase('es').normalize('NFD').replace(/[\u0300-\u036f]/g,'');
export function matches(item, profile = {}) {
  if (profile.includeKev && item.kev) return true;
  if (profile.onlyKev && !item.kev) return false;
  const sev = profile.level || 'all';
  if (sev === 'unknown' && item.severity !== 'unknown') return false;
  if (sev !== 'all' && sev !== 'unknown' && (item.severity === 'unknown' || levels.indexOf(item.severity) < levels.indexOf(sev))) return false;
  const terms = clean(profile.query).split(',').map(x=>x.trim()).filter(Boolean);
  const text = clean([item.id,item.title,item.summary,...(item.products||[]),...(item.sources||[]).map(s=>s.name)].join(' '));
  return !terms.length || terms.some(term=>text.includes(term));
}
export function pack(profile) {
  const bytes = new TextEncoder().encode(profile.query.trim());
  if (bytes.length > 42 || !levels.includes(profile.level)) return '';
  const suffix=btoa(String.fromCharCode(...bytes)).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
  return 'p'+(profile.frequency==='daily'?'d':'i')+levels.indexOf(profile.level)+(profile.onlyKev?'1':'0')+(profile.includeKev?'1':'0')+'_'+suffix;
}
export function unpack(value) {
  if (value==='daily'||value==='instant') return {frequency:value,level:'all',query:'',onlyKev:false,includeKev:false};
  const match=/^p([di])([0-5])([01])([01])_([a-zA-Z0-9_-]{0,56})$/.exec(value);
  if (!match) return null;
  try {
    const raw=atob(match[5].replace(/-/g,'+').replace(/_/g,'/'));
    const query=new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(raw,c=>c.charCodeAt(0)));
    if (/[\u0000-\u001f\u007f]/.test(query)) return null;
    return {frequency:match[1]==='d'?'daily':'instant',level:levels[Number(match[2])],onlyKev:match[3]==='1',includeKev:match[4]==='1',query};
  }catch{return null}
}
export function describe(p) {
  return (p.frequency==='daily'?'Resumen diario':'Al detectar novedades')+' · Productos: '+(p.query||'todos')+' · Criticidad: '+(names[levels.indexOf(p.level)]||'todas')+
    (p.onlyKev?' · Solo explotación confirmada':'')+(p.includeKev?' · Incluye todos los avisos CISA KEV':'');
}
