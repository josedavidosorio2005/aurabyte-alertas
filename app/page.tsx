"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

type Severity = "critical" | "high" | "medium" | "low" | "unknown";
type Moment = string | number;
type SourceLink = { name: string; url: string };
type Advisory = { id: string; title: string; summary: string; severity: Severity; kev: boolean; sources: SourceLink[]; updated: Moment };
type FeedSource = { name: string; lastSuccess: Moment | null; error?: string | boolean | null };
type Radar = { items: Advisory[]; sources: FeedSource[]; channels: {telegram:boolean}; now: Moment };
type ResponseNote = { message: string; url?: string; error?: boolean };
type Manage = { action: "confirm" | "stop"; token: string };
type Glyph = "bell" | "signal" | "search" | "layers" | "chat" | "plane" | "mail" | "clip" | "close" | "refresh" | "filter" | "lock" | "link" | "chevron" | "menu" | "crosshair";

const paths: Record<Glyph, React.ReactNode> = {
  bell: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9Z"/><path d="M10 20a2 2 0 0 0 4 0"/></>,
  signal: <path d="M2 13h4l3-7 5 13 3-8 2 2h3"/>,
  search: <><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/></>,
  layers: <><path d="m3 8 9-5 9 5-9 5ZM3 12l9 5 9-5M3 16l9 5 9-5"/></>,
  chat: <><path d="M21 11.5a8.5 8.5 0 0 1-12.4 7.6L3 21l1.8-5.4A8.5 8.5 0 1 1 21 11.5Z"/><path d="M9 8c0 3.6 2 5.8 5.8 6.6"/></>,
  plane: <><path d="m2 11 19-8-4 18-6-6-4 3v-5Z"/><path d="m8 13 8-6-5 8"/></>,
  mail: <><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m4 7 8 6 8-6"/></>,
  clip: <><path d="m9 18-3 3m0-6a6 6 0 0 1 6 6M5 9a12 12 0 0 1 12 12"/></>,
  close: <path d="m6 6 12 12M18 6 6 18"/>,
  refresh: <><path d="M20 7a8 8 0 1 0 0 10M20 3v5h-5"/></>,
  filter: <><path d="M3 7h9m5 0h4M3 17h4m5 0h9"/><circle cx="14.5" cy="7" r="2.5"/><circle cx="9.5" cy="17" r="2.5"/></>,
  lock: <><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></>,
  link: <><path d="M14 4h6v6m0-6-9 9M10 6H6a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-4"/></>,
  chevron: <path d="m6 9 6 6 6-6"/>,
  menu: <path d="M3 6h18M3 12h18M3 18h18"/>,
  crosshair: <><circle cx="12" cy="12" r="7"/><path d="M12 2v5m0 10v5M2 12h5m10 0h5"/></>,
};
function Icon({name,size=19}:{name:Glyph;size?:number}) {
  return <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{paths[name]}</svg>;
}

const severities: Record<Severity,string> = {critical:"Crítica",high:"Alta",medium:"Media",low:"Baja",unknown:"Sin calificar"};
const official = [
  {name:"CISA KEV", code:"KEV", kind:"Explotación confirmada", href:"https://www.cisa.gov/known-exploited-vulnerabilities-catalog", match:"cisa"},
  {name:"NIST NVD", code:"NVD", kind:"Base de datos de CVE", href:"https://nvd.nist.gov/", match:"nvd"},
  {name:"GitHub Advisory Database", code:"GH", kind:"Avisos de paquetes de software", href:"https://github.com/advisories", match:"github"},
];
const dateFmt = new Intl.DateTimeFormat("es-CO",{day:"numeric",month:"short",year:"numeric",hour:"2-digit",minute:"2-digit",timeZone:"America/Bogota"});
function fecha(value: Moment | null | undefined) {
  if (!value) return "Pendiente";
  const d=new Date(typeof value==="number" && value<1e12 ? value*1000 : value);
  return Number.isFinite(d.getTime()) ? dateFmt.format(d) : "Pendiente";
}
function safeLink(value:string, hosts?:string[]) {
  try { const u=new URL(value); return u.protocol==="https:" && (!hosts || hosts.includes(u.hostname)) ? u.href : undefined; } catch { return undefined; }
}
function sourceKey(s:string) {return s.toLowerCase().replace(/[^a-z0-9]/g,"");}
function RadarGraphic() {
  return <div className="radar-art" aria-hidden="true"><div className="radar-grid"/><div className="instrument"><div className="radar-beam"/><i className="ring r1"/><i className="ring r2"/><i className="ring r3"/><i className="ring r4"/><i className="axis ax"/><i className="axis ay"/><i className="axis ad"/><i className="axis ae"/><i className="beam-line"/><i className="target tg1"/><i className="target tg2"/><i className="target tg3"/><i className="pivot"/></div><i className="cross c1"/><i className="cross c2"/></div>;
}
const apiPath=(path:string)=>typeof window!=="undefined" && window.location.hostname==="josedavidosorio2005.github.io" ? "https://aurabyte-radar-alertas.helenbasil-8530.chatgpt.site"+path : path;
const logoPath=()=>typeof window!=="undefined" && window.location.hostname==="josedavidosorio2005.github.io" ? "/aurabyte-alertas/favicon.svg" : "/favicon.svg";
function Brand() {return <a className="brand" href="#inicio" aria-label="Aurabyte Radar, inicio"><img src={logoPath()} width="35" height="35" alt=""/><span>Aurabyte <b>Radar</b></span></a>;}

function TelegramStatus() {
  const [run,setRun]=useState<{conclusion:string; updated_at:string}|null>(null);
  const [unavailable,setUnavailable]=useState(false);
  useEffect(()=>{
    const controller=new AbortController();
    async function refresh(){
      if(document.hidden) return;
      try {
        const response=await fetch("https://api.github.com/repos/josedavidosorio2005/aurabyte-alertas/actions/workflows/canales.yml/runs?branch=main&status=completed&per_page=1",{signal:controller.signal});
        if(!response.ok) throw Error();
        const latest=(await response.json()).workflow_runs?.[0];
        if(!latest?.updated_at || !latest.conclusion) throw Error();
        if(!controller.signal.aborted){setRun(latest);setUnavailable(false);}
      }catch{if(!controller.signal.aborted)setUnavailable(true);}
    }
    void refresh();
    const timer=window.setInterval(refresh,300000);
    return ()=>{controller.abort();window.clearInterval(timer);};
  },[]);
  const late=run && Date.now()-Date.parse(run.updated_at)>3600000;
  const label=unavailable?"No se pudo comprobar el estado":!run?"Consultando estado…":run.conclusion!=="success"?"Último ciclo con incidencia":late?"Más de una hora sin ciclo confirmado":"Último ciclo correcto";
  return <div className="telegram-status"><Icon name="signal" size={16}/><div><strong>{label}</strong>
    {run && <small>{fecha(run.updated_at)} · Colombia</small>}
    <a href="https://github.com/josedavidosorio2005/aurabyte-alertas/actions/workflows/canales.yml" target="_blank" rel="noopener noreferrer">Ver historial de envíos</a></div></div>;
}

function Signup() {
  const [frequency,setFrequency]=useState("instant");
  const [shared,setShared]=useState("");
  const invitation="https://josedavidosorio2005.github.io/aurabyte-alertas/#suscripcion";
  async function share() {
    try {
      if (navigator.share) await navigator.share({title:"Alertas de AuraByte",url:invitation});
      else {await navigator.clipboard.writeText(invitation);setShared("Enlace copiado.");}
    } catch (e) {
      if (!(e instanceof DOMException && e.name==="AbortError")) setShared(invitation);
    }
  }
  return <section className="panel subscribe" id="suscripcion" aria-labelledby="sub-title">
    <div className="card-heading"><span className="icon-box violet"><Icon name="plane"/></span><h2 id="sub-title">Alertas por Telegram</h2></div>
    <p className="intro">Elige la frecuencia. En el chat de @AuraByteAlertasBot, pulsa Iniciar para confirmar tu suscripción.</p>
    <label className="form-field">Frecuencia<div className="select-wrap"><select value={frequency} onChange={e=>setFrequency(e.target.value)}><option value="instant">Al detectar novedades</option><option value="daily">Resumen diario</option></select><Icon name="chevron" size={16}/></div></label>
    <a className="btn primary submit" href={'https://t.me/AuraByteAlertasBot?start='+frequency}>Suscribirme en Telegram</a>
    <button type="button" className="btn light submit" onClick={share}>Compartir suscripción</button>
    {shared && <p role="status">{shared}</p>}
    <details className="hint"><summary>¿El enlace se cierra en tu teléfono?</summary>
      <p>Abre la app de Telegram, toca la lupa y busca <strong>@AuraByteAlertasBot</strong>. Entra al chat, pulsa Iniciar y envía <code>{frequency === "daily" ? "/diario" : "/inmediatas"}</code> para suscribirte. Para probar la entrega, envía <code>/prueba</code>.</p>
    </details>
    <p className="privacy"><Icon name="lock" size={15}/><span>Consulta tu suscripción con /estado o cancélala con /stop.</span></p>
    <TelegramStatus/>
  </section>;
}

function ManageForm({request,onClose}:{request:Manage;onClose:()=>void}) {
  const [busy,setBusy]=useState(false),[done,setDone]=useState(false),[msg,setMsg]=useState("");
  const confirm=request.action==="confirm";
  async function run() {
    setBusy(true);setMsg("");
    try{const r=await fetch(apiPath("/api/manage"),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(request)});const data=await r.json() as Partial<ResponseNote>;setMsg(String(data.message || (r.ok?"Solicitud completada.":"El enlace no es válido o ya caducó.")));setDone(r.ok);}catch{setMsg("No se pudo conectar. Vuelve a intentarlo.");}finally{setBusy(false);}
  }
  return <section className="manage panel"><div><h2>{confirm?"Confirmar suscripción":"Cancelar suscripción"}</h2><p>{confirm?"Confirma que quieres recibir estas alertas.":"Confirma que quieres dejar de recibir estas alertas."}</p><div role="status">{msg}</div></div><div className="manage-actions">{!done && <button className="btn primary" disabled={busy} onClick={run}>{busy?"Procesando…":confirm?"Confirmar alta":"Confirmar baja"}</button>}<button className="btn light" onClick={onClose} disabled={busy}>Cerrar</button></div></section>;
}

type RadarView = {query:string;severity:string;kev:boolean};
function parseView(params:URLSearchParams):RadarView {
  const level=params.get("nivel") || "all";
  return {query:(params.get("q") || "").slice(0,140),severity:Object.hasOwn(severities,level)?level:"all",kev:params.get("kev")==="1"};
}

export default function Home() {
  const [data,setData]=useState<Radar|null>(null),[fail,setFail]=useState(false),[busy,setBusy]=useState(true);
  const [query,setQuery]=useState(""),[severity,setSeverity]=useState("all"),[kev,setKev]=useState(false),[limit,setLimit]=useState(10),[menu,setMenu]=useState(false);
  const [manage,setManage]=useState<Manage|null>(null);
  const [viewMessage,setViewMessage]=useState("");
  useEffect(()=>{
    let params=new URLSearchParams(window.location.search);
    if(!["q","nivel","kev"].some(key=>params.has(key))) {
      try {params=new URLSearchParams(localStorage.getItem("aurabyte:radar-view") || "");}catch{}
    }
    const view=parseView(params);
    setQuery(view.query);setSeverity(view.severity);setKev(view.kev);
  },[]);
  function viewParams(){
    const params=new URLSearchParams();
    if(query.trim()) params.set("q",query.trim());
    if(severity!=="all") params.set("nivel",severity);
    if(kev) params.set("kev","1");
    return params;
  }
  function saveView(){
    try{localStorage.setItem("aurabyte:radar-view",viewParams().toString());setViewMessage("Vista guardada en este dispositivo.");}
    catch{setViewMessage("El navegador no permite guardar esta vista.");}
  }
  async function shareView(){
    const params=viewParams();
    // Include an explicit empty filter so a saved local view never overrides a shared view.
    if(!params.size)params.set("q","");
    const url=new URL(window.location.pathname,window.location.origin);
    url.search=params.toString();url.hash="alertas";
    try{await navigator.clipboard.writeText(url.href);setViewMessage("Enlace a esta vista copiado.");}
    catch{setViewMessage(url.href);}
  }
  const inFlight=useRef(false);
  const sync=useCallback(async()=>{
    if(inFlight.current) return;inFlight.current=true;setBusy(true);
    try {const r=await fetch(apiPath("/api/radar"),{cache:"no-store"});if(!r.ok) throw new Error();const d=await r.json() as Radar;if(!Array.isArray(d.items)||!Array.isArray(d.sources)) throw new Error();setData(d);setFail(false);}
    catch {setFail(true);}finally{setBusy(false);inFlight.current=false;}
  },[]);
  useEffect(()=>{void sync();const timer=window.setInterval(()=>{if(!document.hidden)void sync();},60000);return ()=>window.clearInterval(timer);},[sync]);
  useEffect(()=>{const url=new URL(window.location.href),a=url.searchParams.get("action"),token=url.hash.slice(1);if((a==="confirm" || a==="stop") && token){setManage({action:a,token});url.searchParams.delete("action");url.hash="";window.history.replaceState(null,"",url);}},[]);
  const items=data?.items;
  const filtered=useMemo(()=>{
    const q=query.trim().toLocaleLowerCase("es");
    return (items || []).filter(i=>(severity==="all" || i.severity===severity) && (!kev || i.kev) && (!q || [i.id,i.title,i.summary,...i.sources.map(s=>s.name)].some(s=>(s || "").toLocaleLowerCase("es").includes(q))));
  },[items,query,severity,kev]);
  const successful=data?.sources.filter(s=>s.lastSuccess) || [];
  const latest=successful.map(s=>s.lastSuccess!).sort((a,b)=>new Date(b).getTime()-new Date(a).getTime())[0];
  const hasFilter=!!query || kev || severity!=="all";
  function reset(){setQuery("");setSeverity("all");setKev(false);setLimit(10);setViewMessage("");}
  return <>
    <a href="#alertas" className="skip">Saltar a las alertas</a>
    <header className="top" id="inicio"><div className="wrap top-inner"><Brand/><nav className={menu?"nav open":"nav"} aria-label="Navegación principal"><a href="#alertas" onClick={()=>setMenu(false)}>Alertas</a><a href="#fuentes" onClick={()=>setMenu(false)}>Fuentes</a><a href="#suscripcion" onClick={()=>setMenu(false)}>Suscripción</a></nav><a className="head-cta" href="#suscripcion"><Icon name="bell" size={17}/>Recibir alertas</a><button className="menu-btn" type="button" aria-label={menu?"Cerrar menú":"Abrir menú"} aria-expanded={menu} onClick={()=>setMenu(!menu)}><Icon name={menu?"close":"menu"}/></button></div></header>
    <main className="wrap main">
      {manage && <ManageForm request={manage} onClose={()=>setManage(null)}/>}
      <section className="hero" aria-labelledby="page-title"><RadarGraphic/><div className="hero-content"><div className="hero-kicker"><span/> INTELIGENCIA DE VULNERABILIDADES</div><h1 id="page-title">Radar de<br/>seguridad<span>.</span></h1><p>Consulta los avisos de seguridad y recibe por Telegram su descripción y nivel de criticidad.</p></div></section>
      <div className="dashboard">
        <section className="feed" id="alertas" aria-labelledby="feed-title">
          <div className="section-line"><div><div className="section-kicker"><i/> Monitor de avisos</div><h2 id="feed-title">Últimas alertas</h2></div><button className="refresh" disabled={busy} onClick={sync} aria-label="Actualizar el panel"><Icon name="refresh" size={17}/><span>{busy?"Actualizando":"Actualizar"}</span></button></div>
          <div className="filters"><label className="search"><Icon name="search" size={19}/><span className="sr-only">Buscar por CVE, producto o fuente</span><input value={query} onChange={e=>{setQuery(e.target.value);setLimit(10);}} placeholder="Buscar CVE, producto o fuente…" type="search"/></label><label className="severity-select"><span className="sr-only">Filtrar por severidad</span><Icon name="filter" size={16}/><select value={severity} onChange={e=>{setSeverity(e.target.value);setLimit(10);}}><option value="all">Severidad</option>{Object.entries(severities).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select><Icon name="chevron" size={14}/></label></div>
          <div className="feed-meta"><label className="check"><input type="checkbox" checked={kev} onChange={e=>{setKev(e.target.checked);setLimit(10);}}/>Solo explotación confirmada</label><span>{data?`${filtered.length} ${filtered.length===1?"aviso":"avisos"}`:""}</span></div>
          <div className="view-actions"><button type="button" onClick={saveView}>Guardar mi vista</button><button type="button" onClick={shareView}>Copiar enlace a esta vista</button>{hasFilter && <button type="button" onClick={reset}>Quitar filtros</button>}</div>
          {viewMessage && <p className="hint" role="status">{viewMessage}</p>}
          {fail && <p className="warning" role="status">No se pudo actualizar el panel.{data?" Se muestra la última consulta disponible.":" Puedes volver a intentar la consulta."}</p>}
          {data?.sources.some(s=>s.error) && <p className="warning" role="status">Hay fuentes pendientes de sincronización. Consulta su estado en Fuentes.</p>}
          {filtered.length>0?<div className="alert-list">{filtered.slice(0,limit).map(i=><details className="alert-row" key={i.id}><summary><div className="row-main"><div className="row-flags"><span className={`severity s-${i.severity}`}><i/>{severities[i.severity] || severities.unknown}</span>{i.kev && <span className="kev-tag">Explotación confirmada</span>}</div><code>{i.id}</code>{i.title!==i.id && <h3>{i.title}</h3>}<div className="row-meta"><span>{i.sources.map(s=>s.name).join(" · ")}</span><span>{fecha(i.updated)}</span></div></div><span className="row-toggle"><Icon name="chevron" size={17}/></span></summary><div className="detail-body">{i.summary && <p>{i.summary}</p>}<div className="detail-links">{i.sources.map((s,idx)=>{const href=safeLink(s.url);return href?<a href={href} target="_blank" rel="noopener noreferrer" key={s.name+idx}>{s.name}<Icon name="link" size={14}/></a>:null;})}</div></div></details>)}</div>:<div className="empty"><span className="empty-icon"><Icon name="crosshair" size={27}/></span><h3>{busy && !data?"Consultando las fuentes…":hasFilter?"Ningún aviso coincide con los filtros":fail?"El panel está sin conexión":"Aún no hay avisos sincronizados"}</h3><p>{hasFilter?"Prueba con otro identificador o cambia la severidad.":busy && !data?"Los avisos aparecerán aquí cuando termine la consulta.":fail?"Usa Actualizar para repetir la consulta.":"Las novedades aparecerán aquí después de la primera sincronización."}</p>{hasFilter && <button className="text-btn" onClick={reset}>Quitar filtros</button>}</div>}
          {filtered.length>limit && <button className="more btn light" onClick={()=>setLimit(limit+10)}>Ver más avisos</button>}
          {latest && <p className="last">Última sincronización registrada: {fecha(latest)} · Hora de Colombia</p>}
        </section>
        <aside><Signup/><section id="fuentes" className="panel sources"><div className="card-heading"><span className="icon-box mint"><Icon name="layers"/></span><h2>Fuentes oficiales</h2></div><div className="source-list">{official.map(s=>{const state=data?.sources.find(f=>sourceKey(f.name).includes(s.match) || (s.match==="github" && /ghsa|ghad/.test(sourceKey(f.name))) || (s.match==="cisa" && sourceKey(f.name)==="kev"));return <div className="source-row" key={s.code}><span className="source-code">{s.code}</span><div><a href={s.href} rel="noopener noreferrer" target="_blank">{s.name}<Icon name="link" size={13}/></a><p>{s.kind}</p>{data && <small>{state?.error?"Reintento pendiente":state?.lastSuccess?fecha(state.lastSuccess):"Pendiente de sincronización"}</small>}</div></div>;})}</div><p className="attribution">Este producto utiliza datos de la API de NVD. NVD no lo avala ni lo certifica.</p></section></aside>
      </div>
    </main>
    <footer><div className="wrap foot"><Brand/><a className="rss" href={apiPath("/api/feed.xml")}><Icon name="clip" size={16}/>Suscribirse por RSS</a></div></footer>
  </>;
}
