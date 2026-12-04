const enc=new TextEncoder();
const b64=a=>btoa(String.fromCharCode(...new Uint8Array(a))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
const un64=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const material=env=>Uint8Array.from(atob(env.RADAR_KEY),c=>c.charCodeAt(0));
async function key(env,type,usages){
  const root=await crypto.subtle.importKey('raw',material(env),'HKDF',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:enc.encode('Aurabyte Radar v1'),info:enc.encode(type)},root,type==='HMAC'?{name:type,hash:'SHA-256',length:256}:{name:type,length:256},false,usages);
}
export async function sign(env,data){return b64(await crypto.subtle.sign('HMAC',await key(env,'HMAC',['sign']),enc.encode(data)))}
export async function token(env,id,purpose){return id+'.'+await sign(env,purpose+'/'+id)}
export async function verify(env,value,purpose){
  if(!/^[\da-f-]{36}\.[\w-]{43}$/.test(value||''))return null;
  const [id,mac]=value.split('.');
  const ok=await crypto.subtle.verify('HMAC',await key(env,'HMAC',['verify']),un64(mac),enc.encode(purpose+'/'+id));
  return ok?id:null;
}
export async function seal(env,text){
  const iv=crypto.getRandomValues(new Uint8Array(12));
  return b64(iv)+'.'+b64(await crypto.subtle.encrypt({name:'AES-GCM',iv},await key(env,'AES-GCM',['encrypt']),enc.encode(text)));
}
export async function unseal(env,ciphertext){
  const [iv,data]=ciphertext.split('.');
  return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:un64(iv)},await key(env,'AES-GCM',['decrypt']),un64(data)));
}
