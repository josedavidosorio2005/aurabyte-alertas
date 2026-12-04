import {createRemoteJWKSet, jwtVerify} from 'jose';

const issuer='https://token.actions.githubusercontent.com';
const keys=createRemoteJWKSet(new URL(issuer+'/.well-known/jwks'));
export async function githubJob(request,env,workflow="radar"){
  const header=request.headers.get('Authorization')||'';
  if(!env.RADAR_GITHUB_REPO_ID || !header.startsWith('Bearer ') || header.length>16000)return false;
  try{
    const {payload:p}=await jwtVerify(header.slice(7),keys,{issuer,audience:env.PUBLIC_ORIGIN,algorithms:['RS256'],requiredClaims:['iat','exp'],maxTokenAge:'10 minutes'});
    return p.repository_id===env.RADAR_GITHUB_REPO_ID && p.repository_owner_id==='195043085' &&
      p.repository==='josedavidosorio2005/aurabyte-alertas' && p.ref==='refs/heads/main' &&
      p.workflow_ref===p.repository+'/.github/workflows/'+workflow+'.yml@refs/heads/main' &&
      (p.event_name==='workflow_dispatch' || (workflow==='radar' && p.event_name==='schedule'));
  }catch{return false}
}
