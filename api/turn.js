'use strict';
const WINDOW_MS=60000;
const MAX_REQUESTS_PER_WINDOW=24;
const STORE_KEY=Symbol.for('dusty.plane.turn.rateLimit');
function getRateStore(){if(!globalThis[STORE_KEY])globalThis[STORE_KEY]=new Map();return globalThis[STORE_KEY];}
function allowRequest(ip){const now=Date.now(),store=getRateStore(),record=store.get(ip);if(!record||now-record.startedAt>=WINDOW_MS){store.set(ip,{startedAt:now,count:1});return true;}if(record.count>=MAX_REQUESTS_PER_WINDOW)return false;record.count+=1;return true;}
function isIceServer(entry){if(!entry||typeof entry!=='object')return false;const urls=entry.urls||entry.url;if(typeof urls==='string')return /^(stun|stuns|turn|turns):/i.test(urls);return Array.isArray(urls)&&urls.length>0&&urls.every(url=>typeof url==='string'&&/^(stun|stuns|turn|turns):/i.test(url));}
function cleanIceServers(entries){if(!Array.isArray(entries))return[];return entries.filter(isIceServer).map(entry=>{const clean={urls:entry.urls||entry.url};if(entry.username)clean.username=entry.username;if(entry.credential)clean.credential=entry.credential;if(entry.credentialType)clean.credentialType=entry.credentialType;return clean;});}
function hasTurnServer(iceServers){return iceServers.some(entry=>{const urls=Array.isArray(entry.urls)?entry.urls:[entry.urls];return urls.some(url=>/^turns?:/i.test(url));});}
module.exports=async function handler(req,res){
res.setHeader('Cache-Control','no-store, max-age=0');res.setHeader('Pragma','no-cache');res.setHeader('X-Content-Type-Options','nosniff');
res.setHeader('Access-Control-Allow-Origin','*');res.setHeader('Access-Control-Allow-Methods','GET, OPTIONS');res.setHeader('Access-Control-Allow-Headers','Accept, Content-Type');res.setHeader('Access-Control-Max-Age','86400');
if(req.method==='OPTIONS')return res.status(204).end();if(req.method!=='GET'){res.setHeader('Allow','GET, OPTIONS');return res.status(405).json({error:'Method not allowed'});}
const region=String((req.query&&req.query.region)||'eu').toLowerCase();if(region!=='eu'&&region!=='asia')return res.status(400).json({error:'Unsupported TURN region. Use eu or asia.'});
const forwardedFor=String(((req.headers||{})['x-forwarded-for'])||'');const clientIp=forwardedFor.split(',')[0].trim()||'unknown';if(!allowRequest(clientIp))return res.status(429).json({error:'Too many requests. Please retry in a minute.'});
const controller=new AbortController();const timeout=setTimeout(()=>controller.abort(),8000);
try{let upstream,provider;
if(region==='eu'){
const rawDomain=String(process.env.METERED_APP_DOMAIN||'').trim();const apiKey=String(process.env.METERED_TURN_API_KEY||'').trim();const domain=rawDomain.replace(/^https?:\/\//i,'').replace(/\/+$/,'');
if(!/^[a-z0-9.-]+\.metered\.live$/i.test(domain)||!apiKey)return res.status(503).json({error:'European TURN service is not configured.'});
const upstreamUrl=new URL('https://'+domain+'/api/v1/turn/credentials');upstreamUrl.searchParams.set('apiKey',apiKey);
upstream=await fetch(upstreamUrl,{method:'GET',headers:{Accept:'application/json'},cache:'no-store',signal:controller.signal});provider='Metered';
}else{
const ident=String(process.env.XIRSYS_IDENT||'').trim();const secret=String(process.env.XIRSYS_SECRET||'').trim();const channel=String(process.env.XYRSIS_CHANNEL||process.env.XIRSYS_CHANNEL||'').trim();
if(!ident||!secret||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(channel))return res.status(503).json({error:'Singapore Xirsys TURN service is not configured.'});
const authorization='Basic '+Buffer.from(ident+':'+secret).toString('base64');const upstreamUrl='https://ss.xirsys.com/_turn/'+encodeURIComponent(channel)+'?webrtc=1&expire=60';
upstream=await fetch(upstreamUrl,{method:'PUT',headers:{Authorization:authorization,Accept:'application/json'},cache:'no-store',signal:controller.signal});provider='Xirsys';}
if(!upstream.ok){const status=upstream.status===401?502:upstream.status;return res.status(status).json({error:provider+' TURN credentials request failed.',upstreamStatus:upstream.status});}
const payload=await upstream.json();let entries;
if(region==='eu')entries=Array.isArray(payload)?payload:(payload&&Array.isArray(payload.iceServers)?payload.iceServers:(payload&&Array.isArray(payload.ice_servers)?payload.ice_servers:[]));
else{if(!payload||payload.s!=='ok'||!payload.v)return res.status(502).json({error:'Xirsys returned an unsuccessful response.'});entries=payload.v.iceServers;}
const iceServers=cleanIceServers(entries);if(!hasTurnServer(iceServers))return res.status(502).json({error:provider+' response did not contain TURN servers.'});return res.status(200).json(iceServers);
}catch(error){const code=error&&error.name==='AbortError'?'timeout':'request_error';return res.status(502).json({error:'Could not retrieve TURN credentials.',code});}finally{clearTimeout(timeout);}}
