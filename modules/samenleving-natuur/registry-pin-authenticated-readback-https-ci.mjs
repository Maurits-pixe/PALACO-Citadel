// v33 CI-only authenticated HTTPS retrieval. No production transport or authorization.
import {request} from 'node:https';
import {checkServerIdentity} from 'node:tls';
import {createHash,X509Certificate} from 'node:crypto';
import {TextDecoder} from 'node:util';
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const hash=x=>createHash('sha256').update(x).digest('hex');
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const MAX_WIRE=12*1024*1024;
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function context(configText){
 if(typeof configText!=='string'||Buffer.byteLength(configText)>262144)throw Error('TRANSPORT_CONFIG');
 const c=JSON.parse(configText);
 if(!c||Object.keys(c).sort().join(',')!=='caPem,endpoint,spkiPin,timeoutMs'||!hex(c.spkiPin)||typeof c.caPem!=='string'||!c.caPem.includes('-----BEGIN CERTIFICATE-----')||!Number.isSafeInteger(c.timeoutMs)||c.timeoutMs<100||c.timeoutMs>5000)throw Error('TRANSPORT_CONFIG');
 const u=new URL(c.endpoint);
 // CI network boundary: numeric IPv4 loopback only, no DNS, redirects or user-controlled paths.
 if(u.protocol!=='https:'||u.hostname!=='127.0.0.1'||!u.port||u.pathname!=='/readback'||u.search||u.hash||u.username||u.password||u.href!==c.endpoint)throw Error('ENDPOINT_POLICY');
 return {c,u};
}
function requestBody(i){
 if(!i||!Number.isSafeInteger(i.sequence)||i.sequence<1||i.sequence>1000||![i.previous,i.challenge,i.pendingDigest,i.targetDigest,i.identity].every(hex))throw Error('CHALLENGE_CONTEXT');
 return JSON.stringify({schema:'palaco-citadel-https-readback-v33',identity:i.identity,sequence:i.sequence,previous:i.previous,challenge:i.challenge,pendingDigest:i.pendingDigest,targetDigest:i.targetDigest});
}
function decode(body){
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(body),r=JSON.parse(text);
 if(!r||Object.keys(r).sort().join(',')!=='bundle,checkpoint,receiptText,responseText'||typeof r.responseText!=='string'||Buffer.byteLength(r.responseText)>4096)throw Error('RESPONSE_SCHEMA');
 for(const [x,max] of [[r.bundle,9*1024*1024],[r.checkpoint,262144],[r.receiptText,262144]])if(x!==null&&(typeof x!=='string'||Buffer.byteLength(x)>max))throw Error('COMPONENT_LIMIT');
 return r;
}
export function verifyReadbackWire(wireText,wireDigest){
 try{gate();if(typeof wireText!=='string'||Buffer.byteLength(wireText)>MAX_WIRE||!hex(wireDigest)||hash(wireText)!==wireDigest)throw Error('WIRE_DIGEST');const raw=Buffer.from(wireText,'utf8');if(raw.toString('utf8')!==wireText)throw Error('WIRE_ENCODING');return {state:'VERIFIED_READBACK_WIRE_EVIDENCE_ONLY',...decode(raw),wireDigest,authorization:'DENY'};}catch{return deny('WIRE_UNVERIFIED');}
}
export async function retrieveAuthenticatedReadback(configText,challenge){
 try{
 gate();const {c,u}=context(configText),body=requestBody(challenge);
 return await new Promise(resolve=>{
 let req,timer,settled=false;
 function finish(result){if(settled)return;settled=true;clearTimeout(timer);resolve(result);}
 function fail(reason){finish(deny(reason));req?.destroy();}
 try{
 req=request(u,{method:'POST',agent:false,ca:c.caPem,rejectUnauthorized:true,minVersion:'TLSv1.2',maxHeaderSize:8192,headers:{'content-type':'application/json','accept':'application/json','accept-encoding':'identity','content-length':Buffer.byteLength(body),'cache-control':'no-store'},checkServerIdentity(host,cert){
 const err=checkServerIdentity(host,cert);if(err)return err;
 try{const actual=hash(new X509Certificate(cert.raw).publicKey.export({type:'spki',format:'der'}));if(actual!==c.spkiPin)return Error('SPKI_PIN_CONFLICT');}
 catch{return Error('SPKI_VERIFICATION_FAILURE');}
 }},res=>{
 if(res.statusCode!==200){return fail('HTTP_STATUS');}
 const type=res.headers['content-type'],encoding=res.headers['content-encoding'],length=res.headers['content-length'];
 if(typeof type!=='string'||!/^application\/json(?:;\s*charset=utf-8)?$/i.test(type)||encoding!==undefined&&encoding!=='identity'){return fail('HTTP_CONTENT_POLICY');}
 if(length!==undefined&&(!/^\d+$/.test(length)||Number(length)>MAX_WIRE)){return fail('WIRE_LIMIT');}
 let size=0;const chunks=[];
 res.on('data',chunk=>{if(settled)return;size+=chunk.length;if(size>MAX_WIRE){fail('WIRE_LIMIT');return;}chunks.push(chunk);});
 res.on('aborted',()=>fail('TRUNCATED_RESPONSE'));
 res.on('error',()=>fail('RESPONSE_FAILURE'));
 res.on('end',()=>{if(settled)return;try{
 if(!res.complete||length!==undefined&&size!==Number(length))return fail('TRUNCATED_RESPONSE');
 const raw=Buffer.concat(chunks,size),r=decode(raw);finish({state:'AUTHENTICATED_READBACK_TRANSPORT_EVIDENCE_ONLY',...r,wireText:raw.toString('utf8'),wireDigest:hash(raw),authorization:'DENY'});
 }catch{fail('RESPONSE_SCHEMA');}});
 });
 req.on('error',err=>fail(err.message==='SPKI_PIN_CONFLICT'?'SPKI_PIN_CONFLICT':'HTTPS_FAILURE'));
 timer=setTimeout(()=>fail('DEADLINE_EXCEEDED'),c.timeoutMs);
 req.end(body);
 }catch{fail('HTTPS_FAILURE');}
 });
 }catch{return deny('TRANSPORT_POLICY');}
}
// The caller must retain the pending digest before invoking this operation.
// No network call occurs unless the journal validates the exact staged challenge and source.
export async function retrieveAndFinalizeReadback(journal,sequence,head,pendingDigest,configText){
 try{
 gate();if(!hex(pendingDigest))return deny('PENDING_REQUIRED');
 const i=journal.stage(sequence,head,pendingDigest);
 if(i.state!=='STAGED_READBACK_EVIDENCE_ONLY'||i.pendingDigest!==pendingDigest)return deny('CHALLENGE_UNVERIFIED');
 const r=await retrieveAuthenticatedReadback(configText,i);
 if(r.state!=='AUTHENTICATED_READBACK_TRANSPORT_EVIDENCE_ONLY')return r;
 const result=journal.finalize(sequence,head,pendingDigest,r.responseText,r.bundle,r.checkpoint,r.receiptText);
 return result.state==='COMMITTED_READBACK_EVIDENCE_ONLY'?{...result,wireDigest:r.wireDigest}:deny('FINALIZE_UNVERIFIED');
 }catch{return deny('RETRIEVAL_FAILURE');}
}
