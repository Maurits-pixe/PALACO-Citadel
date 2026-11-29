'use strict';
// v7.20 — two independently pinned Ed25519 witnesses to exactly one signed inventory HEAD.
// Strictly read-only; neither a witness nor matching signatures authorize custody, GO or release.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyChain}=require('./github-signed-receipt-inventory.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const UTC=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
const DOMAIN='PALACO-CITADEL-INVENTORY-HEAD-WITNESS-V1\n';
const FIELDS=['schema','witness_id','observation_id','checkpoint_sequence',
 'checkpoint_sha256','inventory_sha256','observed_at','action',
 'decision','publication','release_approved','external_custody_proven'];
const eq=(v,fields)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&
 JSON.stringify(Object.keys(v).sort())===JSON.stringify([...fields].sort());
function date(s){
 if(typeof s!=='string'||!UTC.test(s)||!Number.isFinite(Date.parse(s))||
 new Date(s).toISOString().replace('.000Z','Z')!==s)throw Error('Invalid canonical witness UTC time');
 return Date.parse(s);
}
function decode(raw){
 if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>16000)
 throw Error('Missing or oversized inventory witness');
 let e;try{e=JSON.parse(raw.toString('utf8'));}catch{throw Error('Malformed witness JSON');}
 if(!raw.equals(canonical(e))||!eq(e,['payload','signature'])||!eq(e.payload,FIELDS))
 throw Error('Noncanonical witness or unexpected fields');
 return e;
}
function verifyWitnesses(rawChain,checkpointTrust,externalFloor,witnesses,trusts,now,usedIds=[]){
 const chain=verifyChain(rawChain,checkpointTrust,externalFloor);
 if(!Array.isArray(witnesses)||witnesses.length!==2||
 !Array.isArray(trusts)||trusts.length!==2||
 !Array.isArray(usedIds)||usedIds.some(x=>!HEX.test(x))||
 new Set(usedIds).size!==usedIds.length||
 !Number.isSafeInteger(now)||now<0)
 throw Error('Two witnesses, external trust, replay history and trusted UTC required');
 const seenWitness=new Set(),seenKeys=new Set(),seenObservations=new Set();
 const observations=[];
 for(let i=0;i<2;i++){
  const e=decode(witnesses[i]),p=e.payload,t=trusts[i];
  if(!t||!ID.test(t.witnessId||'')||!HEX.test(t.spkiSha256||'')||
   t.status!=='ACTIVE'||seenWitness.has(t.witnessId)||
   seenKeys.has(t.spkiSha256)||p.witness_id!==t.witnessId)
   throw Error('Revoked, duplicated or untrusted checkpoint witness');
  seenWitness.add(t.witnessId);seenKeys.add(t.spkiSha256);
  if(p.schema!=='palaco.citadel.atelier.inventory-head-witness/1'||
   p.action!=='ACKNOWLEDGE_PINNED_INVENTORY_HEAD_ONLY'||
   !HEX.test(p.observation_id||'')||seenObservations.has(p.observation_id)||
   usedIds.includes(p.observation_id)||
   p.checkpoint_sequence!==chain.sequence||
   p.checkpoint_sha256!==chain.head||
   p.inventory_sha256!==chain.inventory_sha256||
   p.decision!=='HOLD'||p.publication!=='DENY'||
   p.release_approved!==false||p.external_custody_proven!==false)
   throw Error('Split-view, replay or forged witness authority');
  seenObservations.add(p.observation_id);
  const observed=date(p.observed_at);
  if(observed>now||now-observed>86400000)
   throw Error('Witness observation is stale or from the future');
  let key;
  try{
   key=crypto.createPublicKey(t.publicKeyPem);
   if(key.asymmetricKeyType!=='ed25519'||
    sha(key.export({type:'spki',format:'der'}))!==t.spkiSha256)
    throw Error('Key fingerprint mismatch');
  }catch(err){throw Error('Untrusted witness public key: '+err.message);}
  if(typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(e.signature))
   throw Error('Invalid witness signature encoding');
  const signature=Buffer.from(e.signature,'base64url');
  if(signature.length!==64||signature.toString('base64url')!==e.signature||
   !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
   throw Error('Invalid inventory witness signature');
  observations.push({witness_id:p.witness_id,observation_id:p.observation_id,
   witness_envelope_sha256:sha(witnesses[i])});
 }
 return {schema:'palaco.citadel.atelier.dual-inventory-witness-verification/1',
  result:'TWO_PINNED_INVENTORY_HEAD_WITNESSES_AGREE',
  checkpoint_sequence:chain.sequence,checkpoint_sha256:chain.head,
  inventory_sha256:chain.inventory_sha256,observations,
  externally_independent_witnesses_proven:false,
  external_custody_proven:false,release_approved:false,
  decision:'HOLD',publication:'DENY',evidence_usable:false,
  limitation:'Two signatures bind one checkpoint HEAD, not actual external independence, freshness of revocations, witnessed remote custody or GO'};
}
module.exports={verifyWitnesses,DOMAIN};
