'use strict';
// v7.24: one separately pinned witness signs exact root-succession ledger bytes/head.
// Read-only verification; external custody, real independence and release remain UNPROVEN.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyLedger}=require('./github-root-succession-ledger.cjs');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-SUCCESSION-LEDGER-WITNESS-V1\n';
const FIELDS=['schema','witness_id','observation_id','ledger_sha256',
 'ledger_sequence','ledger_head_sha256','first_root_spki_sha256',
 'latest_root_spki_sha256','observed_at','action','decision','publication',
 'release_approved','remote_custody_proven'];
const exact=(x,k)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...k].sort());
function date(s){
 if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)||
 !Number.isFinite(Date.parse(s))||new Date(s).toISOString().replace('.000Z','Z')!==s)
 throw Error('Invalid canonical witness observation time');
 return Date.parse(s);
}
function verifyWitness(ledgerBytes,contexts,externalFloor,now,raw,witnessTrust,usedIds=[]){
 const checked=verifyLedger(ledgerBytes,contexts,externalFloor,now);
 if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>16000||
 !witnessTrust||!ID.test(witnessTrust.witnessId||'')||
 !ID.test(witnessTrust.operatorDomain||'')||
 !ID.test(witnessTrust.archiveOperatorDomain||'')||
 witnessTrust.operatorDomain===witnessTrust.archiveOperatorDomain||
 witnessTrust.status!=='ACTIVE'||!HEX.test(witnessTrust.spkiSha256||'')||
 !Array.isArray(usedIds)||usedIds.some(x=>!HEX.test(x))||
 new Set(usedIds).size!==usedIds.length)
 throw Error('Missing active separately pinned non-archive witness or replay history');
 let envelope;try{envelope=JSON.parse(raw.toString('utf8'));}
 catch{throw Error('Malformed succession witness');}
 if(!raw.equals(canonical(envelope))||
 !exact(envelope,['payload','signature'])||!exact(envelope.payload,FIELDS))
 throw Error('Noncanonical succession witness');
 const p=envelope.payload,entries=JSON.parse(ledgerBytes.toString('utf8')).entries;
 const first=entries[0],last=entries.at(-1);
 if(p.schema!=='palaco.citadel.atelier.succession-ledger-witness/1'||
 p.action!=='ACKNOWLEDGE_PINNED_SUCCESSION_LEDGER_ONLY'||
 p.witness_id!==witnessTrust.witnessId||
 !HEX.test(p.observation_id||'')||usedIds.includes(p.observation_id)||
 p.ledger_sha256!==sha(ledgerBytes)||p.ledger_sequence!==checked.sequence||
 p.ledger_head_sha256!==checked.head||
 p.first_root_spki_sha256!==first.previous_root_spki_sha256||
 p.latest_root_spki_sha256!==last.successor_root_spki_sha256||
 [first.previous_root_spki_sha256,last.successor_root_spki_sha256].includes(witnessTrust.spkiSha256)||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Conflicting succession witness, replay or forged release authority');
 const observed=date(p.observed_at);
 if(observed>now||now-observed>86400000)
 throw Error('Stale or future succession witness observation');
 let key;
 try{
  key=crypto.createPublicKey(witnessTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==witnessTrust.spkiSha256)
   throw Error('Externally pinned witness key mismatch');
 }catch(err){throw Error('Untrusted succession witness public key: '+err.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
 throw Error('Invalid witness signature encoding');
 const signature=Buffer.from(envelope.signature,'base64url');
 if(signature.length!==64||signature.toString('base64url')!==envelope.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,signature))
 throw Error('Invalid succession witness Ed25519 signature');
 return {schema:'palaco.citadel.atelier.succession-ledger-witness-verification/1',
  result:'PINNED_SUCCESSION_LEDGER_WITNESS_VALID_FOR_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  ledger_sha256:sha(ledgerBytes),ledger_sequence:checked.sequence,
  ledger_head_sha256:checked.head,first_root_spki_sha256:p.first_root_spki_sha256,
  latest_root_spki_sha256:p.latest_root_spki_sha256,
  declared_operator_separation_checked:true,
  actual_independence_proven:false,remote_custody_proven:false,
  root_activated:false,transfer_performed:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Read-only externally pinned witness signature and fully reverified ledger; organisational independence and durable external custody remain unproven'};
}
module.exports={verifyWitness,DOMAIN};
