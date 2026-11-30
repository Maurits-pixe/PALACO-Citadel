'use strict';
// v7.34 — three-signature root-transition evidence. Never activates the new root.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyRosterChain}=require('./github-attester-trust-succession.cjs');
const DOMAIN='PALACO-CITADEL-ATTESTER-ROOT-TRANSITION-V1\n';
const HASH=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const FIELDS=['schema','transition_id','previous_roster_sequence','previous_roster_sha256',
 'successor_roster_sequence','successor_roster_sha256','previous_root_spki_sha256',
 'successor_root_spki_sha256','independent_witness_id','witness_spki_sha256',
 'archive_operator_domain','issued_at','expires_at','action','decision',
 'publication','release_approved'];
const exact=(x,fields)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...fields].sort());
function time(s){
 if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)||
 !Number.isFinite(Date.parse(s))||new Date(s).toISOString().replace('.000Z','Z')!==s)
 throw Error('Invalid canonical attester root transition time');
 return Date.parse(s);
}
function signer(t,id){
 if(!t||!ID.test(t[id]||'')||!ID.test(t.operatorDomain||'')||
 !HASH.test(t.spkiSha256||'')||t.status!=='ACTIVE')
 throw Error('Missing externally pinned active attester transition signer');
 let key;try{
  key=crypto.createPublicKey(t.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==t.spkiSha256)
   throw Error('Ed25519 SPKI pin mismatch');
 }catch(e){throw Error('Untrusted attester transition signer: '+e.message);}
 return key;
}
function signed(p,key,sig,role){
 if(typeof sig!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(sig))
 throw Error('Invalid attester transition signature encoding');
 const value=Buffer.from(sig,'base64url');
 if(value.length!==64||value.toString('base64url')!==sig||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN+role+'\n'),canonical(p)]),key,value))
 throw Error('Invalid attester transition '+role+' signature');
}
function verifyTransition(previousBytes,successorBytes,previousRoot,successorRoot,
 rosterWitness,independentWitness,previousFloor,previousLatestPin,successorFloor,
 successorLatestPin,transitionBytes,now,spent=[]){
 const previous=verifyRosterChain(previousBytes,previousRoot,rosterWitness,
  previousFloor,previousLatestPin);
 const successor=verifyRosterChain(successorBytes,successorRoot,rosterWitness,
  successorFloor,successorLatestPin);
 const all=[previousRoot,successorRoot,rosterWitness,independentWitness];
 const keys=all.map(x=>x?.spkiSha256),domains=all.map(x=>x?.operatorDomain);
 if(keys.some(x=>!HASH.test(x||''))||new Set(keys).size!==4||
 domains.some(x=>!ID.test(x||''))||new Set(domains).size!==4||
 previousRoot.archiveOperatorDomain!==successorRoot.archiveOperatorDomain||
 (rosterWitness.archiveOperatorDomain!==undefined&&
 rosterWitness.archiveOperatorDomain!==previousRoot.archiveOperatorDomain)||
 [previousRoot.archiveOperatorDomain].some(x=>domains.includes(x))||
 !Number.isSafeInteger(now)||now<0||
 !Array.isArray(spent)||spent.some(x=>!HASH.test(x))||
 new Set(spent).size!==spent.length)
 throw Error('Four distinct externally pinned signer keys, operator roles and replay record required');
 // New root begins at independent genesis (sequence 1). Exact same membership,
 // including irreversible revocations, must be present in both verified rosters.
 if(!Array.isArray(successorBytes)||successorBytes.length!==1||
 successor.sequence!==1||
 JSON.stringify(previous.entries)!==JSON.stringify(successor.entries))
 throw Error('Successor root changed historic membership or revocation status');
 if(!Buffer.isBuffer(transitionBytes)||transitionBytes.length<1||
 transitionBytes.length>20000)throw Error('Missing attester transition evidence');
 let envelope;try{envelope=JSON.parse(transitionBytes.toString('utf8'));}
 catch{throw Error('Malformed attester transition evidence');}
 if(!transitionBytes.equals(canonical(envelope))||
 !exact(envelope,['payload','previous_signature','successor_signature','witness_signature'])||
 !exact(envelope.payload,FIELDS))
 throw Error('Noncanonical attester transition evidence');
 const p=envelope.payload;
 if(p.schema!=='palaco.citadel.atelier.attester-trust-root-transition/1'||
 !HASH.test(p.transition_id||'')||spent.includes(p.transition_id)||
 p.previous_roster_sequence!==previous.sequence||
 p.previous_roster_sha256!==previous.head||
 p.successor_roster_sequence!==successor.sequence||
 p.successor_roster_sha256!==successor.head||
 p.previous_root_spki_sha256!==previousRoot.spkiSha256||
 p.successor_root_spki_sha256!==successorRoot.spkiSha256||
 p.independent_witness_id!==independentWitness.witnessId||
 p.witness_spki_sha256!==independentWitness.spkiSha256||
 p.archive_operator_domain!==previousRoot.archiveOperatorDomain||
 p.action!=='ACKNOWLEDGE_ATTESTER_ROOT_TRANSITION_FOR_MANUAL_REVIEW_ONLY'||
 p.decision!=='HOLD'||p.publication!=='DENY'||p.release_approved!==false)
 throw Error('Attester transition replay, split-view or forged release');
 const issued=time(p.issued_at),expires=time(p.expires_at);
 if(expires<=issued||expires-issued>86400000||now<issued||now>=expires)
 throw Error('Attester root transition outside bounded validity');
 signed(p,signer(previousRoot,'signerId'),envelope.previous_signature,'PREVIOUS_ROOT');
 signed(p,signer(successorRoot,'signerId'),envelope.successor_signature,'SUCCESSOR_ROOT');
 signed(p,signer(independentWitness,'witnessId'),envelope.witness_signature,'WITNESS');
 return {schema:'palaco.citadel.atelier.attester-trust-root-transition-verification/1',
  result:'THREE_SIGNATURE_ATTESTER_ROOT_TRANSITION_VERIFIED_FOR_REVIEW_ONLY',
  transition_id:p.transition_id,previous_head:previous.head,successor_head:successor.head,
  signer_pins:[previousRoot.spkiSha256,successorRoot.spkiSha256,independentWitness.spkiSha256],
  permanent_revocations_preserved:true,transition_authorized:false,
  successor_root_activated:false,remote_custody_proven:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Three independently pinned signatures to a read-only candidate; no operational root activation, independent external custody or release authority'};
}
module.exports={verifyTransition,DOMAIN};
