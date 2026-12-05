'use strict';
// v7.22 — root-succession proof, verified offline. No root is made trusted by this module.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyRosterChain}=require('./github-witness-trust-roster.cjs');
const HASH=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-WITNESS-ROOT-TRANSITION-V1\n';
const FIELDS=['schema','transition_id','previous_roster_sequence','previous_roster_sha256',
 'successor_roster_sequence','successor_roster_sha256','previous_root_spki_sha256',
 'successor_root_spki_sha256','independent_witness_id','archive_operator_domain',
 'issued_at','expires_at','action','decision','publication','release_approved'];
const equal=(o,fields)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&
 JSON.stringify(Object.keys(o).sort())===JSON.stringify([...fields].sort());
function instant(s){
 if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)||
 !Number.isFinite(Date.parse(s))||new Date(s).toISOString().replace('.000Z','Z')!==s)
 throw Error('Invalid canonical transition time');
 return Date.parse(s);
}
function signed(key,p,role,sig){
 if(typeof sig!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(sig))
 throw Error('Invalid root transition signature encoding');
 const b=Buffer.from(sig,'base64url');
 if(b.length!==64||b.toString('base64url')!==sig||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN+role+'\n'),canonical(p)]),key,b))
 throw Error('Invalid root transition '+role+' signature');
}
function trusted(t){
 if(!t||!ID.test(t.signerId||'')||!HASH.test(t.spkiSha256||'')||t.status!=='ACTIVE')
 throw Error('Missing active externally pinned signer');
 const key=crypto.createPublicKey(t.publicKeyPem);
 if(key.asymmetricKeyType!=='ed25519'||
 sha(key.export({type:'spki',format:'der'}))!==t.spkiSha256)
 throw Error('Untrusted root transition SPKI pin');
 return key;
}
function verifyTransition(previousBytes,successorBytes,previousTrust,successorTrust,
 previousFloor,successorFloor,witnessTrust,transitionBytes,now,spent=[]){
 const a=verifyRosterChain(previousBytes,previousTrust,previousFloor);
 const b=verifyRosterChain(successorBytes,successorTrust,successorFloor);
 if(previousTrust.spkiSha256===successorTrust.spkiSha256||
 !witnessTrust||!ID.test(witnessTrust.witnessId||'')||
 !HASH.test(witnessTrust.spkiSha256||'')||witnessTrust.status!=='ACTIVE'||
 new Set([previousTrust.spkiSha256,successorTrust.spkiSha256,witnessTrust.spkiSha256]).size!==3||
 !Number.isSafeInteger(now)||now<0||!Array.isArray(spent)||
 spent.some(v=>!HASH.test(v))||new Set(spent).size!==spent.length)
 throw Error('Independent root rotation keys, trusted time and replay pin required');
 // A successor roster's initial membership is byte-for-byte identical to the
 // previous latest membership. The new root cannot resurrect revoked keys.
 const listed=a.entries.find(x=>x.witness_id===witnessTrust.witnessId);
 if(!listed||listed.status!=='ACTIVE'||listed.spki_sha256!==witnessTrust.spkiSha256||
 listed.public_key_pem!==witnessTrust.publicKeyPem||
 listed.operator_domain===a.archive_operator_domain)
 throw Error('Transition witness is not an active independently pinned roster witness');
 if(a.archive_operator_domain!==b.archive_operator_domain||
 JSON.stringify(a.entries)!==JSON.stringify(b.entries)||
 successorBytes.length!==1)
 throw Error('Root transition changed membership, revocation or archive owner');
 if(!Buffer.isBuffer(transitionBytes)||transitionBytes.length<1||transitionBytes.length>20000)
 throw Error('Invalid root transition proof bytes');
 let e;try{e=JSON.parse(transitionBytes.toString('utf8'));}
 catch{throw Error('Malformed root transition proof');}
 if(!transitionBytes.equals(canonical(e))||
 !equal(e,['payload','previous_signature','successor_signature','witness_signature'])||
 !equal(e.payload,FIELDS))
 throw Error('Noncanonical or unexpected root transition fields');
 const p=e.payload;
 if(p.schema!=='palaco.citadel.atelier.witness-root-transition/1'||
 !HASH.test(p.transition_id||'')||spent.includes(p.transition_id)||
 p.previous_roster_sequence!==a.sequence||p.previous_roster_sha256!==a.head||
 p.successor_roster_sequence!==b.sequence||p.successor_roster_sha256!==b.head||
 p.previous_root_spki_sha256!==previousTrust.spkiSha256||
 p.successor_root_spki_sha256!==successorTrust.spkiSha256||
 p.independent_witness_id!==witnessTrust.witnessId||
 p.archive_operator_domain!==a.archive_operator_domain||
 p.action!=='ACKNOWLEDGE_ROOT_TRANSITION_FOR_MANUAL_REVIEW_ONLY'||
 p.decision!=='HOLD'||p.publication!=='DENY'||p.release_approved!==false)
 throw Error('Root transition replay, lineage or forged authority');
 const first=instant(p.issued_at),last=instant(p.expires_at);
 if(last<=first||last-first>86400000||now<first||now>=last)
 throw Error('Root transition outside bounded validity');
 signed(trusted(previousTrust),p,'PREVIOUS_ROOT',e.previous_signature);
 signed(trusted(successorTrust),p,'SUCCESSOR_ROOT',e.successor_signature);
 signed(trusted({signerId:witnessTrust.witnessId,...witnessTrust}),p,'WITNESS',e.witness_signature);
 return {schema:'palaco.citadel.atelier.witness-root-transition-verification/1',
 result:'THREE_SIGNATURE_ROOT_SUCCESSION_REVIEW_ONLY',
 transition_id:p.transition_id,previous_head:a.head,successor_head:b.head,
 signer_pins:[previousTrust.spkiSha256,successorTrust.spkiSha256,witnessTrust.spkiSha256],
 historic_revocation_continuity_checked:true,
 transition_authorized:false,remote_custody_proven:false,
 decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
 limitation:'Three pinned signatures certify a root-transition proposal, not external independence, real key custody, publication or authority to activate a new root'};
}
module.exports={verifyTransition,DOMAIN};
