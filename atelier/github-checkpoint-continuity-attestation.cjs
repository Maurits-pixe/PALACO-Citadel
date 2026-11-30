'use strict';
// v7.31: separately signed, read-only attestation of a full v7.30 checkpoint history.
// It makes no assertion of independent organizational custody or permission to GO.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyContinuity}=require('./github-revocation-checkpoint-continuity.cjs');
const HEX=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-REVOCATION-CHECKPOINT-CONTINUITY-ATTESTATION-V1\n';
const FIELDS=['schema','attester_id','attestation_id','continuity_sha256',
 'continuity_sequence','continuity_head_sha256','continuity_floor_sequence',
 'continuity_floor_sha256','lineage_sequence','lineage_head_sha256',
 'roster_sequence','roster_sha256','observation_count',
 'observed_at','action','decision','publication','release_approved',
 'external_custody_proven'];
const exact=(x,f)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...f].sort());
function parseTime(s){
 if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)||
 !Number.isFinite(Date.parse(s))||new Date(s).toISOString().replace('.000Z','Z')!==s)
 throw Error('Invalid canonical attestation UTC timestamp');
 return Date.parse(s);
}
function verifyAttestation(historyBytes,contexts,continuityFloor,latestLineagePin,
 latestRosterPin,now,attestationBytes,attesterTrust,spentAttestations=[],
 spentCheckpointIds=[]){
 const history=verifyContinuity(historyBytes,contexts,continuityFloor,latestLineagePin,
  latestRosterPin,now,spentCheckpointIds);
 if(!Buffer.isBuffer(attestationBytes)||attestationBytes.length<1||
 attestationBytes.length>16000||!attesterTrust||
 !ID.test(attesterTrust.attesterId||'')||
 !ID.test(attesterTrust.operatorDomain||'')||
 !ID.test(attesterTrust.archiveOperatorDomain||'')||
 attesterTrust.operatorDomain===attesterTrust.archiveOperatorDomain||
 attesterTrust.status!=='ACTIVE'||!HEX.test(attesterTrust.spkiSha256||'')||
 !Array.isArray(spentAttestations)||spentAttestations.some(x=>!HEX.test(x))||
 new Set(spentAttestations).size!==spentAttestations.length)
 throw Error('Missing separately pinned active continuity attester or replay history');
 // The independent signer pin and declared operator must not be any historic
 // v7.29 checkpoint signer, initial revocation witness, or roster root.
 const forbiddenKeys=new Set(),forbiddenDomains=new Set();
 for(const ctx of contexts){
  if(!ctx||!ctx.witnessTrust||!Array.isArray(ctx.lineageContexts))
   throw Error('Missing historical signer trust contexts');
  forbiddenKeys.add(ctx.witnessTrust.spkiSha256);
  forbiddenDomains.add(ctx.witnessTrust.operatorDomain);
  for(const x of ctx.lineageContexts){
   if(!x?.witnessTrust||!x?.rootTrust)
    throw Error('Missing signed revocation lineage trust anchor');
   forbiddenKeys.add(x.witnessTrust.spkiSha256);
   forbiddenKeys.add(x.rootTrust.spkiSha256);
   forbiddenDomains.add(x.witnessTrust.operatorDomain);
  }
 }
 if(forbiddenKeys.has(attesterTrust.spkiSha256)||
 forbiddenDomains.has(attesterTrust.operatorDomain))
 throw Error('Continuity attester must be separate from all historic checkpoint, revocation and root roles');
 // A known revoked key cannot attest even when the caller marks it ACTIVE.
 const latestRoster=contexts.at(-1)?.lineageContexts?.at(-1)?.rosterBytes?.at(-1);
 if(!Buffer.isBuffer(latestRoster))throw Error('Missing latest signed revocation roster');
 let roster;try{roster=JSON.parse(latestRoster.toString('utf8')).payload;}
 catch{throw Error('Malformed latest signed revocation roster');}
 if(roster.entries.some(e=>e.spki_sha256===attesterTrust.spkiSha256&&e.status==='REVOKED'))
 throw Error('Continuity attester key revoked by signed roster');
 let e;try{e=JSON.parse(attestationBytes.toString('utf8'));}
 catch{throw Error('Malformed continuity attestation');}
 if(!attestationBytes.equals(canonical(e))||
 !exact(e,['payload','signature'])||!exact(e.payload,FIELDS))
 throw Error('Noncanonical continuity attestation');
 const p=e.payload;
 if(p.schema!=='palaco.citadel.atelier.revocation-checkpoint-continuity-attestation/1'||
 p.action!=='ACKNOWLEDGE_PINNED_CHECKPOINT_CONTINUITY_FOR_REVIEW_ONLY'||
 p.attester_id!==attesterTrust.attesterId||!HEX.test(p.attestation_id||'')||
 spentAttestations.includes(p.attestation_id)||
 p.continuity_sha256!==sha(historyBytes)||
 p.continuity_sequence!==history.sequence||
 p.continuity_head_sha256!==history.head||
 p.continuity_floor_sequence!==continuityFloor.sequence||
 p.continuity_floor_sha256!==continuityFloor.head||
 p.lineage_sequence!==history.lineage_sequence||
 p.lineage_head_sha256!==history.lineage_head_sha256||
 p.roster_sequence!==history.roster_sequence||
 p.roster_sha256!==history.roster_sha256||
 p.observation_count!==history.checkpoint_observation_count||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.external_custody_proven!==false)
 throw Error('Checkpoint continuity attestation split-view, replay or forged GO');
 const observed=parseTime(p.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed>now||now-observed>86400000)
 throw Error('Stale or future continuity attestation');
 let key;try{
  key=crypto.createPublicKey(attesterTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({type:'spki',format:'der'}))!==attesterTrust.spkiSha256)
   throw Error('Attester SPKI mismatch');
 }catch(err){throw Error('Untrusted continuity attester key: '+err.message);}
 if(typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(e.signature))
 throw Error('Invalid attester signature encoding');
 const sig=Buffer.from(e.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==e.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,sig))
 throw Error('Invalid continuity attestation Ed25519 signature');
 return {schema:'palaco.citadel.atelier.checkpoint-continuity-attestation-verification/1',
  result:'PINNED_CHECKPOINT_CONTINUITY_ATTESTED_FOR_MANUAL_REVIEW_ONLY',
  attestation_id:p.attestation_id,attester_id:p.attester_id,
  continuity_sha256:sha(historyBytes),continuity_sequence:history.sequence,
  continuity_head_sha256:history.head,
  continuity_floor_sequence:continuityFloor.sequence,
  continuity_floor_sha256:continuityFloor.head,
  lineage_head_sha256:history.lineage_head_sha256,
  roster_sha256:history.roster_sha256,
  externally_independent_attester_proven:false,remote_custody_proven:false,
  root_activated:false,transfer_performed:false,decision:'HOLD',
  publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Offline signature binds exact history and external pins but does not prove external trust custody, freshness of revocations or release authority'};
}
module.exports={verifyAttestation,DOMAIN};
