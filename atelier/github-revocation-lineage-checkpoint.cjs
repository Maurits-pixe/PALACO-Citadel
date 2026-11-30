'use strict';
// v7.29 — independently pinned checkpoint witness over exact v7.28 revocation lineage.
// Read-only, fail closed. A valid checkpoint is NOT custody or activation authority.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyLineage}=require('./github-revocation-witness-lineage.cjs');
const HASH=/^[0-9a-f]{64}$/,ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const DOMAIN='PALACO-CITADEL-REVOCATION-LINEAGE-CHECKPOINT-WITNESS-V1\n';
const FIELDS=['schema','witness_id','observation_id','lineage_sha256',
 'lineage_sequence','lineage_head_sha256','roster_sequence','roster_sha256',
 'revocation_observation_count','observed_at','action','decision','publication',
 'release_approved','remote_custody_proven'];
const exact=(o,fields)=>o!==null&&typeof o==='object'&&!Array.isArray(o)&&
 JSON.stringify(Object.keys(o).sort())===JSON.stringify([...fields].sort());
function clock(value){
 if(typeof value!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value)||
 !Number.isFinite(Date.parse(value))||
 new Date(value).toISOString().replace('.000Z','Z')!==value)
 throw Error('Invalid canonical checkpoint witness UTC time');
 return Date.parse(value);
}
function verifyCheckpointWitness(lineageBytes,contexts,lineageFloor,latestRosterPin,
 now,raw,witnessTrust,spentCheckpointIds=[],spentRevocationIds=[]){
 // Recheck all v7.28 signed evidence and externally supplied nonzero anti-rollback floors.
 const lineage=verifyLineage(lineageBytes,contexts,lineageFloor,latestRosterPin,
  now,spentRevocationIds);
 if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>16000||
 !witnessTrust||!ID.test(witnessTrust.witnessId||'')||
 !ID.test(witnessTrust.operatorDomain||'')||
 !ID.test(witnessTrust.archiveOperatorDomain||'')||
 witnessTrust.operatorDomain===witnessTrust.archiveOperatorDomain||
 witnessTrust.status!=='ACTIVE'||!HASH.test(witnessTrust.spkiSha256||'')||
 !Array.isArray(spentCheckpointIds)||spentCheckpointIds.some(x=>!HASH.test(x))||
 new Set(spentCheckpointIds).size!==spentCheckpointIds.length)
 throw Error('Missing separately pinned active checkpoint witness or replay history');
 // Distinct from ALL first-layer v7.27 revocation signers and roster root.
 const signerPins=new Set();
 const signerDomains=new Set();
 for(const context of contexts){
  if(!context||!context.witnessTrust||!context.rootTrust||
   !HASH.test(context.witnessTrust.spkiSha256||'')||
   !HASH.test(context.rootTrust.spkiSha256||''))
   throw Error('Missing historical revocation signer trust anchors');
  signerPins.add(context.witnessTrust.spkiSha256);
  signerPins.add(context.rootTrust.spkiSha256);
  signerDomains.add(context.witnessTrust.operatorDomain);
 }
 if(signerPins.has(witnessTrust.spkiSha256)||
 signerDomains.has(witnessTrust.operatorDomain))
 throw Error('Checkpoint witness overlaps revocation signer, roster root or operator');
 let envelope;
 try{envelope=JSON.parse(raw.toString('utf8'));}
 catch{throw Error('Malformed revocation checkpoint witness JSON');}
 if(!exact(envelope,['payload','signature'])||
 !exact(envelope.payload,FIELDS)||!raw.equals(canonical(envelope)))
 throw Error('Noncanonical revocation checkpoint witness');
 const p=envelope.payload;
 if(p.schema!=='palaco.citadel.atelier.revocation-lineage-checkpoint-witness/1'||
 p.action!=='ACKNOWLEDGE_PINNED_REVOCATION_LINEAGE_FOR_REVIEW_ONLY'||
 p.witness_id!==witnessTrust.witnessId||
 !HASH.test(p.observation_id||'')||spentCheckpointIds.includes(p.observation_id)||
 p.lineage_sha256!==sha(lineageBytes)||
 p.lineage_sequence!==lineage.sequence||
 p.lineage_head_sha256!==lineage.head||
 p.roster_sequence!==lineage.roster_sequence||
 p.roster_sha256!==lineage.roster_sha256||
 p.revocation_observation_count!==lineage.observation_count||
 p.decision!=='HOLD'||p.publication!=='DENY'||
 p.release_approved!==false||p.remote_custody_proven!==false)
 throw Error('Revocation checkpoint split-view, replay or forged GO');
 const observed=clock(p.observed_at);
 if(!Number.isSafeInteger(now)||now<0||observed>now||now-observed>86400000)
 throw Error('Stale or future revocation checkpoint observation');
 let key;
 try{
  key=crypto.createPublicKey(witnessTrust.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==witnessTrust.spkiSha256)
   throw Error('SPKI fingerprint mismatch');
 }catch(err){throw Error('Untrusted checkpoint witness key: '+err.message);}
 if(typeof envelope.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(envelope.signature))
 throw Error('Invalid checkpoint signature encoding');
 const sig=Buffer.from(envelope.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==envelope.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,sig))
 throw Error('Invalid revocation checkpoint Ed25519 signature');
 return {schema:'palaco.citadel.atelier.revocation-lineage-checkpoint-verification/1',
  result:'PINNED_REVOCATION_LINEAGE_CHECKPOINT_WITNESSED_FOR_REVIEW_ONLY',
  observation_id:p.observation_id,witness_id:p.witness_id,
  lineage_sha256:sha(lineageBytes),lineage_sequence:lineage.sequence,
  lineage_head_sha256:lineage.head,roster_sequence:lineage.roster_sequence,
  roster_sha256:lineage.roster_sha256,
  revocation_observation_count:lineage.observation_count,
  declared_signer_separation_checked:true,
  externally_independent_witness_proven:false,remote_custody_proven:false,
  root_activated:false,transfer_performed:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Cryptographic pin and distinct declared signer; independent administration, revocation freshness, off-site custody and GO remain unproven'};
}
module.exports={verifyCheckpointWitness,DOMAIN};
