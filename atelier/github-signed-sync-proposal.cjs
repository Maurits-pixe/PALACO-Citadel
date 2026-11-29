'use strict';
// v7.15: offline signed synchronization PROPOSAL verifier, never an executor.
// The proposer key and both floor checkpoints must come from external trust domains.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {reconcile,validateSnapshot}=require('./github-spent-registry-reconcile.cjs');
const HEX=/^[a-f0-9]{64}$/;
const NAME=/^[A-Za-z0-9_.:-]{3,100}$/;
const TIME=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
const DOMAIN='PALACO-CITADEL-SIGNED-REGISTRY-SYNC-PROPOSAL-V1\n';
const PAYLOAD=['schema','proposer_id','source_archive','destination_archive',
 'source_snapshot_sha256','destination_snapshot_sha256',
 'source_sequence','source_head_sha256','destination_sequence',
 'destination_head_sha256','proposed_head_sha256','missing_record_hashes',
 'proposal_id','created_at','expires_at','action'];
const eq=(v,fields)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&
 JSON.stringify(Object.keys(v).sort())===JSON.stringify([...fields].sort());
function instant(s){
 if(typeof s!=='string'||!TIME.test(s)||!Number.isFinite(Date.parse(s))||
 new Date(s).toISOString().replace('.000Z','Z')!==s)throw Error('Invalid canonical proposal time');
 return Date.parse(s);
}
function parse(raw){
 if(!Buffer.isBuffer(raw)||raw.length<1||raw.length>30000)
 throw Error('Missing or oversized signed proposal');
 let e;try{e=JSON.parse(raw.toString('utf8'));}catch{throw Error('Malformed proposal JSON');}
 if(!raw.equals(canonical(e))||!eq(e,['payload','signature'])||
 !eq(e.payload,PAYLOAD))throw Error('Noncanonical proposal or unexpected fields');
 return e;
}
function verifyProposal(proposalBytes,sourceBytes,destinationBytes,
 sourceId,destinationId,sourceFloor,destinationFloor,trustedKey,now,spentProposalIds=[]){
 const e=parse(proposalBytes),p=e.payload;
 if(!NAME.test(sourceId||'')||!NAME.test(destinationId||'')||
 sourceId===destinationId||!trustedKey||!NAME.test(trustedKey.proposerId||'')||
 !HEX.test(trustedKey.spkiSha256||'')||!Array.isArray(spentProposalIds)||
 spentProposalIds.some(id=>!HEX.test(id))||
 !Number.isSafeInteger(now)||now<0)
 throw Error('Missing independent proposer trust or anti-replay context');
 if(p.schema!=='palaco.citadel.atelier.signed-sync-proposal/1'||
 p.action!=='REQUEST_MANUAL_SYNC_REVIEW_ONLY'||p.proposer_id!==trustedKey.proposerId||
 p.source_archive!==sourceId||p.destination_archive!==destinationId||
 !HEX.test(p.proposal_id||'')||spentProposalIds.includes(p.proposal_id)||
 !HEX.test(p.source_snapshot_sha256||'')||
 !HEX.test(p.destination_snapshot_sha256||'')||
 !HEX.test(p.source_head_sha256||'')||
 !(p.destination_head_sha256===null||HEX.test(p.destination_head_sha256||''))||
 !HEX.test(p.proposed_head_sha256||'')||
 !Number.isSafeInteger(p.source_sequence)||!Number.isSafeInteger(p.destination_sequence)||
 p.source_sequence<=p.destination_sequence||p.destination_sequence<0||
 !Array.isArray(p.missing_record_hashes)||p.missing_record_hashes.length<1||
 p.missing_record_hashes.length>10000||
 p.missing_record_hashes.some(x=>!HEX.test(x)))
 throw Error('Invalid sync proposal, identity or already consumed proposal ID');
 const created=instant(p.created_at),expires=instant(p.expires_at);
 if(created>=expires||expires-created>86400000||now<created||now>=expires)
 throw Error('Sync proposal outside bounded validity period');
 if(!Buffer.isBuffer(sourceBytes)||!Buffer.isBuffer(destinationBytes)||
 p.source_snapshot_sha256!==sha(sourceBytes)||
 p.destination_snapshot_sha256!==sha(destinationBytes))
 throw Error('Sync proposal snapshot byte binding mismatch');
 const source=validateSnapshot(sourceBytes,sourceId,sourceFloor);
 const destination=validateSnapshot(destinationBytes,destinationId,destinationFloor);
 const compare=reconcile(sourceBytes,destinationBytes,sourceId,destinationId,
 sourceFloor,destinationFloor);
 if(compare.status!=='ARCHIVE_B_BEHIND'||compare.common_prefix!==destination.sequence||
 p.source_sequence!==source.sequence||p.destination_sequence!==destination.sequence||
 p.source_head_sha256!==source.head||
 p.destination_head_sha256!==destination.head||
 p.proposed_head_sha256!==source.head||
 JSON.stringify(p.missing_record_hashes)!==JSON.stringify(source.records.slice(destination.sequence).map(x=>x.entry_sha256)))
 throw Error('Fork, stale state, missing record or snapshot history mismatch');
 let key;
 try{
  key=crypto.createPublicKey(trustedKey.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||
   sha(key.export({format:'der',type:'spki'}))!==trustedKey.spkiSha256)
   throw Error('Incorrect externally pinned key');
 }catch(e){throw Error('Untrusted proposer key: '+e.message);}
 if(typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(e.signature))
 throw Error('Invalid proposer signature encoding');
 const sig=Buffer.from(e.signature,'base64url');
 if(sig.length!==64||sig.toString('base64url')!==e.signature||
 !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),key,sig))
 throw Error('Invalid proposer signature');
 return {schema:'palaco.citadel.atelier.sync-proposal-verification/1',
  result:'PINNED_SIGNATURE_VALID_MANUAL_SYNC_REVIEW_ONLY',
  proposal_id:p.proposal_id,proposer_id:p.proposer_id,
  source_archive:sourceId,destination_archive:destinationId,
  source_sequence:source.sequence,destination_sequence:destination.sequence,
  source_head_sha256:source.head,proposed_head_sha256:source.head,
  missing_count:p.missing_record_hashes.length,
  synchronization_authorized:false,transfer_performed:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'A signed proposal verifies intent and snapshot bindings, not archive independence, transfer approval, durable custody or distributed atomicity'};
}
module.exports={verifyProposal,DOMAIN};
