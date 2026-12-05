'use strict';
// v7.16: independently pinned, two-recipient acknowledgment of an already verified proposal.
// NO network send, authorization, release, or evidence of actual remote custody.
const crypto=require('node:crypto');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyProposal}=require('./github-signed-sync-proposal.cjs');
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9_.:-]{3,100}$/;
const UTC=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;
const DOMAIN='PALACO-CITADEL-SYNC-RECEIPT-V1\n';
const FIELDS=['schema','recipient_id','receipt_id','proposal_sha256','proposal_id',
 'source_archive','destination_archive','proposed_head_sha256','received_at','action'];
const eq=(v,k)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&
 JSON.stringify(Object.keys(v).sort())===JSON.stringify([...k].sort());
function date(s){
 if(typeof s!=='string'||!UTC.test(s)||!Number.isFinite(Date.parse(s))||
 new Date(s).toISOString().replace('.000Z','Z')!==s)throw Error('Invalid receipt UTC timestamp');
 return Date.parse(s);
}
function decode(bytes){
 if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>16000)
 throw Error('Missing or oversized receipt');
 let obj;try{obj=JSON.parse(bytes.toString('utf8'));}catch{throw Error('Malformed receipt JSON');}
 if(!bytes.equals(canonical(obj))||!eq(obj,['payload','signature'])||
 !eq(obj.payload,FIELDS))throw Error('Noncanonical receipt or unexpected fields');
 return obj;
}
function verifyReceipts(proposalBytes,receipts,trusts,ctx,usedReceipts=[]){
 if(!Array.isArray(receipts)||receipts.length!==2||
 !Array.isArray(trusts)||trusts.length!==2||
 !ctx||!Array.isArray(usedReceipts)||usedReceipts.some(x=>!HEX.test(x))||
 new Set(usedReceipts).size!==usedReceipts.length)
 throw Error('Two receipts, distinct external trust records and replay context required');
 const verified=verifyProposal(proposalBytes,ctx.sourceBytes,ctx.destinationBytes,
  ctx.sourceId,ctx.destinationId,ctx.sourceFloor,ctx.destinationFloor,
  ctx.proposerTrust,ctx.now,ctx.usedProposalIds||[]);
 const proposal=JSON.parse(proposalBytes.toString('utf8')).payload;
 const expires=date(proposal.expires_at),created=date(proposal.created_at);
 const seenRecipient=new Set(),seenKey=new Set(),seenReceipt=new Set();
 const checks=[];
 for(let i=0;i<2;i++){
  const e=decode(receipts[i]),p=e.payload,t=trusts[i];
  if(!t||!ID.test(t.recipientId||'')||!HEX.test(t.spkiSha256||'')||
  t.status!=='ACTIVE'||seenRecipient.has(t.recipientId)||
  seenKey.has(t.spkiSha256)||p.recipient_id!==t.recipientId)
   throw Error('Revoked, duplicate or untrusted receipt recipient');
  seenRecipient.add(t.recipientId);seenKey.add(t.spkiSha256);
  if(p.schema!=='palaco.citadel.atelier.sync-receipt/1'||
  p.action!=='ACKNOWLEDGE_MANUAL_PROPOSAL_REVIEW_ONLY'||
  !HEX.test(p.receipt_id||'')||seenReceipt.has(p.receipt_id)||
  usedReceipts.includes(p.receipt_id)||
  p.proposal_sha256!==sha(proposalBytes)||p.proposal_id!==proposal.proposal_id||
  p.source_archive!==verified.source_archive||
  p.destination_archive!==verified.destination_archive||
  p.proposed_head_sha256!==verified.proposed_head_sha256)
   throw Error('Receipt replay, wrong proposal or archive binding');
  seenReceipt.add(p.receipt_id);
  const received=date(p.received_at);
  if(received<created||received>=expires||received>ctx.now)
   throw Error('Receipt outside proposal validity or trusted observation time');
  let pub;
  try{
   pub=crypto.createPublicKey(t.publicKeyPem);
   if(pub.asymmetricKeyType!=='ed25519'||
    sha(pub.export({type:'spki',format:'der'}))!==t.spkiSha256)
    throw Error('Key fingerprint mismatch');
  }catch(err){throw Error('Untrusted receipt public key: '+err.message);}
  if(typeof e.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(e.signature))
   throw Error('Invalid receipt signature encoding');
  const sig=Buffer.from(e.signature,'base64url');
  if(sig.length!==64||sig.toString('base64url')!==e.signature||
   !crypto.verify(null,Buffer.concat([Buffer.from(DOMAIN),canonical(p)]),pub,sig))
   throw Error('Invalid receipt Ed25519 signature');
  checks.push({recipient_id:p.recipient_id,receipt_id:p.receipt_id,receipt_sha256:sha(receipts[i])});
 }
 return {schema:'palaco.citadel.atelier.dual-sync-receipt-verification/1',
  result:'TWO_PINNED_RECEIPTS_VALID_MANUAL_REVIEW_ONLY',
  proposal_id:proposal.proposal_id,proposal_sha256:sha(proposalBytes),
  destination_archive:verified.destination_archive,
  proposed_head_sha256:verified.proposed_head_sha256,receipts:checks,
  receipt_acknowledged:true,remote_custody_proven:false,
  synchronization_authorized:false,transfer_performed:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Signed receipt intent only; genuine independence, remote custody, revocation freshness and replay history require external trust'};
}
module.exports={verifyReceipts,DOMAIN};
