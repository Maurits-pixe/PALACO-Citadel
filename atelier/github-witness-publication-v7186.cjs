'use strict';
// Prospective continuation of a fully verified v7.185 prefix. No network or operational authority.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const I=require('./github-independent-event-checkpoints-v7185.cjs'),L=require('./github-authority-event-ledger-v7184.cjs'),C=require('./github-offline-checkpoint-v7179.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const DOMAIN='PALACO-CITADEL-CHECKPOINT-WITNESS-PUBLICATION-V7186\0',MAX_RECORDS=32,MAX_RECORD_BYTES=1024*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain publication record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected publication fields');}
const active=r=>r.members.filter(m=>!m.revoked);
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Publication or witness overlaps historical role');}
function genesisFor(base,publishers){
 const r=I.verifyHistory(base);C.rosterDigest(publishers);
 return hash('genesis',{base_head_sha256:r.head_sha256,base_event_head_sha256:r.event_head_sha256,base_position:r.position,publisher_roster_sha256:C.rosterDigest(publishers)});
}
function start(base,history,publishers){
 const b=I.verifyHistory(base),a=base.history,trace=L.checkpointTrace(history);
 assert.deepEqual(history.migration_input,a.migration_input,'Migration trust changed');
 assert.deepEqual(history.genesis,a.genesis,'Authority genesis changed');
 assert.equal(history.pins.genesis_sha256,a.pins.genesis_sha256,'Event genesis changed');
 assert.ok(history.pins.floor_position>=a.pins.floor_position,'Event floor regression');
 if(history.pins.floor_position===a.pins.floor_position)assert.equal(history.pins.floor_sha256,a.pins.floor_sha256,'Event floor changed');
 assert.ok(history.events.length>=a.events.length,'Event prefix truncated');
 assert.deepEqual(history.events.slice(0,a.events.length),a.events,'Event prefix changed');
 assert.deepEqual(history.external_emergency_trust.slice(0,a.external_emergency_trust.length),a.external_emergency_trust,'Emergency trust prefix changed');
 C.rosterDigest(publishers);
 const roster={revision:1,members:base.roster.map(w=>({...w,revoked:false}))};
 rosterDigest(roster);separate(roster.members,trace.roles);separate(publishers,[...roster.members,...trace.roles]);
 let n=0;const contexts=trace.reports.map((report,i)=>{if(history.events[i].change.kind==='EMERGENCY')n++;
  return {report,emergency_trust_sha256:hash('trust-prefix',history.external_emergency_trust.slice(0,n))};});
 return {head:hash('genesis',{base_head_sha256:b.head_sha256,base_event_head_sha256:b.event_head_sha256,base_position:b.position,publisher_roster_sha256:C.rosterDigest(publishers)}),
  baseHead:b.head_sha256,eventHead:b.event_head_sha256,eventGenesis:history.pins.genesis_sha256,position:0,eventPosition:b.position,roster,publishers,roles:trace.roles,contexts,rotations:0,checkpoints:0};
}
function prepare(s,change){
 assert.ok(s.position<MAX_RECORDS,'Record count budget');
 assert.ok(change&&['ROTATION','CHECKPOINT'].includes(change.kind),'Invalid record kind');
 let next={...s},transition;
 if(change.kind==='ROTATION'){
  exact(change,['kind','roster']);transitionPayload(s.roster,change.roster);
  const old=new Set(s.roster.members.map(m=>m.id));assert.ok(change.roster.members.filter(m=>!old.has(m.id)).every(m=>!m.revoked),'New witness already revoked');
  separate(change.roster.members,[...s.roles,...s.publishers]);next.roster=change.roster;next.rotations++;
  transition={roster:change.roster};
 }else{
  exact(change,['kind']);const c=s.contexts[s.eventPosition];assert.ok(c,'No next event to checkpoint');
  next.eventPosition++;next.eventHead=c.report.head_sha256;next.checkpoints++;
  transition={event_position:next.eventPosition,event_head_sha256:next.eventHead,verified_report_sha256:hash('report',c.report),emergency_trust_sha256:c.emergency_trust_sha256};
 }
 return {next,payload:{schema:'palaco.citadel.checkpoint-witness-event/1',kind:change.kind,position:s.position+1,previous_sha256:s.head,
  base_checkpoint_head_sha256:s.baseHead,event_genesis_sha256:s.eventGenesis,previous_event_position:s.eventPosition,previous_event_head_sha256:s.eventHead,
  witness_revision:s.roster.revision,witness_roster_sha256:rosterDigest(s.roster),transition,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false}};
}
function messageFor(role,p){assert.ok(['outgoing','incoming','checkpoint','publisher'].includes(role),'Invalid signing role');return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));}
function pair(members,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Publication signature rejected');}
}
function publicationPayload({payload,signatures,publishers,challenge}){
 assert.ok(hex(challenge),'External publication challenge required');
 return {schema:'palaco.citadel.external-anchor-publication/1',position:payload.position,previous_sha256:payload.previous_sha256,
 witness_event_sha256:hash('witness-event',{payload,signatures}),base_checkpoint_head_sha256:payload.base_checkpoint_head_sha256,
 publisher_roster_sha256:C.rosterDigest(publishers),challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function recordDigest(r){return hash('record',r);}
function replay({base,history,publishers,records,pins,external_challenges,external_observations},complete){
 exact(pins,['genesis_sha256','head_sha256','floor_position','floor_sha256','publisher_roster_sha256']);
 assert.ok(['genesis_sha256','head_sha256','floor_sha256','publisher_roster_sha256'].every(k=>hex(pins[k])),'Independent publication anchors required');
 assert.equal(C.rosterDigest(publishers),pins.publisher_roster_sha256,'Publisher roster anchor mismatch');
 assert.ok(Array.isArray(records)&&records.length<=MAX_RECORDS,'Record budget');
 assert.ok(Array.isArray(external_challenges)&&external_challenges.length===records.length&&external_challenges.every(hex),'External challenge count mismatch');
 assert.equal(new Set(external_challenges).size,external_challenges.length,'Publication challenge replay');
 assert.ok(Number.isSafeInteger(pins.floor_position)&&pins.floor_position>=0&&pins.floor_position<=records.length,'Invalid publication floor');
 let s=start(base,history,publishers);assert.equal(s.head,pins.genesis_sha256,'Publication genesis mismatch');
 const positions=new Map([[0,s.head]]);
 for(let i=0;i<records.length;i++){
  const r=records[i];exact(r,['change','payload','signatures','publication']);assert.ok(Buffer.byteLength(JSON.stringify(r))<=MAX_RECORD_BYTES,'Record byte budget');
  const {next,payload}=prepare(s,r.change);assert.deepEqual(r.payload,payload,'Witness event payload mismatch');
  if(r.change.kind==='ROTATION'){exact(r.signatures,['outgoing','incoming']);pair(active(s.roster),'outgoing',payload,r.signatures.outgoing);pair(active(next.roster),'incoming',payload,r.signatures.incoming);}
  else{exact(r.signatures,['checkpoint']);pair(active(s.roster),'checkpoint',payload,r.signatures.checkpoint);}
  exact(r.publication,['payload','signatures']);
  const p=publicationPayload({payload,signatures:r.signatures,publishers,challenge:external_challenges[i]});
  assert.deepEqual(r.publication.payload,p,'Publication payload mismatch');pair(publishers,'publisher',p,r.publication.signatures);
  next.head=recordDigest(r);next.position=s.position+1;s=next;positions.set(s.position,s.head);
 }
 assert.equal(s.head,pins.head_sha256,'Publication head mismatch');assert.equal(positions.get(pins.floor_position),pins.floor_sha256,'Publication floor mismatch');
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Observation budget');
 for(const o of external_observations){exact(o,['payload','signatures']);assert.ok(Buffer.byteLength(JSON.stringify(o))<=MAX_RECORD_BYTES,'Observation byte budget');
  const p=o.payload.position;assert.ok(Number.isSafeInteger(p)&&p>=1&&p<=records.length,'Future publication observation');pair(publishers,'publisher',o.payload,o.signatures);
  assert.deepEqual(o,records[p-1].publication,'Conflicting signed publication observation');}
 if(complete)assert.equal(s.eventPosition,s.contexts.length,'Uncheckpointed successor events');
 return s;
}
function proposal({input,change}){return prepare(replay(input,false),change).payload;}
function verifyHistory(input){
 const s=replay(input,true);
 return Object.freeze({schema:'palaco.citadel.verified-checkpoint-publication-history/1',position:s.position,head_sha256:s.head,event_position:s.eventPosition,event_head_sha256:s.eventHead,
  witness_revision:s.roster.revision,revoked_witness_ids:Object.freeze(s.roster.members.filter(m=>m.revoked).map(m=>m.id)),rotations:s.rotations,successor_checkpoints:s.checkpoints,
  witness_signatures_verified:s.rotations*4+s.checkpoints*2,publication_signatures_verified:s.position*2,
  remote_publication_verified:false,external_anchor_persistence_verified:false,challenge_freshness_verified:false,independent_organizations_verified:false,
  authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
module.exports={MAX_RECORDS,genesisFor,proposal,messageFor,publicationPayload,recordDigest,verifyHistory};
