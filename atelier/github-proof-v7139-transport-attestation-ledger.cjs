'use strict';
// v7.139: independently anchored, read-only transport attestation history.
// External head authenticates ordering; v7.138 signatures authenticate observations,
// not ledger positions. No append, storage, release or delivery authority.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {canonical}=require('./github-proof-v7105-independent-review-quorum.cjs');
const {MAX_BYTES}=require('./github-proof-v7136-portable-custody-archive-history.cjs');
const {verifyTransportAttestation}=require('./github-proof-v7138-independent-transport-attestation.cjs');
const DOMAIN='PALACO-CITADEL-ATELIER-OFFLINE-TRANSPORT-LEDGER-V7139\0';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const GENESIS_SHA256=sha(DOMAIN+'GENESIS');
const isSha=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const isId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{16,96}$/.test(x);
const MAX_ENTRIES=64,MAX_TOTAL_BYTES=64*1024*1024;
function plain(o){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain ledger record required');}
function fields(o,keys){plain(o);assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected ledger record fields');}
function validateEntry(entry){
 fields(entry,['sequence','previous_sha256','evidence']);
 assert.ok(Number.isSafeInteger(entry.sequence)&&entry.sequence>=1&&entry.sequence<=MAX_ENTRIES,'Invalid ledger sequence');
 assert.ok(isSha(entry.previous_sha256),'Invalid ledger predecessor SHA');
 fields(entry.evidence,['archive_bytes_base64','trust','payload','attestations','witnesses']);
 const encoded=entry.evidence.archive_bytes_base64;
 assert.ok(typeof encoded==='string'&&encoded.length>0&&encoded.length<=4*Math.ceil(MAX_BYTES/3),'Bounded archive encoding required');
 const bytes=Buffer.from(encoded,'base64');
 assert.ok(bytes.length>0&&bytes.length<=MAX_BYTES&&bytes.toString('base64')===encoded,'Noncanonical or oversized archive encoding');
 return bytes;
}
function entryDigest(entry){
 validateEntry(entry);
 return sha(DOMAIN+canonical(entry));
}
function verifyTransportLedger({entries,pins,external_attestation_pins,external_witness_rosters,external_observations}){
 assert.ok(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX_ENTRIES,'Bounded nonempty transport history required');
 fields(pins,['genesis_sha256','head_sha256','floor_sequence','floor_sha256']);
 assert.equal(pins.genesis_sha256,GENESIS_SHA256,'Independent transport genesis mismatch');
 assert.ok(isSha(pins.head_sha256)&&isSha(pins.floor_sha256)&&Number.isSafeInteger(pins.floor_sequence)&&
  pins.floor_sequence>=1&&pins.floor_sequence<=MAX_ENTRIES,'Invalid independent transport head/floor');
 plain(external_attestation_pins);plain(external_witness_rosters);
 assert.ok(Array.isArray(external_observations)&&external_observations.length<=128,'Bounded external transport observations required');
 const observed=new Map();
 for(const o of external_observations){
  fields(o,['attestation_id','attestation_sha256']);
  assert.ok(isId(o.attestation_id)&&isSha(o.attestation_sha256),'Invalid external transport observation');
  assert.ok(!observed.has(o.attestation_id)||observed.get(o.attestation_id)===o.attestation_sha256,'Historical transport split view');
  observed.set(o.attestation_id,o.attestation_sha256);
 }
 let previous=GENESIS_SHA256,floorSeen=false,total=0;
 const spent=new Set(),reports=[];
 for(let i=0;i<entries.length;i++){
  const entry=entries[i],bytes=validateEntry(entry),ev=entry.evidence;
  total+=bytes.length;assert.ok(total<=MAX_TOTAL_BYTES,'Aggregate transport archive byte budget exceeded');
  assert.equal(entry.sequence,i+1,'Transport ledger gap or reordering');
  assert.equal(entry.previous_sha256,previous,'Transport ledger predecessor mismatch');
  const id=ev.payload?.attestation_id;
  assert.ok(isId(id),'Invalid original transport attestation ID');
  assert.ok(!spent.has(id),'Historical transport attestation replay');
  assert.ok(Object.hasOwn(external_attestation_pins,id)&&isSha(external_attestation_pins[id]),'Missing independent original attestation SHA');
  assert.ok(Object.hasOwn(external_witness_rosters,id),'Missing independent historical transport roster');
  const result=verifyTransportAttestation({bytes,trust:ev.trust,payload:ev.payload,
   attestations:ev.attestations,witnesses:ev.witnesses,external_witness_pins:external_witness_rosters[id],
   external_attestation_id:id,external_attestation_sha256:external_attestation_pins[id],
   spent_ids:[...spent],external_observations:external_observations.filter(o=>o.attestation_id===id)});
  assert.equal(result.authorization,'DENY');assert.equal(result.release_approved,false);
  const digest=entryDigest(entry);
  if(entry.sequence===pins.floor_sequence){
   assert.equal(digest,pins.floor_sha256,'Independent transport rollback floor mismatch');floorSeen=true;
  }
  reports.push(Object.freeze({sequence:entry.sequence,attestation_id:id,attestation_sha256:result.attestation_sha256,
   archive_sha256:result.archive_sha256,snapshot_sha256:result.snapshot_sha256,
   custody_head_sha256:result.head_sha256,entry_sha256:digest}));
  previous=digest;spent.add(id);
 }
 assert.ok(floorSeen,'Transport history below independent rollback floor');
 assert.equal(previous,pins.head_sha256,'Independent latest transport ledger head mismatch');
 return Object.freeze({schema:'palaco.citadel.atelier.verified-offline-transport-ledger/1',
  genesis_sha256:GENESIS_SHA256,head_sha256:previous,floor_sequence:pins.floor_sequence,
  floor_sha256:pins.floor_sha256,attestation_count:reports.length,archive_byte_count:total,
  attestations:Object.freeze(reports),review_only_verified:true,
  authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'});
}
module.exports={DOMAIN,GENESIS_SHA256,MAX_ENTRIES,MAX_TOTAL_BYTES,entryDigest,verifyTransportLedger};
