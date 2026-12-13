'use strict';
// Signed before/after time brackets and observer declaration, not a trusted clock or live-origin proof.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const O=require('./github-kernel-observation-v7220.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-TEMPORAL-PROVENANCE-V7221\0',MAX_WINDOW_MS=30000,MAX_AGE_MS=60000,MAX_HISTORY=256;
const hash=(k,o)=>crypto.createHash('sha256').update(DOMAIN+k+'\0'+JSON.stringify(o)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain temporal record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected temporal fields');}
function time(n){assert.ok(Number.isSafeInteger(n)&&n>=0,'Invalid timestamp');return n;}
function messageFor(role,w,p){assert.ok(['ticket','observer','time'].includes(role),'Invalid signing role');exact(w,['id','spki_sha256','public_key_pem']);return Buffer.from(DOMAIN+role+'\0'+w.id+'\0'+w.spki_sha256+'\0'+JSON.stringify(p));}
function receiptDigest(r){return hash('receipt',r);}
function verifyPair(role,witnesses,p,signatures){
 assert.ok(Array.isArray(signatures)&&signatures.length===2,'Two signatures required');
 for(let i=0;i<2;i++)verifyOne(role,witnesses[i],p,signatures[i]);
}
function verifyOne(role,w,p,s){
 exact(s,['id','spki_sha256','signature']);assert.equal(s.id,w.id,'Signer identity mismatch');assert.equal(s.spki_sha256,w.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,w,p),crypto.createPublicKey(w.public_key_pem),b),'Temporal signature rejected');
}
function observerDigest(w){
 exact(w,['id','spki_sha256','public_key_pem']);assert.ok(typeof w.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(w.id)&&hex(w.spki_sha256),'Invalid observer identity');
 const k=crypto.createPublicKey(w.public_key_pem);assert.equal(k.asymmetricKeyType,'ed25519','Observer Ed25519 required');assert.equal(k.export({type:'spki',format:'pem'}),w.public_key_pem,'Noncanonical observer key');assert.equal(crypto.createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex'),w.spki_sha256,'Observer key digest mismatch');return hash('observer',w);
}
function historyDigest(h){return hash('history',h);}
function context(input){
 const {observation,observer,time_witnesses,trust,prior}=input;
 exact(trust,['observer_sha256','observer_build_sha256','time_roster_sha256','challenge','journal_head_sha256','prior_sha256','reference_time_ms','minimum_time_ms','excluded_roles']);
 for(const k of ['observer_sha256','observer_build_sha256','time_roster_sha256','challenge','journal_head_sha256','prior_sha256'])assert.ok(hex(trust[k]),'Independent temporal anchor required');
 time(trust.reference_time_ms);time(trust.minimum_time_ms);assert.ok(trust.minimum_time_ms<=trust.reference_time_ms,'Invalid reference floor');
 const r=O.verifyObservation(observation);
 assert.equal(r.journal_head_sha256,trust.journal_head_sha256,'Journal head mismatch');
 assert.equal(observation.trust.challenge,trust.challenge,'Challenge mismatch');
 assert.equal(observerDigest(observer),trust.observer_sha256,'Observer identity mismatch');
 assert.equal(governanceDigest(time_witnesses),trust.time_roster_sha256,'Time roster mismatch');
 assert.ok(Array.isArray(trust.excluded_roles)&&trust.excluded_roles.length<=256,'Exclusion budget');
 const ids=new Set(),keys=new Set();
 function reserve(w){assert.ok(!ids.has(w.id)&&!keys.has(w.spki_sha256),'Temporal role overlap');ids.add(w.id);keys.add(w.spki_sha256);}
 for(const w of [...observation.history.policy.witnesses,...observation.witnesses,observer,...time_witnesses])reserve(w);
 for(const x of [...observation.trust.excluded_roles,...trust.excluded_roles]){
  exact(x,['id','spki_sha256']);assert.ok(typeof x.id==='string'&&/^[A-Za-z0-9_-]{3,80}$/.test(x.id)&&hex(x.spki_sha256),'Invalid excluded role');
  for(const w of [observer,...time_witnesses])assert.ok(w.id!==x.id&&w.spki_sha256!==x.spki_sha256,'Temporal excluded role overlap');
 }
 assert.ok(Array.isArray(prior)&&prior.length<=MAX_HISTORY,'Prior challenge budget');assert.equal(historyDigest(prior),trust.prior_sha256,'Independent history mismatch');
 const seen=new Set(),receipts=new Set();let last=-1;
 for(const e of prior){exact(e,['challenge','receipt_sha256','closed_ms']);assert.ok(hex(e.challenge)&&hex(e.receipt_sha256)&&!seen.has(e.challenge)&&!receipts.has(e.receipt_sha256),'Duplicate historical evidence');time(e.closed_ms);assert.ok(e.closed_ms>=last,'Historical time rollback');last=e.closed_ms;seen.add(e.challenge);receipts.add(e.receipt_sha256);}
 assert.ok(!seen.has(trust.challenge),'Historical challenge replay');
 for(const e of observation.history.records)assert.ok(!seen.has(e.payload.event.challenge),'Journal overlaps historical challenge');
 return {r,last,receipts};
}
function ticketPayload(input){
 context(input);const t=input.trust;
 time(input.opened_ms);assert.ok(input.opened_ms>=t.minimum_time_ms&&input.opened_ms<=t.reference_time_ms,'Ticket outside reference bounds');
 return {schema:'palaco.citadel.observation-ticket/1',challenge:t.challenge,journal_head_sha256:t.journal_head_sha256,observer_sha256:t.observer_sha256,observer_build_sha256:t.observer_build_sha256,time_roster_sha256:t.time_roster_sha256,prior_sha256:t.prior_sha256,excluded_roles_sha256:hash('exclusions',t.excluded_roles),opened_ms:input.opened_ms,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function observerPayload(input){
 const t=ticketPayload(input);exact(input.ticket,['payload','signatures']);assert.deepEqual(input.ticket.payload,t,'Ticket payload mismatch');verifyPair('ticket',input.time_witnesses,t,input.ticket.signatures);
 return {schema:'palaco.citadel.observer-declaration/1',ticket_sha256:receiptDigest(input.ticket),observation_receipt_sha256:input.observation.external_receipt_sha256,observation_sha256:input.observation.trust.observation_sha256,observer_build_sha256:input.trust.observer_build_sha256,challenge:t.challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function closingPayload(input){
 const {last}=context(input),p=observerPayload(input);exact(input.declaration,['payload','signature']);assert.deepEqual(input.declaration.payload,p,'Observer declaration mismatch');verifyOne('observer',input.observer,p,input.declaration.signature);
 const closed=time(input.closed_ms),opened=input.opened_ms,reference=input.trust.reference_time_ms;
 assert.ok(opened>=last,'Historical time rollback');
 assert.ok(closed>=opened&&closed-opened<=MAX_WINDOW_MS,'Time bracket exceeded');
 assert.ok(closed-opened>=input.observation.observation.elapsed_ms,'Observation duration exceeds bracket');
 assert.ok(closed<=reference&&reference-closed<=MAX_AGE_MS,'Stale or future observation');
 return {schema:'palaco.citadel.observation-time-closure/1',ticket_sha256:receiptDigest(input.ticket),declaration_sha256:receiptDigest(input.declaration),observation_receipt_sha256:p.observation_receipt_sha256,challenge:p.challenge,opened_ms:opened,closed_ms:closed,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function verifyTemporal(input){
 const p=closingPayload(input),r=input.receipt;exact(r,['payload','signatures']);assert.deepEqual(r.payload,p,'Time closure mismatch');verifyPair('time',input.time_witnesses,p,r.signatures);
 const d=receiptDigest(r);assert.ok(hex(input.external_receipt_sha256)&&d===input.external_receipt_sha256,'Independent temporal receipt mismatch');
 assert.ok(!input.prior.some(e=>e.receipt_sha256===d),'Historical receipt replay');
 return Object.freeze({schema:'palaco.citadel.verified-temporal-observation/1',receipt_sha256:d,observation_receipt_sha256:p.observation_receipt_sha256,challenge:p.challenge,opened_ms:p.opened_ms,closed_ms:p.closed_ms,time_signatures_verified:4,observer_signatures_verified:1,declared_build_binding_verified:true,role_separation_verified:true,reference_relative_age_verified:true,externally_pinned_history_checked:true,
 trusted_clock_verified:false,physical_capture_order_verified:false,actual_build_provenance_verified:false,live_kernel_origin_verified:false,independent_organizations_verified:false,external_history_persistence_verified:false,cleanup_authorized:false,lock_clearance_approved:false,worker_execution_authorized:false,authorization:'DENY',release_approved:false});
}
module.exports=Object.freeze({MAX_WINDOW_MS,MAX_AGE_MS,MAX_HISTORY,observerDigest,historyDigest,messageFor,receiptDigest,ticketPayload,observerPayload,closingPayload,verifyTemporal});
