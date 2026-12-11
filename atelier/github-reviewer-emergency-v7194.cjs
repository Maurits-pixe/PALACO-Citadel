'use strict';
// A single prospective reviewer emergency, with independently pinned prior root enrollment.
// No time, physical custody or operational authorization is inferred from signatures.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const S=require('./github-reviewer-succession-v7193.cjs');
const {rosterDigest,transitionPayload}=require('./github-runtime-roster-v7171.cjs');
const {governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const DOMAIN='PALACO-CITADEL-REVIEWER-EMERGENCY-V7194\0',MAX_BYTES=1024*1024;
const ROLES=Object.freeze(['witness','publisher','recovery','custody']);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),hash=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{3,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain reviewer emergency record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected reviewer emergency fields');}
function bounded(x){assert.ok(Buffer.byteLength(JSON.stringify(x))<=MAX_BYTES,'Receipt byte budget');}
const active=r=>r.members.filter(m=>!m.revoked);
function separate(a,b){for(const x of a)for(const y of b)assert.ok(x.id!==y.id&&x.spki_sha256!==y.spki_sha256,'Root or reviewer overlaps historical role');}
function context({base,roots,external_base_head_sha256,external_root_roster_sha256}){
 const s=S.verifiedSnapshot(base);
 assert.ok(hex(external_base_head_sha256)&&s.head_sha256===external_base_head_sha256,'Independent base head mismatch');
 assert.equal(governanceDigest(roots),external_root_roster_sha256,'Independent root roster anchor mismatch');
 assert.equal(s.restricted_roles.length,0,'Restricted roles block reviewer emergency');
 separate(roots,[...s.roles,...s.reviewers.members,...ROLES.flatMap(k=>s.rosters[k].members)]);
 return s;
}
function validChallenge(s,c){assert.ok(hex(c)&&!s.used_challenges.includes(c),'Invalid or replayed challenge');}
function enrollPayload(s,roots,challenge){
 validChallenge(s,challenge);
 return {schema:'palaco.citadel.reviewer-root-enrollment/1',base_head_sha256:s.head_sha256,base_position:s.position,event_head_sha256:s.event_head_sha256,event_position:s.event_position,
 reviewer_roster_sha256:rosterDigest(s.reviewers),root_roster_sha256:governanceDigest(roots),role_roster_sha256:Object.fromEntries(ROLES.map(k=>[k,rosterDigest(s.rosters[k])])),
 challenge,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
}
function enrollmentPayload(input){return enrollPayload(context(input),input.roots,input.enrollment_challenge);}
function messageFor(role,p){
 assert.ok(['enroll-reviewer','enroll-root','emergency-root','emergency-incoming',...ROLES.flatMap(k=>['enroll-'+k,'emergency-'+k])].includes(role),'Invalid signing role');
 return Buffer.from(DOMAIN+role+'\0'+JSON.stringify(p));
}
function pair(members,role,p,sigs){
 assert.ok(Array.isArray(sigs)&&sigs.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){const m=members[i],s=sigs[i];exact(s,['id','spki_sha256','signature']);assert.equal(s.id,m.id,'Wrong or revoked signer');assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
 assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');const b=Buffer.from(s.signature,'base64url');assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
 assert.ok(crypto.verify(null,messageFor(role,p),crypto.createPublicKey(m.public_key_pem),b),'Reviewer emergency signature rejected');}
}
function enrollmentDigest(r){return hash('enrollment',r);}
function receiptDigest(r){return hash('emergency-receipt',r);}
function verifyEnrollment(input,s){
 const r=input.enrollment;exact(r,['payload','signatures']);bounded(r);
 const p=enrollPayload(s,input.roots,input.enrollment_challenge);assert.deepEqual(r.payload,p,'Enrollment payload mismatch');
 exact(r.signatures,['enroll-reviewer','enroll-root',...ROLES.map(k=>'enroll-'+k)]);
 pair(active(s.reviewers),'enroll-reviewer',p,r.signatures['enroll-reviewer']);pair(input.roots,'enroll-root',p,r.signatures['enroll-root']);
 for(const k of ROLES)pair(active(s.rosters[k]),'enroll-'+k,p,r.signatures['enroll-'+k]);
 const digest=enrollmentDigest(r);assert.ok(hex(input.external_enrollment_sha256)&&digest===input.external_enrollment_sha256,'Independent enrollment anchor mismatch');
 return digest;
}
function prepare(input){
 const s=context(input),enrollment_sha256=verifyEnrollment(input,s),roster=input.next_reviewers,incident=input.incident;
 validChallenge(s,input.emergency_challenge);assert.notEqual(input.emergency_challenge,input.enrollment_challenge,'Enrollment challenge replay');
 transitionPayload(s.reviewers,roster);
 const ids=new Set(s.reviewers.members.map(m=>m.id));assert.ok(roster.members.filter(m=>!ids.has(m.id)).every(m=>!m.revoked),'New reviewer already revoked');
 separate(roster.members,[...input.roots,...s.roles,...ROLES.flatMap(k=>s.rosters[k].members)]);
 exact(incident,['id','evidence_sha256','reason','affected_ids']);
 assert.ok(id(incident.id)&&hex(incident.evidence_sha256)&&['KEY_LOSS','KEY_COMPROMISE'].includes(incident.reason),'Invalid incident');
 assert.ok(!s.spent_incident_ids.includes(incident.id),'Incident replay');
 exact(input.external_incident,['id','evidence_sha256']);assert.deepEqual(input.external_incident,{id:incident.id,evidence_sha256:incident.evidence_sha256},'Independent incident anchor mismatch');
 const affected=active(s.reviewers).filter(m=>roster.members.find(n=>n.id===m.id).revoked).map(m=>m.id);
 assert.ok(affected.length>=1&&affected.length<=2,'Emergency requires new revocation');assert.deepEqual(incident.affected_ids,affected,'Incident affected identities mismatch');
 const payload={schema:'palaco.citadel.reviewer-emergency/1',base_head_sha256:s.head_sha256,base_position:s.position,event_head_sha256:s.event_head_sha256,event_position:s.event_position,
 enrollment_sha256,previous_reviewer_roster_sha256:rosterDigest(s.reviewers),next_reviewer_roster:roster,root_roster_sha256:governanceDigest(input.roots),
 role_roster_sha256:Object.fromEntries(ROLES.map(k=>[k,rosterDigest(s.rosters[k])])),incident,challenge:input.emergency_challenge,
 reviewer_quarantined:true,reviewer_requalification_approved:false,scope:'REVIEW_ONLY',authorization:'DENY',release_approved:false};
 return {s,payload};
}
function emergencyPayload(input){return prepare(input).payload;}
function verifyEmergency(input){
 const {s,payload:p}=prepare(input),r=input.receipt;exact(r,['payload','signatures']);bounded(r);assert.deepEqual(r.payload,p,'Emergency payload mismatch');
 exact(r.signatures,['emergency-root','emergency-incoming',...ROLES.map(k=>'emergency-'+k)]);
 pair(input.roots,'emergency-root',p,r.signatures['emergency-root']);pair(active(input.next_reviewers),'emergency-incoming',p,r.signatures['emergency-incoming']);
 for(const k of ROLES)pair(active(s.rosters[k]),'emergency-'+k,p,r.signatures['emergency-'+k]);
 const digest=receiptDigest(r);assert.ok(hex(input.external_receipt_sha256)&&digest===input.external_receipt_sha256,'Independent receipt anchor mismatch');
 assert.ok(Array.isArray(input.external_observations)&&input.external_observations.length<=128,'Observation budget');
 for(const o of input.external_observations){bounded(o);assert.deepEqual(o,r,'Conflicting emergency observation');}
 return Object.freeze({schema:'palaco.citadel.verified-reviewer-emergency/1',base_head_sha256:s.head_sha256,enrollment_sha256:p.enrollment_sha256,receipt_sha256:digest,
 reviewer_revision:input.next_reviewers.revision,revoked_reviewer_ids:Object.freeze(input.next_reviewers.members.filter(m=>m.revoked).map(m=>m.id)),
 enrollment_signatures_verified:12,emergency_signatures_verified:12,reviewer_quarantined:true,reviewer_requalification_approved:false,
 prior_enrollment_time_verified:false,incident_truth_verified:false,external_anchor_persistence_verified:false,independent_organizations_verified:false,operational_authority_activated:false,authorization:'DENY',release_approved:false});
}
function verifyEnrollmentEvidence(input){
 const s=context(input),digest=verifyEnrollment(input,s);
 return Object.freeze({base_head_sha256:s.head_sha256,enrollment_sha256:digest,root_roster_sha256:governanceDigest(input.roots),signatures_verified:12,prior_enrollment_time_verified:false,authorization:'DENY',release_approved:false});
}
module.exports={verifyEnrollmentEvidence,enrollmentPayload,emergencyPayload,messageFor,enrollmentDigest,receiptDigest,verifyEmergency};
