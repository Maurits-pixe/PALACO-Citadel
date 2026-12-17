import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {sparseRoot,inspectSparseTransition} from './registry-pin-sparse-issuance-transition-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64);
function fixture(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const issuerPem=publicKey.export({type:'spki',format:'pem'}),issuerPin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const sig=x=>sign('sha256',Buffer.from(JSON.stringify(x)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');
 const id=hash(['PALACO-CITADEL-RESERVATION-V3',issuerPin,a,b]);
 const reserved=[id,a,b,sig(['PALACO-CITADEL-PINNED-JOURNAL-V3',issuerPin,'reserve',a,b]),'RESERVED',null,null];
 const recorded=[...reserved.slice(0,4),'RECORDED',c,sig(['PALACO-CITADEL-PINNED-JOURNAL-V3',issuerPin,'record',id,a,b,c])];
 const siblings=[];let e=hash(['PALACO-CITADEL-SPARSE-EMPTY-V7']);
 for(let i=0;i<256;i++){siblings.push(e);e=hash(['PALACO-CITADEL-SPARSE-NODE-V7',e,e]);}
 function config(before,after){return {issuerPem,issuerPin,previousRoot:sparseRoot(id,before,siblings),expectedRoot:sparseRoot(id,after,siblings)};}
 return {id,reserved,recorded,siblings,config,inspect:(before,after,changes={},cfg=config(before,after))=>inspectSparseTransition(cfg,{id,before,after,siblings,...changes})};
}
test('empty leaf to signed reservation',()=>{const f=fixture();assert.equal(f.inspect(null,f.reserved).state,'VERIFIED_EVIDENCE_ONLY');});
test('reservation to completion',()=>{const f=fixture();assert.equal(f.inspect(f.reserved,f.recorded).authorization,'DENY');assert.equal(f.inspect(f.reserved,f.recorded).state,'VERIFIED_EVIDENCE_ONLY');});
test('direct completion insertion denied',()=>{const f=fixture();assert.equal(f.inspect(null,f.recorded).reason,'INVALID_INITIAL_STATE');});
test('completion rollback denied',()=>{const f=fixture();assert.equal(f.inspect(f.recorded,f.reserved).reason,'NON_MONOTONIC_TRANSITION');});
test('deletion denied',()=>{const f=fixture();assert.equal(f.inspect(f.reserved,null).reason,'INVALID_RECORD');});
test('modified sibling denied',()=>{const f=fixture(),s=[...f.siblings];s[42]=a;assert.equal(f.inspect(null,f.reserved,{siblings:s}).reason,'PREDECESSOR_ROOT_CONFLICT');});
test('truncated path denied',()=>{const f=fixture();assert.equal(f.inspect(null,f.reserved,{siblings:f.siblings.slice(1)}).reason,'INVALID_PROOF');});
test('wrong successor root denied',()=>{const f=fixture();assert.equal(f.inspect(null,f.reserved,{}, {...f.config(null,f.reserved),expectedRoot:a}).reason,'SUCCESSOR_ROOT_CONFLICT');});
test('forged reservation signature denied',()=>{const f=fixture(),r=[...f.reserved];r[3]='bad';assert.equal(f.inspect(null,r).reason,'INVALID_RECORD');});
test('wrong record ID denied',()=>{const f=fixture();assert.equal(f.inspect(null,f.reserved,{id:a}).reason,'INVALID_RECORD');});
