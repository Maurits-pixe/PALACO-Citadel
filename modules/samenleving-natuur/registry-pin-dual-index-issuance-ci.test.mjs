import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {sparseRoot} from './registry-pin-sparse-issuance-transition-ci.mjs';
import {uniquenessRoot,pairedRoot,inspectDualIndex} from './registry-pin-dual-index-issuance-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64),journalId='d'.repeat(64);
function emptyPath(domain){let e=hash(['PALACO-CITADEL-'+domain+'-EMPTY-'+(domain==='SPARSE'?'V7':'V8')]);const s=[];for(let i=0;i<256;i++){s.push(e);e=hash(['PALACO-CITADEL-'+domain+'-NODE-'+(domain==='SPARSE'?'V7':'V8'),e,e]);}return s;}
function fixture(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const issuerPem=publicKey.export({type:'spki',format:'pem'}),issuerPin=createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
 const sig=x=>sign('sha256',Buffer.from(JSON.stringify(x)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');
 const id=hash(['PALACO-CITADEL-RESERVATION-V3',issuerPin,a,b]);
 const row=[id,a,b,sig(['PALACO-CITADEL-PINNED-JOURNAL-V3',issuerPin,'reserve',a,b]),'RESERVED',null,null];
 const done=[...row.slice(0,4),'RECORDED',c,sig(['PALACO-CITADEL-PINNED-JOURNAL-V3',issuerPin,'record',id,a,b,c])];
 const siblings=emptyPath('SPARSE'),indexSiblings=emptyPath('UNIQUE');
 function pair(before,after,oldId=before===null?null:id,newId=id){
 const previousRecordRoot=sparseRoot(id,before,siblings),expectedRecordRoot=sparseRoot(id,after,siblings),previousIndexRoot=uniquenessRoot(a,oldId,indexSiblings),expectedIndexRoot=uniquenessRoot(a,newId,indexSiblings);
 return {issuerPem,issuerPin,journalId,previousRecordRoot,expectedRecordRoot,previousIndexRoot,expectedIndexRoot,previousPair:pairedRoot(journalId,issuerPin,previousRecordRoot,previousIndexRoot),expectedPair:pairedRoot(journalId,issuerPin,expectedRecordRoot,expectedIndexRoot)};
 }
 const run=(before,after,config=pair(before,after),extra={})=>inspectDualIndex(JSON.stringify(config),JSON.stringify({record:{id,before,after,siblings},indexSiblings,...extra}));
 return {id,row,done,pair,run,indexSiblings};
}
test('insertion binds both indices',()=>{const f=fixture();assert.equal(f.run(null,f.row).state,'VERIFIED_EVIDENCE_ONLY');});
test('completion preserves uniqueness mapping',()=>{const f=fixture();assert.equal(f.run(f.row,f.done).state,'VERIFIED_EVIDENCE_ONLY');assert.equal(f.run(f.row,f.done).authorization,'DENY');});
test('occupied transition cannot be inserted again',()=>{const f=fixture();assert.equal(f.run(null,f.row,f.pair(null,f.row,c)).reason,'INDEX_PREDECESSOR_CONFLICT');});
test('record insertion without index insertion denied',()=>{const f=fixture();assert.equal(f.run(null,f.row,f.pair(null,f.row,null,null)).reason,'INDEX_SUCCESSOR_CONFLICT');});
test('completion cannot change index ownership',()=>{const f=fixture();assert.equal(f.run(f.row,f.done,f.pair(f.row,f.done,f.id,c)).reason,'INDEX_SUCCESSOR_CONFLICT');});
test('completion cannot start with absent mapping',()=>{const f=fixture();assert.equal(f.run(f.row,f.done,f.pair(f.row,f.done,null)).reason,'INDEX_PREDECESSOR_CONFLICT');});
test('paired root mismatch denied',()=>{const f=fixture();assert.equal(f.run(null,f.row,{...f.pair(null,f.row),expectedPair:c}).reason,'PAIR_CONFLICT');});
test('modified sibling denied',()=>{const f=fixture(),s=[...f.indexSiblings];s[42]=c;assert.equal(f.run(null,f.row,undefined,{indexSiblings:s}).reason,'INDEX_PREDECESSOR_CONFLICT');});
test('live objects and oversized transport denied',()=>{assert.equal(inspectDualIndex({},{}).reason,'INVALID_TRANSPORT');assert.equal(inspectDualIndex(' '.repeat(65537),'{}').reason,'INVALID_TRANSPORT');});
