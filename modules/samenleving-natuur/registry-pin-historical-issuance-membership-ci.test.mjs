import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openPinnedJournal} from './registry-pin-pinned-issuance-journal-ci.mjs';
import {inspectHistoricalMembership} from './registry-pin-historical-issuance-membership-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64),journalId='d'.repeat(64),baseHash='0'.repeat(64);
function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pem:publicKey.export({type:'spki',format:'pem'}),pin:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex'),sig:x=>sign('sha256',Buffer.from(JSON.stringify(x)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')};}
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'citadel-v6-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'journal.db'),i=keys(),w=keys(),z=keys();
 function reservation(x,y){return [hash(['PALACO-CITADEL-RESERVATION-V3',i.pin,x,y]),x,y,i.sig(['PALACO-CITADEL-PINNED-JOURNAL-V3',i.pin,'reserve',x,y]),'RESERVED',null,null];}
 const row=reservation(a,b);
 const complete=[...row.slice(0,4),'RECORDED',c,i.sig(['PALACO-CITADEL-PINNED-JOURNAL-V3',i.pin,'record',row[0],a,b,c])];
 const j=openPinnedJournal(path,i.pem,i.pin);assert.equal(j.reserve(a,b,row[3]).state,'RESERVED');assert.equal(j.record(row[0],c,complete[6]).state,'RECORDED_EVIDENCE_ONLY');j.close();
 const root=rows=>rows.reduce((r,x)=>hash([r,...x]),hash(['PALACO-CITADEL-JOURNAL-SNAPSHOT-V4',journalId,i.pin]));
 function config(history){
 let head=baseHash;
 const chain=history.slice(1).map((rows,index)=>{const sequence=index+1,r=root(rows),previousHash=head,count=rows.length,p=['PALACO-CITADEL-WITNESSED-SUCCESSION-V5',journalId,i.pin,w.pin,z.pin,sequence,previousHash,count,r];head=hash(p);return {sequence,previousHash,count,root:r,signature1:w.sig(p),signature2:z.sig(p),snapshotSignature:w.sig(['PALACO-CITADEL-JOURNAL-ANCHOR-V4',journalId,i.pin,w.pin,sequence,count,r])};});
 return {issuerPem:i.pem,issuerPin:i.pin,witnessPem:w.pem,witnessPin:w.pin,secondWitnessPem:z.pem,secondWitnessPin:z.pin,journalId,baseSequence:0,baseHash,baseCount:history[0].length,expectedSequence:chain.length,expectedHead:head,chain};
 }
 return {row,complete,reservation,root,config,inspect:(history,cfg=config(history),base=root(history[0]))=>inspectHistoricalMembership(path,cfg,history,base)};
}
test('reservation to completion survives full history verification',t=>{const f=fixture(t),r=f.inspect([[],[f.row],[f.complete]]);assert.equal(r.historyVerified,true);assert.equal(r.authorization,'DENY');});
test('same-count record substitution denied despite valid witness signatures',t=>{const f=fixture(t);assert.equal(f.inspect([[f.reservation(b,a)],[f.complete]]).reason,'RECORD_REMOVED');});
test('completion rollback denied',t=>{const f=fixture(t);assert.equal(f.inspect([[f.complete],[f.row]]).reason,'COMPLETION_REWRITTEN');});
test('replacement reservation signature denied',t=>{const f=fixture(t);assert.equal(f.inspect([[f.reservation(a,b)],[f.complete]]).reason,'RESERVATION_REPLACED');});
test('wrong external base root denied',t=>{const f=fixture(t),h=[[],[f.complete]];assert.equal(f.inspect(h,f.config(h),a).reason,'BASE_ROOT_CONFLICT');});
test('historical manifest diverging from signed checkpoint denied',t=>{const f=fixture(t),h=[[],[f.row],[f.complete]];assert.equal(f.inspect([[],[f.complete],[f.complete]],f.config(h)).reason,'MANIFEST_ROOT_CONFLICT');});
test('tampered historic signature denied',t=>{const f=fixture(t),bad=[...f.row];bad[3]='bad';assert.equal(f.inspect([[],[bad],[f.complete]]).reason,'INVALID_HISTORICAL_EVIDENCE');});
test('duplicate rows denied',t=>{const f=fixture(t);assert.equal(f.inspect([[],[f.row,f.row],[f.complete]]).reason,'INVALID_HISTORICAL_EVIDENCE');});
