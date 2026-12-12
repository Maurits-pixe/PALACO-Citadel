import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openPinnedJournal} from './registry-pin-pinned-issuance-journal-ci.mjs';
import {inspectWitnessedSuccession} from './registry-pin-witnessed-issuance-succession-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const a='a'.repeat(64),b='b'.repeat(64),journalId='d'.repeat(64),baseHash='0'.repeat(64);
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pem:publicKey.export({type:'spki',format:'pem'}),pin:createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex'),sig:x=>sign('sha256',Buffer.from(JSON.stringify(x)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')};}
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'citadel-v5-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'journal.db'),i=keys(),w=keys(),z=keys(),j=openPinnedJournal(path,i.pem,i.pin);
 const reserve=i.sig(['PALACO-CITADEL-PINNED-JOURNAL-V3',i.pin,'reserve',a,b]);
 const r=j.reserve(a,b,reserve);j.close();
 const empty=hash(['PALACO-CITADEL-JOURNAL-SNAPSHOT-V4',journalId,i.pin]);
 const root=hash([empty,r.id,a,b,reserve,'RESERVED',null,null]);
 function entry(sequence,previousHash,count,root){
 const p=['PALACO-CITADEL-WITNESSED-SUCCESSION-V5',journalId,i.pin,w.pin,z.pin,sequence,previousHash,count,root];
 return {head:hash(p),entry:{sequence,previousHash,count,root,signature1:w.sig(p),signature2:z.sig(p),snapshotSignature:w.sig(['PALACO-CITADEL-JOURNAL-ANCHOR-V4',journalId,i.pin,w.pin,sequence,count,root])}};
 }
 const e1=entry(1,baseHash,0,empty),e2=entry(2,e1.head,1,root);
 const cfg={issuerPem:i.pem,issuerPin:i.pin,witnessPem:w.pem,witnessPin:w.pin,secondWitnessPem:z.pem,secondWitnessPin:z.pin,journalId,baseSequence:0,baseHash,baseCount:0,expectedSequence:2,expectedHead:e2.head,chain:[e1.entry,e2.entry]};
 return {cfg,entry,root,e1,e2,inspect:(changes={})=>inspectWitnessedSuccession(path,{...cfg,...changes})};
}
test('two witnesses and exact live snapshot pass',t=>{const f=fixture(t);assert.equal(f.inspect().state,'VERIFIED_EVIDENCE_ONLY');assert.equal(f.inspect().authorization,'DENY');});
test('second witness required',t=>{const f=fixture(t);assert.equal(f.inspect({chain:[f.e1.entry,{...f.e2.entry,signature2:''}]}).reason,'WITNESS_SIGNATURE');});
test('same key cannot occupy both witness roles',t=>{const f=fixture(t);assert.equal(f.inspect({secondWitnessPin:f.cfg.witnessPin,secondWitnessPem:f.cfg.witnessPem}).reason,'INVALID_CONFIGURATION');});
test('predecessor mismatch rejected',t=>{const f=fixture(t);assert.equal(f.inspect({chain:[f.e1.entry,{...f.e2.entry,previousHash:baseHash}]}).reason,'CHECKPOINT_CONTINUITY');});
test('truncated chain rejected',t=>{const f=fixture(t);assert.equal(f.inspect({chain:[f.e1.entry]}).reason,'INVALID_CONFIGURATION');});
test('valid alternate signed branch fails pinned head',t=>{const f=fixture(t);const alt=f.entry(2,f.e1.head,1,a);assert.equal(f.inspect({chain:[f.e1.entry,alt.entry]}).reason,'EXTERNAL_HEAD_CONFLICT');});
test('valid signed head with wrong snapshot fails live comparison',t=>{const f=fixture(t);const alt=f.entry(2,f.e1.head,1,a);assert.equal(f.inspect({chain:[f.e1.entry,alt.entry],expectedHead:alt.head}).reason,'SNAPSHOT_SNAPSHOT_CONFLICT');});
test('record count rollback rejected',t=>{const f=fixture(t);assert.equal(f.inspect({baseCount:1}).reason,'CHECKPOINT_CONTINUITY');});
