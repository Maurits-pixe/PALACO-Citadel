import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openStatusLedger} from './registry-pin-monotonic-status-ledger-ci.mjs';
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
const hash=x=>createHash('sha256').update(x).digest('hex');
function keys(){const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return {pem:publicKey.export({type:'spki',format:'pem'}),pin:hash(publicKey.export({type:'spki',format:'der'})),sign:p=>sign('sha256',Buffer.from(JSON.stringify(p)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')};}
function fixture(t){
 const w=keys(),r=keys(),identity='a'.repeat(64),p=['PALACO-CITADEL-TEMPORAL-WITNESS-V17',identity,w.pin,1,'b'.repeat(64),100,101,'c'.repeat(64)],q=[...p];q[6]++;
 const evidence=JSON.stringify([{payload:p,signature:w.sign(p)},{payload:q,signature:w.sign(q)}]),digest=hash(JSON.stringify(['PALACO-CITADEL-INCIDENT-V17',identity,evidence]));
 const trust={identity,witnessPin:w.pin,reviewerPin:r.pin,issuerPin:'1'.repeat(64),authorityPin:'2'.repeat(64),attestorPin:'3'.repeat(64),sealPin:'4'.repeat(64),witnessPem:w.pem,reviewerPem:r.pem};
 const bundle=JSON.stringify({evidence,digest,signature:r.sign(['PALACO-CITADEL-QUARANTINE-ANCHOR-V18',identity,w.pin,r.pin,digest,'QUARANTINED'])});
 const d=mkdtempSync(join(tmpdir(),'citadel-v20-'));t.after(()=>rmSync(d,{recursive:true,force:true}));const path=join(d,'status.db');
 const open=()=>openStatusLedger(path,JSON.stringify(trust));
 function contract(j,epoch,previous,status,b=status==='CLEAR'?null:bundle){
 const incident=status==='CLEAR'?null:digest,p=['PALACO-CITADEL-STATUS-TRANSITION-V20',j.identity,epoch,previous,status,incident,b===null?null:hash(b)];
 return JSON.stringify({epoch,previous,status,incident,signature:r.sign(p)});
 }
 function advance(j,epoch,head,status,b=status==='CLEAR'?null:bundle){return j.advance(epoch,head,contract(j,epoch+1,head,status,b),b);}
 return {path,trust,bundle,open,contract,advance,reviewer:r};
}

import {inspectReadOnlyBoundary} from './registry-pin-read-only-boundary-ci.mjs';
function setup(t){
 const f=fixture(t),j=f.open(),a=f.advance(j,0,j.genesis,'CLEAR');assert.equal(a.state,'COMMITTED_EVIDENCE_ONLY');j.close();
 const p=['PALACO-CITADEL-INCIDENT-STATUS-V19',f.trust.identity,f.trust.issuerPin,f.trust.authorityPin,f.trust.attestorPin,f.trust.sealPin,f.trust.witnessPin,f.trust.reviewerPin,1,'CLEAR',null];
 const trust=JSON.stringify({...f.trust,expectedEpoch:1,expectedStatusDigest:hash(JSON.stringify(p))});
 const status=JSON.stringify({epoch:1,status:'CLEAR',incident:null,signature:f.reviewer.sign(p)});
 const local=f.path+'.local',db=new DatabaseSync(local);
 db.exec('CREATE TABLE issuance_v17_identity(singleton INTEGER PRIMARY KEY,identity TEXT); CREATE TABLE issuance_v17_incidents(singleton INTEGER PRIMARY KEY,evidence TEXT,digest TEXT)');
 db.prepare('INSERT INTO issuance_v17_identity VALUES(1,?)').run(f.trust.identity);db.close();
 return {...f,a,local,trust,status,run:(epoch=a.epoch,head=a.head)=>inspectReadOnlyBoundary(local,f.path,trust,status,epoch,head)};
}

import {openSnapshotObservation} from './registry-pin-snapshot-observation-ci.mjs';
import {renameSync} from 'node:fs';

import {signSnapshot,verifySignedSnapshot} from './registry-pin-signed-snapshot-ci.mjs';
function signedFixture(t){
 const f=setup(t),{publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),pem=publicKey.export({type:'spki',format:'pem'}),priv=privateKey.export({type:'pkcs8',format:'pem'}),pin=hash(publicKey.export({type:'spki',format:'der'}));
 const o=openSnapshotObservation(f.local,f.path);let r;try{r=o.inspect(f.trust,f.status,f.a.epoch,f.a.head);}finally{o.close();}
 assert.equal(r.state,'VERIFIED_OBSERVATION_ONLY');
 const exp={epoch:f.a.epoch,head:f.a.head,challenge:'e'.repeat(64),snapshotReviewerPin:pin,expectedManifestDigest:r.digest};
 const issue=()=>signSnapshot(f.local,f.path,f.trust,f.status,JSON.stringify(exp),pem,priv);
 const check=(bundle,e=exp,trust=f.trust,status=f.status)=>verifySignedSnapshot(trust,status,JSON.stringify(e),pem,JSON.stringify(bundle));
 return {...f,pem,priv,exp,issue,check};
}

import {openSnapshotSuccession} from './registry-pin-snapshot-succession-ci.mjs';
function succession(t){const f=signedFixture(t),path=f.path+'.succession';const open=()=>openSnapshotSuccession(path,f.trust,f.pem,f.exp.snapshotReviewerPin);const issue=(j,sequence=0,head=j.genesis,e=f.exp)=>j.issue(f.local,f.path,f.trust,f.status,JSON.stringify(e),f.priv,sequence,head);return {...f,ledgerPath:path,open,issue};}

import {inspectWitnessedSuccession} from './registry-pin-witnessed-snapshot-succession-ci.mjs';
function witnessFixture(t,multi=false){
 const f=succession(t),j=f.open(),a=f.issue(j);let b,finalExp=f.exp;
 if(multi){
 const st=openStatusLedger(f.path,f.trust);let next;try{next=f.advance(st,f.a.epoch,f.a.head,'CLEAR');}finally{st.close();}
 assert.equal(next.state,'COMMITTED_EVIDENCE_ONLY');
 const c=JSON.parse(f.trust),p=['PALACO-CITADEL-INCIDENT-STATUS-V19',c.identity,c.issuerPin,c.authorityPin,c.attestorPin,c.sealPin,c.witnessPin,c.reviewerPin,next.epoch,'CLEAR',null];
 const trust=JSON.stringify({...c,expectedEpoch:next.epoch,expectedStatusDigest:hash(JSON.stringify(p))}),status=JSON.stringify({epoch:next.epoch,status:'CLEAR',incident:null,signature:f.reviewer.sign(p)});
 const o=openSnapshotObservation(f.local,f.path);let observed;try{observed=o.inspect(trust,status,next.epoch,next.head);}finally{o.close();}
 assert.equal(observed.state,'VERIFIED_OBSERVATION_ONLY');
 finalExp={...f.exp,epoch:next.epoch,head:next.head,challenge:'f'.repeat(64),expectedManifestDigest:observed.digest};
 b=j.issue(f.local,f.path,trust,status,JSON.stringify(finalExp),f.priv,a.sequence,a.head);
 }else b=f.issue(j,a.sequence,a.head,{...f.exp,challenge:'f'.repeat(64)});
 assert.equal(b.state,'COMMITTED_EVIDENCE_ONLY');j.close();
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),pem=publicKey.export({type:'spki',format:'pem'}),pin=hash(publicKey.export({type:'spki',format:'der'})),c=JSON.parse(f.trust);
 const identity=hash(JSON.stringify(['PALACO-CITADEL-SNAPSHOT-SUCCESSION-IDENTITY-V25',c.identity,c.issuerPin,c.authorityPin,c.attestorPin,c.sealPin,c.witnessPin,c.reviewerPin,f.exp.snapshotReviewerPin]));
 const checkpoint={sequence:b.sequence,head:b.head,epoch:finalExp.epoch,statusHead:finalExp.head};
 const payload=['PALACO-CITADEL-SUCCESSION-WITNESS-V26',identity,pin,checkpoint.sequence,checkpoint.head,checkpoint.epoch,checkpoint.statusHead];
 checkpoint.signature=sign('sha256',Buffer.from(JSON.stringify(payload)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');
 const check=(c=checkpoint,sequence=b.sequence,head=b.head,wPem=pem,wPin=pin)=>inspectWitnessedSuccession(f.ledgerPath,f.trust,f.pem,f.exp.snapshotReviewerPin,wPem,wPin,JSON.stringify(c),sequence,head);
 return {...f,first:a,b,checkpoint,check,witnessPem:pem,witnessPin:pin,identity,witnessSign:p=>sign('sha256',Buffer.from(JSON.stringify(p)),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url')};
}

import {inspectStatusEpochAncestry} from './registry-pin-status-epoch-ancestry-ci.mjs';
function ancestry(t,multi=false){
 const f=witnessFixture(t,multi),k=keys(),c=JSON.parse(f.trust);
 const statusIdentity=hash(JSON.stringify(['PALACO-CITADEL-STATUS-IDENTITY-V20',c.identity,c.issuerPin,c.authorityPin,c.attestorPin,c.sealPin,c.witnessPin,c.reviewerPin]));
 const checkpointDigest=hash(JSON.stringify(['PALACO-CITADEL-SUCCESSION-WITNESS-V26',f.identity,f.witnessPin,f.checkpoint.sequence,f.checkpoint.head,f.checkpoint.epoch,f.checkpoint.statusHead]));
 const a={floorEpoch:f.exp.epoch,floorHead:f.exp.head,epoch:f.checkpoint.epoch,statusHead:f.checkpoint.statusHead,sequence:f.b.sequence,head:f.b.head};
 a.signature=k.sign(['PALACO-CITADEL-STATUS-ANCESTRY-WITNESS-V27',f.identity,statusIdentity,f.witnessPin,k.pin,a.floorEpoch,a.floorHead,a.epoch,a.statusHead,a.sequence,a.head,checkpointDigest]);
 const check=(opts={})=>inspectStatusEpochAncestry(f.ledgerPath,opts.path??f.path,f.trust,f.pem,f.exp.snapshotReviewerPin,f.witnessPem,f.witnessPin,JSON.stringify(opts.checkpoint??f.checkpoint),f.b.sequence,f.b.head,JSON.stringify(opts.anchor??a),opts.pem??k.pem,opts.pin??k.pin,opts.floorEpoch??a.floorEpoch,opts.floorHead??a.floorHead);
 return {...f,anchor:a,verify:check,anchorKey:k,statusIdentity};
}

import {openQuarantinedAnchorJournal} from './registry-pin-conflict-custody-journal-ci.mjs';
function journal(t,multi=false){
 const f=ancestry(t,multi),k=keys(),custody=keys(),path=f.path+'.quarantine';
 const config={trustText:f.trust,reviewerPem:f.pem,reviewerPin:f.exp.snapshotReviewerPin,witnessPem:f.witnessPem,witnessPin:f.witnessPin,anchorPem:f.anchorKey.pem,anchorPin:f.anchorKey.pin,journalPem:k.pem,journalPin:k.pin,custodyPem:custody.pem,custodyPin:custody.pin,initialFloorEpoch:f.exp.epoch,initialFloorHead:f.exp.head};
 const open=(init=false)=>openQuarantinedAnchorJournal(path,JSON.stringify(config),init);
 const j=open(true);t.after(()=>j.close());
 function signedRecord(ledger,prior,cp=f.checkpoint,changes={}){
 const floorEpoch=prior.epoch,floorHead=prior.statusHead;
 const wp=['PALACO-CITADEL-SUCCESSION-WITNESS-V26',f.identity,f.witnessPin,cp.sequence,cp.head,cp.epoch,cp.statusHead];
 const checkpoint={...cp,signature:f.witnessSign(wp)};
 const ap=['PALACO-CITADEL-STATUS-ANCESTRY-WITNESS-V27',f.identity,f.statusIdentity,f.witnessPin,f.anchorKey.pin,floorEpoch,floorHead,cp.epoch,cp.statusHead,cp.sequence,cp.head,hash(JSON.stringify(wp))];
 const anchor={floorEpoch,floorHead,epoch:cp.epoch,statusHead:cp.statusHead,sequence:cp.sequence,head:cp.head,signature:f.anchorKey.sign(ap)};
 const a={revision:prior.revision+1,previous:prior.head,epoch:cp.epoch,statusHead:cp.statusHead,sequence:cp.sequence,snapshotHead:cp.head,anchorDigest:hash(JSON.stringify(ap)),...changes};
 a.signature=k.sign(['PALACO-CITADEL-EXTERNAL-ANCHOR-TRANSITION-V29',ledger.identity,a.revision,a.previous,a.epoch,a.statusHead,a.sequence,a.snapshotHead,a.anchorDigest]);
 return {a,checkpoint,anchor};
 }
 const initial={revision:0,head:j.genesis,epoch:config.initialFloorEpoch,statusHead:config.initialFloorHead};
 const advance=(prior=initial,p=signedRecord(j,prior),ledger=j,snapshotPath=f.ledgerPath,statusPath=f.path,incident=null)=>ledger.advance(prior.revision,prior.head,JSON.stringify(p.a),snapshotPath,statusPath,JSON.stringify(p.checkpoint),JSON.stringify(p.anchor),incident);
 function prefix(){
 const db=new DatabaseSync(f.ledgerPath),row=db.prepare('SELECT * FROM issuance_v25_snapshots WHERE sequence=2').get();db.exec('DELETE FROM issuance_v25_snapshots WHERE sequence=2');db.close();
 const p=signedRecord(j,initial,{sequence:f.first.sequence,head:f.first.head,epoch:f.exp.epoch,statusHead:f.exp.head});
 const first=advance(initial,p);assert.equal(first.state,'COMMITTED_EXTERNAL_ANCHOR_EVIDENCE_ONLY');
 const restore=()=>{const db=new DatabaseSync(f.ledgerPath);db.prepare('INSERT INTO issuance_v25_snapshots VALUES(?,?,?,?,?,?,?,?,?)').run(row.sequence,row.challenge,row.trust,row.status,row.expectation,row.bundle,row.previous,row.signature,row.head);db.close();};
 return {first,restore};
 }
 return {...f,j,k,custody,path,statusPath:f.path,config,open,initial,advance,signedRecord,prefix};
}

import {openExternalAnchorJournal} from './registry-pin-external-anchor-journal-ci.mjs';
function conflict(f,observed=f.initial,base=f.initial,first=null,second=null){
 const a=first??f.signedRecord(f.j,base).a;
 const b=second??f.signedRecord(f.j,base,f.checkpoint,{snapshotHead:'0'.repeat(64)}).a;
 const digest=x=>hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-TRANSITION-V29',f.j.identity,x.revision,x.previous,x.epoch,x.statusHead,x.sequence,x.snapshotHead,x.anchorDigest]));
 const msg=['PALACO-CITADEL-CONFLICT-CUSTODY-V29',f.j.identity,f.custody.pin,observed.revision,observed.head,a.revision,a.previous,...[digest(a),digest(b)].sort()];
 return {revision:observed.revision,head:observed.head,first:a,second:b,signature:f.custody.sign(msg)};
}
function report(f,receipt=conflict(f),observed=f.initial,expected=null,ledger=f.j){
 return ledger.registerConflict(observed.revision,observed.head,expected,JSON.stringify(receipt));
}

import {exportQuarantineEvidence,verifyPortableQuarantine} from './registry-pin-portable-quarantine-evidence-ci.mjs';
import {readFileSync} from 'node:fs';
function portable(t,historical=false){
 const f=journal(t),w=keys(),cfg={...f.config,quarantineWitnessPem:w.pem,quarantineWitnessPin:w.pin};
 let prior=f.initial,receipt;
 if(historical){const p=f.signedRecord(f.j,f.initial);prior=f.advance(f.initial,p);assert.equal(prior.state,'COMMITTED_EXTERNAL_ANCHOR_EVIDENCE_ONLY');receipt=conflict(f,prior,f.initial,p.a);}
 else receipt=conflict(f);
 const q=report(f,receipt,prior);assert.equal(q.state,'QUARANTINED');
 const config=JSON.stringify(cfg);
 const exp=exportQuarantineEvidence(f.path,config,prior.revision,prior.head,q.incidentDigest);
 assert.equal(exp.state,'EXPORTED_QUARANTINE_EVIDENCE_ONLY');
 const cp={bundleDigest:exp.bundleDigest,signature:w.sign(JSON.parse(exp.witnessPayload))};
 const verify=(bundle=exp.bundleText,checkpoint=cp,conf=config,revision=prior.revision,head=prior.head,incident=q.incidentDigest)=>verifyPortableQuarantine(bundle,JSON.stringify(checkpoint),conf,revision,head,incident);
 const resign=bundle=>{const digest=hash(bundle);return {bundleDigest:digest,signature:w.sign(['PALACO-CITADEL-PORTABLE-QUARANTINE-WITNESS-V30',f.j.identity,w.pin,prior.revision,prior.head,q.incidentDigest,digest])};};
 return {...f,w,cfg,config,prior,q,exp,cp,verify,resign};
}

import {openPublicationJournal} from './registry-pin-publication-receipt-journal-ci.mjs';
function publication(t){
 const f=portable(t,true),publisher=keys(),path=f.path+'.publication';
 const cfg={portableConfig:f.config,publisherPin:publisher.pin,publisherPem:publisher.pem,journalRevision:f.prior.revision,journalHead:f.prior.head,incidentDigest:f.q.incidentDigest};
 const config=JSON.stringify(cfg),open=(init=false)=>openPublicationJournal(path,config,init),j=open(true);t.after(()=>j.close());
 const id='a'.repeat(64),id2='b'.repeat(64),bundle=f.exp.bundleText,checkpoint=JSON.stringify(f.cp);
 const stage=(sequence=0,head=j.genesis,pending=null,requestId=id,b=bundle,cp=checkpoint,ledger=j)=>ledger.stage(sequence,head,pending,requestId,b,cp);
 const signed=i=>JSON.stringify({intentDigest:i.intentDigest,signature:publisher.sign(JSON.parse(i.receiptPayload))});
 const finalize=(i,ledger=j,r=signed(i))=>ledger.finalize(i.sequence-1,i.previous,i.intentDigest,r);
 return {...f,publisher,path,cfg,config,open,j,id,id2,bundle,checkpoint,stage,signed,finalize};
}
test('verified intent staged and signed receipt committed atomically',t=>{const f=publication(t),i=f.stage();assert.equal(i.state,'STAGED_PUBLICATION_EVIDENCE_ONLY');const r=f.finalize(i);assert.equal(r.state,'COMMITTED_PUBLICATION_RECEIPT_EVIDENCE_ONLY');assert.equal(r.authorization,'DENY');assert.equal(f.j.inspect(1,r.head,null).state,'VERIFIED_PUBLICATION_JOURNAL_EVIDENCE_ONLY');});
test('pending intent and signing payload recover after reopen',t=>{const f=publication(t),i=f.stage(),other=f.open();try{const p=other.recover(0,f.j.genesis,i.intentDigest,f.id);assert.equal(p.state,'RECOVERED_PENDING_PUBLICATION_EVIDENCE_ONLY');assert.equal(p.receiptPayload,i.receiptPayload);assert.equal(f.finalize(p,other).state,'COMMITTED_PUBLICATION_RECEIPT_EVIDENCE_ONLY');}finally{other.close();}});
test('committed receipt recovers after reopen without source databases',t=>{const f=publication(t),i=f.stage(),r=f.finalize(i);rmSync(f.ledgerPath);rmSync(f.statusPath);rmSync(f.path.replace(/\.publication$/,''));const other=f.open();try{const q=other.recover(1,r.head,null,f.id);assert.equal(q.state,'RECOVERED_PUBLICATION_RECEIPT_EVIDENCE_ONLY');assert.equal(q.head,r.head);assert.equal(q.intentDigest,i.intentDigest);assert.equal(JSON.parse(q.receiptText).intentDigest,i.intentDigest);}finally{other.close();}});
test('second receipt extends exact signed previous head',t=>{const f=publication(t),a=f.finalize(f.stage()),i=f.stage(1,a.head,null,f.id2),b=f.finalize(i);assert.equal(b.state,'COMMITTED_PUBLICATION_RECEIPT_EVIDENCE_ONLY');assert.equal(b.sequence,2);assert.equal(b.previous,a.head);assert.equal(f.j.recover(2,b.head,null,f.id).head,a.head);});
test('same intent retry is idempotent and alternate pending intent blocked',t=>{const f=publication(t),i=f.stage();assert.equal(f.stage(0,f.j.genesis,i.intentDigest).intentDigest,i.intentDigest);assert.equal(f.stage(0,f.j.genesis,i.intentDigest,f.id2).reason,'PENDING_EXISTS');});
test('stale writer cannot overwrite pending intent',t=>{const f=publication(t);f.stage();assert.equal(f.stage().reason,'PENDING_FLOOR_CONFLICT');});
test('committed request cannot be reused',t=>{const f=publication(t),r=f.finalize(f.stage());assert.equal(f.stage(1,r.head).reason,'REQUEST_ALREADY_COMMITTED');});
test('invalid v30 evidence cannot be staged',t=>{const f=publication(t);assert.equal(f.stage(0,f.j.genesis,null,f.id,f.bundle+' ').state,'DENY');assert.equal(f.j.inspect(0,f.j.genesis,null).state,'VERIFIED_PUBLICATION_JOURNAL_EVIDENCE_ONLY');});
test('invalid publisher signature preserves pending intent',t=>{const f=publication(t),i=f.stage(),r=f.finalize(i,f.j,JSON.stringify({intentDigest:i.intentDigest,signature:'bad'}));assert.equal(r.state,'DENY');assert.equal(f.j.recover(0,f.j.genesis,i.intentDigest,f.id).state,'RECOVERED_PENDING_PUBLICATION_EVIDENCE_ONLY');});
test('receipt from prior intent cannot finalize next publication',t=>{const f=publication(t),i=f.stage(),receipt=f.signed(i),a=f.finalize(i,f.j,receipt),b=f.stage(1,a.head,null,f.id2);assert.equal(f.finalize(b,f.j,receipt).state,'DENY');});
test('publisher key cannot reuse quarantine witness role',t=>{const f=publication(t);assert.throws(()=>openPublicationJournal(f.path,JSON.stringify({...f.cfg,publisherPem:f.w.pem,publisherPin:f.w.pin})),/TRUST_CONFLICT/);});
test('retained external head detects deleted committed suffix',t=>{const f=publication(t),r=f.finalize(f.stage()),db=new DatabaseSync(f.path);db.exec('DELETE FROM publication_v31_records');db.close();assert.equal(f.j.inspect(1,r.head,null).state,'DENY');});
test('retained pending digest detects deleted pending row',t=>{const f=publication(t),i=f.stage(),db=new DatabaseSync(f.path);db.exec('DELETE FROM publication_v31_pending');db.close();assert.equal(f.j.recover(0,f.j.genesis,i.intentDigest,f.id).reason,'PENDING_FLOOR_CONFLICT');});
test('mutated committed receipt blocks full replay',t=>{const f=publication(t),r=f.finalize(f.stage()),db=new DatabaseSync(f.path);db.prepare('UPDATE publication_v31_records SET receipt=?').run('{}');db.close();assert.equal(f.j.inspect(1,r.head,null).state,'DENY');});
test('transaction failure rolls back committed row and preserves intent',t=>{const f=publication(t),i=f.stage(),db=new DatabaseSync(f.path);db.exec("CREATE TRIGGER fail_delete BEFORE DELETE ON publication_v31_pending BEGIN SELECT RAISE(ABORT,'test failure'); END;");db.close();assert.equal(f.finalize(i).state,'DENY');assert.equal(f.j.recover(0,f.j.genesis,i.intentDigest,f.id).state,'RECOVERED_PENDING_PUBLICATION_EVIDENCE_ONLY');const check=new DatabaseSync(f.path);try{assert.equal(check.prepare('SELECT count(*) AS n FROM publication_v31_records').get().n,0);}finally{check.close();}});
test('missing publication journal cannot silently initialize',t=>{const f=publication(t);assert.throws(()=>openPublicationJournal(f.path+'.missing',f.config),/JOURNAL_MISSING/);});
test('CI gate applies to all journal operations',t=>{const f=publication(t),i=f.stage();delete process.env.CITADEL_EPHEMERAL_CI_ONLY;try{assert.equal(f.j.inspect(0,f.j.genesis,i.intentDigest).state,'DENY');assert.equal(f.stage().state,'DENY');assert.equal(f.finalize(i).state,'DENY');assert.equal(f.j.recover(0,f.j.genesis,i.intentDigest,f.id).state,'DENY');}finally{process.env.CITADEL_EPHEMERAL_CI_ONLY='1';}});
