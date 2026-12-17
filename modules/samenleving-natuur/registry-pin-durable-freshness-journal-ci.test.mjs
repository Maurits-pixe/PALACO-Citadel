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

import {openAvailabilityJournal} from './registry-pin-publication-availability-journal-ci.mjs';
function availability(t){
 const f=publication(t),i=f.stage(),receiptText=f.signed(i),r=f.finalize(i,f.j,receiptText),reader=keys(),path=f.path+'.availability';
 assert.equal(r.state,'COMMITTED_PUBLICATION_RECEIPT_EVIDENCE_ONLY');
 const cfg={publicationConfig:f.config,publicationSequence:r.sequence,publicationHead:r.head,requestId:f.id,readerPin:reader.pin,readerPem:reader.pem};
 const config=JSON.stringify(cfg),open=(init=false)=>openAvailabilityJournal(path,f.path,config,init),j=open(true);t.after(()=>j.close());
 const bytes=[f.bundle,f.checkpoint,receiptText];
 const signed=(i,values=bytes,status=undefined)=>{
 const observed=values.map(x=>x===null?null:hash(x));
 const verdict=status??(observed.every(x=>x===null)?'MISSING':observed.every((x,n)=>x===hash(bytes[n]))?'MATCH':'MISMATCH');
 return JSON.stringify({challengeDigest:i.pendingDigest,observed,status:verdict,signature:reader.sign(['PALACO-CITADEL-READBACK-OBSERVATION-V32',j.identity,reader.pin,i.sequence,i.previous,i.challenge,i.pendingDigest,i.targetDigest,verdict,...observed])});
 };
 const stage=(sequence=0,head=j.genesis,pending=null,ledger=j)=>ledger.stage(sequence,head,pending);
 const finalize=(i,values=bytes,response=signed(i,values),ledger=j)=>ledger.finalize(i.sequence-1,i.previous,i.pendingDigest,response,...values);
 return {...f,publicationPath:f.path,publicationConfig:f.config,publicationReceipt:r,reader,path,cfg,config,open,j,bytes,signed,stage,finalize};
}

import {retrieveAuthenticatedReadback,retrieveAndFinalizeReadback} from './registry-pin-authenticated-readback-https-ci.mjs';
import {createServer} from 'node:https';
import {execFileSync} from 'node:child_process';
import {X509Certificate} from 'node:crypto';
async function service(t,handler,san='IP:127.0.0.1'){
 const d=mkdtempSync(join(tmpdir(),'citadel-v33-tls-'));
 const keyPath=join(d,'key.pem'),certPath=join(d,'cert.pem');
 execFileSync('openssl',['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName='+san,'-keyout',keyPath,'-out',certPath],{stdio:'ignore'});
 const cert=readFileSync(certPath,'utf8'),key=readFileSync(keyPath,'utf8'),spkiPin=hash(new X509Certificate(cert).publicKey.export({type:'spki',format:'der'}));
 let calls=0;
 const server=createServer({key,cert,minVersion:'TLSv1.2'},(req,res)=>{calls++;let body='';req.setEncoding('utf8');req.on('data',x=>body+=x);req.on('end',()=>{try{handler(req,res,JSON.parse(body));}catch{res.destroy();}});});
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));rmSync(d,{recursive:true,force:true});});
 const cfg={endpoint:'https://127.0.0.1:'+server.address().port+'/readback',caPem:cert,spkiPin,timeoutMs:2000};
 return {cfg,config:JSON.stringify(cfg),calls:()=>calls};
}
function wire(f,i,values=f.bytes,response=f.signed(i,values)){return JSON.stringify({responseText:response,bundle:values[0],checkpoint:values[1],receiptText:values[2]});}
function json(res,body){res.writeHead(200,{'content-type':'application/json; charset=utf-8'});res.end(body);}

import {openTransportIncidentJournal} from './registry-pin-transport-incident-journal-ci.mjs';

import {openReadbackHandoffJournal} from './registry-pin-sealed-readback-handoff-ci.mjs';
import {verifyReadbackWire} from './registry-pin-authenticated-readback-https-ci.mjs';
async function handoff(t,mode='ok'){
 const f=availability(t),observer=keys(),path=f.path+'.handoff',transportPath=path+'.transport';
 let i;
 const s=await service(t,(_q,r,req)=>{if(mode==='http'){r.writeHead(503);r.end();return;}const values=mode==='missing'?[null,null,null]:f.bytes;json(r,wire(f,req,values,mode==='invalid'?f.signed({...req,challenge:'0'.repeat(64)},values):f.signed(req,values)));});
 const cfg={availabilityConfig:f.config,transportConfig:s.config,observerPin:observer.pin,observerPem:observer.pem};
 const config=JSON.stringify(cfg),open=(init=false)=>openReadbackHandoffJournal(path,f.publicationPath,config,init),j=open(true);t.after(()=>j.close());
 i=j.stage(0,j.genesis,null);assert.equal(i.state,'STAGED_READBACK_EVIDENCE_ONLY');
 const tc=JSON.stringify({...cfg,challengeText:JSON.stringify(i)}),transport=openTransportIncidentJournal(transportPath,tc,true);t.after(()=>transport.close());
 const a=transport.prepare(0,transport.genesis,null),b=await transport.run(0,transport.genesis,a.token,j);
 assert.equal(b.state,'CAPTURED_TRANSPORT_EVIDENCE_ONLY');
 const seal=()=>transport.seal(0,transport.genesis,b.token,JSON.stringify({resultDigest:b.resultDigest,signature:observer.sign(JSON.parse(b.receiptPayload))}));
 const finalize=(r,ledger=j)=>ledger.finalizeFromTransport(0,j.genesis,i.pendingDigest,transportPath,r.sequence,r.head,r.attemptId);
 return {...f,path,transportPath,transport,j,i,b,seal,finalize,open,config,cfg,tc,s,observer};
}

import {openHistoricalCustodyJournal} from './registry-pin-historical-transport-custody-ci.mjs';
async function custody(t,retry=false){
 const f=await handoff(t),first=f.seal();let terminal=first;
 if(retry){
 const a=f.transport.prepare(1,first.head,null),b=await f.transport.run(1,first.head,a.token,f.j);
 terminal=f.transport.seal(1,first.head,b.token,JSON.stringify({resultDigest:b.resultDigest,signature:f.observer.sign(JSON.parse(b.receiptPayload))}));
 }
 const h=f.finalize(terminal);assert.equal(h.state,'COMMITTED_SEALED_HANDOFF_EVIDENCE_ONLY');
 const custodian=keys(),path=f.path+'.custody',cfg={handoffConfig:f.config,custodianPem:custodian.pem,custodianPin:custodian.pin};
 const config=JSON.stringify(cfg),open=(init=false)=>openHistoricalCustodyJournal(path,config,init),j=open(true);t.after(()=>j.close());
 const sources=[f.path,f.publicationPath,[f.transportPath],1,h.head,0,f.j.genesis];
 const prepare=(revision=0,head=j.genesis,args=sources,ledger=j)=>ledger.prepare(revision,head,...args);
 const sign=a=>JSON.stringify({manifestDigest:a.manifestDigest,signature:custodian.sign(JSON.parse(a.checkpointPayload))});
 const commit=(a,args=sources,ledger=j,receipt=sign(a))=>ledger.commit(a.revision-1,a.previous,receipt,...args);
 async function extend(){
 const i=f.j.stage(1,h.head,null);assert.equal(i.state,'STAGED_READBACK_EVIDENCE_ONLY');
 const secondPath=f.transportPath+'.second',tc=JSON.stringify({...f.cfg,challengeText:JSON.stringify(i)}),tr=openTransportIncidentJournal(secondPath,tc,true);t.after(()=>tr.close());
 const a=tr.prepare(0,tr.genesis,null),b=await tr.run(0,tr.genesis,a.token,f.j);
 const r=tr.seal(0,tr.genesis,b.token,JSON.stringify({resultDigest:b.resultDigest,signature:f.observer.sign(JSON.parse(b.receiptPayload))}));
 const next=f.j.finalizeFromTransport(1,h.head,i.pendingDigest,secondPath,r.sequence,r.head,r.attemptId);
 assert.equal(next.state,'COMMITTED_SEALED_HANDOFF_EVIDENCE_ONLY');
 return [f.path,f.publicationPath,[f.transportPath,secondPath],2,next.head,1,h.head];
 }
 return {...f,handoffPath:f.path,handoffJournal:f.j,terminal,first,h,custodian,path,cfg,config,open,j,sources,prepare,sign,commit,extend};
}

import {prepareHistoricalArchive,verifyHistoricalArchive} from './registry-pin-portable-historical-archive-ci.mjs';
async function archive(t,{retry=false,extend=false}={}){
 const f=await custody(t,retry),first=f.commit(f.prepare());assert.equal(first.state,'COMMITTED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');
 let r=first,sources=f.sources,floorRevision=0,floorHead=f.j.genesis;
 if(extend){sources=await f.extend();r=f.commit(f.prepare(1,first.head,sources),sources);assert.equal(r.state,'COMMITTED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');floorRevision=1;floorHead=first.head;}
 const archivist=keys(),cfg={custodyConfig:f.config,archivistPem:archivist.pem,archivistPin:archivist.pin},config=JSON.stringify(cfg);
 const prepare=(conf=config,rev=r.revision,head=r.head,fr=floorRevision,fh=floorHead,paths=sources[2])=>prepareHistoricalArchive(f.path,sources[0],sources[1],paths,conf,rev,head,fr,fh);
 const a=prepare();assert.equal(a.state,'PREPARED_HISTORICAL_ARCHIVE_EVIDENCE_ONLY');
 const signed=(text=a.archiveText,rev=r.revision,head=r.head,fr=floorRevision,fh=floorHead)=>{
 const digest=hash(text);return JSON.stringify({archiveDigest:digest,signature:archivist.sign(['PALACO-CITADEL-PORTABLE-HISTORICAL-ARCHIVE-V37',a.identity,archivist.pin,rev,head,fr,fh,digest])});
 };
 const receipt=signed(),verify=(text=a.archiveText,rt=receipt,conf=config,rev=r.revision,head=r.head,fr=floorRevision,fh=floorHead)=>verifyHistoricalArchive(text,rt,conf,rev,head,fr,fh);
 const mutate=fn=>{const b=JSON.parse(a.archiveText);fn(b);return JSON.stringify(b);};
 return {...f,first,r,sources,floorRevision,floorHead,archivist,cfg,config,a,prepare,signed,receipt,verify,mutate};
}

import {randomBytes} from 'node:crypto';
import {encryptHistoricalArchive,verifyEncryptedArchive,openEncryptedArchiveJournal} from './registry-pin-encrypted-historical-archive-ci.mjs';
async function encrypted(t){
 const f=await archive(t),recovery=keys(),secret=randomBytes(32).toString('hex'),path=f.path+'.encrypted';
 const cfg={archiveConfig:f.config,recoveryPem:recovery.pem,recoveryPin:recovery.pin,encryptionCommitment:hash(Buffer.concat([Buffer.from('PALACO-CITADEL-ARCHIVE-KEY-V38:'),Buffer.from(secret,'hex')]))};
 const config=JSON.stringify(cfg),open=(init=false)=>openEncryptedArchiveJournal(path,config,init),j=open(true);t.after(()=>j.close());
 const encrypt=(text=f.a.archiveText,receipt=f.receipt,k=secret,conf=config,rev=f.r.revision,head=f.r.head,fr=f.floorRevision,fh=f.floorHead)=>encryptHistoricalArchive(text,receipt,conf,k,rev,head,fr,fh);
 const a=encrypt();assert.equal(a.state,'ENCRYPTED_ARCHIVE_EVIDENCE_ONLY');
 const check=(text=a.envelopeText,k=secret,conf=config,rev=f.r.revision,head=f.r.head,fr=f.floorRevision,fh=f.floorHead)=>verifyEncryptedArchive(text,conf,k,rev,head,fr,fh);
 const prepare=(sequence=0,head=j.genesis,text=a.envelopeText,k=secret,ledger=j)=>ledger.prepare(sequence,head,text,k);
 const signed=i=>JSON.stringify({envelopeDigest:i.envelopeDigest,signature:recovery.sign(JSON.parse(i.receiptPayload))});
 const commit=(i,text=a.envelopeText,k=secret,receipt=signed(i),ledger=j)=>ledger.commit(i.sequence-1,i.previous,text,k,receipt);
 const mutate=fn=>{const x=JSON.parse(a.envelopeText);fn(x);return JSON.stringify(x);};
 async function extend(){
 const args=await f.extend(),r=f.commit(f.j.prepare(1,f.r.head,...args),args);
 assert.equal(r.state,'COMMITTED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');
 const ar=prepareHistoricalArchive(f.path,args[0],args[1],args[2],f.config,r.revision,r.head,f.r.revision,f.r.head);
 assert.equal(ar.state,'PREPARED_HISTORICAL_ARCHIVE_EVIDENCE_ONLY');
 const receipt=f.signed(ar.archiveText,r.revision,r.head,f.r.revision,f.r.head);
 const next=encrypt(ar.archiveText,receipt,secret,config,r.revision,r.head,f.r.revision,f.r.head);
 assert.equal(next.state,'ENCRYPTED_ARCHIVE_EVIDENCE_ONLY');return next;
 }
 return {...f,archivePath:f.path,archiveConfig:f.config,recovery,secret,path,cfg,config,open,j,a,encrypt,check,prepare,signed,commit,mutate,extend};
}


import {openThresholdRecoveryGovernance} from './registry-pin-threshold-recovery-governance-ci.mjs';
function sorted(list){return [...list].sort((a,b)=>a.pin<b.pin?-1:a.pin>b.pin?1:0);}
function roster(list){return sorted(list).map(k=>({pin:k.pin,pem:k.pem}));}
function votes(list,payload,n=9){return sorted(list).slice(0,n).map(k=>({pin:k.pin,signature:k.sign(JSON.parse(payload))}));}
async function threshold(t,writerPolicy){
 const f=await encrypted(t),members=sorted(Array.from({length:12},()=>keys())),path=f.path+'.threshold',proof=f.check();
 assert.equal(proof.state,'VERIFIED_ENCRYPTED_ARCHIVE_EVIDENCE_ONLY');
 const cfg={writerPolicy,initialConfig:f.config,roster:roster(members),archiveDigest:proof.archiveDigest,initialEnvelopeDigest:f.a.envelopeDigest,custodyRevision:f.r.revision,custodyHead:f.r.head,floorRevision:f.floorRevision,floorHead:f.floorHead};
 const config=JSON.stringify(cfg),open=(init=false)=>openThresholdRecoveryGovernance(path,config,init),j=open(true);t.after(()=>j.close());
 const ar=prepareHistoricalArchive(f.archivePath,f.sources[0],f.sources[1],f.sources[2],f.archiveConfig,f.r.revision,f.r.head,f.floorRevision,f.floorHead);assert.equal(ar.state,'PREPARED_HISTORICAL_ARCHIVE_EVIDENCE_ONLY');
 function candidate(){
 const key=keys(),secret=randomBytes(32).toString('hex'),nextConfig=JSON.stringify({...f.cfg,recoveryPem:key.pem,recoveryPin:key.pin,encryptionCommitment:hash(Buffer.concat([Buffer.from('PALACO-CITADEL-ARCHIVE-KEY-V38:'),Buffer.from(secret,'hex')]))});
 const e=encryptHistoricalArchive(ar.archiveText,f.receipt,nextConfig,secret,f.r.revision,f.r.head,f.floorRevision,f.floorHead);assert.equal(e.state,'ENCRYPTED_ARCHIVE_EVIDENCE_ONLY');
 return {key,secret,e,text:JSON.stringify({action:'ROTATE',nextConfig,envelopeDigest:e.envelopeDigest,nextRoster:null,reason:null})};
 }
 const revoke=JSON.stringify({action:'REVOKE',nextConfig:null,envelopeDigest:null,nextRoster:null,reason:'COMPROMISE'});
 const replace=list=>JSON.stringify({action:'ROSTER',nextConfig:null,envelopeDigest:null,nextRoster:roster(list),reason:null});
 const receipt=(i,current=members,successor=null,old=null,next=null,n=9)=>({currentQuorum:votes(current,i.currentQuorumPayload,n),successorQuorum:successor?votes(successor,i.successorQuorumPayload):null,oldSignature:old?old.sign(JSON.parse(i.receiptPayload)):null,newSignature:next?next.sign(JSON.parse(i.receiptPayload)):null});
 const change=(text,epoch=0,head=j.genesis,current=members,successor=null)=>{const i=j.prepare(epoch,head,text);assert.equal(i.state,'PREPARED_RECOVERY_GOVERNANCE_EVIDENCE_ONLY');return j.commit(epoch,head,text,JSON.stringify(receipt(i,current,successor)));};
 return {...f,path,cfg,config,open,j,members,candidate,revoke,replace,receipt,change};
}

import {openGovernanceForkCustody} from './registry-pin-governance-fork-custody-ci.mjs';
async function fork(t,writerPolicy){
 const f=await threshold(t,writerPolicy),leftPath=f.path,rightPath=leftPath+'.right',left=f.j,right=openThresholdRecoveryGovernance(rightPath,f.config,true);t.after(()=>right.close());
 const witnesses=sorted([keys(),keys()]),path=leftPath+'.fork',cfg={governanceConfig:f.config,witnesses:roster(witnesses)},config=JSON.stringify(cfg);
 const open=(init=false)=>openGovernanceForkCustody(path,config,init),j=open(true);t.after(()=>j.close());
 const advance=(ledger,text,epoch=0,head=ledger.genesis,members=f.members,next=null)=>{
 const i=ledger.prepare(epoch,head,text);assert.equal(i.state,'PREPARED_RECOVERY_GOVERNANCE_EVIDENCE_ONLY');
 const r=ledger.commit(epoch,head,text,JSON.stringify(f.receipt(i,members,next)));assert.notEqual(r.state,'DENY');return r;
 };
 const sources=(l=null,r=null)=>[leftPath,l?.epoch??0,l?.head??left.genesis,rightPath,r?.epoch??0,r?.head??right.genesis];
 const prepare=(args=sources(),rev=0,head=j.genesis,ledger=j)=>ledger.prepare(rev,head,...args);
 const sign=i=>JSON.stringify({manifestDigest:i.manifestDigest,witnesses:votes(witnesses,i.receiptPayload,2)});
 const commit=(i,args=sources(),receipt=sign(i),ledger=j)=>ledger.commit(i.revision-1,i.previous,receipt,...args);
 return {...f,leftPath,rightPath,left,right,witnesses,path,cfg,config,open,j,advance,sources,prepare,sign,commit};
}

import {openWitnessSuccessionCustody} from './registry-pin-witness-succession-custody-ci.mjs';
async function witnessSuccessionFixture(t,writerPolicy){
 const f=await fork(t,writerPolicy),path=f.path+'.succession',open=(init=false)=>openWitnessSuccessionCustody(path,f.config,init),j=open(true);t.after(()=>j.close());
 const prepare=(kind='COMPARE',next=null,args=f.sources(),revision=0,head=j.genesis,ledger=j)=>ledger.prepare(revision,head,kind,next,...args);
 const sign=(i,current=f.witnesses,next=null)=>JSON.stringify({recordDigest:i.recordDigest,current:votes(current,i.currentPayload,2),successor:next?votes(next,i.successorPayload,2):null});
 const commit=(i,next=null,args=f.sources(),receipt=sign(i),ledger=j)=>ledger.commit(i.revision-1,i.previous,i.kind,next,receipt,...args);
 const checkpoint=()=>commit(prepare());
 const revokeReceipt=()=>JSON.stringify(f.receipt(f.left.prepare(0,f.left.genesis,f.revoke)));
 return {...f,path,open,j,prepare,sign,commit,checkpoint,revokeReceipt};
}

import {openGovernanceIntentJournal} from './registry-pin-durable-governance-intent-ci.mjs';
async function durableIntentFixture(t,writerPolicy){
 const f=await witnessSuccessionFixture(t,writerPolicy),cp=f.checkpoint();assert.equal(cp.state,'COMMITTED_WITNESS_COMPARISON_EVIDENCE_ONLY');
 const custodyPath=f.path,path=custodyPath+'.intent',open=(init=false)=>openGovernanceIntentJournal(path,custodyPath,f.leftPath,f.rightPath,f.config,init),j=open(true);t.after(()=>j.close());
 const rt=f.revokeReceipt();
 const stage=(text=f.revoke,receipt=rt,token=null,ledger=j)=>ledger.stage(0,j.genesis,token,1,cp.head,text,receipt);
 const run=(i,ledger=j,e=null,k=null)=>ledger.execute(0,j.genesis,i.token,e,k);
 const reconcile=(i,ledger=j)=>ledger.reconcile(0,j.genesis,i.token);
 return {...f,custodyJournal:f.j,custodyPath,path,open,j,cp,rt,stage,run,reconcile};
}

import {openExecutionAttestationJournal} from './registry-pin-independent-execution-attestation-ci.mjs';

async function dualWriterFixture(t,cancellation=false,anchorKeys=null){
 const writer=keys(),coWriter=keys(),attestor=keys(),policy={writerPem:writer.pem,writerPin:writer.pin,coWriterPem:coWriter.pem,coWriterPin:coWriter.pin,attestorPem:attestor.pem,attestorPin:attestor.pin,...(cancellation?{cancellation:true}:{}),...(anchorKeys?{anchorKeys}:{})},f=await durableIntentFixture(t,policy);
 const permit=(i,sequence=0,head=f.j.genesis)=>{
 const p=f.j.prepareWriterPermit(sequence,head,i.token);assert.equal(p.state,'PREPARED_EXCLUSIVE_WRITER_PERMIT_EVIDENCE_ONLY');assert.equal(p.coWriterPin,coWriter.pin);
 return JSON.stringify({custodyHead:p.custodyHead,custodyIdentity:p.custodyIdentity,custodyRevision:p.custodyRevision,intentToken:p.token,signature:writer.sign(JSON.parse(p.permitPayload)),coSignature:coWriter.sign(JSON.parse(p.coPermitPayload))});
 };
 const execute=(i,pt,sequence=0,head=f.j.genesis)=>f.j.execute(sequence,head,i.token,null,null,pt);
 const path=f.path+'.dual-attestation',a=openExecutionAttestationJournal(path,f.path,f.custodyPath,f.leftPath,f.rightPath,f.config,true);t.after(()=>a.close());
 const attest=(r,seq=0,head=a.genesis)=>{
 const p=a.prepare(seq,head,r.sequence,r.head);assert.equal(p.state,'PREPARED_EXECUTION_ATTESTATION_EVIDENCE_ONLY');
 const receiptText=JSON.stringify({evidenceDigest:p.evidenceDigest,signature:attestor.sign(JSON.parse(p.receiptPayload))});
 const sealed=a.commit(seq,head,r.sequence,r.head,receiptText);assert.equal(sealed.state,'COMMITTED_EXECUTION_ATTESTATION_EVIDENCE_ONLY');
 const cert=a.recoverFinalityCertificate(sealed.sequence,sealed.head);assert.equal(cert.state,'VERIFIED_EXECUTION_FINALITY_CERTIFICATE_EVIDENCE_ONLY');return {sealed,text:cert.certificateText};
 };
 function replicate(epoch){
 const l=new DatabaseSync(f.leftPath,{readOnly:true}),r=new DatabaseSync(f.rightPath);
 try{
 const row=l.prepare('SELECT * FROM governance_v40_records WHERE epoch=?').get(epoch),p=l.prepare('SELECT permit FROM governance_v44_permits WHERE epoch=?').get(epoch);
 r.exec('BEGIN IMMEDIATE');
 r.prepare('INSERT INTO governance_v40_records VALUES(?,?,?,?)').run(row.epoch,row.transition,row.receipt,row.head);
 r.prepare('INSERT INTO governance_v44_permits VALUES(?,?)').run(epoch,p.permit);
 r.exec('COMMIT');
 }finally{l.close();r.close();}
 }
 function firstRoster(){
 const next=sorted([...f.members.slice(1),keys()]),text=f.replace(next),p=f.left.prepare(0,f.left.genesis,text),receipt=JSON.stringify(f.receipt(p,f.members,next)),i=f.stage(text,receipt),pt=permit(i),r=execute(i,pt);
 assert.equal(r.state,'RECONCILED_GOVERNANCE_INTENT_EVIDENCE_ONLY');
 return {next,i,r,pt};
 }
 function secondContext(first){
 replicate(1);
 const src=f.sources({epoch:1,head:first.i.expectedHead},{epoch:1,head:first.i.expectedHead});
 const p=f.custodyJournal.prepare(1,f.cp.head,'COMPARE',null,...src);
 assert.equal(p.comparison.kind,'EQUAL');
 const rt=JSON.stringify({recordDigest:p.recordDigest,current:votes(f.witnesses,p.currentPayload,2),successor:null});
 const cp=f.custodyJournal.commit(1,f.cp.head,'COMPARE',null,rt,...src);
 assert.equal(cp.state,'COMMITTED_WITNESS_COMPARISON_EVIDENCE_ONLY');
 const preview=f.left.prepare(1,first.i.expectedHead,f.revoke);
 const receipt=JSON.stringify(f.receipt(preview,first.next));
 const stage=(certificate=null)=>f.j.stage(1,first.r.head,null,2,cp.head,f.revoke,receipt,certificate);
 return {cp,receipt,stage};
 }
 return {...f,writer,coWriter,attestor,policy,permit,execute,a,attest,replicate,firstRoster,secondContext};
}

async function cancellationFixture(t,anchorKeys=null){
 const f=await dualWriterFixture(t,true,anchorKeys),genesis=f.j.cancellationGenesis;
 const stage=(cancelHead=genesis,token=null,text=f.revoke,receipt=f.rt)=>f.j.stage(0,f.j.genesis,token,1,f.cp.head,text,receipt,null,cancelHead);
 const prepare=(i,cancelHead=genesis)=>f.j.prepareCancellation(0,f.j.genesis,i.token,cancelHead);
 const sign=p=>JSON.stringify({governanceIdentity:p.governanceIdentity,governanceHead:p.governanceHead,epoch:p.governanceEpoch,intentToken:p.token,signature:f.writer.sign(JSON.parse(p.primaryPayload)),coSignature:f.coWriter.sign(JSON.parse(p.secondaryPayload)),attestorSignature:f.attestor.sign(JSON.parse(p.attestorPayload))});
 const cancel=(i,rt,cancelHead=genesis,ledger=f.j)=>ledger.cancel(0,f.j.genesis,i.token,cancelHead,rt);
 return {...f,cancelGenesis:genesis,stage,prepare,sign,cancel};
}

import {openRevocationAnchorJournal} from './registry-pin-independent-revocation-anchor-ci.mjs';
async function revocationAnchorFixture(t){
 const anchors=sorted([keys(),keys()]),f=await cancellationFixture(t,roster(anchors)),path=f.path+'.revocation-anchor',cfg={custodyConfig:f.config,anchors:roster(anchors)},config=JSON.stringify(cfg);
 const open=(init=false)=>openRevocationAnchorJournal(path,f.path,f.custodyPath,f.leftPath,f.rightPath,config,init),j=open(true);t.after(()=>j.close());
 const args=(ch=f.cancelGenesis)=>[0,f.left.genesis,0,f.j.genesis,ch,1,f.cp.head];
 const prepare=(src=args(),revision=0,head=j.genesis)=>j.prepare(revision,head,...src);
 const sign=p=>JSON.stringify({manifestDigest:p.manifestDigest,anchors:votes(anchors,p.receiptPayload,2)});
 const seal=(p,src=args(),rt=sign(p))=>j.commit(p.revision-1,p.previous,rt,...src);
 function cancelled(ch=f.cancelGenesis){
 const i=f.stage(ch),p=f.prepare(i,ch),rt=f.sign(p),r=f.cancel(i,rt,ch);assert.equal(r.state,'COMMITTED_INTENT_CANCELLATION_EVIDENCE_ONLY');return {i,r,rt};
 }
 return {...f,anchors,anchorPath:path,anchorCfg:cfg,anchorOpen:open,anchor:j,args,anchorPrepare:prepare,anchorSign:sign,seal,cancelled};
}

import {verifyPortableRevocationAnchor} from './registry-pin-portable-revocation-anchor-ci.mjs';
async function anchoredFixture(t){
 const f=await revocationAnchorFixture(t);
 const certificate=(args=f.args(),revision=0,head=f.anchor.genesis)=>{
 const p=f.anchorPrepare(args,revision,head);assert.equal(p.state,'PREPARED_REVOCATION_ANCHOR_EVIDENCE_ONLY');
 const r=f.seal(p,args);assert.equal(r.state,'COMMITTED_REVOCATION_ANCHOR_EVIDENCE_ONLY');
 const c=f.anchor.exportPortableCertificate(r.revision,r.head);assert.equal(c.state,'EXPORTED_PORTABLE_REVOCATION_ANCHOR_EVIDENCE_ONLY');return {r,text:c.certificateText};
 };
 const permit=(i,certificate,sequence=0,head=f.j.genesis)=>{
 const p=f.j.prepareWriterPermit(sequence,head,i.token,certificate);assert.equal(p.state,'PREPARED_EXCLUSIVE_WRITER_PERMIT_EVIDENCE_ONLY');
 return JSON.stringify({anchorCertificate:certificate,custodyHead:p.custodyHead,custodyIdentity:p.custodyIdentity,custodyRevision:p.custodyRevision,intentToken:p.token,signature:f.writer.sign(JSON.parse(p.permitPayload)),coSignature:f.coWriter.sign(JSON.parse(p.coPermitPayload))});
 };
 return {...f,certificate,permit};
}

import {inspectFreshnessRoster,prepareFreshnessSuccession,prepareExternalFreshness,verifyExternalFreshness} from './registry-pin-external-checkpoint-freshness-ci.mjs';
async function freshnessFixture(t){
 const f=await anchoredFixture(t),freshness=sorted([keys(),keys()]),role=k=>({pem:k.pem,pin:k.pin});
 const cfg={anchorKeys:roster(f.anchors),freshnessKeys:roster(freshness),governanceIdentity:f.left.identity,intentIdentity:f.j.identity,primaryWriter:role(f.writer),secondaryWriter:role(f.coWriter),attestor:role(f.attestor)};
 const config=JSON.stringify(cfg),a=f.certificate(),c=f.cancelled(),b=f.certificate(f.args(c.r.cancellationHead),1,a.r.head);
 const exportHistory=()=>{const r=f.anchor.exportPortableHistory(2,b.r.head);assert.equal(r.state,'EXPORTED_PORTABLE_REVOCATION_HISTORY_EVIDENCE_ONLY');return r.historyText;};
 const h=exportHistory(),empty='[]';
 const inspect=(history=h,list=empty,conf=config)=>inspectFreshnessRoster(conf,history,list);
 const s=inspect();assert.equal(s.state,'VERIFIED_FRESHNESS_ROSTER_EVIDENCE_ONLY');
 const expected={minimumRevision:1,minimumHead:a.r.head,nonce:hash('v49 challenge'),rosterEpoch:s.epoch,rosterHead:s.head};
 const request=(history=h,list=empty,e=expected,conf=config)=>prepareExternalFreshness(conf,history,list,e);
 const signed=(p,members=freshness)=>JSON.stringify({signatures:votes(members,p.payload,2)});
 const check=(rt,history=h,list=empty,e=expected,conf=config)=>verifyExternalFreshness(conf,history,list,e,rt);
 function rotate(next,list=empty,members=freshness,history=h){
 const p=prepareFreshnessSuccession(config,history,list,roster(next));assert.equal(p.state,'PREPARED_FRESHNESS_SUCCESSION_EVIDENCE_ONLY');
 const record={next:roster(next),current:votes(members,p.oldPayload,2),successor:votes(next,p.newPayload,2)};
 return JSON.stringify([...JSON.parse(list),record]);
 }
 return {...f,freshness,cfg,config,firstAnchor:a,lastAnchor:b,cancelledRecord:c,h,empty,inspect,expected,request,signed,check,rotate};
}

import {openDurableFreshnessJournal} from './registry-pin-durable-freshness-journal-ci.mjs';
async function durableFreshnessFixture(t){
 const f=await freshnessFixture(t),{nonce,...root}=f.expected,path=f.path+'.freshness',rootText=JSON.stringify(root);
 const open=(init=false,ro=false)=>openDurableFreshnessJournal(path,f.config,rootText,init,ro),j=open(true);t.after(()=>j.close());
 const scope=hash('v50 transaction scope'),issue=(sequence=0,head=j.genesis,token=null,floor=root,s=scope,ledger=j)=>ledger.issue(sequence,head,token,s,floor);
 const sign=(i,h=f.h,list=f.empty,members=f.freshness)=>{const p=f.request(h,list,i.expected);assert.equal(p.state,'PREPARED_EXTERNAL_FRESHNESS_EVIDENCE_ONLY');return f.signed(p,members);};
 const consume=(i,receipt=sign(i),history=f.h,list=f.empty,sequence=0,head=j.genesis,ledger=j,s=scope)=>ledger.consume(sequence,head,i.token,s,history,list,receipt);
 return {...f,path,root,rootText,open,j,scope,issue,sign,consume};
}
test('durable challenge survives reopen and is consumed exactly once',async t=>{
 const f=await durableFreshnessFixture(t),i=f.issue();assert.equal(i.state,'ISSUED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
 const rt=f.sign(i),j=f.open();try{
 assert.equal(j.inspect(0,j.genesis,i.token).pending.token,i.token);
 const r=f.consume(i,rt,f.h,f.empty,0,j.genesis,j);assert.equal(r.state,'CONSUMED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');assert.equal(r.authorization,'DENY');assert.equal(r.floor.minimumRevision,2);
 assert.equal(j.inspect(1,r.head,null).last.scope,f.scope);
 assert.equal(f.consume(i,rt).state,'DENY');assert.equal(f.consume(i,rt,f.h,f.empty,1,r.head,j).state,'DENY');
 }finally{j.close();}
});
test('pending challenge issuance is idempotent and does not permit substitution',async t=>{
 const f=await durableFreshnessFixture(t),i=f.issue();assert.equal(f.issue(0,f.j.genesis,i.token).token,i.token);
 assert.equal(f.issue().state,'DENY');assert.equal(f.issue(0,f.j.genesis,i.token,f.root,hash('other scope')).state,'DENY');
 assert.equal(f.consume(i,f.sign(i),f.h,f.empty,0,f.j.genesis,f.j,hash('other scope')).state,'DENY');
});
test('wrong or missing witness signature leaves durable challenge pending',async t=>{
 const f=await durableFreshnessFixture(t),i=f.issue(),r=JSON.parse(f.sign(i));
 assert.equal(f.consume(i,JSON.stringify({signatures:r.signatures.slice(0,1)})).state,'DENY');
 assert.equal(f.j.inspect(0,f.j.genesis,i.token).pending.token,i.token);
 assert.equal(f.consume(i).state,'CONSUMED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
});
test('new challenge cannot reuse previous receipt even for same scope and history',async t=>{
 const f=await durableFreshnessFixture(t),i=f.issue(),rt=f.sign(i),r=f.consume(i,rt),n=f.issue(1,r.head,null,r.floor);
 assert.notEqual(n.expected.nonce,i.expected.nonce);assert.notEqual(n.token,i.token);
 assert.equal(f.consume(n,rt,f.h,f.empty,1,r.head).state,'DENY');
 assert.equal(f.consume(n,f.sign(n),f.h,f.empty,1,r.head).state,'CONSUMED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
});
test('retained checkpoint minimum cannot roll back or substitute head',async t=>{
 const f=await durableFreshnessFixture(t),r=f.consume(f.issue());
 assert.equal(f.issue(1,r.head,null,f.root).state,'DENY');
 assert.equal(f.issue(1,r.head,null,{...r.floor,minimumHead:hash('wrong head')}).state,'DENY');
 const i=f.issue(1,r.head,null,r.floor),older=JSON.stringify({...JSON.parse(f.h),certificates:JSON.parse(f.h).certificates.slice(0,1)});
 assert.equal(f.consume(i,f.signed(f.request()),older,f.empty,1,r.head).state,'DENY');
});
test('externally advanced roster floor must retain old roster and use new pair',async t=>{
 const f=await durableFreshnessFixture(t),r=f.consume(f.issue()),next=sorted([f.freshness[1],keys()]),list=f.rotate(next),s=f.inspect(f.h,list);
 const floor={...r.floor,rosterEpoch:s.epoch,rosterHead:s.head},i=f.issue(1,r.head,null,floor),p=f.request(f.h,list,i.expected);
 assert.equal(f.consume(i,f.signed(p),f.h,list,1,r.head).state,'DENY');
 const a=f.consume(i,f.signed(p,next),f.h,list,1,r.head);assert.equal(a.state,'CONSUMED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
 assert.equal(f.issue(2,a.head,null,r.floor).state,'DENY');assert.equal(a.floor.rosterHead,s.head);
});
test('raised roster floor cannot jump to separately signed competing succession',async t=>{
 const f=await durableFreshnessFixture(t),first=sorted([f.freshness[1],keys()]),a=f.rotate(first),s=f.inspect(f.h,a),i=f.issue(0,f.j.genesis,null,{...f.root,rosterEpoch:s.epoch,rosterHead:s.head}),r=f.consume(i,f.sign(i,f.h,a,first),f.h,a);
 assert.equal(r.state,'CONSUMED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
 const rival=sorted([f.freshness[0],keys()]),b=f.rotate(rival),successor=sorted([rival[1],keys()]),fork=f.rotate(successor,b,rival),q=f.inspect(f.h,fork),n=f.issue(1,r.head,null,{...r.floor,rosterEpoch:q.epoch,rosterHead:q.head});
 assert.equal(f.consume(n,f.sign(n,f.h,fork,successor),f.h,fork,1,r.head).state,'DENY');
});
test('failed local append rolls back consumption and exact retry succeeds',async t=>{
 const f=await durableFreshnessFixture(t),i=f.issue(),rt=f.sign(i),db=new DatabaseSync(f.path);
 db.exec("CREATE TRIGGER fail_consume BEFORE INSERT ON freshness_v50_records BEGIN SELECT RAISE(ABORT,'test failure'); END;");
 assert.equal(f.consume(i,rt).state,'DENY');assert.equal(f.j.inspect(0,f.j.genesis,i.token).pending.token,i.token);
 db.exec('DROP TRIGGER fail_consume');db.close();assert.equal(f.consume(i,rt).state,'CONSUMED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
});
test('deleted pending challenge cannot satisfy retained external token',async t=>{
 const f=await durableFreshnessFixture(t),i=f.issue(),rt=f.sign(i),db=new DatabaseSync(f.path);db.exec('DELETE FROM freshness_v50_pending');db.close();
 assert.equal(f.j.inspect(0,f.j.genesis,i.token).state,'DENY');assert.equal(f.consume(i,rt).state,'DENY');
});
test('tampered or deleted consumed record cannot satisfy retained head',async t=>{
 const f=await durableFreshnessFixture(t),r=f.consume(f.issue()),db=new DatabaseSync(f.path);
 db.exec("UPDATE freshness_v50_records SET receipt='{}'");assert.equal(f.j.inspect(1,r.head,null).state,'DENY');
 db.exec('DELETE FROM freshness_v50_records');db.close();assert.equal(f.j.inspect(1,r.head,null).state,'DENY');
});
test('read-only mode and configuration identity prevent unintended changes',async t=>{
 const f=await durableFreshnessFixture(t),i=f.issue(),rt=f.sign(i),j=f.open(false,true);
 try{assert.equal(j.inspect(0,j.genesis,i.token).pending.token,i.token);assert.equal(f.consume(i,rt,f.h,f.empty,0,j.genesis,j).reason,'READ_ONLY_MODE');assert.equal(j.issue(0,j.genesis,i.token,f.scope,f.root).reason,'READ_ONLY_MODE');}finally{j.close();}
 assert.throws(()=>openDurableFreshnessJournal(f.path,f.config,JSON.stringify({...f.root,minimumHead:hash('other initial floor')})),/IDENTITY_CONFLICT/);
});
test('CI gate blocks issue consume and inspection',async t=>{
 const f=await durableFreshnessFixture(t),i=f.issue(),rt=f.sign(i);delete process.env.CITADEL_EPHEMERAL_CI_ONLY;
 try{assert.equal(f.issue().state,'DENY');assert.equal(f.consume(i,rt).state,'DENY');assert.equal(f.j.inspect(0,f.j.genesis,i.token).state,'DENY');}finally{process.env.CITADEL_EPHEMERAL_CI_ONLY='1';}
});
