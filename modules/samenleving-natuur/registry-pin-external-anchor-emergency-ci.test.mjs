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

async function dualWriterFixture(t,cancellation=false,anchorKeys=null,freshnessKeys=null){
 const recoveryWitnesses=sorted([keys(),keys()]),writer=keys(),coWriter=keys(),attestor=keys(),policy={writerPem:writer.pem,writerPin:writer.pin,coWriterPem:coWriter.pem,coWriterPin:coWriter.pin,attestorPem:attestor.pem,attestorPin:attestor.pin,...(cancellation?{cancellation:true}:{}),...(anchorKeys?{anchorKeys}:{}),...(freshnessKeys?{freshnessKeys,abandonmentFence:true,recoveryGate:true,recoveryWitnessKeys:roster(recoveryWitnesses)}:{})},f=await durableIntentFixture(t,policy);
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
 return {...f,recoveryWitnesses,writer,coWriter,attestor,policy,permit,execute,a,attest,replicate,firstRoster,secondContext};
}

async function cancellationFixture(t,anchorKeys=null,freshnessKeys=null){
 const f=await dualWriterFixture(t,true,anchorKeys,freshnessKeys),genesis=f.j.cancellationGenesis;
 const stage=(cancelHead=genesis,token=null,text=f.revoke,receipt=f.rt)=>f.j.stage(0,f.j.genesis,token,1,f.cp.head,text,receipt,null,cancelHead);
 const prepare=(i,cancelHead=genesis)=>f.j.prepareCancellation(0,f.j.genesis,i.token,cancelHead);
 const sign=p=>JSON.stringify({governanceIdentity:p.governanceIdentity,governanceHead:p.governanceHead,epoch:p.governanceEpoch,intentToken:p.token,signature:f.writer.sign(JSON.parse(p.primaryPayload)),coSignature:f.coWriter.sign(JSON.parse(p.secondaryPayload)),attestorSignature:f.attestor.sign(JSON.parse(p.attestorPayload))});
 const cancel=(i,rt,cancelHead=genesis,ledger=f.j)=>ledger.cancel(0,f.j.genesis,i.token,cancelHead,rt);
 return {...f,cancelGenesis:genesis,stage,prepare,sign,cancel};
}

import {openRevocationAnchorJournal} from './registry-pin-independent-revocation-anchor-ci.mjs';
async function revocationAnchorFixture(t,freshnessKeys=null){
 const anchors=sorted([keys(),keys()]),f=await cancellationFixture(t,roster(anchors),freshnessKeys),path=f.path+'.revocation-anchor',cfg={custodyConfig:f.config,anchors:roster(anchors)},config=JSON.stringify(cfg);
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
async function anchoredFixture(t,freshnessKeys=null){
 const f=await revocationAnchorFixture(t,freshnessKeys);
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

import {inspectFreshnessRoster,prepareExternalFreshness} from './registry-pin-external-checkpoint-freshness-ci.mjs';
import {openDurableFreshnessJournal} from './registry-pin-durable-freshness-journal-ci.mjs';
import {freshnessConfig,readExecutionFreshness} from './registry-pin-execution-freshness-proof-ci.mjs';
async function executionFreshnessFixture(t){
 const freshness=sorted([keys(),keys()]),f=await anchoredFixture(t,roster(freshness)),config=freshnessConfig(f.policy,f.left.identity,f.j.identity),cert=f.certificate();
 const h=f.anchor.exportPortableHistory(1,cert.r.head).historyText,s=inspectFreshnessRoster(config,h,'[]');
 assert.equal(s.state,'VERIFIED_FRESHNESS_ROSTER_EVIDENCE_ONLY');
 const root={minimumRevision:1,minimumHead:cert.r.head,rosterEpoch:s.epoch,rosterHead:s.head},path=f.path+'.freshness-execution',j=openDurableFreshnessJournal(path,config,JSON.stringify(root),true);t.after(()=>j.close());
 function scope(i,c=cert.text,sequence=0,head=f.j.genesis){return f.j.prepareFreshnessScope(sequence,head,i.token,c);}
 function proof(i,c=cert,hist=h,sequence=0,head=j.genesis,floor=root,intentSequence=0,intentHead=f.j.genesis){
 const q=scope(i,c.text,intentSequence,intentHead);assert.equal(q.state,'PREPARED_EXECUTION_FRESHNESS_SCOPE_EVIDENCE_ONLY');
 const issued=j.issue(sequence,head,null,q.scope,floor);assert.equal(issued.state,'ISSUED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
 const p=prepareExternalFreshness(config,hist,'[]',issued.expected);assert.equal(p.state,'PREPARED_EXTERNAL_FRESHNESS_EVIDENCE_ONLY');
 const rt=JSON.stringify({signatures:votes(freshness,p.payload,2)}),r=j.consume(sequence,head,issued.token,q.scope,hist,'[]',rt);assert.equal(r.state,'CONSUMED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
 const exported=j.exportConsumedProof(r.sequence,r.head);assert.equal(exported.state,'EXPORTED_CONSUMED_FRESHNESS_PROOF_EVIDENCE_ONLY');return {r,text:exported.proofText,scope:q.scope};
 }
 function permit(i,proofText,recoveryBundle,recoveryWitnessProof,c=cert.text,sequence=0,head=f.j.genesis){
 const p=f.j.prepareWriterPermit(sequence,head,i.token,c,proofText,recoveryBundle,recoveryWitnessProof);assert.equal(p.state,'PREPARED_EXCLUSIVE_WRITER_PERMIT_EVIDENCE_ONLY');
 return JSON.stringify({anchorCertificate:c,freshnessProof:proofText,recoveryBundle,recoveryWitnessProof,custodyHead:p.custodyHead,custodyIdentity:p.custodyIdentity,custodyRevision:p.custodyRevision,intentToken:p.token,signature:f.writer.sign(JSON.parse(p.permitPayload)),coSignature:f.coWriter.sign(JSON.parse(p.coPermitPayload))});
 }
 return {...f,freshness,freshConfig:config,cert,h,root,freshJournal:j,scope,proof,permit};
}

import {readAbandonedFreshness} from './registry-pin-execution-freshness-proof-ci.mjs';
function abandoned(f,i){
 const q=f.scope(i),j=f.freshJournal,issued=j.issue(0,j.genesis,null,q.scope,f.root);
 assert.equal(issued.state,'ISSUED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
 const p=j.prepareAbandonment(0,j.genesis,issued.token,q.scope,'SUPERSEDED');
 const a=prepareExternalFreshness(f.freshConfig,f.h,'[]',p.expected),normal=prepareExternalFreshness(f.freshConfig,f.h,'[]',issued.expected);
 const rt=JSON.stringify({signatures:votes(f.freshness,a.payload,2)}),ordinary=JSON.stringify({signatures:votes(f.freshness,normal.payload,2)});
 const r=j.abandon(0,j.genesis,issued.token,q.scope,'SUPERSEDED',f.h,'[]',rt);assert.equal(r.state,'ABANDONED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY');
 const x=j.exportAbandonedProof(1,r.head);assert.equal(x.state,'EXPORTED_ABANDONED_FRESHNESS_PROOF_EVIDENCE_ONLY');
 // Simulate a conflicting ordinary witness receipt over the same original nonce.
 const p2=JSON.parse(x.proofText);p2.receiptText=ordinary;
 p2.head=hash(JSON.stringify(['PALACO-CITADEL-CONSUMED-FRESHNESS-V50',p2.registryIdentity,issued.token,hash(p2.historyText),hash(p2.rosterText),hash(ordinary),r.floor]));
 return {r,issued,scope:q.scope,text:x.proofText,ordinary:JSON.stringify(p2)};
}
const install=(f,p,j=f.left)=>j.registerAbandonedFreshness(0,j.genesis,f.cert.text,p.scope,p.text);

import {openRecoveryCustodyJournal,verifyPortableRecoveryCustody} from './registry-pin-durable-recovery-custody-ci.mjs';
async function recoveryFixture(t){
 const f=await executionFreshnessFixture(t),config=f.cfg.governanceConfig,path=f.path+'.recovery-custody';
 const open=(init=false,ro=false)=>openRecoveryCustodyJournal(path,f.leftPath,f.rightPath,config,init,ro),j=open(true);t.after(()=>j.close());
 const prepare=(revision=0,head=j.genesis,epoch=0,governanceHead=f.left.genesis)=>j.prepare(revision,head,epoch,governanceHead);
 const sign=p=>{assert.equal(p.state,'PREPARED_RECOVERY_CUSTODY_CHECKPOINT_EVIDENCE_ONLY');return JSON.stringify({manifestDigest:p.manifestDigest,signature:f.attestor.sign(JSON.parse(p.payload))});};
 const seal=(p,epoch=0,governanceHead=f.left.genesis,rt=sign(p))=>j.commit(p.revision-1,p.previous,epoch,governanceHead,rt);
 function add(){const i=f.stage(),p=abandoned(f,i);assert.equal(install(f,p).state,'COMMITTED_SOURCE_ABANDONMENT_EVIDENCE_ONLY');assert.equal(install(f,p,f.right).state,'COMMITTED_SOURCE_ABANDONMENT_EVIDENCE_ONLY');return {i,p};}
 return {...f,config,recoveryPath:path,recoveryOpen:open,recovery:j,recoveryPrepare:prepare,recoverySign:sign,recoverySeal:seal,add};
}

function bundle(f,revision=0,head=f.recovery.genesis,epoch=0,gov=f.left.genesis){
 const p=f.recoveryPrepare(revision,head,epoch,gov),r=f.recoverySeal(p,epoch,gov);
 assert.equal(r.state,'COMMITTED_RECOVERY_CUSTODY_CHECKPOINT_EVIDENCE_ONLY');
 const x=f.recovery.exportHistory(r.revision,r.head);assert.equal(x.state,'EXPORTED_RECOVERY_CUSTODY_HISTORY_EVIDENCE_ONLY');
 return {r,text:x.bundleText};
}

import {pinnedRecoveryWitnessConfig,recoveryExecutionNonce,readRecoveryExecutionWitness} from './registry-pin-recovery-execution-witness-ci.mjs';
import {inspectRecoveryWitnessRoster,prepareRecoveryWitnessSuccession,prepareRecoveryWitnessProof} from './registry-pin-recovery-witness-succession-ci.mjs';
function witnessProof(f,i,q,b,list='[]',members=f.recoveryWitnesses,c=f.cert.text,sequence=0,head=f.j.genesis,minimum=null){
 const config=pinnedRecoveryWitnessConfig(f.config),root=inspectRecoveryWitnessRoster(config,'[]'),s=inspectRecoveryWitnessRoster(config,list);
 const challenge=f.j.prepareRecoveryWitnessChallenge(sequence,head,i.token,c,q.text,b.text);
 assert.equal(challenge.state,'PREPARED_RECOVERY_EXECUTION_CHALLENGE_EVIDENCE_ONLY');
 const expected={minimumRevision:minimum?.revision??0,minimumHead:minimum?.head??f.recovery.genesis,minimumRosterEpoch:minimum?.rosterEpoch??0,minimumRosterHead:minimum?.rosterHead??root.head,nonce:challenge.nonce,rosterEpoch:s.epoch,rosterHead:s.head};
 const p=prepareRecoveryWitnessProof(config,b.text,list,expected);assert.equal(p.state,'PREPARED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY');
 return JSON.stringify({expected,rosterText:list,receiptText:JSON.stringify({signatures:votes(members,p.payload,2)})});
}
function rotateRecovery(f,next,list='[]',members=f.recoveryWitnesses){
 const config=pinnedRecoveryWitnessConfig(f.config),p=prepareRecoveryWitnessSuccession(config,list,roster(next));
 assert.equal(p.state,'PREPARED_RECOVERY_WITNESS_SUCCESSION_EVIDENCE_ONLY');
 return JSON.stringify([...JSON.parse(list),{next:roster(next),current:votes(members,p.oldPayload,2),successor:votes(next,p.newPayload,2)}]);
}

import {openExternalRecoveryAnchorJournal,verifyExternalRecoveryAnchorHistory} from './registry-pin-external-recovery-anchor-ledger-ci.mjs';
async function externalAnchorFixture(t,emergency=true,rotating=true){
 const f=await recoveryFixture(t),anchor=keys(),tribunal=sorted([keys(),keys(),keys()]),cfg={anchor:{pem:anchor.pem,pin:anchor.pin},governanceConfig:f.config,...(rotating?{rotateAnchor:true}:{}) ,...(emergency?{emergencyKeys:roster(tribunal)}:{})},configText=JSON.stringify(cfg),path=f.path+'.external-recovery-anchor';
 const open=(init=false,ro=false)=>openExternalRecoveryAnchorJournal(path,configText,init,ro),j=open(true);t.after(()=>j.close());
 const b=bundle(f);
 function issue(h=b.text,list='[]',sequence=0,head=j.genesis,token=null,ledger=j){return ledger.issue(sequence,head,token,h,list);}
 function witnessReceipt(i,members=f.recoveryWitnesses){assert.equal(i.state,'ISSUED_EXTERNAL_RECOVERY_ANCHOR_CHALLENGE_EVIDENCE_ONLY');return JSON.stringify({signatures:votes(members,i.witnessPayload,2)});}
 function anchorReceipt(p,key=anchor){assert.equal(p.state,'PREPARED_EXTERNAL_RECOVERY_ANCHOR_RECEIPT_EVIDENCE_ONLY');return JSON.stringify({signature:key.sign(JSON.parse(p.anchorPayload))});}
 function prepare(i,rt,h=b.text,list='[]',ledger=j){return ledger.prepareReceipt(i.sequence-1,i.previous,i.token,h,list,rt);}
 function commit(i,rt,ar,h=b.text,list='[]',ledger=j){return ledger.consume(i.sequence-1,i.previous,i.token,h,list,rt,ar);}
 function seal(i,rt=witnessReceipt(i),h=b.text,list='[]',ledger=j){return commit(i,rt,anchorReceipt(prepare(i,rt,h,list,ledger)),h,list,ledger);}
 return {...f,tribunal,externalAnchor:anchor,externalCfg:cfg,externalConfig:configText,externalPath:path,externalOpen:open,externalJournal:j,baseBundle:b,issue,witnessReceipt,anchorReceipt,prepare,commit,seal};
}

function successorReceipt(f,i,next,old=f.externalAnchor,rt=f.witnessReceipt(i),h=f.baseBundle.text,list='[]',ledger=f.externalJournal){
 const p=ledger.prepareRotation(i.sequence-1,i.previous,i.token,h,list,rt,{pem:next.pem,pin:next.pin});
 assert.equal(p.state,'PREPARED_EXTERNAL_ANCHOR_SUCCESSION_EVIDENCE_ONLY');
 return {p,rt,receipt:JSON.stringify({signature:next.sign(JSON.parse(p.anchorPayload)),succession:{next:p.nextAnchor,currentSignature:old.sign(JSON.parse(p.oldPayload)),successorSignature:next.sign(JSON.parse(p.newPayload))}})};
}

function emergencyReceipt(f,i,next,reason='KEY_LOST',rt=f.witnessReceipt(i),h=f.baseBundle.text,list='[]',ledger=f.externalJournal){
 const p=ledger.prepareEmergencyRecovery(i.sequence-1,i.previous,i.token,h,list,rt,{pem:next.pem,pin:next.pin},reason);
 assert.equal(p.state,'PREPARED_EXTERNAL_ANCHOR_EMERGENCY_EVIDENCE_ONLY');
 return {p,rt,receipt:JSON.stringify({signature:next.sign(JSON.parse(p.anchorPayload)),emergency:{next:p.nextAnchor,reason,approvals:votes(f.tribunal,p.approvalPayload,3),successorSignature:next.sign(JSON.parse(p.acceptancePayload))}})};
}
test('emergency successor activates without incumbent signature and survives reopen',async t=>{
 const f=await externalAnchorFixture(t),i=f.issue(),next=keys(),p=emergencyReceipt(f,i,next),r=f.commit(i,p.rt,p.receipt);
 assert.equal(r.state,'COMMITTED_EXTERNAL_RECOVERY_ANCHOR_EVIDENCE_ONLY');assert.equal(r.anchorEpoch,1);assert.equal(r.activeAnchorPin,next.pin);assert.deepEqual(r.retiredAnchorPins,[f.externalAnchor.pin]);
 const j=f.externalOpen();try{
 const s=j.inspect(1,r.head,null);assert.equal(s.anchor.pin,next.pin);
 const n=f.issue(f.baseBundle.text,'[]',1,r.head,null,j),rt=f.witnessReceipt(n),q=f.prepare(n,rt,f.baseBundle.text,'[]',j);
 assert.equal(f.commit(n,rt,f.anchorReceipt(q),f.baseBundle.text,'[]',j).state,'DENY');
 assert.equal(f.commit(n,rt,f.anchorReceipt(q,next),f.baseBundle.text,'[]',j).state,'COMMITTED_EXTERNAL_RECOVERY_ANCHOR_EVIDENCE_ONLY');
 }finally{j.close();}
});
test('unanimous tribunal, distinct voters and both successor signatures are mandatory',async t=>{
 const f=await externalAnchorFixture(t),i=f.issue(),next=keys(),p=emergencyReceipt(f,i,next),r=JSON.parse(p.receipt),a=r.emergency.approvals;
 for(const x of [{...r,emergency:{...r.emergency,approvals:a.slice(0,2)}},{...r,emergency:{...r.emergency,approvals:[a[0],a[0],a[2]]}},{...r,emergency:{...r.emergency,approvals:[...a].reverse()}},{...r,emergency:{...r.emergency,successorSignature:r.signature}},{...r,signature:r.emergency.successorSignature}]){
 assert.equal(f.commit(i,p.rt,JSON.stringify(x)).state,'DENY');
 assert.equal(f.externalJournal.inspect(0,i.previous,i.token).pending.token,i.token);
 }
 assert.equal(f.commit(i,p.rt,p.receipt).state,'COMMITTED_EXTERNAL_RECOVERY_ANCHOR_EVIDENCE_ONLY');
});
test('emergency reason, successor and challenge binding cannot be substituted',async t=>{
 const f=await externalAnchorFixture(t),i=f.issue(),next=keys(),p=emergencyReceipt(f,i,next),r=JSON.parse(p.receipt),other=keys();
 for(const x of [{...r,emergency:{...r.emergency,reason:'KEY_COMPROMISED'}},{...r,emergency:{...r.emergency,next:{pem:other.pem,pin:other.pin}}}]){
 assert.equal(f.commit(i,p.rt,JSON.stringify(x)).state,'DENY');
 }
 assert.equal(f.externalJournal.prepareEmergencyRecovery(0,i.previous,i.token,f.baseBundle.text,'[]',p.rt,{pem:other.pem,pin:other.pin},'UNKNOWN').state,'DENY');
 const s=f.commit(i,p.rt,p.receipt),n=f.issue(f.baseBundle.text,'[]',1,s.head);
 assert.equal(f.commit(n,f.witnessReceipt(n),p.receipt).state,'DENY');
});
test('both recovery witnesses remain mandatory for emergency approval',async t=>{
 const f=await externalAnchorFixture(t),i=f.issue(),rt=f.witnessReceipt(i),a=JSON.parse(rt),next=keys();
 assert.equal(f.externalJournal.prepareEmergencyRecovery(0,i.previous,i.token,f.baseBundle.text,'[]',JSON.stringify({signatures:a.signatures.slice(0,1)}),{pem:next.pem,pin:next.pin},'KEY_LOST').state,'DENY');
});
test('emergency tribunal keys cannot be anchors or recovery witnesses',async t=>{
 const f=await externalAnchorFixture(t),i=f.issue(),rt=f.witnessReceipt(i);
 for(const k of [...f.tribunal,f.externalAnchor,f.attestor,f.writer,f.recoveryWitnesses[0]]){
 const desc={pem:k.pem,pin:k.pin};
 assert.equal(f.externalJournal.prepareEmergencyRecovery(0,i.previous,i.token,f.baseBundle.text,'[]',rt,desc,'KEY_LOST').state,'DENY');
 assert.equal(f.externalJournal.prepareRotation(0,i.previous,i.token,f.baseBundle.text,'[]',rt,desc).state,'DENY');
 }
 const r=f.seal(i),list=rotateRecovery(f,sorted([f.recoveryWitnesses[1],f.tribunal[0]]));
 assert.equal(f.issue(f.baseBundle.text,list,1,r.head).state,'DENY');
});
test('emergency recovery after regular rotation cannot restore a retired anchor',async t=>{
 const f=await externalAnchorFixture(t),i=f.issue(),a=keys(),p=successorReceipt(f,i,a),r=f.commit(i,p.rt,p.receipt),n=f.issue(f.baseBundle.text,'[]',1,r.head),b=keys(),q=emergencyReceipt(f,n,b,'KEY_COMPROMISED'),s=f.commit(n,q.rt,q.receipt);
 assert.equal(s.anchorEpoch,2);assert.deepEqual(s.retiredAnchorPins,[f.externalAnchor.pin,a.pin]);
 const m=f.issue(f.baseBundle.text,'[]',2,s.head),rt=f.witnessReceipt(m);
 for(const k of [f.externalAnchor,a,b])assert.equal(f.externalJournal.prepareEmergencyRecovery(2,s.head,m.token,f.baseBundle.text,'[]',rt,{pem:k.pem,pin:k.pin},'KEY_LOST').state,'DENY');
});
test('competing emergency receipts cannot replace independently retained head',async t=>{
 const f=await externalAnchorFixture(t),i=f.issue(),a=keys(),b=keys(),p=emergencyReceipt(f,i,a),q=emergencyReceipt(f,i,b),r=f.commit(i,p.rt,p.receipt);
 const x=f.externalJournal.exportHistory(1,r.head),h=JSON.parse(x.historyText);h.records[0].anchorReceipt=q.receipt;
 assert.equal(verifyExternalRecoveryAnchorHistory(f.externalConfig,JSON.stringify(h),1,r.head).state,'DENY');
 const v=verifyExternalRecoveryAnchorHistory(f.externalConfig,x.historyText,1,r.head);assert.equal(v.state,'VERIFIED_EXTERNAL_RECOVERY_ANCHOR_HISTORY_EVIDENCE_ONLY');assert.equal(v.anchor.pin,a.pin);
});
test('failed emergency append retains incumbent and permits exact retry',async t=>{
 const f=await externalAnchorFixture(t),i=f.issue(),next=keys(),p=emergencyReceipt(f,i,next),db=new DatabaseSync(f.externalPath);
 db.exec("CREATE TRIGGER fail_emergency BEFORE INSERT ON external_recovery_v60_records BEGIN SELECT RAISE(ABORT,'test failure'); END;");
 assert.equal(f.commit(i,p.rt,p.receipt).state,'DENY');const s=f.externalJournal.inspect(0,i.previous,i.token);assert.equal(s.anchor.pin,f.externalAnchor.pin);assert.equal(s.pending.token,i.token);
 db.exec('DROP TRIGGER fail_emergency');db.close();
 assert.equal(f.commit(i,p.rt,p.receipt).activeAnchorPin,next.pin);
});
test('emergency policy cannot be removed or use conflicting or duplicate tribunal keys',async t=>{
 const f=await externalAnchorFixture(t),cfg={...f.externalCfg};delete cfg.emergencyKeys;
 assert.throws(()=>openExternalRecoveryAnchorJournal(f.externalPath,JSON.stringify(cfg)),/IDENTITY_CONFLICT/);
 for(const members of [[f.tribunal[0],f.tribunal[0],f.tribunal[1]],[f.tribunal[0],f.tribunal[1],f.externalAnchor],[f.tribunal[0],f.tribunal[1],f.attestor]]){
 assert.throws(()=>openExternalRecoveryAnchorJournal(f.externalPath+'.bad',JSON.stringify({...f.externalCfg,emergencyKeys:roster(members)}),true),/EMERGENCY_ROLE_CONFLICT/);
 }
 const g=await externalAnchorFixture(t,false),i=g.issue(),rt=g.witnessReceipt(i),next=keys();
 assert.equal(g.externalJournal.prepareEmergencyRecovery(0,i.previous,i.token,g.baseBundle.text,'[]',rt,{pem:next.pem,pin:next.pin},'KEY_LOST').state,'DENY');
 assert.equal(g.seal(i).state,'COMMITTED_EXTERNAL_RECOVERY_ANCHOR_EVIDENCE_ONLY');
});
