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
test('full two-attempt transport history is independently checkpointed',async t=>{const f=await custody(t,true),a=f.prepare();assert.equal(a.state,'PREPARED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');const m=JSON.parse(a.manifestText);assert.equal(m.totalTransportAttempts,2);assert.equal(m.entries[0].transportHead,f.terminal.head);const r=f.commit(a);assert.equal(r.state,'COMMITTED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');assert.equal(r.authorization,'DENY');assert.equal(f.j.inspect(1,r.head).state,'VERIFIED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');});
test('second checkpoint must preserve full prior manifest prefix',async t=>{const f=await custody(t),a=f.commit(f.prepare()),args=await f.extend(),p=f.prepare(1,a.head,args);assert.equal(p.state,'PREPARED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');const b=f.commit(p,args);assert.equal(b.state,'COMMITTED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');assert.equal(b.revision,2);assert.equal(b.previous,a.head);assert.deepEqual(JSON.parse(b.manifestText).entries.slice(0,1),JSON.parse(a.manifestText).entries);});
test('stale writer cannot commit duplicate revision',async t=>{const f=await custody(t),a=f.prepare(),r=f.commit(a);assert.equal(r.state,'COMMITTED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');assert.equal(f.commit(a).state,'DENY');});
test('wrong handoff prefix floor denied',async t=>{const f=await custody(t),args=[...f.sources];args[6]='0'.repeat(64);assert.equal(f.prepare(0,f.j.genesis,args).state,'DENY');});
test('transport history deletion before checkpoint blocks reconciliation',async t=>{const f=await custody(t,true),db=new DatabaseSync(f.transportPath);db.exec('DELETE FROM transport_v34_records WHERE sequence=1');db.close();assert.equal(f.prepare().state,'DENY');});
test('tampering between preparation and commit fails live recheck',async t=>{const f=await custody(t),a=f.prepare(),db=new DatabaseSync(f.transportPath);db.exec("UPDATE transport_v34_records SET receipt='{}'");db.close();assert.equal(f.commit(a).state,'DENY');assert.equal(f.j.inspect(0,f.j.genesis).state,'VERIFIED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');});
test('missing transport source fails closed',async t=>{const f=await custody(t),args=[...f.sources];args[2]=[f.transportPath+'.missing'];assert.equal(f.prepare(0,f.j.genesis,args).state,'DENY');});
test('source alias cannot substitute another database',async t=>{const f=await custody(t),args=[...f.sources];args[2]=[f.handoffPath];assert.equal(f.prepare(0,f.j.genesis,args).state,'DENY');});
test('invalid custodian signature does not append checkpoint',async t=>{const f=await custody(t),a=f.prepare();assert.equal(f.commit(a,f.sources,f.j,JSON.stringify({manifestDigest:a.manifestDigest,signature:'bad'})).state,'DENY');});
test('custodian pin must be separate from observer role',async t=>{const f=await custody(t);assert.throws(()=>openHistoricalCustodyJournal(f.path,JSON.stringify({...f.cfg,custodianPem:f.observer.pem,custodianPin:f.observer.pin})),/CUSTODIAN_PIN/);});
test('signed checkpoint remains recoverable without original transport source',async t=>{const f=await custody(t),r=f.commit(f.prepare());rmSync(f.transportPath);const j=f.open();try{assert.equal(j.inspect(1,r.head).state,'VERIFIED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');assert.equal(j.inspect(1,r.head).manifest.totalTransportAttempts,1);}finally{j.close();}});
test('retained checkpoint head detects deleted checkpoint',async t=>{const f=await custody(t),r=f.commit(f.prepare()),db=new DatabaseSync(f.path);db.exec('DELETE FROM custody_v36_checkpoints');db.close();assert.equal(f.j.inspect(1,r.head).state,'DENY');});
test('historical manifest mutation invalidates signed checkpoint replay',async t=>{const f=await custody(t),r=f.commit(f.prepare()),db=new DatabaseSync(f.path);db.exec("UPDATE custody_v36_checkpoints SET manifest='{}'");db.close();assert.equal(f.j.inspect(1,r.head).state,'DENY');});
test('read-only exports preserve source files and deny writes',async t=>{const f=await custody(t),before=[f.handoffPath,f.publicationPath,f.transportPath].map(x=>readFileSync(x));assert.equal(f.prepare().state,'PREPARED_HISTORICAL_CUSTODY_EVIDENCE_ONLY');const ro=openReadbackHandoffJournal(f.handoffPath,f.publicationPath,f.cfg.handoffConfig,false,true);try{assert.equal(ro.stage(1,f.h.head,null).reason,'READ_ONLY_MODE');}finally{ro.close();}assert.deepEqual([f.handoffPath,f.publicationPath,f.transportPath].map(x=>readFileSync(x)),before);});
test('disabled CI gate blocks checkpoint preparation and commit',async t=>{const f=await custody(t),a=f.prepare();delete process.env.CITADEL_EPHEMERAL_CI_ONLY;try{assert.equal(f.prepare().state,'DENY');assert.equal(f.commit(a).state,'DENY');}finally{process.env.CITADEL_EPHEMERAL_CI_ONLY='1';}});
