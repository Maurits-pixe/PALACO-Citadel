// v50 CI-only durable one-use freshness challenge register. Evidence only.
import {createHash,randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync} from 'node:fs';
import {inspectFreshnessRoster,verifyExternalFreshness} from './registry-pin-external-checkpoint-freshness-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const bounded=n=>Number.isSafeInteger(n)&&n>=0&&n<=100;
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const MAX=128*1024*1024;
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function floor(f){if(!f||Object.keys(f).sort().join(',')!=='minimumHead,minimumRevision,rosterEpoch,rosterHead'||!bounded(f.minimumRevision)||!bounded(f.rosterEpoch)||![f.minimumHead,f.rosterHead].every(hex))throw Error('FLOOR_CONTEXT');return f;}
function extendsFloor(a,b){
 if(b.minimumRevision<a.minimumRevision||b.rosterEpoch<a.rosterEpoch||b.minimumRevision===a.minimumRevision&&b.minimumHead!==a.minimumHead||b.rosterEpoch===a.rosterEpoch&&b.rosterHead!==a.rosterHead)throw Error('FLOOR_ROLLBACK');
}
export function openDurableFreshnessJournal(path,configText,initialFloorText,initialize=false,readOnly=false){
 gate();parse(configText,65536);const root=floor(parse(initialFloorText,4096));
 if(typeof path!=='string'||!path||path===':memory:'||typeof initialize!=='boolean'||typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('JOURNAL_CONTEXT');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-DURABLE-FRESHNESS-IDENTITY-V50',hash(configText),hash(initialFloorText)]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-DURABLE-FRESHNESS-GENESIS-V50',identity]));
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE freshness_v50_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE freshness_v50_records(sequence INTEGER PRIMARY KEY,challenge TEXT NOT NULL,history TEXT NOT NULL,roster TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL); CREATE TABLE freshness_v50_pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1),challenge TEXT NOT NULL,token TEXT NOT NULL);');db.prepare('INSERT INTO freshness_v50_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM freshness_v50_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function challenge(prior,text){
 const c=parse(text,4096);
 if(!c||Object.keys(c).sort().join(',')!=='entropy,expected,scope'||!hex(c.entropy)||!hex(c.scope)||prior.sequence>=100||!c.expected||Object.keys(c.expected).sort().join(',')!=='minimumHead,minimumRevision,nonce,rosterEpoch,rosterHead')throw Error('CHALLENGE_CONTEXT');
 const {nonce,...f}=c.expected;floor(f);extendsFloor(prior.floor,f);
 const sequence=prior.sequence+1;
 if(nonce!==hash(JSON.stringify(['PALACO-CITADEL-FRESHNESS-NONCE-V50',identity,sequence,prior.head,c.scope,c.entropy,f.minimumRevision,f.minimumHead,f.rosterEpoch,f.rosterHead])))throw Error('NONCE_CONTEXT');
 const token=hash(JSON.stringify(['PALACO-CITADEL-FRESHNESS-CHALLENGE-V50',identity,sequence,prior.head,hash(text)]));
 return {c,text,token,sequence,previous:prior.head};
 }
 function abandonmentExpected(i,reason){
 if(!['SUPERSEDED','INTENT_CANCELLED','OPERATOR_ABORT'].includes(reason))throw Error('ABANDONMENT_REASON');
 return {...i.c.expected,nonce:hash(JSON.stringify(['PALACO-CITADEL-ABANDON-FRESHNESS-V53',identity,i.sequence,i.previous,i.token,i.c.scope,i.c.expected.nonce,reason]))};
 }
 function verifyEvidence(prior,i,historyText,rosterText,receiptText,allowAbandonment=false){
 const h=parse(historyText,64*1024*1024),list=parse(rosterText,2*1024*1024),receipt=parse(receiptText,4096);
 const abandoned=receipt&&Object.hasOwn(receipt,'abandonmentReceipt');
 if(abandoned&&(!allowAbandonment||Object.keys(receipt).sort().join(',')!=='abandonmentReceipt,reason'))throw Error('ABANDONMENT_CONTEXT');
 const expected=abandoned?abandonmentExpected(i,receipt.reason):i.c.expected;
 const v=verifyExternalFreshness(configText,historyText,rosterText,expected,abandoned?receipt.abandonmentReceipt:receiptText);
 if(v.state!=='VERIFIED_EXTERNAL_FRESHNESS_EVIDENCE_ONLY')throw Error('FRESHNESS_UNVERIFIED');
 // The caller may raise the requested floor, but the previously retained floors must also occur in the supplied histories.
 if(prior.floor.minimumRevision>0&&parse(h.certificates[prior.floor.minimumRevision-1],3*1024*1024).head!==prior.floor.minimumHead)throw Error('ANCHOR_FORK');
 if(prior.floor.minimumRevision===0&&parse(h.certificates[0],3*1024*1024).previous!==prior.floor.minimumHead)throw Error('ANCHOR_GENESIS');
 const old=inspectFreshnessRoster(configText,historyText,JSON.stringify(list.slice(0,prior.floor.rosterEpoch)));
 if(old.state!=='VERIFIED_FRESHNESS_ROSTER_EVIDENCE_ONLY'||old.epoch!==prior.floor.rosterEpoch||old.head!==prior.floor.rosterHead)throw Error('ROSTER_FORK');
 const next={minimumRevision:v.revision,minimumHead:v.head,rosterEpoch:v.rosterEpoch,rosterHead:v.rosterHead};
 const head=hash(JSON.stringify([abandoned?'PALACO-CITADEL-ABANDONED-FRESHNESS-V53':'PALACO-CITADEL-CONSUMED-FRESHNESS-V50',identity,i.token,hash(historyText),hash(rosterText),hash(receiptText),next]));
 return {head,next,proofIdentity:v.identity,historyDigest:v.historyDigest,disposition:abandoned?'ABANDONED':'CONSUMED',reason:abandoned?receipt.reason:null};
 }
 function scan(){
 const rows=db.prepare('SELECT * FROM freshness_v50_identity LIMIT 2').all();if(rows.length!==1||rows[0].singleton!==1||rows[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={sequence:0,head:genesis,floor:root,last:null},bytes=0;const nonces=new Set();
 for(const r of db.prepare('SELECT * FROM freshness_v50_records ORDER BY sequence').iterate()){
 if((bytes+=Buffer.byteLength(r.challenge)+Buffer.byteLength(r.history)+Buffer.byteLength(r.roster)+Buffer.byteLength(r.receipt))>MAX)throw Error('LEDGER_LIMIT');
 const i=challenge(prior,r.challenge),v=verifyEvidence(prior,i,r.history,r.roster,r.receipt,true);
 if(r.sequence!==i.sequence||r.head!==v.head||nonces.has(i.c.expected.nonce))throw Error('LEDGER_CONFLICT');
 nonces.add(i.c.expected.nonce);prior={sequence:i.sequence,head:v.head,floor:v.next,last:{scope:i.c.scope,token:i.token,historyDigest:v.historyDigest,proofIdentity:v.proofIdentity,disposition:v.disposition,reason:v.reason}};
 }
 const ps=db.prepare('SELECT * FROM freshness_v50_pending LIMIT 2').all();if(ps.length>1)throw Error('PENDING_CARDINALITY');
 let pending=null;
 if(ps.length){pending=challenge(prior,ps[0].challenge);if(ps[0].singleton!==1||ps[0].token!==pending.token||nonces.has(pending.c.expected.nonce)||bytes+Buffer.byteLength(pending.text)>MAX)throw Error('PENDING_CONFLICT');}
 return {prior,pending,bytes,nonces};
 }
 function current(sequence,head,token){const s=scan();if(s.prior.sequence!==sequence||s.prior.head!==head||(s.pending?.token??null)!==token)throw Error('EXTERNAL_FLOOR');return s;}
 function describe(i){return {sequence:i.sequence,previous:i.previous,token:i.token,scope:i.c.scope,expected:i.c.expected,identity,authorization:'DENY'};}
 function issue(sequence,head,token,scope,requestedFloor){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token),f=floor(requestedFloor);extendsFloor(s.prior.floor,f);if(!hex(scope))throw Error('SCOPE');
 if(s.pending){const {nonce,...old}=s.pending.c.expected;if(s.pending.c.scope!==scope||JSON.stringify(old)!==JSON.stringify(f))throw Error('PENDING_CONFLICT');return {state:'ISSUED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY',...describe(s.pending)};}
 const entropy=randomBytes(32).toString('hex'),nonce=hash(JSON.stringify(['PALACO-CITADEL-FRESHNESS-NONCE-V50',identity,sequence+1,head,scope,entropy,f.minimumRevision,f.minimumHead,f.rosterEpoch,f.rosterHead]));
 const i=challenge(s.prior,JSON.stringify({entropy,expected:{...f,nonce},scope}));
 if(s.nonces.has(nonce)||s.bytes+Buffer.byteLength(i.text)>MAX)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO freshness_v50_pending VALUES(1,?,?)').run(i.text,i.token);
 return {state:'ISSUED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY',...describe(i)};
 },true);}catch{return deny('ISSUE_FAILURE');}}
 function consume(sequence,head,token,scope,historyText,rosterText,receiptText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i||scope!==i.c.scope)throw Error('PENDING_REQUIRED');
 if(typeof historyText!=='string'||typeof rosterText!=='string'||typeof receiptText!=='string'||s.bytes+Buffer.byteLength(i.text)+Buffer.byteLength(historyText)+Buffer.byteLength(rosterText)+Buffer.byteLength(receiptText)>MAX)throw Error('LEDGER_LIMIT');
 const v=verifyEvidence(s.prior,i,historyText,rosterText,receiptText);
 db.prepare('INSERT INTO freshness_v50_records VALUES(?,?,?,?,?,?)').run(i.sequence,i.text,historyText,rosterText,receiptText,v.head);
 db.prepare('DELETE FROM freshness_v50_pending WHERE singleton=1').run();
 return {state:'CONSUMED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY',...describe(i),head:v.head,floor:v.next,historyDigest:v.historyDigest,proofIdentity:v.proofIdentity,pendingToken:null};
 },true);}catch{return deny('CONSUMPTION_FAILURE');}}
 function prepareAbandonment(sequence,head,token,scope,reason){try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i||scope!==i.c.scope)throw Error('PENDING_REQUIRED');
 return {state:'PREPARED_FRESHNESS_ABANDONMENT_EVIDENCE_ONLY',...describe(i),reason,expected:abandonmentExpected(i,reason)};
 });}catch{return deny('ABANDONMENT_PREPARE_FAILURE');}}
 function abandon(sequence,head,token,scope,reason,historyText,rosterText,receiptText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(sequence,head,token),i=s.pending;if(!i||scope!==i.c.scope)throw Error('PENDING_REQUIRED');
 abandonmentExpected(i,reason);
 if(typeof historyText!=='string'||typeof rosterText!=='string'||typeof receiptText!=='string'||Buffer.byteLength(receiptText)>2048)throw Error('INPUT_LIMIT');
 const stored=JSON.stringify({abandonmentReceipt:receiptText,reason});
 if(s.bytes+Buffer.byteLength(i.text)+Buffer.byteLength(historyText)+Buffer.byteLength(rosterText)+Buffer.byteLength(stored)>MAX)throw Error('LEDGER_LIMIT');
 const v=verifyEvidence(s.prior,i,historyText,rosterText,stored,true);
 if(v.disposition!=='ABANDONED')throw Error('ABANDONMENT_REQUIRED');
 db.prepare('INSERT INTO freshness_v50_records VALUES(?,?,?,?,?,?)').run(i.sequence,i.text,historyText,rosterText,stored,v.head);
 db.prepare('DELETE FROM freshness_v50_pending WHERE singleton=1').run();
 return {state:'ABANDONED_DURABLE_FRESHNESS_CHALLENGE_EVIDENCE_ONLY',...describe(i),head:v.head,floor:v.next,reason,historyDigest:v.historyDigest,proofIdentity:v.proofIdentity,pendingToken:null};
 },true);}catch{return deny('ABANDONMENT_FAILURE');}}
 function inspect(sequence,head,token){try{gate();return tx(()=>{
 const s=current(sequence,head,token);return {state:'VERIFIED_DURABLE_FRESHNESS_JOURNAL_EVIDENCE_ONLY',sequence,head,floor:s.prior.floor,last:s.prior.last,pending:s.pending?describe(s.pending):null,identity,authorization:'DENY'};
 });}catch{return deny('INSPECT_FAILURE');}}
 function exportTerminalProof(sequence,head,disposition){try{gate();return tx(()=>{
 const s=current(sequence,head,null);if(sequence<1||s.prior.last?.disposition!==disposition)throw Error('CONSUMED_REQUIRED');
 const row=db.prepare('SELECT * FROM freshness_v50_records WHERE sequence=?').get(sequence);
 const previous=sequence===1?genesis:db.prepare('SELECT head FROM freshness_v50_records WHERE sequence=?').get(sequence-1).head;
 const proofText=JSON.stringify({sequence,previous,head,registryIdentity:identity,initialFloorText,challengeText:row.challenge,historyText:row.history,rosterText:row.roster,receiptText:row.receipt});
 if(Buffer.byteLength(proofText)>4*1024*1024)throw Error('EXECUTION_PROOF_LIMIT');
 return {state:disposition==='CONSUMED'?'EXPORTED_CONSUMED_FRESHNESS_PROOF_EVIDENCE_ONLY':'EXPORTED_ABANDONED_FRESHNESS_PROOF_EVIDENCE_ONLY',sequence,head,identity,proofText,proofDigest:hash(proofText),authorization:'DENY'};
 });}catch{return deny('PROOF_EXPORT_FAILURE');}}
 function exportConsumedProof(sequence,head){return exportTerminalProof(sequence,head,'CONSUMED');}
 function exportAbandonedProof(sequence,head){return exportTerminalProof(sequence,head,'ABANDONED');}
 return Object.freeze({identity,genesis,issue,consume,prepareAbandonment,abandon,inspect,exportConsumedProof,exportAbandonedProof,close:()=>db.close()});
}
