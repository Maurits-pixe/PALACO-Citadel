// v47 CI-only independent revocation anchoring; all outcomes DENY.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,statSync} from 'node:fs';
import {openThresholdRecoveryGovernance} from './registry-pin-threshold-recovery-governance-ci.mjs';
import {openGovernanceIntentJournal} from './registry-pin-durable-governance-intent-ci.mjs';
import {openWitnessSuccessionCustody} from './registry-pin-witness-succession-custody-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max=262144){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function fileId(path){const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('SOURCE_TYPE');return s.dev+':'+s.ino;}
function key(pem,pin){const k=createPublicKey(pem);if(!hex(pin)||k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==pin)throw Error('KEY_PIN');return k;}
function sig(k,p,s){if(typeof s!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s))throw Error('SIGNATURE');const b=Buffer.from(s,'base64url');if(b.length!==64||b.toString('base64url')!==s||!verify('sha256',Buffer.from(p),{key:k,dsaEncoding:'ieee-p1363'},b))throw Error('SIGNATURE');}
const exact=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const bounded=(n,max=100)=>Number.isSafeInteger(n)&&n>=0&&n<=max;
export function openRevocationAnchorJournal(path,intentPath,custodyPath,leftPath,rightPath,configText,initialize=false){
 gate();const c=parse(configText),custody=parse(c.custodyConfig),g=parse(custody.governanceConfig),p=g.writerPolicy;
 if(!p||p.cancellation!==true||!Array.isArray(c.anchors)||c.anchors.length!==2)throw Error('ANCHOR_POLICY');
 if(p.anchorKeys!==undefined&&!exact(c.anchors,p.anchorKeys))throw Error('ANCHOR_POLICY_CONFLICT');
 const writer=key(p.writerPem,p.writerPin),coWriter=key(p.coWriterPem,p.coWriterPin),attestor=key(p.attestorPem,p.attestorPin);
 const anchors=new Map();let previous='';
 for(const a of c.anchors){if(!a||Object.keys(a).sort().join(',')!=='pem,pin'||!hex(a.pin)||a.pin<=previous)throw Error('ANCHOR_ROSTER');anchors.set(a.pin,key(a.pem,a.pin));previous=a.pin;}
 const intentIdentity=hash(JSON.stringify(['PALACO-CITADEL-GOVERNANCE-INTENT-IDENTITY-V43',hash(c.custodyConfig)]));
 const identity=hash(JSON.stringify(['PALACO-CITADEL-REVOCATION-ANCHOR-IDENTITY-V47',intentIdentity,...anchors.keys()]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-REVOCATION-ANCHOR-GENESIS-V47',identity]));
 const paths=[intentPath,custodyPath,leftPath,rightPath],ids=paths.map(fileId);
 if(typeof path!=='string'||!path||path===':memory:'||new Set(ids).size!==4||existsSync(path)&&ids.includes(fileId(path)))throw Error('SOURCE_ALIAS');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path);
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE anchor_v47_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE anchor_v47_records(revision INTEGER PRIMARY KEY,manifest TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO anchor_v47_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM anchor_v47_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 const journalId=fileId(path);
 function manifestCheck(m,prior){
 if(!m||Object.keys(m).sort().join(',')!=='cancellationHead,cancellationRevision,custodyHead,custodyIdentity,custodyRevision,entries,epoch,governanceGenesis,governanceHead,governanceIdentity,intentHead,intentIdentity,intentSequence,revocationDigest,revocations,usedPins,witnessPins'||m.intentIdentity!==intentIdentity||![m.cancellationHead,m.custodyHead,m.custodyIdentity,m.governanceGenesis,m.governanceHead,m.governanceIdentity,m.intentHead,m.revocationDigest].every(hex)||![m.cancellationRevision,m.custodyRevision,m.epoch,m.intentSequence].every(n=>bounded(n))||m.custodyRevision===0||!Array.isArray(m.entries)||m.entries.length!==m.epoch||!Array.isArray(m.revocations)||m.revocations.length!==m.cancellationRevision)throw Error('MANIFEST_CONTEXT');
 for(const list of [m.usedPins,m.witnessPins]){
 if(!Array.isArray(list)||list.length>3000||!list.every((v,n)=>hex(v)&&(n===0||v>list[n-1]))||list.some(v=>anchors.has(v)))throw Error('ANCHOR_ROLE_CONFLICT');
 }
 if(![p.writerPin,p.coWriterPin,p.attestorPin].every(x=>m.usedPins.includes(x)))throw Error('POLICY_ROLES');
 const heads=[m.governanceGenesis];
 for(const [n,e] of m.entries.entries()){
 if(!e||Object.keys(e).sort().join(',')!=='action,currentSigners,decisionDigest,epoch,head,permitDigest,previous,transitionDigest'||e.epoch!==n+1||e.previous!==heads[n]||![e.head,e.permitDigest,e.decisionDigest,e.transitionDigest].every(hex)||!['ROTATE','REVOKE','ROSTER'].includes(e.action)||!Array.isArray(e.currentSigners)||e.currentSigners.length<9||e.currentSigners.length>12||!e.currentSigners.every((x,j)=>hex(x)&&m.usedPins.includes(x)&&(j===0||x>e.currentSigners[j-1])))throw Error('HISTORY_CONTEXT');
 heads.push(e.head);
 }
 if(heads.at(-1)!==m.governanceHead)throw Error('HISTORY_HEAD');
 let token='';
 for(const v of m.revocations){
 if(!v||Object.keys(v).sort().join(',')!=='receiptText,token'||!hex(v.token)||v.token<=token)throw Error('REVOCATION_ORDER');
 token=v.token;const r=parse(v.receiptText,4096);
 if(!r||Object.keys(r).sort().join(',')!=='attestorSignature,coSignature,epoch,governanceHead,governanceIdentity,intentToken,signature'||r.intentToken!==token||r.governanceIdentity!==m.governanceIdentity||!bounded(r.epoch,99)||heads[r.epoch]!==r.governanceHead)throw Error('REVOCATION_CONTEXT');
 const payload=JSON.stringify(['PALACO-CITADEL-PERMIT-CANCELLATION-V46',m.governanceIdentity,r.epoch,r.governanceHead,token,p.writerPin,p.coWriterPin,p.attestorPin]);
 sig(writer,JSON.stringify(['PALACO-CITADEL-CANCEL-PRIMARY-V46',payload]),r.signature);
 sig(coWriter,JSON.stringify(['PALACO-CITADEL-CANCEL-SECONDARY-V46',payload]),r.coSignature);
 sig(attestor,JSON.stringify(['PALACO-CITADEL-CANCEL-ATTESTOR-V46',payload]),r.attestorSignature);
 }
 if(hash(JSON.stringify(['PALACO-CITADEL-REVOCATION-SET-V47',m.governanceIdentity,m.revocations]))!==m.revocationDigest)throw Error('REVOCATION_DIGEST');
 if(prior.manifest){
 const a=prior.manifest;
 if(m.governanceIdentity!==a.governanceIdentity||m.governanceGenesis!==a.governanceGenesis||m.custodyIdentity!==a.custodyIdentity||m.epoch<a.epoch||m.intentSequence<a.intentSequence||m.custodyRevision<a.custodyRevision||m.cancellationRevision<a.cancellationRevision||!exact(m.entries.slice(0,a.epoch),a.entries)||!a.usedPins.every(x=>m.usedPins.includes(x))||!a.witnessPins.every(x=>m.witnessPins.includes(x))||!a.revocations.every(v=>m.revocations.some(w=>exact(v,w))))throw Error('HISTORICAL_PREFIX');
 if(m.intentSequence===a.intentSequence&&m.intentHead!==a.intentHead||m.custodyRevision===a.custodyRevision&&m.custodyHead!==a.custodyHead||m.cancellationRevision===a.cancellationRevision&&m.cancellationHead!==a.cancellationHead||m.cancellationRevision>a.cancellationRevision&&m.cancellationHead===a.cancellationHead)throw Error('HEAD_CONTINUITY');
 if(exact(a,m))throw Error('NO_ADVANCEMENT');
 }
 }
 function describe(prior,m){if(prior.revision>=100)throw Error('CHECKPOINT_LIMIT');manifestCheck(m,prior);const manifestText=JSON.stringify(m),manifestDigest=hash(manifestText),revision=prior.revision+1;
 const payload=JSON.stringify(['PALACO-CITADEL-REVOCATION-CHECKPOINT-V47',identity,revision,prior.head,manifestDigest,m.revocationDigest,m.cancellationHead]);
 return {revision,previous:prior.head,manifestText,manifestDigest,receiptPayload:payload,authorization:'DENY'};
 }
 function authenticate(i,text){const r=parse(text,4096);if(!r||Object.keys(r).sort().join(',')!=='anchors,manifestDigest'||r.manifestDigest!==i.manifestDigest||!Array.isArray(r.anchors)||r.anchors.length!==2)throw Error('RECEIPT_CONTEXT');
 for(const [n,pin] of [...anchors.keys()].entries()){const s=r.anchors[n];if(!s||Object.keys(s).sort().join(',')!=='pin,signature'||s.pin!==pin)throw Error('ANCHOR_CONTEXT');sig(anchors.get(pin),i.receiptPayload,s.signature);}
 return hash(JSON.stringify([i.receiptPayload,r.anchors]));
 }
 function scan(){
 const rows=db.prepare('SELECT * FROM anchor_v47_identity LIMIT 2').all();if(rows.length!==1||rows[0].singleton!==1||rows[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={revision:0,head:genesis,manifest:null},bytes=0;
 for(const r of db.prepare('SELECT * FROM anchor_v47_records ORDER BY revision').iterate()){
 if((bytes+=Buffer.byteLength(r.manifest)+Buffer.byteLength(r.receipt))>64*1024*1024)throw Error('LEDGER_LIMIT');
 const m=parse(r.manifest,2*1024*1024),i=describe(prior,m),head=authenticate(i,r.receipt);
 if(r.revision!==i.revision||r.manifest!==i.manifestText||r.head!==head)throw Error('CHECKPOINT_CONFLICT');
 prior={revision:i.revision,head,manifest:m};
 }return {prior,bytes};
 }
 function current(revision,head){const s=scan();if(s.prior.revision!==revision||s.prior.head!==head)throw Error('EXTERNAL_FLOOR');return s;}
 function observe(epoch,governanceHead,sequence,intentHead,cancellationHead,custodyRevision,custodyHead){
 if(fileId(path)!==journalId||paths.some((x,n)=>fileId(x)!==ids[n]))throw Error('SOURCE_REPLACED');
 function source(path){const j=openThresholdRecoveryGovernance(path,custody.governanceConfig,false,true);try{const r=j.exportRevocationHistory(epoch,governanceHead);if(r.state!=='VERIFIED_REVOCATION_HISTORY_EVIDENCE_ONLY')throw Error('SOURCE_UNVERIFIED');return r;}finally{j.close();}}
 const l=source(leftPath),r=source(rightPath);
 if(!exact(l,r))throw Error('SOURCE_DIVERGENCE');
 const j=openGovernanceIntentJournal(intentPath,custodyPath,leftPath,rightPath,c.custodyConfig,false,true);let i;
 try{i=j.exportCancellationHistory(sequence,intentHead,cancellationHead);if(i.state!=='VERIFIED_CANCELLATION_HISTORY_EVIDENCE_ONLY'||i.identity!==intentIdentity||i.cancellations.some(x=>x.governanceIdentity!==l.identity)||!exact(i.cancellations.map(x=>({token:x.token,receiptText:x.receiptText})),l.revocations))throw Error('CANCELLATION_DIVERGENCE');}finally{j.close();}
 const w=openWitnessSuccessionCustody(custodyPath,c.custodyConfig,false,true);let q;
 try{q=w.inspect(custodyRevision,custodyHead);if(q.state!=='VERIFIED_WITNESS_CUSTODY_EVIDENCE_ONLY'||q.manifest?.comparison?.kind!=='EQUAL'||q.manifest.governanceIdentity!==l.identity||q.manifest.left.epoch!==epoch||q.manifest.left.head!==governanceHead||q.manifest.right.epoch!==epoch||q.manifest.right.head!==governanceHead)throw Error('CUSTODY_CONFLICT');}finally{w.close();}
 return {cancellationHead,cancellationRevision:i.cancellationRevision,custodyHead,custodyIdentity:q.identity,custodyRevision,entries:l.entries,epoch,governanceGenesis:l.genesis,governanceHead,governanceIdentity:l.identity,intentHead,intentIdentity:i.identity,intentSequence:sequence,revocationDigest:l.revocationDigest,revocations:l.revocations,usedPins:l.usedPins,witnessPins:[...q.activeWitnessPins,...q.retiredWitnessPins].sort()};
 }
 function prepare(revision,head,...args){try{gate();return tx(()=>({state:'PREPARED_REVOCATION_ANCHOR_EVIDENCE_ONLY',...describe(current(revision,head).prior,observe(...args)),identity}));}catch{return deny('PREPARE_FAILURE');}}
 function commit(revision,head,receiptText,...args){try{gate();return tx(()=>{
 const s=current(revision,head),i=describe(s.prior,observe(...args)),next=authenticate(i,receiptText);
 if(Buffer.byteLength(i.manifestText)>2*1024*1024||s.bytes+Buffer.byteLength(i.manifestText)+Buffer.byteLength(receiptText)>64*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO anchor_v47_records VALUES(?,?,?,?)').run(i.revision,i.manifestText,receiptText,next);
 return {state:'COMMITTED_REVOCATION_ANCHOR_EVIDENCE_ONLY',...i,head:next,identity};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(revision,head){try{gate();return tx(()=>({state:'VERIFIED_REVOCATION_ANCHOR_EVIDENCE_ONLY',...current(revision,head).prior,identity,authorization:'DENY'}));}catch{return deny('INSPECT_FAILURE');}}
 function reconcile(revision,head,...args){try{gate();return tx(()=>{
 const {prior}=current(revision,head);if(!prior.manifest||!exact(prior.manifest,observe(...args)))throw Error('LIVE_ANCHOR_CONFLICT');
 return {state:'RECONCILED_REVOCATION_ANCHOR_EVIDENCE_ONLY',revision,head,revocationDigest:prior.manifest.revocationDigest,cancellationHead:prior.manifest.cancellationHead,identity,authorization:'DENY'};
 });}catch{return deny('RECONCILIATION_FAILURE');}}
 function exportPortableCertificate(revision,head){try{gate();return tx(()=>{
 const {prior}=current(revision,head);if(revision<1||!prior.manifest)throw Error('CHECKPOINT_REQUIRED');
 const row=db.prepare('SELECT manifest,receipt FROM anchor_v47_records WHERE revision=?').get(revision);
 const previous=revision===1?genesis:db.prepare('SELECT head FROM anchor_v47_records WHERE revision=?').get(revision-1).head;
 return {state:'EXPORTED_PORTABLE_REVOCATION_ANCHOR_EVIDENCE_ONLY',revision,head,identity,certificateText:JSON.stringify({revision,previous,head,manifestText:row.manifest,receiptText:row.receipt}),authorization:'DENY'};
 });}catch{return deny('CERTIFICATE_EXPORT_FAILURE');}}
 function exportPortableHistory(revision,head){try{gate();return tx(()=>{
 const {prior}=current(revision,head);if(revision<1||!prior.manifest)throw Error('CHECKPOINT_REQUIRED');
 let previous=genesis,bytes=0;const certificates=[];
 for(const row of db.prepare('SELECT revision,manifest,receipt,head FROM anchor_v47_records ORDER BY revision').iterate()){
 const certificate=JSON.stringify({revision:row.revision,previous,head:row.head,manifestText:row.manifest,receiptText:row.receipt});
 if((bytes+=Buffer.byteLength(certificate))>64*1024*1024)throw Error('PORTABLE_HISTORY_LIMIT');
 certificates.push(certificate);previous=row.head;
 }
 const historyText=JSON.stringify({schema:'palaco-citadel-revocation-history-v49',certificates});
 if(Buffer.byteLength(historyText)>64*1024*1024)throw Error('PORTABLE_HISTORY_LIMIT');
 return {state:'EXPORTED_PORTABLE_REVOCATION_HISTORY_EVIDENCE_ONLY',revision,head,identity,historyText,historyDigest:hash(historyText),authorization:'DENY'};
 });}catch{return deny('HISTORY_EXPORT_FAILURE');}}
 return Object.freeze({identity,genesis,prepare,commit,inspect,reconcile,exportPortableCertificate,exportPortableHistory,close:()=>db.close()});
}
