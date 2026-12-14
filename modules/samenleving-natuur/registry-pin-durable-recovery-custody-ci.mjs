// v55 durable recovery custody journal, using the pure v56 verifier.
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,statSync} from 'node:fs';
import {openThresholdRecoveryGovernance} from './registry-pin-threshold-recovery-governance-ci.mjs';
import {prepareAbandonmentCustody} from './registry-pin-independent-abandonment-custody-ci.mjs';
import {verifyRecoveryWitnessProof} from './registry-pin-recovery-witness-succession-ci.mjs';
import {context,describe,authenticate,replay} from './registry-pin-portable-recovery-custody-ci.mjs';
export {verifyPortableRecoveryCustody} from './registry-pin-portable-recovery-custody-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const exact=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function fileId(path){const s=statSync(path,{bigint:true});if(!s.isFile())throw Error('SOURCE_TYPE');return s.dev+':'+s.ino;}
export function openRecoveryCustodyJournal(path,leftPath,rightPath,configText,initialize=false,readOnly=false){
 gate();const ctx=context(configText),{identity,genesis}=ctx;
 if(typeof path!=='string'||!path||path===':memory:'||typeof initialize!=='boolean'||typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('JOURNAL_CONTEXT');
 const ids=[fileId(leftPath),fileId(rightPath)];if(ids[0]===ids[1]||existsSync(path)&&ids.includes(fileId(path)))throw Error('SOURCE_ALIAS');
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE recovery_v55_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE recovery_v55_records(revision INTEGER PRIMARY KEY,manifest TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO recovery_v55_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM recovery_v55_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 const journalId=fileId(path);
 function scan(){
 if(fileId(path)!==journalId)throw Error('JOURNAL_REPLACED');
 const rows=db.prepare('SELECT * FROM recovery_v55_identity LIMIT 2').all();if(rows.length!==1||rows[0].singleton!==1||rows[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 return replay(ctx,db.prepare('SELECT * FROM recovery_v55_records ORDER BY revision').iterate());
 }
 function current(revision,head){const s=scan();if(s.prior.revision!==revision||s.prior.head!==head)throw Error('EXTERNAL_FLOOR');return s;}
 function observe(epoch,head){
 if(fileId(leftPath)!==ids[0]||fileId(rightPath)!==ids[1])throw Error('SOURCE_REPLACED');
 function source(path){
 const j=openThresholdRecoveryGovernance(path,configText,false,true);
 try{
 const h=j.exportRevocationHistory(epoch,head),f=j.exportAbandonmentFence(epoch,head);
 if(h.state!=='VERIFIED_REVOCATION_HISTORY_EVIDENCE_ONLY'||f.state!=='VERIFIED_SOURCE_ABANDONMENT_FENCE_EVIDENCE_ONLY'||h.identity!==f.identity)throw Error('SOURCE_UNVERIFIED');
 return {entries:f.entries,epoch,fenceDigest:f.digest,genesis:h.genesis,governanceHead:head,governanceIdentity:f.identity,history:h.entries.map(e=>({epoch:e.epoch,head:e.head,permitDigest:e.permitDigest,previous:e.previous}))};
 }finally{j.close();}
 }
 const l=source(leftPath),r=source(rightPath),c=prepareAbandonmentCustody(configText,leftPath,rightPath,epoch,head);
 if(!exact(l,r)||c.state!=='PREPARED_ABANDONMENT_CUSTODY_EVIDENCE_ONLY'||c.digest!==l.fenceDigest||c.identity!==l.governanceIdentity||fileId(leftPath)!==ids[0]||fileId(rightPath)!==ids[1])throw Error('SOURCE_DIVERGENCE');
 return l;
 }
 function prepare(revision,head,epoch,governanceHead){try{gate();return tx(()=>({state:'PREPARED_RECOVERY_CUSTODY_CHECKPOINT_EVIDENCE_ONLY',...describe(ctx,current(revision,head).prior,observe(epoch,governanceHead))}));}catch{return deny('PREPARE_FAILURE');}}
 function commit(revision,head,epoch,governanceHead,receiptText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(revision,head),i=describe(ctx,s.prior,observe(epoch,governanceHead)),next=authenticate(ctx,i,receiptText);
 if(Buffer.byteLength(i.manifestText)>262144||s.bytes+Buffer.byteLength(i.manifestText)+Buffer.byteLength(receiptText)>32*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO recovery_v55_records VALUES(?,?,?,?)').run(i.revision,i.manifestText,receiptText,next);
 return {state:'COMMITTED_RECOVERY_CUSTODY_CHECKPOINT_EVIDENCE_ONLY',...i,head:next};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(revision,head){try{gate();return tx(()=>({state:'VERIFIED_RECOVERY_CUSTODY_CHECKPOINT_EVIDENCE_ONLY',...current(revision,head).prior,identity,authorization:'DENY'}));}catch{return deny('INSPECT_FAILURE');}}
 function verifyForWrite(revision,head,epoch,governanceHead){try{gate();return tx(()=>{
 const {prior}=current(revision,head);if(!prior.manifest||!exact(prior.manifest,observe(epoch,governanceHead)))throw Error('RECOVERY_CUSTODY_CONFLICT');
 return {state:'VERIFIED_RECOVERY_CUSTODY_PREFLIGHT_EVIDENCE_ONLY',revision,head,identity,fenceDigest:prior.manifest.fenceDigest,governanceHead,epoch,authorization:'DENY'};
 });}catch{return deny('PREFLIGHT_FAILURE');}}
 function exportHistory(revision,head){try{gate();return tx(()=>{
 current(revision,head);if(revision<1)throw Error('CHECKPOINT_REQUIRED');
 const bundleText=JSON.stringify({identity,records:db.prepare('SELECT * FROM recovery_v55_records ORDER BY revision').all(),schema:'palaco-recovery-custody-v55'});
 if(Buffer.byteLength(bundleText)>32*1024*1024)throw Error('BUNDLE_LIMIT');
 return {state:'EXPORTED_RECOVERY_CUSTODY_HISTORY_EVIDENCE_ONLY',revision,head,identity,bundleText,bundleDigest:hash(bundleText),authorization:'DENY'};
 });}catch{return deny('EXPORT_FAILURE');}}
 function verifyWitnessedForWrite(revision,head,epoch,governanceHead,witnessConfig,bundleText,rosterText,expected,receiptText){try{gate();return tx(()=>{
 const {prior}=current(revision,head);if(!prior.manifest||!exact(prior.manifest,observe(epoch,governanceHead)))throw Error('RECOVERY_CUSTODY_CONFLICT');
 if(typeof witnessConfig!=='string'||Buffer.byteLength(witnessConfig)>524288||JSON.parse(witnessConfig).governanceConfig!==configText)throw Error('CONFIG_CONTEXT');
 const v=verifyRecoveryWitnessProof(witnessConfig,bundleText,rosterText,expected,receiptText);
 if(v.state!=='VERIFIED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY'||v.recoveryIdentity!==identity||v.revision!==revision||v.head!==head||v.governanceIdentity!==prior.manifest.governanceIdentity||v.governanceEpoch!==epoch||v.governanceHead!==governanceHead||v.fenceDigest!==prior.manifest.fenceDigest)throw Error('WITNESS_CONTEXT');
 const pins=new Set([...v.activePins,...v.retiredPins]);
 for(const source of [leftPath,rightPath]){
 const j=openThresholdRecoveryGovernance(source,configText,false,true);
 try{const h=j.exportVerifiedHistory(epoch,governanceHead);if(h.state!=='VERIFIED_GOVERNANCE_SIGNATURE_HISTORY_EVIDENCE_ONLY'||h.identity!==v.governanceIdentity||h.usedPins.some(p=>pins.has(p)))throw Error('WITNESS_ROLE_CONFLICT');}finally{j.close();}
 }
 if(fileId(leftPath)!==ids[0]||fileId(rightPath)!==ids[1]||!exact(prior.manifest,observe(epoch,governanceHead)))throw Error('SOURCE_DIVERGENCE');
 return {...v,state:'VERIFIED_WITNESSED_RECOVERY_PREFLIGHT_EVIDENCE_ONLY'};
 });}catch{return deny('WITNESSED_PREFLIGHT_FAILURE');}}
 return Object.freeze({identity,genesis,prepare,commit,inspect,verifyForWrite,exportHistory,verifyWitnessedForWrite,close:()=>db.close()});
}
