// v65 CI-only compact append proof and transaction-bound external freshness.
// No source writes. Full cryptographic replay remains mandatory.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {pinnedExternalAnchorConfig,readExternalAnchorGate} from './registry-pin-mandatory-external-anchor-proof-ci.mjs';
import {verifyExternalRecoveryAnchorHistory} from './registry-pin-external-recovery-anchor-ledger-ci.mjs';
import {pinnedRecoveryWitnessConfig,readRecoveryExecutionWitness} from './registry-pin-recovery-execution-witness-ci.mjs';
import {prepareRecoveryWitnessProof,verifyRecoveryWitnessProof} from './registry-pin-recovery-witness-succession-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const exact=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const schema=(o,fields)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===fields;
const MAX=4*1024*1024;
const deny=()=>({state:'DENY',reason:'COMPILED_EXTERNAL_PROOF_FAILURE',authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max=MAX){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('INPUT_LIMIT');return JSON.parse(s);}
function floor(f){
 if(!schema(f,'head,sequence')||!hex(f.head)||!Number.isSafeInteger(f.sequence)||f.sequence<1||f.sequence>100)throw Error('EXTERNAL_FLOOR');
 return f;
}
function verified(configText,historyText,expected){
 floor(expected);
 const h=parse(historyText),v=verifyExternalRecoveryAnchorHistory(pinnedExternalAnchorConfig(configText),historyText,expected.sequence,expected.head);
 if(v.state!=='VERIFIED_EXTERNAL_RECOVERY_ANCHOR_HISTORY_EVIDENCE_ONLY'||h.records.length!==expected.sequence)throw Error('HISTORY_VERIFICATION');
 return {h,v};
}
export function compileExternalAnchorDelta(configText,baseText,targetText,baseFloor,targetFloor){
 try{gate();const b=verified(configText,baseText,baseFloor),t=verified(configText,targetText,targetFloor);
 if(b.v.identity!==t.v.identity||targetFloor.sequence<=baseFloor.sequence||!exact(b.h.records,t.h.records.slice(0,baseFloor.sequence)))throw Error('PREFIX_CONFLICT');
 const deltaText=JSON.stringify({schema:'palaco-external-anchor-delta-v65',identity:t.v.identity,base:baseFloor,baseDigest:hash(baseText),target:targetFloor,targetDigest:hash(targetText),suffix:t.h.records.slice(baseFloor.sequence)});
 if(Buffer.byteLength(deltaText)>MAX)throw Error('DELTA_LIMIT');
 // The target byte representation is canonical and must be reconstructible exactly.
 if(JSON.stringify({...b.h,records:[...b.h.records,...t.h.records.slice(baseFloor.sequence)]})!==targetText)throw Error('NONCANONICAL_TARGET');
 return {state:'COMPILED_EXTERNAL_ANCHOR_DELTA_EVIDENCE_ONLY',deltaText,deltaDigest:hash(deltaText),baseBytes:Buffer.byteLength(baseText),targetBytes:Buffer.byteLength(targetText),deltaBytes:Buffer.byteLength(deltaText),authorization:'DENY'};
 }catch{return deny();}
}
export function expandExternalAnchorDelta(configText,baseText,deltaText,baseFloor,targetFloor){
 try{gate();const b=verified(configText,baseText,baseFloor),d=parse(deltaText);
 if(!schema(d,'base,baseDigest,identity,schema,suffix,target,targetDigest')||d.schema!=='palaco-external-anchor-delta-v65'||d.identity!==b.v.identity||!exact(floor(d.base),floor(baseFloor))||!exact(floor(d.target),floor(targetFloor))||d.baseDigest!==hash(baseText)||!hex(d.targetDigest)||targetFloor.sequence<=baseFloor.sequence||!Array.isArray(d.suffix)||d.suffix.length!==targetFloor.sequence-baseFloor.sequence)throw Error('DELTA_CONTEXT');
 const historyText=JSON.stringify({...b.h,records:[...b.h.records,...d.suffix]});
 if(Buffer.byteLength(historyText)>MAX||hash(historyText)!==d.targetDigest)throw Error('TARGET_DIGEST');
 const t=verified(configText,historyText,targetFloor);
 return {state:'VERIFIED_EXPANDED_EXTERNAL_ANCHOR_EVIDENCE_ONLY',historyText,historyDigest:t.v.historyDigest,sequence:t.v.sequence,head:t.v.head,identity:t.v.identity,authorization:'DENY'};
 }catch{return deny();}
}
// External signers explicitly bind a fresh execution witness proof and exact retained anchor tip.
function request(configText,historyText,bundleText,witnessProof,scope,freshnessProof,identity,epoch,head,expectedFloor){
 floor(expectedFloor);
 if(!hex(scope)||typeof freshnessProof!=='string'||Buffer.byteLength(freshnessProof)>MAX)throw Error('SCOPE');
 const v=readExternalAnchorGate(configText,historyText,bundleText,witnessProof,identity,epoch,head);
 if(v.sequence!==expectedFloor.sequence||v.head!==expectedFloor.head)throw Error('EXTERNAL_FLOOR');
 const w=readRecoveryExecutionWitness(configText,witnessProof,bundleText,scope,freshnessProof);
 const p=parse(witnessProof,2*1024*1024);
 const nonce=hash(JSON.stringify(['PALACO-CITADEL-EXTERNAL-EXECUTION-FRESHNESS-V65',v.identity,v.sequence,v.head,scope,hash(freshnessProof),hash(bundleText),hash(witnessProof),v.historyDigest]));
 const expected={minimumRevision:v.floor.minimumRevision,minimumHead:v.floor.minimumHead,minimumRosterEpoch:v.floor.minimumRosterEpoch,minimumRosterHead:v.floor.minimumRosterHead,nonce,rosterEpoch:w.rosterEpoch,rosterHead:w.rosterHead};
 const config=pinnedRecoveryWitnessConfig(configText),q=prepareRecoveryWitnessProof(config,bundleText,p.rosterText,expected);
 if(q.state!=='PREPARED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY')throw Error('WITNESS_REQUEST');
 return {v,w,config,expected,rosterText:p.rosterText,witnessPayload:q.payload,scope,nonce};
}
function anchorPayload(r,receipt){
 return JSON.stringify(['PALACO-CITADEL-EXTERNAL-EXECUTION-RECEIPT-V65',r.v.identity,r.v.sequence,r.v.head,r.v.anchor.pin,r.scope,r.nonce,r.v.historyDigest,r.w.proofDigest,hash(receipt)]);
}
export function prepareExternalExecutionFreshness(configText,historyText,bundleText,witnessProof,scope,freshnessProof,identity,epoch,head,expectedFloor){
 try{gate();const r=request(configText,historyText,bundleText,witnessProof,scope,freshnessProof,identity,epoch,head,expectedFloor);
 return {state:'PREPARED_EXTERNAL_EXECUTION_FRESHNESS_EVIDENCE_ONLY',nonce:r.nonce,witnessPayload:r.witnessPayload,sequence:r.v.sequence,head:r.v.head,authorization:'DENY'};
 }catch{return deny();}
}
function signedRequest(args,witnessReceipt){
 const r=request(...args),v=verifyRecoveryWitnessProof(r.config,args[2],r.rosterText,r.expected,witnessReceipt);
 if(v.state!=='VERIFIED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY')throw Error('WITNESS_SIGNATURE');
 return {...r,anchorPayload:anchorPayload(r,witnessReceipt)};
}
export function prepareExternalExecutionReceipt(configText,historyText,bundleText,witnessProof,scope,freshnessProof,identity,epoch,head,expectedFloor,witnessReceipt){
 try{gate();const r=signedRequest([configText,historyText,bundleText,witnessProof,scope,freshnessProof,identity,epoch,head,expectedFloor],witnessReceipt);
 return {state:'PREPARED_EXTERNAL_EXECUTION_RECEIPT_EVIDENCE_ONLY',anchorPayload:r.anchorPayload,anchorPin:r.v.anchor.pin,authorization:'DENY'};
 }catch{return deny();}
}
export function verifyExternalExecutionFreshness(configText,historyText,bundleText,witnessProof,scope,freshnessProof,identity,epoch,head,expectedFloor,receiptText){
 try{gate();const receipt=parse(receiptText,8192);
 if(!schema(receipt,'anchorSignature,witnessReceipt')||typeof receipt.anchorSignature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(receipt.anchorSignature))throw Error('RECEIPT');
 const r=signedRequest([configText,historyText,bundleText,witnessProof,scope,freshnessProof,identity,epoch,head,expectedFloor],receipt.witnessReceipt);
 const b=Buffer.from(receipt.anchorSignature,'base64url'),key=createPublicKey(r.v.anchor.pem);
 if(b.length!==64||b.toString('base64url')!==receipt.anchorSignature||!verify('sha256',Buffer.from(r.anchorPayload),{key,dsaEncoding:'ieee-p1363'},b))throw Error('ANCHOR_SIGNATURE');
 return {state:'VERIFIED_EXTERNAL_EXECUTION_FRESHNESS_EVIDENCE_ONLY',identity:r.v.identity,sequence:r.v.sequence,head:r.v.head,scope:r.scope,nonce:r.nonce,historyDigest:r.v.historyDigest,receiptDigest:hash(receiptText),authorization:'DENY'};
 }catch{return deny();}
}
