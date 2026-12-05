// CI-only paired sparse roots. Logical atomicity, not a storage transaction.
import {createHash} from 'node:crypto';
import {inspectSparseTransition} from './registry-pin-sparse-issuance-transition-ci.mjs';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
export function uniquenessRoot(transition,id,siblings){
 if(!hex(transition)||(id!==null&&!hex(id))||!Array.isArray(siblings)||siblings.length!==256)throw Error('INVALID_PATH');
 let root=id===null?hash(['PALACO-CITADEL-UNIQUE-EMPTY-V8']):hash(['PALACO-CITADEL-UNIQUE-LEAF-V8',transition,id]);
 const bits=BigInt('0x'+transition);
 for(let i=0;i<256;i++){
 const sibling=siblings[i];if(!hex(sibling))throw Error('INVALID_SIBLING');
 root=hash(['PALACO-CITADEL-UNIQUE-NODE-V8',...(((bits>>BigInt(i))&1n)===0n?[root,sibling]:[sibling,root])]);
 }
 return root;
}
export function pairedRoot(journalId,issuerPin,recordRoot,indexRoot){
 if(![journalId,issuerPin,recordRoot,indexRoot].every(hex))throw Error('INVALID_ROOT');
 return hash(['PALACO-CITADEL-DUAL-INDEX-V8',journalId,issuerPin,recordRoot,indexRoot]);
}
export function inspectDualIndex(config,proof){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 try{
 // Snapshot JSON transport once; this API accepts bounded JSON text, not live objects.
 if(typeof config!=='string'||typeof proof!=='string'||Buffer.byteLength(config)>65536||Buffer.byteLength(proof)>65536)return deny('INVALID_TRANSPORT');
 const c=JSON.parse(config),p=JSON.parse(proof);
 const {issuerPem,issuerPin,journalId,previousRecordRoot,expectedRecordRoot,previousIndexRoot,expectedIndexRoot,previousPair,expectedPair}=c;
 if(pairedRoot(journalId,issuerPin,previousRecordRoot,previousIndexRoot)!==previousPair||pairedRoot(journalId,issuerPin,expectedRecordRoot,expectedIndexRoot)!==expectedPair)return deny('PAIR_CONFLICT');
 const r=inspectSparseTransition({issuerPem,issuerPin,previousRoot:previousRecordRoot,expectedRoot:expectedRecordRoot},p.record);
 if(r.state!=='VERIFIED_EVIDENCE_ONLY')return deny('RECORD_'+r.reason);
 const {id,before,after}=p.record,transition=after[1];
 if(uniquenessRoot(transition,before===null?null:id,p.indexSiblings)!==previousIndexRoot)return deny('INDEX_PREDECESSOR_CONFLICT');
 if(uniquenessRoot(transition,id,p.indexSiblings)!==expectedIndexRoot)return deny('INDEX_SUCCESSOR_CONFLICT');
 return {state:'VERIFIED_EVIDENCE_ONLY',id,transition,previousPair,pair:expectedPair,authorization:'DENY'};
 }catch{return deny('INVALID_PROOF');}
}
