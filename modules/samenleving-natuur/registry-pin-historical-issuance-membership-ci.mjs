// CI-only historical membership verification over complete signed snapshot manifests.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {inspectWitnessedSuccession} from './registry-pin-witnessed-issuance-succession-ci.mjs';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function signed(key,payload,sig){
 if(typeof sig!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(sig))return false;
 const bytes=Buffer.from(sig,'base64url');
 return bytes.length===64&&bytes.toString('base64url')===sig&&verify('sha256',Buffer.from(JSON.stringify(payload)),{key,dsaEncoding:'ieee-p1363'},bytes);
}
function manifest(rows,cfg,key){
 if(!Array.isArray(rows)||rows.length>10000)throw Error('MANIFEST_SIZE');
 let root=hash(['PALACO-CITADEL-JOURNAL-SNAPSHOT-V4',cfg.journalId,cfg.issuerPin]),last='';
 const records=new Map(),transitions=new Set();
 for(const row of rows){
 if(!Array.isArray(row)||row.length!==7)throw Error('ROW_SHAPE');
 const [id,a,b,reserve,state,mac,completion]=row;
 if(!hex(id)||id<=last||!hex(a)||!hex(b)||id!==hash(['PALACO-CITADEL-RESERVATION-V3',cfg.issuerPin,a,b])||transitions.has(a)||!signed(key,['PALACO-CITADEL-PINNED-JOURNAL-V3',cfg.issuerPin,'reserve',a,b],reserve))throw Error('INVALID_RESERVATION');
 if(state==='RESERVED'){if(mac!==null||completion!==null)throw Error('INVALID_STATE');}
 else if(state==='RECORDED'){if(!hex(mac)||!signed(key,['PALACO-CITADEL-PINNED-JOURNAL-V3',cfg.issuerPin,'record',id,a,b,mac],completion))throw Error('INVALID_COMPLETION');}
 else throw Error('INVALID_STATE');
 const copy=[id,a,b,reserve,state,mac,completion];
 records.set(id,copy);transitions.add(a);last=id;root=hash([root,...copy]);
 }
 return {root,records};
}
export function inspectHistoricalMembership(path,cfg,history,expectedBaseRoot){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 try{
 if(!hex(expectedBaseRoot)||!Array.isArray(cfg.chain)||!Array.isArray(history)||history.length!==cfg.chain.length+1||history.length>1025)return deny('INVALID_HISTORY');
 const key=createPublicKey(cfg.issuerPem);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex')!==cfg.issuerPin)return deny('ISSUER_PIN');
 let total=0;
 for(const rows of history){if(!Array.isArray(rows)||(total+=rows.length)>100000)return deny('HISTORY_BUDGET');}
 let prior=manifest(history[0],cfg,key);
 if(prior.root!==expectedBaseRoot||prior.records.size!==cfg.baseCount)return deny('BASE_ROOT_CONFLICT');
 for(let i=0;i<cfg.chain.length;i++){
 const current=manifest(history[i+1],cfg,key),checkpoint=cfg.chain[i];
 if(current.root!==checkpoint.root||current.records.size!==checkpoint.count)return deny('MANIFEST_ROOT_CONFLICT');
 for(const [id,old] of prior.records){
 const next=current.records.get(id);
 if(!next)return deny('RECORD_REMOVED');
 if(old.slice(0,4).some((v,j)=>v!==next[j]))return deny('RESERVATION_REPLACED');
 if(old[4]==='RECORDED'&&old.slice(4).some((v,j)=>v!==next[j+4]))return deny('COMPLETION_REWRITTEN');
 }
 prior=current;
 }
 const result=inspectWitnessedSuccession(path,cfg);
 if(result.state!=='VERIFIED_EVIDENCE_ONLY')return deny('SUCCESSION_'+result.reason);
 return {...result,historyVerified:true,authorization:'DENY'};
 }catch{return deny('INVALID_HISTORICAL_EVIDENCE');}
}
