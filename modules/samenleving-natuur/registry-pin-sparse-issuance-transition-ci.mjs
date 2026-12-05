// CI-only sparse Merkle transition verifier. No authorization.
import {createHash,createPublicKey,verify} from 'node:crypto';
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const empty=hash(['PALACO-CITADEL-SPARSE-EMPTY-V7']);
const leaf=row=>row===null?empty:hash(['PALACO-CITADEL-SPARSE-LEAF-V7',row]);
const node=(a,b)=>hash(['PALACO-CITADEL-SPARSE-NODE-V7',a,b]);
export function sparseRoot(id,row,siblings){
 if(!hex(id)||!Array.isArray(siblings)||siblings.length!==256)throw Error('INVALID_PATH');
 let root=leaf(row),bits=BigInt('0x'+id);
 for(let i=0;i<256;i++){
 const sibling=siblings[i];if(!hex(sibling))throw Error('INVALID_SIBLING');
 root=((bits>>BigInt(i))&1n)===0n?node(root,sibling):node(sibling,root);
 }
 return root;
}
function signed(key,payload,sig){
 if(typeof sig!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(sig))return false;
 const bytes=Buffer.from(sig,'base64url');
 return bytes.length===64&&bytes.toString('base64url')===sig&&verify('sha256',Buffer.from(JSON.stringify(payload)),{key,dsaEncoding:'ieee-p1363'},bytes);
}
function rowValid(row,id,pin,key){
 if(!Array.isArray(row)||row.length!==7)return false;
 const [r,a,b,reserve,state,mac,completion]=row;
 if(r!==id||!hex(a)||!hex(b)||id!==hash(['PALACO-CITADEL-RESERVATION-V3',pin,a,b])||!signed(key,['PALACO-CITADEL-PINNED-JOURNAL-V3',pin,'reserve',a,b],reserve))return false;
 if(state==='RESERVED')return mac===null&&completion===null;
 return state==='RECORDED'&&hex(mac)&&signed(key,['PALACO-CITADEL-PINNED-JOURNAL-V3',pin,'record',id,a,b,mac],completion);
}
export function inspectSparseTransition(config,proof){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 try{
 const {issuerPem,issuerPin,previousRoot,expectedRoot}=config;
 const {id,before,after,siblings}=proof;
 if(![issuerPin,previousRoot,expectedRoot,id].every(hex))return deny('INVALID_CONFIG');
 const key=createPublicKey(issuerPem);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex')!==issuerPin)return deny('ISSUER_PIN');
 if(!rowValid(after,id,issuerPin,key)||(before!==null&&!rowValid(before,id,issuerPin,key)))return deny('INVALID_RECORD');
 if(before===null){if(after[4]!=='RESERVED')return deny('INVALID_INITIAL_STATE');}
 else if(before[4]!=='RESERVED'||after[4]!=='RECORDED'||before.slice(0,4).some((v,i)=>v!==after[i]))return deny('NON_MONOTONIC_TRANSITION');
 // Identical sibling path for old and new leaf: all other subtrees unchanged.
 if(sparseRoot(id,before,siblings)!==previousRoot)return deny('PREDECESSOR_ROOT_CONFLICT');
 if(sparseRoot(id,after,siblings)!==expectedRoot)return deny('SUCCESSOR_ROOT_CONFLICT');
 return {state:'VERIFIED_EVIDENCE_ONLY',id,previousRoot,root:expectedRoot,authorization:'DENY'};
 }catch{return deny('INVALID_PROOF');}
}
