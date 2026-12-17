// CI-only checkpoint succession verifier. No authorization or trust establishment.
import {createPublicKey,createHash,verify} from 'node:crypto';
import {inspectAnchoredJournal} from './registry-pin-anchored-issuance-journal-ci.mjs';
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function pinned(pem,pin){
 const key=createPublicKey(pem);
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex')!==pin)throw Error('PIN_MISMATCH');
 return key;
}
function signed(key,payload,sig){
 if(typeof sig!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(sig))return false;
 const bytes=Buffer.from(sig,'base64url');
 return bytes.length===64&&bytes.toString('base64url')===sig&&verify('sha256',Buffer.from(JSON.stringify(payload)),{key,dsaEncoding:'ieee-p1363'},bytes);
}
export function inspectWitnessedSuccession(path,config){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 try{
 const {issuerPem,issuerPin,witnessPem,witnessPin,secondWitnessPem,secondWitnessPin,journalId,baseSequence,baseHash,baseCount,expectedSequence,expectedHead,chain}=config;
 if(![issuerPin,witnessPin,secondWitnessPin,journalId,baseHash,expectedHead].every(hex)||new Set([issuerPin,witnessPin,secondWitnessPin]).size!==3||!Number.isSafeInteger(baseSequence)||baseSequence<0||!Number.isSafeInteger(baseCount)||baseCount<0||!Number.isSafeInteger(expectedSequence)||expectedSequence<=baseSequence||!Array.isArray(chain)||chain.length!==expectedSequence-baseSequence||chain.length>1024)return deny('INVALID_CONFIGURATION');
 const first=pinned(witnessPem,witnessPin),second=pinned(secondWitnessPem,secondWitnessPin);
 let head=baseHash,sequence=baseSequence,count=baseCount,final=null;
 for(const entry of chain){
 const {sequence:s,previousHash,root,count:n,signature1,signature2,snapshotSignature}=entry;
 if(s!==sequence+1||previousHash!==head||!hex(root)||!Number.isSafeInteger(n)||n<count)return deny('CHECKPOINT_CONTINUITY');
 const payload=['PALACO-CITADEL-WITNESSED-SUCCESSION-V5',journalId,issuerPin,witnessPin,secondWitnessPin,s,previousHash,n,root];
 if(!signed(first,payload,signature1)||!signed(second,payload,signature2))return deny('WITNESS_SIGNATURE');
 head=hash(payload);sequence=s;count=n;
 final={sequence:s,journalId,count:n,root,signature:snapshotSignature};
 }
 if(sequence!==expectedSequence||head!==expectedHead)return deny('EXTERNAL_HEAD_CONFLICT');
 const snapshot=inspectAnchoredJournal(path,{issuerPem,issuerPin,witnessPem,witnessPin,checkpoint:final,minimumSequence:sequence,expectedJournalId:journalId});
 if(snapshot.state!=='VERIFIED_EVIDENCE_ONLY')return deny('SNAPSHOT_'+snapshot.reason);
 return {state:'VERIFIED_EVIDENCE_ONLY',sequence,head,count,authorization:'DENY'};
 }catch{return deny('INSPECTION_FAILED');}
}
