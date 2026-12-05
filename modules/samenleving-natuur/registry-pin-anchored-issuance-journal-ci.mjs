// CI-only read-only exact snapshot verification against a separately supplied witness.
import {DatabaseSync} from 'node:sqlite';
import {createPublicKey,createHash,verify} from 'node:crypto';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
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
export function inspectAnchoredJournal(path,{issuerPem,issuerPin,witnessPem,witnessPin,checkpoint,minimumSequence,expectedJournalId}){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 let db;
 try{
 if(!hex(issuerPin)||!hex(witnessPin)||issuerPin===witnessPin||!hex(expectedJournalId)||!Number.isSafeInteger(minimumSequence)||minimumSequence<1)return deny('INVALID_TRUST_CONFIG');
 const issuer=pinned(issuerPem,issuerPin),witness=pinned(witnessPem,witnessPin);
 const {sequence,journalId,count,root,signature}=checkpoint;
 if(!Number.isSafeInteger(sequence)||sequence!==minimumSequence||journalId!==expectedJournalId||!Number.isSafeInteger(count)||count<0||!hex(root)||!signed(witness,['PALACO-CITADEL-JOURNAL-ANCHOR-V4',journalId,issuerPin,witnessPin,sequence,count,root],signature))return deny('INVALID_CHECKPOINT');
 db=new DatabaseSync(path,{readOnly:true});
 db.exec('BEGIN');
 const identity=db.prepare('SELECT singleton,pin FROM issuance_v3_identity').all();
 if(identity.length!==1||identity[0].singleton!==1||identity[0].pin!==issuerPin)return deny('IDENTITY_CONFLICT');
 let digest=hash(['PALACO-CITADEL-JOURNAL-SNAPSHOT-V4',journalId,issuerPin]),n=0;
 const transitions=new Set();
 for(const r of db.prepare('SELECT * FROM issuance_v3_records ORDER BY id COLLATE BINARY').iterate()){
 if(!hex(r.transition)||!hex(r.capsule)||r.id!==hash(['PALACO-CITADEL-RESERVATION-V3',issuerPin,r.transition,r.capsule])||transitions.has(r.transition)||!signed(issuer,['PALACO-CITADEL-PINNED-JOURNAL-V3',issuerPin,'reserve',r.transition,r.capsule],r.reservation_signature))return deny('INVALID_RESERVATION');
 transitions.add(r.transition);
 if(r.state==='RESERVED'){if(r.mac!==null||r.completion_signature!==null)return deny('INVALID_STATE');}
 else if(r.state==='RECORDED'){if(!hex(r.mac)||!signed(issuer,['PALACO-CITADEL-PINNED-JOURNAL-V3',issuerPin,'record',r.id,r.transition,r.capsule,r.mac],r.completion_signature))return deny('INVALID_COMPLETION');}
 else return deny('INVALID_STATE');
 digest=hash([digest,r.id,r.transition,r.capsule,r.reservation_signature,r.state,r.mac,r.completion_signature]);n++;
 }
 if(n!==count||digest!==root)return deny('SNAPSHOT_CONFLICT');
 return {state:'VERIFIED_EVIDENCE_ONLY',sequence,count,root,authorization:'DENY'};
 }catch{return deny('INSPECTION_FAILED');}finally{if(db)db.close();}
}
