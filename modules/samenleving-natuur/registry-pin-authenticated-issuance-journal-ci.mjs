// CI-only authenticated journal adapter. No production trust or authorization.
import {createPublicKey,verify,createHash} from 'node:crypto';
import {openIssuanceJournal} from './registry-pin-durable-issuance-journal-ci.mjs';
const hex=/^[a-f0-9]{64}$/;
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
export function openAuthenticatedJournal(path,publicKey,expectedPin){
 const key=createPublicKey(publicKey);
 const pin=createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
 if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||pin!==expectedPin)throw Error('KEY_PIN_MISMATCH');
 const journal=openIssuanceJournal(path);
 function valid(action,fields,signature){
 if(typeof signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(signature))return false;
 const bytes=Buffer.from(signature,'base64url');
 if(bytes.length!==64||bytes.toString('base64url')!==signature)return false;
 return verify('sha256',Buffer.from(JSON.stringify(['PALACO-CITADEL-AUTH-JOURNAL-V2',pin,action,...fields])),{key,dsaEncoding:'ieee-p1363'},bytes);
 }
 function reserve(transition,capsule,signature){
 if(typeof transition!=='string'||typeof capsule!=='string'||!hex.test(transition)||!hex.test(capsule))return deny('INVALID_DIGEST');
 if(!valid('reserve',[transition,capsule],signature))return deny('INVALID_SIGNATURE');
 return journal.reserve(transition,capsule);
 }
 function record(id,mac,signature){
 if(typeof id!=='string'||typeof mac!=='string'||!hex.test(id)||!hex.test(mac))return deny('INVALID_DIGEST');
 const row=journal.inspect(id);
 if(row.state!=='RESERVED')return deny('NOT_PENDING');
 if(!valid('record',[id,row.transition,row.capsule,mac],signature))return deny('INVALID_SIGNATURE');
 return journal.record(id,mac);
 }
 return Object.freeze({reserve,record,inspect:journal.inspect,close:journal.close});
}
