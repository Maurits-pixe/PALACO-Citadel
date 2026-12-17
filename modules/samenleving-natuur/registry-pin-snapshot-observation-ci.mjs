// CI-only concurrent mutation observation; not a cross-database atomic snapshot.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {lstatSync,realpathSync} from 'node:fs';
import {inspectReadOnlyBoundary} from './registry-pin-read-only-boundary-ci.mjs';
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
const hash=x=>createHash('sha256').update(x).digest('hex');
function identity(path){
 const s=lstatSync(path,{bigint:true});
 if(!s.isFile()||s.isSymbolicLink())throw Error('REGULAR_FILE_REQUIRED');
 return [realpathSync(path),String(s.dev),String(s.ino)];
}
function version(db){return db.prepare('PRAGMA data_version').get().data_version;}
export function openSnapshotObservation(incidentPath,statusPath){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 let a,b,closed=false;
 try{
 const i=identity(incidentPath),s=identity(statusPath);
 if(i[0]===s[0]||(i[1]===s[1]&&i[2]===s[2]))throw Error('DISTINCT_DATABASES_REQUIRED');
 a=new DatabaseSync(incidentPath,{readOnly:true});b=new DatabaseSync(statusPath,{readOnly:true});
 const av=version(a),bv=version(b);
 function unchanged(){
 return !closed&&JSON.stringify(identity(incidentPath))===JSON.stringify(i)&&JSON.stringify(identity(statusPath))===JSON.stringify(s)&&version(a)===av&&version(b)===bv;
 }
 if(!unchanged())throw Error('INITIAL_OBSERVATION_CONFLICT');
 function inspect(trustText,statusText,epoch,head){
 try{
 if(!unchanged())return deny('SNAPSHOT_CHANGED');
 const r=inspectReadOnlyBoundary(incidentPath,statusPath,trustText,statusText,epoch,head);
 if(!unchanged())return deny('SNAPSHOT_CHANGED');
 if(r.state!=='VERIFIED_REVIEW_ONLY')return deny('BOUNDARY_'+r.reason);
 const manifest=Object.freeze({schema:'palaco-citadel-observed-snapshot-v23',epoch,head,reviewDigest:r.digest,trustDigest:hash(trustText),statusDigest:hash(statusText)});
 return {state:'VERIFIED_OBSERVATION_ONLY',manifest,digest:hash(JSON.stringify(manifest)),authorization:'DENY'};
 }catch{return deny('OBSERVATION_FAILURE');}
 }
 function close(){if(!closed){closed=true;try{a.close();}finally{b.close();}}}
 return Object.freeze({inspect,close});
 }catch(e){if(a)a.close();if(b)b.close();throw e;}
}
