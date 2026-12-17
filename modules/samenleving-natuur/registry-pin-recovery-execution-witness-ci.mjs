// v59 transaction-bound independent recovery witness proof, no source I/O.
import {createHash} from 'node:crypto';
import {inspectRecoveryWitnessRoster,verifyRecoveryWitnessProof} from './registry-pin-recovery-witness-succession-ci.mjs';
import {context as recoveryContext} from './registry-pin-portable-recovery-custody-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export function pinnedRecoveryWitnessConfig(configText){
 const c=JSON.parse(configText);if(!Array.isArray(c.writerPolicy?.recoveryWitnessKeys))throw Error('WITNESS_POLICY_REQUIRED');
 return JSON.stringify({governanceConfig:configText,reservedPins:[],witnessKeys:c.writerPolicy.recoveryWitnessKeys});
}
export function recoveryExecutionNonce(scope,freshnessProof,recoveryBundle){
 if(!hex(scope)||typeof freshnessProof!=='string'||typeof recoveryBundle!=='string')throw Error('EXECUTION_CONTEXT');
 return hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-EXECUTION-CHALLENGE-V59',scope,hash(freshnessProof),hash(recoveryBundle)]));
}
export function readRecoveryExecutionWitness(configText,proofText,bundleText,scope,freshnessProof,previousRecovery=null,previousWitness=null){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1'||typeof proofText!=='string'||Buffer.byteLength(proofText)>2*1024*1024)throw Error('WITNESS_PROOF_LIMIT');
 const p=JSON.parse(proofText);
 if(!p||Object.keys(p).sort().join(',')!=='expected,receiptText,rosterText'||typeof p.rosterText!=='string'||!p.expected||p.expected.nonce!==recoveryExecutionNonce(scope,freshnessProof,bundleText))throw Error('WITNESS_SCOPE');
 const config=pinnedRecoveryWitnessConfig(configText),root=inspectRecoveryWitnessRoster(config,'[]');
 if(root.state!=='VERIFIED_RECOVERY_WITNESS_ROSTER_EVIDENCE_ONLY')throw Error('WITNESS_ROOT');
 const v=verifyRecoveryWitnessProof(config,bundleText,p.rosterText,p.expected,p.receiptText);
 if(v.state!=='VERIFIED_RECOVERY_WITNESS_PROOF_EVIDENCE_ONLY')throw Error('WITNESS_PROOF');
 const e=p.expected,minimumRevision=previousRecovery?.revision??0,minimumHead=previousRecovery?.head??recoveryContext(configText).genesis,minimumRosterEpoch=previousWitness?.rosterEpoch??0,minimumRosterHead=previousWitness?.rosterHead??root.head;
 const bundle=JSON.parse(bundleText),list=JSON.parse(p.rosterText);
 const prefix=inspectRecoveryWitnessRoster(config,JSON.stringify(list.slice(0,minimumRosterEpoch)));
 if(e.minimumRevision<minimumRevision||e.minimumRosterEpoch<minimumRosterEpoch||(minimumRevision===0?recoveryContext(configText).genesis:bundle.records[minimumRevision-1]?.head)!==minimumHead||prefix.state!=='VERIFIED_RECOVERY_WITNESS_ROSTER_EVIDENCE_ONLY'||prefix.epoch!==minimumRosterEpoch||prefix.head!==minimumRosterHead)throw Error('WITNESS_ANCESTRY');
 return {...v,nonce:e.nonce,proofDigest:hash(proofText)};
}
