import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openIssuanceJournal} from './registry-pin-durable-issuance-journal-ci.mjs';
const a='a'.repeat(64),b='b'.repeat(64),c='c'.repeat(64);
function fixture(t){const dir=mkdtempSync(join(tmpdir(),'citadel-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));return join(dir,'journal.db');}
process.env.CITADEL_EPHEMERAL_CI_ONLY='1';
test('reservation persists across reopen; duplicate and conflict denied',t=>{const p=fixture(t);let j=openIssuanceJournal(p);const r=j.reserve(a,b);assert.equal(r.state,'RESERVED');j.close();j=openIssuanceJournal(p);try{assert.equal(j.inspect(r.id).state,'RESERVED');assert.equal(j.reserve(a,b).reason,'ALREADY_RESERVED');assert.equal(j.reserve(a,c).reason,'TRANSITION_CONFLICT');}finally{j.close();}});
test('record is single-use and durable',t=>{const p=fixture(t);let j=openIssuanceJournal(p);const r=j.reserve(a,b);assert.equal(j.record(r.id,c).state,'RECORDED_EVIDENCE_ONLY');j.close();j=openIssuanceJournal(p);try{assert.equal(j.inspect(r.id).mac,c);assert.equal(j.record(r.id,b).state,'DENY');assert.equal(j.inspect(r.id).authorization,'DENY');}finally{j.close();}});
test('invalid inputs and unknown IDs denied',t=>{const j=openIssuanceJournal(fixture(t));try{assert.equal(j.reserve(null,b).state,'DENY');assert.equal(j.record(a,b).state,'DENY');assert.equal(j.inspect(a).state,'DENY');assert.equal(j.reserve(a,'bad').state,'DENY');}finally{j.close();}});
test('two connections see same reservation',t=>{const p=fixture(t),j=openIssuanceJournal(p),k=openIssuanceJournal(p);try{const r=j.reserve(a,b);assert.equal(k.reserve(a,b).state,'DENY');assert.equal(k.record(r.id,c).state,'RECORDED_EVIDENCE_ONLY');assert.equal(j.record(r.id,b).state,'DENY');}finally{k.close();j.close();}});
test('memory path and disabled CI gate refused',t=>{assert.throws(()=>openIssuanceJournal(':memory:'),/DURABLE_PATH/);delete process.env.CITADEL_EPHEMERAL_CI_ONLY;try{assert.throws(()=>openIssuanceJournal(fixture(t)),/CI_ONLY/);}finally{process.env.CITADEL_EPHEMERAL_CI_ONLY='1';}});
