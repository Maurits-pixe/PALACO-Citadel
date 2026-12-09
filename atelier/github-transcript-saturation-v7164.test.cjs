'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createTranscript}=require('./github-saturated-transcript-v7164.cjs');
const {createEmitter,extract,compareArms,MAX_CALLS,MAX_BYTES,PREFIX,TERMINAL}=require('./github-transcript-saturation-v7164.cjs');
const fields=(calls,bytes,patch={})=>({calls,bytes,unsupported:0,overflow:false,sha256:'a'.repeat(64),elapsed_ns:calls+1,authorization:'DENY',release_approved:false,...patch});
const record=(p,r)=>p+JSON.stringify(r);
const terminal=(patch={})=>fields(487752,MAX_BYTES-20,{overflow:true,reason:'BYTE_CAP',rejected_cost:100,...patch});
const prefix=fields(487424,MAX_BYTES-400000);
function earlier(){return [fields(1024,1024),...Array.from({length:119},(_,i)=>fields((i+1)*4096,(i+1)*4096000))].map(r=>record(PREFIX,r));}
function boundary(){const a=earlier();a[a.length-1]=record(PREFIX,prefix);return a.join('\n')+'\n'+record(TERMINAL,terminal());}
test('v7.164 byte saturation freezes digest and count without accepting extra tuple',()=>{
 const t=createTranscript({maxBytes:20});const b=Buffer.from('x');assert.equal(t.add(b,b,b,true).calls,1);
 const first=t.report();const stop=t.add(b,b,b,true);assert.equal(stop.reason,'BYTE_CAP');assert.equal(t.report().calls,1);assert.equal(t.report().sha256,first.sha256);
});
test('v7.164 call saturation records reason without extending transcript',()=>{
 const t=createTranscript({maxCalls:1});const b=Buffer.from('x');t.add(b,b,b,true);assert.equal(t.add(b,b,b,true).reason,'CALL_CAP');
 assert.equal(t.report().overflow,true);assert.equal(t.report().calls,1);
});
test('v7.164 emits a single terminal record and never emits a stale scheduled anchor',()=>{
 const t=createTranscript({maxCalls:1025}),lines=[];let n=0n;const e=createEmitter({transcript:t,clock:()=>++n,emit:l=>lines.push(l)}),b=Buffer.from('x');
 for(let i=0;i<8192;i++)e.add(b,b,b,true);
 assert.equal(lines.length,2);assert.ok(lines[0].startsWith(PREFIX));assert.ok(lines[1].startsWith(TERMINAL));assert.equal(t.report().calls,1025);
});
test('v7.164 real 487752-call saturation boundary preserves earlier valid anchors',()=>{
 const r=extract(boundary());assert.equal(r.prefixes.at(-1).calls,487424);assert.equal(r.terminal.calls,487752);
 const c=compareArms(r,r);assert.equal(c.matching_prefix_calls,487424);assert.equal(c.complete_transcript_possible,false);
});
test('v7.164 rejects stale scheduled prefix after terminal',()=>assert.throws(()=>extract(boundary()+'\n'+record(PREFIX,fields(491520,MAX_BYTES))),/after saturation/));
test('v7.164 rejects duplicated terminal',()=>assert.throws(()=>extract(boundary()+'\n'+record(TERMINAL,terminal())),/Repeated/));
test('v7.164 rejects missing intermediate scheduled anchor',()=>{
 const a=earlier();a.pop();assert.throws(()=>extract(a.join('\n')+'\n'+record(TERMINAL,terminal())),/Missing scheduled/);
});
test('v7.164 rejects fabricated byte-cap report',()=>{
 const a=earlier();a[a.length-1]=record(PREFIX,prefix);
 assert.throws(()=>extract(a.join('\n')+'\n'+record(TERMINAL,terminal({bytes:MAX_BYTES-1000}))),/Unsubstantiated byte cap/);
});
test('v7.164 rejects forged call-cap report',()=>assert.throws(()=>extract(boundary().replace('"BYTE_CAP"','"CALL_CAP"')), /Unsubstantiated call cap/));
test('v7.164 rejects mutated digest at identical terminal position',()=>{
 const a=earlier();a[a.length-1]=record(PREFIX,fields(487424,MAX_BYTES-20));
 assert.throws(()=>extract(a.join('\n')+'\n'+record(TERMINAL,terminal({calls:487424,sha256:'b'.repeat(64),elapsed_ns:487426}))));
});
test('v7.164 unsaturated prefix remains valid without declaring full history',()=>{
 const a=extract(record(PREFIX,fields(1024,10000)));const c=compareArms(a,a);
 assert.equal(c.matching_prefix_calls,1024);assert.equal(c.complete_transcript_possible,true);assert.equal(c.full_history_verified,false);assert.equal(c.authorization,'DENY');
});
