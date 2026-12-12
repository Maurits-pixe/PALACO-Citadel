'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const W=require('./github-portable-differential-witness-v7203.cjs'),{governanceDigest}=require('./github-emergency-witness-v7172.cjs');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const excerpt_bytes=fs.readFileSync(path.join(__dirname,'evidence-v7202','v7201-log-excerpt.json')),excerpt_pins=require('./evidence-v7202/v7201-pins.json');
function key(id){const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {privateKey,member:{id,spki_sha256:sha(publicKey.export({format:'der',type:'spki'})),public_key_pem:publicKey.export({format:'pem',type:'spki'})}};}
function fixture(){
 const keys=[key('witness-a'),key('witness-b')],witnesses=keys.map(k=>k.member);
 const trust={excerpt_pins,witness_roster_sha256:governanceDigest(witnesses),challenge:sha('fixture-only-challenge'),excluded_roles:[{id:'separate-reviewer',spki_sha256:sha('fixture-exclusion')}]};
 const payload=W.payloadFor({excerpt_bytes,witnesses,trust});
 const signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,W.messageFor(k.member,payload),k.privateKey).toString('base64url')}));
 const receipt={payload,signatures},input={excerpt_bytes,witnesses,receipt,trust},bytes=W.encodeBundle(input),anchors={trust,bundle_sha256:sha(bytes),receipt_sha256:W.receiptDigest(receipt)};
 return {keys,input,bytes,anchors};
}
function mutate(x,fn){const b=JSON.parse(x.bytes);fn(b);const bytes=Buffer.from(JSON.stringify(b)+'\n');return [bytes,{...x.anchors,bundle_sha256:sha(bytes)}];}
test('v7.203 verifies actual excerpt with two synthetic test witnesses and separate pins',()=>{const x=fixture(),r=W.verifyBundle(x.bytes,x.anchors);assert.equal(r.signatures_verified,2);assert.equal(r.run_id,48906266581);assert.equal(r.portable_bundle_verified,true);assert.equal(r.independent_organizations_verified,false);assert.equal(r.github_origin_cryptographically_verified,false);assert.equal(r.authorization,'DENY');});
test('v7.203 exact bundle and receipt hashes required',()=>{const x=fixture();assert.throws(()=>W.verifyBundle(Buffer.concat([x.bytes,Buffer.from(' ')]),x.anchors),/bundle digest mismatch/);assert.throws(()=>W.verifyBundle(x.bytes,{...x.anchors,receipt_sha256:'0'.repeat(64)}),/receipt digest mismatch/);});
test('v7.203 bundle cannot choose its own trust',()=>{const x=fixture();assert.throws(()=>W.verifyBundle(...mutate(x,b=>{b.trust=x.input.trust;})),/Unexpected witness fields/);assert.throws(()=>W.verifyBundle(x.bytes,{}),/Unexpected witness fields/);});
test('v7.203 independent roster and challenge mismatch rejected',()=>{const x=fixture();for(const k of ['witness_roster_sha256','challenge'])assert.throws(()=>W.verifyBundle(x.bytes,{...x.anchors,trust:{...x.input.trust,[k]:'0'.repeat(64)}}),/roster mismatch|payload mismatch/);});
test('v7.203 each witness signature required and ordering exact',()=>{const x=fixture();assert.throws(()=>W.verifyBundle(...mutate(x,b=>{b.receipt.signatures.pop();})),/Two witness/);assert.throws(()=>W.verifyBundle(...mutate(x,b=>{b.receipt.signatures.reverse();})),/Wrong witness identity/);});
test('v7.203 substituted or duplicate witness keys rejected',()=>{const x=fixture();assert.throws(()=>W.verifyBundle(...mutate(x,b=>{b.witnesses[1]=key('witness-b').member;})),/roster mismatch/);assert.throws(()=>W.verifyBundle(...mutate(x,b=>{b.witnesses[1]={...b.witnesses[0],id:'witness-b'};})),/Distinct governance keys/);});
test('v7.203 excluded identity or SPKI overlap blocked',()=>{const x=fixture(),w=x.input.witnesses[0];for(const m of [{id:w.id,spki_sha256:sha('other')},{id:'other-role',spki_sha256:w.spki_sha256}])assert.throws(()=>W.payloadFor({...x.input,trust:{...x.input.trust,excluded_roles:[m]}}),/overlaps/);});
test('v7.203 external exclusion policy bound to signed payload',()=>{const x=fixture();assert.throws(()=>W.verifyBundle(x.bytes,{...x.anchors,trust:{...x.input.trust,excluded_roles:[]}}),/payload mismatch/);});
test('v7.203 excerpt and run metadata tampering rejected',()=>{const x=fixture();assert.throws(()=>W.verifyBundle(...mutate(x,b=>{b.excerpt=Buffer.from('fake').toString('base64url');})),/excerpt digest mismatch/);assert.throws(()=>W.verifyBundle(...mutate(x,b=>{b.receipt.payload.job_id++;})),/payload mismatch/);});
test('v7.203 noncanonical encoding and byte budget enforced',()=>{const x=fixture(),b=Buffer.concat([x.bytes,Buffer.from(' ')]);assert.throws(()=>W.verifyBundle(b,{...x.anchors,bundle_sha256:sha(b)}),/Non-exact/);assert.throws(()=>W.verifyBundle(Buffer.alloc(W.MAX_BYTES+1),x.anchors),/byte budget/);});
test('v7.203 witness-specific signing domain prevents cross-witness substitution',()=>{const x=fixture();assert.throws(()=>W.verifyBundle(...mutate(x,b=>{b.receipt.signatures[0].signature=crypto.sign(null,W.messageFor(b.witnesses[1],b.receipt.payload),x.keys[0].privateKey).toString('base64url');})),/signature rejected/);});
test('v7.203 repeated verification does not claim freshness or authorize release',()=>{const x=fixture();for(let i=0;i<2;i++){const r=W.verifyBundle(x.bytes,x.anchors);assert.equal(r.challenge_freshness_verified,false);assert.equal(r.external_anchor_persistence_verified,false);assert.equal(r.release_approved,false);}});
