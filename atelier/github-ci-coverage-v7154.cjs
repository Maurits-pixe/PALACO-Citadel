'use strict';
// v7.154: historical reference comparison, not a cryptographic execution attestation.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {execFileSync}=require('node:child_process');
const BASELINE='284ea6d1242f42550e71a4a327156185d4705ca0';
const FILES=[".github/workflows/atelier-v7136-portable-custody-archive-history.yml",".github/workflows/atelier-v7137-exact-portable-archive-ingress.yml",".github/workflows/atelier-v7138-independent-transport-attestation.yml",".github/workflows/atelier-v7139-transport-attestation-ledger.yml",".github/workflows/atelier-v7140-atomic-transport-ledger.yml",".github/workflows/atelier-v7141-independent-crash-attestation.yml",".github/workflows/atelier-v7142-historical-crash-recovery-ledger.yml",".github/workflows/atelier-v7143-atomic-recovery-ledger.yml",".github/workflows/atelier-v7144-portable-historical-recovery-archive.yml",".github/workflows/atelier-v7145-dual-signed-recovery-archive.yml",".github/workflows/atelier-v7146-recovery-custody-succession.yml",".github/workflows/atelier-v7147-custody-witness-revocation.yml",".github/workflows/atelier-v7148-atomic-custody-revocation.yml",".github/workflows/atelier-v7149-portable-revocation-archive.yml",".github/workflows/atelier-v7150-governance-archive-checkpoint.yml",".github/workflows/atelier-v7151-historical-governance-checkpoint-ledger.yml",".github/workflows/atelier-v7152-atomic-governance-checkpoint-storage.yml"];
const CENTRAL=FILES.at(-1),STEP="      - name: Checkout pinned historical CI reference\n        uses: actions/checkout@v4\n        with:\n          ref: 284ea6d1242f42550e71a4a327156185d4705ca0\n          path: .palaco-ci-baseline\n          persist-credentials: false\n      - name: Verify preserved historical CI coverage and negative controls\n        run: |\n          PALACO_CI_BASELINE=.palaco-ci-baseline node --test atelier/github-ci-coverage-v7154.test.cjs\n          node atelier/github-ci-coverage-v7154.cjs .palaco-ci-baseline\n";
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function derive(read){
 const data=FILES.map(file=>({file,text:read(file).toString('utf8')}));
 const last=data.at(-1),signature=s=>s.slice(s.indexOf('jobs:')).replace(/- name: Validate[^\n]+/g,'- name: Validate').replace(/readFileSync\('[^']+'/g,"readFileSync('SOURCE'");
 assert.ok(data.every(x=>signature(x.text)===signature(last.text)),'Historical workflow jobs are not equivalent');
 const filters=[...new Set(data.flatMap(x=>[...x.text.matchAll(/^      - '([^']+)'$/gm)].map(m=>m[1])))].sort();
 const commands=data.map(x=>x.text.split('\n').find(l=>l.trim().startsWith('node -e ')));
 assert.equal(filters.length,65,'Unexpected baseline path-filter inventory');
 assert.ok(commands.every(Boolean)&&new Set(commands).size===17,'Unexpected baseline source-check inventory');
 const testLine=last.text.match(/^          node --test [^\n]+$/m)?.[0];
 assert.ok(testLine,'Missing baseline test command');
 const tests=testLine.trim().split(' ').slice(2);
 assert.equal(tests.length,32,'Unexpected baseline test inventory');
 assert.equal(new Set(tests).size,32,'Repeated baseline test file');
 assert.ok(tests.every(p=>/^atelier\/[A-Za-z0-9-]+\.test\.cjs$/.test(p)),'Invalid baseline test path');
 const sources=commands.map(c=>c.match(/readFileSync\('([^']+)'/)?.[1]);
 assert.ok(sources.every(p=>typeof p==='string'&&/^atelier\/[A-Za-z0-9-]+\.cjs$/.test(p)),'Invalid baseline source path');
 const expected=new Map(data.slice(0,-1).map(x=>[x.file,x.text.replace(/  pull_request:\n[\s\S]*?(?=  workflow_dispatch:)/,'  # Historical manual rerun; automatic cumulative gate is v7.152.\n')]));
 const central=last.text.replace(/    paths:\n[\s\S]*?(?=  workflow_dispatch:)/,'    paths:\n'+filters.map(p=>"      - '"+p+"'").join('\n')+"\n      - 'atelier/github-ci-coverage-v7154*'\n")
  .replace(commands.at(-1),commands.join('\n')).replace('      - name: Validate full',STEP+'      - name: Validate full');
 expected.set(CENTRAL,central);
 return {expected,tests,sources,filters,commands};
}
function verifyCoverage(readBaseline,readCandidate){
 const {expected,tests,sources,filters,commands}=derive(readBaseline);
 for(const [file,text] of expected)assert.equal(readCandidate(file).toString('utf8'),text,'Workflow drift: '+file);
 const digests=[];
 for(const file of [...tests,...sources]){
  const original=sha(readBaseline(file)),current=sha(readCandidate(file));
  assert.equal(current,original,'Historical file drift: '+file);
  digests.push({file,sha256:original});
 }
 return {schema:'palaco.citadel.ci-coverage-comparison/1',baseline:BASELINE,
  historical_workflows:expected.size,automatic_cumulative_workflows:1,test_files:tests.length,
  source_checks:commands.length,historical_path_filters:filters.length,unchanged_file_digests:digests,
  execution_verified:false,branch_protection_verified:false,authorization:'DENY',release_approved:false,go13:'DRAFT / HOLD / DENY'};
}
function readers(baseline,root=process.cwd()){
 assert.ok(baseline,'Pinned baseline checkout required');
 const dir=path.resolve(baseline),git=(args)=>execFileSync('git',['-C',dir,...args],{maxBuffer:8*1024*1024});
 assert.equal(git(['rev-parse','HEAD']).toString('utf8').trim(),BASELINE,'Unexpected baseline revision');
 return {readBaseline:file=>git(['show',BASELINE+':'+file]),readCandidate:file=>fs.readFileSync(path.join(root,file))};
}
if(require.main===module){
 const {readBaseline,readCandidate}=readers(process.argv[2]);
 console.log(JSON.stringify(verifyCoverage(readBaseline,readCandidate),null,2));
}
module.exports={BASELINE,FILES,CENTRAL,derive,verifyCoverage,readers};
