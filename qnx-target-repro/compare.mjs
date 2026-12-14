import {mkdtempSync,readFileSync,writeFileSync,unlinkSync,readdirSync,rmdirSync,lstatSync} from 'node:fs';
import {basename,join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const hash=b=>createHash('sha256').update(b).digest('hex');
const need=(ok,m)=>{if(!ok)throw Error(m)};
const bytes=(p,limit=8e6)=>{const a=lstatSync(p);need(a.isFile()&&a.size<=limit,'Bad input: '+basename(p)); const b=readFileSync(p);need(b.length===a.size,'Changed input');return b};
const ledgerRe=/(?:^|\n)SHA2?-256\(([^)]+)\)= ([a-f0-9]{64})(?=\r?\n|$)/g;
function manifest(p){const a=[...bytes(p,4096).toString().matchAll(ledgerRe)].map(m=>[m[1].split('/').pop(),m[2]]);need(a.length&&a.length===new Set(a.map(x=>x[0])).size,'Bad manifest structure');return Object.fromEntries(a)}
const sq=Object.freeze({'PASS':0,'FAIL':1,'NOT_EVALUATED':2});
const root=process.argv[2], alt=process.argv[3];
if(!root||process.argv.length>4){console.error('Usage: node compare.mjs CAPTURE_ROOT [ARCHIVED_NOWRAP_ROOT]');process.exit(64);}
const gate=fileURLToPath(new URL('./native-gate.mjs',import.meta.url));
const parent=mkdtempSync(join(tmpdir(),'tracegate-r31-'));
try {
 const cases=[];
 for(const kind of ['normal','delay','skipped','truncated','no_ledger'])for(let i=1;i<=5;i++){
  const name=kind+'-'+i,p=join(resolve(root),name); need(lstatSync(p).isDirectory(),'Expected private case directory '+name);
  const q=alt?join(resolve(alt),name):p;need(lstatSync(q).isDirectory(),'Bad nowrap case directory');
  const m=manifest(join(p,alt?'native-sha256.txt':'manifest.sha256'));
  const z=alt?manifest(join(q,'lineage.txt')):m;
  for(const k of ['raw.kev','plan.json','ledger.original','trace.original'])need(hash(bytes(join(p,k)))===m[k],'Hash mismatch '+name+'/'+k);
  need(z['raw.kev']===m['raw.kev']&&hash(bytes(join(q,'format-z.nowrap')))===z['format-z.nowrap'],'Source pairing failed '+name);
  const plan=join(p,'plan.json'), ledger=kind==='no_ledger'?join(parent,'intentionally-no-ledger.tsv'):join(p,'ledger.original');
  const results=[];
  for(const [format,original] of [['format-z',join(q,'format-z.nowrap')],['default',join(p,'trace.original')]]){
   let input=original;
   if(kind==='truncated'){
    const b=bytes(original), offsets=[];for(let k=0;k<b.length;k++)if(b[k]===10)offsets.push(k+1);
    need(offsets.length>2,'Insufficient rows');
    input=join(parent,name+'-'+format+'.txt');
    writeFileSync(input,b.subarray(0,offsets[Math.floor(offsets.length/2)-1]));
   }
   const child=spawnSync(process.execPath,[gate,'qnx-export',plan,ledger,input,...(format==='default'?['--format=default']:[])],{encoding:'utf8',timeout:10000,maxBuffer:1e6});
   need(!child.error,'Gate process error '+name);const out=JSON.parse(child.stdout);
   const expected=kind==='normal'?'PASS':kind==='delay'||kind==='skipped'?'FAIL':'NOT_EVALUATED';
   need(out.verdict===expected&&child.status===sq[expected],'Unexpected verdict '+name+'/'+format+': '+out.verdict);
   const jobs=(out.jobs??[]).map(j=>[j.job,j.status,j.releaseToRunCycles??null]);
   need(jobs.length===(expected==='NOT_EVALUATED'?0:8),'Unexpected job count '+name);
   results.push({format,verdict:out.verdict,jobs});
  }
  need(results[0].verdict===results[1].verdict&&JSON.stringify(results[0].jobs)===JSON.stringify(results[1].jobs),'Cross-format discrepancy '+name);
  cases.push({case:name,verdict:results[0].verdict,jobCount:results[0].jobs.length});
 }
 console.log(JSON.stringify({scope:'host parser; guest provenance not attested by this tool',caseCount:cases.length,formatChecks:cases.length*2,matchedPairs:cases.length,cases},null,2));
} catch(e){console.error(String(e));process.exitCode=1}
finally{for(const f of readdirSync(parent))unlinkSync(join(parent,f));rmdirSync(parent)}
