import {readFileSync,statSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';

const need=(ok,why)=>{if(!ok)throw Error(why)};
const hex=s=>BigInt('0x'+s);
const hash=b=>createHash('sha256').update(b).digest('hex');
const ts='c:0x([0-9a-f]{16}) CPU:00 ';
const row=new RegExp('^'+ts+'THREAD\\s*:(TH[A-Z]+)\\s+pid:(\\d+) tid:(\\d+)\\s*$','i');
const mark=new RegExp('^'+ts+'USREVENT\\s*:\\s*EVENT:(16[0-4]),\\s*d0:(0x[0-9a-f]+|[0-9]+)\\s+d1:(0x[0-9a-f]+|[0-9]+)\\s*$','i');
const buffer=new RegExp('^'+ts+'CONTROL\\s*:BUFFER\\s+sequence = (\\d+), num_events = (\\d+)\\s*$','i');
const declared=new RegExp('^'+ts+'PROCESS\\s*:PROCCREATE_NAME\\s+ppid:\\d+ pid:(\\d+) name:(?:\\./)?tracegate-workload\\s*$','i');

// Private opt-in adapter for the observed QNX traceprinter 1.02 default export.
// Parse source lines directly; preserve original trace hashes and physical line numbers.
const defaultDecl=/^c:0x([0-9a-f]{16}) CPU:00 PROCESS\s*:PROCCREATE_NAME[ \t]*$/i;
const ppidLine=/^[ \t]+ppid:(0|[1-9]\d*)[ \t]*$/;
const pidLine=/^[ \t]+pid:([1-9]\d*)[ \t]*$/;
const nameLine=/^[ \t]+name:([^\r\n]+?)[ \t]*$/;
const defaultMark=new RegExp('^'+ts+'USREVENT\\s*:\\s*EVENT:(16[0-4])[ \\t]*,\\s*d0:(0x[0-9a-f]+|[0-9]+)\\s+d1:(0x[0-9a-f]+|[0-9]+)\\s*$','i');
const defaultRow=new RegExp('^'+ts+'THREAD\\s*:(TH[A-Z_]+)\\s+pid:(\\d+) tid:(\\d+)\\s*$','i');
const anyDefaultUsr=/^c:0x[0-9a-f]{16} CPU:00 USREVENT\s*:\s*EVENT:[0-9]+[ \t]*,\s*d0:(0x[0-9a-f]+|[0-9]+)\s+d1:(0x[0-9a-f]+|[0-9]+)[ \t]*$/i;
export function gate(plan, ledger, trace, mode='qnx-export', format='strict-z'){
 const out={schema:'tracegate-v9-dispatch-start/v1',scope:mode==='linux-fixture'?'LINUX_SYNTHETIC_FIXTURE':'USER_SUPPLIED_QNX8_EXPORT_ORIGIN_NOT_ATTESTED',metric:'workload release to first kernel RUNNING, corroborated by first userspace work; not completion',verdict:'NOT_EVALUATED',jobs:[]};
 try{
  need(['qnx-export','linux-fixture'].includes(mode),'unsupported input scope');
  need(format==='strict-z'||(format==='qnx-default'&&mode==='qnx-export'),'unsupported input format/profile');
  const isDefault=format==='qnx-default';
  if(isDefault)out.format='qnx-default';
  need(plan&&Object.keys(plan).sort().join(',')==='budgetNs,count,session'&&/^[1-7][0-9a-f]{7}$/.test(plan.session)&&Number.isSafeInteger(plan.count)&&plan.count>=1&&plan.count<=128&&Number.isSafeInteger(plan.budgetNs)&&plan.budgetNs>0,'independent plan invalid');
  need(typeof ledger==='string'&&ledger.length<=64000&&ledger.endsWith('\n')&&!ledger.includes('\r'),'ledger missing, malformed or truncated');
  const ll=ledger.trimEnd().split('\n');
  const h=/^TG9 (QNX8|LINUX_FIXTURE) ([1-7][0-9a-f]{7}) ([1-9]\d{0,9}) ([1-9]\d{0,9}) ([1-9]\d{0,9}) ([1-9]\d{0,2})$/.exec(ll.shift());
  need(h&&h[1]===(mode==='qnx-export'?'QNX8':'LINUX_FIXTURE')&&h[2]===plan.session&&Number(h[6])===plan.count,'ledger platform, session or job count mismatch');
  need(h[4]!==h[5],'releaser and worker TID are identical');
  need(ll.pop()===`END ${plan.session} ${plan.count}`&&ll.length===plan.count,'missing ledger footer/job count mismatch');
  let prev=-1n;
  const ledgerRows=ll.map((l,i)=>{
   const m=/^JOB ([1-9]\d{0,2}) ([0-9a-f]{16}) (START|SKIP) ([0-9a-f]{16})$/.exec(l);
   need(m&&Number(m[1])===i+1,'ledger job missing, duplicated or out of order');
   const release=hex(m[2]), first=hex(m[4]);
   need(release>prev&&first>=release,'ledger clock/order invalid');
   prev=first;
   return {job:i+1,release,first,kind:m[3]};
  });
  need(typeof trace==='string'&&trace.length<=8000000&&trace.endsWith('\n'),'trace missing, malformed or truncated');
  const tl=trace.split(/\r?\n/);
  const field=k=>{
   const a=tl.slice(0,32).map(l=>new RegExp('^\\s*'+k+'::\\s*(.+?)\\s*$').exec(l)).filter(Boolean);
   need(a.length===1,'trace header missing/duplicated: '+k);
   return a[0][1];
  };
  need(tl[0]==='TRACEPRINTER version 1.02'&&field('TRACE_SYSNAME')===(mode==='qnx-export'?'QNX':'LINUX_FIXTURE')&&/^8\./.test(field('TRACE_SYS_RELEASE'))&&field('TRACE_CPU_NUM')==='1','unsupported trace; expected matching single-CPU traceprinter 1.02');
  const f=field('TRACE_CYCLES_PER_SEC');
  need(/^[1-9]\d{0,11}$/.test(f),'invalid capture clock rate');
  const rate=BigInt(f);
  const dec=[], seq=[], events=[], marks=[];
  for(let i=0;i<tl.length;i++){
   const l=tl[i];
   need(!/CONTROL\s*:[^\r\n]*\b(?:LOST|OVERFLOW|DROPPED|WRAP)\b|^\s*(?:warning|error|truncated)\b/i.test(l),'reported trace loss or decoder error');
   let m;
   if((m=buffer.exec(l))){need(Number(m[3])>0,'empty trace buffer');seq.push(Number(m[2]));}
   if(isDefault){
    // Do not silently discard a malformed event in one of the evidentiary classes.
    if(/\b(?:THREAD|USREVENT|PROCCREATE_NAME|CONTROL\s*:\s*BUFFER)\b/i.test(l)&&/^c:/i.test(l)){
     const envelope=/^c:0x[0-9a-f]{16} CPU:00 /i;
     need(envelope.test(l),'malformed or nonzero-CPU evidence envelope at line '+(i+1));
     if(/ CPU:00 THREAD\s*:/i.test(l))need(defaultRow.test(l),'malformed default scheduler event at line '+(i+1));
     if(/ CPU:00 USREVENT\s*:/i.test(l))need(anyDefaultUsr.test(l),'malformed default user event at line '+(i+1));
     if(/ CPU:00 CONTROL\s*:\s*BUFFER\b/i.test(l))need(buffer.test(l),'malformed default buffer event at line '+(i+1));
    }
    if(/\bPROCESS\s*:\s*PROCCREATE_NAME\b/i.test(l)){
     const p=ppidLine.exec(tl[i+1]??''), id=pidLine.exec(tl[i+2]??''), n=nameLine.exec(tl[i+3]??'');
     need(defaultDecl.test(l)&&p&&id&&n,'malformed default process declaration at line '+(i+1));
     if(/^((?:\.\/)?tracegate-workload)$/i.test(n[1]))dec.push({pid:id[1],line:i});
    }
   }else if((m=declared.exec(l)))dec.push({pid:m[2],line:i});
   if((m=(isDefault?defaultRow:row).exec(l))&&m[3]===h[3]&&m[4]===h[5])events.push({t:hex(m[1]),state:m[2].toUpperCase(),line:i});
   if((m=(isDefault?defaultMark:mark).exec(l))&&BigInt(m[3])===hex(plan.session))marks.push({t:hex(m[1]),code:Number(m[2]),job:Number(BigInt(m[4])),line:i});
   if(/^c:.*\b(?:USREVENT|THREAD)\b/i.test(l)&&l.includes('CPU:')&&!l.includes('CPU:00'))need(false,'unexpected core in single CPU export');
  }
  need(seq.length&&seq.every((n,i)=>n===i+1),'trace buffer sequence gap');
  need(dec.length===1&&dec[0].pid===h[3],'process declaration is missing, duplicate or does not match ledger PID');
  const begin=marks.shift(),end=marks.pop();
  need(begin?.code===160&&begin.job===plan.count&&end?.code===163&&end.job===plan.count&&end.t>begin.t&&begin.line>dec[0].line&&marks.length===plan.count*2,'trace session bookends or markers missing/duplicated');
  let pointer=0, last=begin;
  const inSession=events.filter(e=>e.line>begin.line&&e.line<end.line);
  need(inSession.every((e,i)=>i===0||e.t>=inSession[i-1].t),'scheduler clock moved backwards');
  let observed=[];
  for(const item of ledgerRows){
   const a=marks[pointer++],b=marks[pointer++];
   need(a.code===161&&a.job===item.job&&b.job===item.job&&b.code===(item.kind==='START'?162:164)&&last.line<a.line&&a.line<b.line&&b.line<end.line&&last.t<=item.release&&item.release<=a.t&&a.t<=item.first&&item.first<=b.t&&b.t<=end.t,'session/job/clock bounds disagree for job '+item.job);
   const blocked=inSession.filter(e=>e.line>last.line&&e.line<a.line);
   need(blocked.at(-1)?.state==='THSEM','no blocked-worker boundary for job '+item.job);
   const relevant=inSession.filter(e=>e.line>a.line&&e.line<b.line);
   const firstReady=relevant.findIndex(e=>e.state==='THREADY');
   const firstRun=relevant.findIndex(e=>e.state==='THRUNNING');
   if(item.kind==='SKIP'){
    need(relevant.length===0,'skip ledger contradicts evidence for job '+item.job);
    observed.push({job:item.job,status:'CONFIRMED_NO_START'});
   } else {
    need(firstReady===0&&firstRun===1,'first READY→RUNNING chain missing or ambiguous for job '+item.job);
    const ready=relevant[firstReady],run=relevant[firstRun];
    need(a.t<=ready.t&&ready.t<=run.t&&run.t<=item.first,'kernel/userspace first work clocks disagree for job '+item.job);
    const ticks=run.t-item.release,late=ticks*1000000000n>BigInt(plan.budgetNs)*rate;
    observed.push({job:item.job,status:late?'LATE_START':'ON_TIME_START',readyLine:ready.line+1,runLine:run.line+1,
     releaseToRunCycles:ticks.toString(),readyToRunCycles:(run.t-ready.t).toString(),releaseToFirstWorkCycles:(item.first-item.release).toString()});
   }
   last=b;
  }
  out.jobs=observed;
  out.rateHz=Number(rate);
  out.budgetNs=plan.budgetNs;
  out.verdict=observed.every(j=>j.status==='ON_TIME_START')?'PASS':'FAIL';
  out.reason=out.verdict==='PASS'?'All planned starts reconciled within the release-to-RUNNING budget.':'Complete evidence confirms at least one late or deliberately withheld dispatch start.';
 }catch(e){out.reason=e.message;}
 return out;
}
function bounded(p,n){
 const s=statSync(p);need(s.isFile()&&s.size<=n,'missing or oversized regular file: '+p);
 const b=readFileSync(p);need(b.length<=n,'input changed size');return b;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [mode, planPath, ledgerPath, tracePath,...extra]=process.argv.slice(2);
 const format=extra[0]==='--format=default'&&extra.length===1?'qnx-default':extra.length?'invalid':'strict-z';
 if(!['qnx-export','linux-fixture'].includes(mode)||!planPath||!ledgerPath||!tracePath||format==='invalid'){
  console.error('Usage: node native-gate.mjs <qnx-export|linux-fixture> <plan.json> <ledger.tsv> <traceprinter.txt> [--format=default]');process.exitCode=64;
 } else try{
  const input=[bounded(planPath,4096),bounded(ledgerPath,64000),bounded(tracePath,8000000)];
  const dec=new TextDecoder('utf-8',{fatal:true});
  const [p,l,t]=input.map(b=>dec.decode(b));
  const out=gate(JSON.parse(p),l,t,mode,format);
  out.sha256={plan:hash(input[0]),ledger:hash(input[1]),trace:hash(input[2])};
  console.log(JSON.stringify(out,null,2));
  process.exitCode={PASS:0,FAIL:1,NOT_EVALUATED:2}[out.verdict];
 }catch(e){
  console.log(JSON.stringify({verdict:'NOT_EVALUATED',reason:e.message,scope:mode}));process.exitCode=2;
 }
}
