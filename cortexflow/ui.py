"""The dashboard page (one self-contained HTML file)."""
PAGE = r"""<!doctype html><meta charset=utf-8><title>CortexFlow</title><meta name=viewport content="width=device-width,initial-scale=1">
<style>body{font:15px system-ui;margin:0;background:#0b1020;color:#e6e9f2}header{padding:18px 28px;background:#121a33;border-bottom:1px solid #26305a}
h1{margin:0;font-size:22px}main{max-width:1000px;margin:auto;padding:20px;display:grid;gap:16px}.card{background:#121a33;border:1px solid #26305a;border-radius:10px;padding:16px}
textarea{width:100%;height:170px;background:#0b1020;color:#e6e9f2;border:1px solid #26305a;border-radius:6px;font:12px monospace;box-sizing:border-box}
input[type=text],input[type=password]{background:#0b1020;color:#e6e9f2;border:1px solid #26305a;padding:5px;border-radius:4px}
button{background:#4f7cff;color:#fff;border:0;padding:8px 14px;border-radius:6px;cursor:pointer;margin:4px 4px 0 0}button.g{background:#2a355f}button.big{font-size:16px;padding:12px 22px;background:#1f9d55}
.pill{display:inline-block;padding:2px 10px;border-radius:99px;font-weight:600}.ok{background:#12683a}.bad{background:#a12b2b}.mid{background:#9a6a10}
pre{white-space:pre-wrap;background:#0b1020;padding:10px;border-radius:6px;font-size:12px}#drop{border:2px dashed #3a4780;padding:14px;text-align:center;border-radius:8px;margin-bottom:8px}
summary{cursor:pointer;font-weight:600}.banner{font-size:18px;padding:10px 14px;border-radius:8px;margin-bottom:8px}</style>
<header><h1>CortexFlow <small style=font-weight:400;color:#8fa0d6>agentic CI/CD guard</small></h1></header><main>
<div class=card><b>LLM status:</b> <span id=llm class="pill mid">checking...</span> <button class=g onclick=testLLM()>Test LLM</button><div id=llmmsg style="margin-top:6px;color:#8fa0d6"></div></div>

<div class=card><b>Scan &amp; auto-heal</b> <small>- drop a workflow or a failed-run log; the agent scans it and resolves it in one go</small>
<div id=drop>Drop a workflow (.yml) or a failed-run log here, or <input type=file id=file></div>
<div id=samples></div><textarea id=txt placeholder="Paste a workflow or a failed-run log"></textarea>
<label><input type=checkbox id=useai checked> also ask the LLM</label><br>
<button class=g onclick="newSession();$('txt').value=''">New blank page</button> <button class=big onclick=auto()>Scan &amp; auto-heal</button>
<button class=g onclick=autoProject() title="Ignores the scenario above. Runs the tests of the project folder (workspace) and repairs real code bugs there.">Code-bug demo: run the workspace project's tests &amp; auto-heal</button>
<small>To heal a pipeline failure scenario (network, timeout, runner...), load it above and press <b>Scan &amp; auto-heal</b>. The grey code-bug button does NOT use the loaded scenario.<br>Attack or leaked secret = pipeline blocked. Weak workflow = hardened. Failed run = healed, retried or repaired. Passwords are always left to people.</small></div>
<div class=card id=res style=display:none></div>

<details class=card><summary>Manual controls (run one step yourself)</summary>
<p><button class=g onclick="go('workflow')">Scan workflow only</button><button class=g onclick="go('log')">Diagnose failed run only</button></p>
<p>Project folder (mounted at /repo; see workspace/README.txt) - verify command: <input type=text id=verify value="python -m unittest discover -s tests" size=40>
<button class=g onclick=runCI()>1. Run the project's tests</button><button class=g onclick=healIt()>2. Diagnose &amp; self-heal</button>
<label><input type=checkbox id=writefix checked> write the fix into the folder</label></p><div id=heal></div></details>

<div class=card><b>Incidents</b> <small>(every failure or attack gets a written report: what happened, what the agent did, what a person must do)</small>
<p><button class=g onclick="sim('network')">Simulate: network failure</button><button class=g onclick="sim('tests')">Simulate: test failure</button><button class=g onclick="sim('attack')">Simulate: attack</button> <small>(uses a stand-in for GitHub)</small></p>
<div id=incs></div><div id=incdetail></div></div>
<div class=card><b>Admin approval</b> <small>(attacks are blocked at once with no approval; the Admin approves critical changes such as revoking an exposed secret)</small>
<p>Admin name <input type=text id=adminname value=admin size=10> Admin key <input type=password id=adminkey size=14></p><div id=appr></div></div>
<div class=card><b>Email notifications</b> <small>(one email per incident; a copy is always saved)</small><div id=mails></div></div></main>
<script>
const $=id=>document.getElementById(id),esc=s=>String(s??'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
let curName='pasted-workflow.yml',since='';
async function newSession(){since=(await api('/api/now')).now;clearAll();$('incs').innerHTML='';$('appr').innerHTML='';$('mails').innerHTML=''}
async function api(p,b){if(!b&&since&&/^\/api\/(incidents|approvals|outbox)$/.test(p))p+='?since='+encodeURIComponent(since);const r=await fetch(p,b?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}:{});return r.json()}
async function status(){const s=await api('/api/status');$('llm').className='pill '+(s.llm_key?'ok':'bad');$('llm').textContent=s.llm_key?'CONNECTED (key found, model '+s.model+')':'NOT CONNECTED (rules only)';}
async function testLLM(){$('llmmsg').textContent='Calling the LLM...';const r=await api('/api/llm-check');$('llmmsg').textContent=(r.ok?'OK: ':'FAILED: ')+r.message;$('llm').className='pill '+(r.ok?'ok':'bad');}
const DEC={blocked:['bad','BLOCKED - the pipeline must not run'],hardened:['ok','FIXED - weak workflow hardened'],allowed:['ok','ALLOWED - nothing wrong found'],
 review:['mid','REVIEW - risky pattern, not an attack'],healed:['ok','HEALED - fixed and verified'],'fix-proposed':['mid','FIX PREPARED - a person reviews the pull request'],retry:['mid','RE-RUN STARTED - waiting for the result'],'needs-human':['bad','NEEDS A PERSON - see the checklist']};
async function auto(){await newSession();const t=$('txt').value;if(!t.trim()){$('res').style.display='block';$('res').textContent='Paste or drop a workflow or a failed-run log first.';return}
 $('res').style.display='block';$('res').textContent='Scanning and resolving...';
 const r=await api('/api/autopilot',{text:t,name:curName,ai:$('useai').checked,verify:$('verify').value});renderAuto(r);incs();appr();mails()}
async function autoProject(){await newSession();$('res').style.display='block';$('res').textContent='Running the project tests...';const c=await api('/api/project-ci',{verify:$('verify').value});
 if(c.error){$('res').textContent=c.error;return}if(c.ok){$('res').innerHTML='<div class="banner ok">Tests PASSED - nothing to heal</div>';return}
 $('txt').value=c.output;$('res').textContent='Tests failed. Diagnosing and repairing...';
 const r=await api('/api/autopilot',{text:c.output,name:'project-tests.log',ai:$('useai').checked,verify:$('verify').value});renderAuto(r);incs();appr();mails();
 const a=await api('/api/project-ci',{verify:$('verify').value});$('res').innerHTML+='<p><span class="pill '+(a.ok?'ok':'bad')+'">Project tests after the agent: '+(a.ok?'PASSED':'still failing')+'</span></p>'}
function renderAuto(r){if(r.error){$('res').textContent=r.error;return}const d=DEC[r.decision]||['mid',r.decision];
 let h=`<div class="banner ${d[0]}">${esc(d[1])}${r.incident&&r.incident.simulated?' <small>(SIMULATED GitHub: set GITHUB_TOKEN to act on your real pipeline)</small>':''}</div>`;
 if(r.kind=='workflow'&&r.findings&&r.findings.length)h+='<b>Findings</b><ul>'+r.findings.slice(0,8).map(f=>`<li><b>${esc(f.severity)}</b> ${esc(f.rule)} line ${f.line}: ${esc(f.message)}</li>`).join('')+'</ul>';
 if(r.ai)h+=`<p><b>LLM review:</b> ${r.ai.error?esc(r.ai.error):esc(r.ai.verdict)+' - '+esc((r.ai.reasons||[]).join('; '))}</p>`;
 if(r.diff)h+='<b>Fixed workflow (diff)</b><pre>'+esc(r.diff)+'</pre><button class=g onclick="copyFixed()">Copy fixed workflow</button>';
 window._fixed=r.fixed_text||'';
 if(r.markdown)h+='<b>Incident report</b><pre>'+esc(r.markdown)+'</pre>';
 if(r.usage)h+='<small>'+esc(r.usage)+'</small>';$('res').innerHTML=h}
function clearAll(){$('res').innerHTML='';$('res').style.display='none';$('heal').innerHTML='';$('incdetail').innerHTML=''}
function copyFixed(){navigator.clipboard&&navigator.clipboard.writeText(window._fixed||'')}
async function go(kind){const t=$('txt').value;if(!t.trim())return;$('res').style.display='block';$('res').innerHTML='Working...';
 const r=await api(kind=='workflow'?'/api/scan':'/api/log',{text:t,ai:$('useai').checked});$('res').innerHTML=kind=='workflow'?showWf(r):showLog(r);}
function showWf(r){const c=r.verdict=='none'||r.verdict=='info'?'ok':(r.verdict=='medium'||r.verdict=='low'?'mid':'bad');
 let h=`<b>Verdict:</b> <span class="pill ${c}">${esc(r.verdict).toUpperCase()}</span>`;
 if(r.ai)h+=`<p><b>LLM review:</b> ${r.ai.error?esc(r.ai.error):esc(r.ai.verdict)+' - '+esc((r.ai.reasons||[]).join('; '))}</p>`;
 h+='<ul>'+r.findings.map(f=>`<li><b>${esc(f.severity)}</b> ${esc(f.rule)} line ${f.line}: ${esc(f.message)}</li>`).join('')+'</ul>';
 const b=r.blast_radius;h+=`<p><b>Blast radius:</b> secrets: ${b.all_secrets_exposed?'ALL':esc(b.secrets.join(', ')||'none named')}; write perms: ${esc(b.write_permissions.join(', ')||'none')}</p>`;return h}
function showLog(r){const s=r.summary;let h=`<b>Diagnosis:</b> <span class="pill ${r.security_suspected?'bad':'ok'}">${esc(s.category)}</span> confidence ${Math.round(s.confidence*100)}% (${esc(s.source)})
 <p>${esc(s.root_cause)}</p><p><b>Where:</b> step ${esc(s.step||'?')}, log line ${s.line_no}</p>`;
 if(!s.verified)h+='<p><span class="pill mid">UNVERIFIED</span> no log line supports this - hypothesis only</p>';
 if(r.security_suspected)h+='<p><span class="pill bad">SECURITY</span> '+esc(r.security_reasons.join('; '))+' - not retrying</p>';else if(r.transient)h+='<p>Safe to auto-retry.</p>';
 h+='<b>Evidence (verified in log)</b><pre>'+esc(s.evidence.join('\n'))+'</pre><b>Fix</b><ol>'+s.fix_steps.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ol>';
 if(r.usage)h+='<small>'+esc(r.usage)+'</small>';return h}
function diffHtml(d){return d?'<pre>'+esc(d)+'</pre>':''}
async function runCI(){$('heal').textContent='Running the tests...';const r=await api('/api/project-ci',{verify:$('verify').value});if(r.error){$('heal').textContent=r.error;return}
 $('txt').value=r.output;$('heal').innerHTML=(r.ok?'<span class="pill ok">tests PASSED</span> nothing to heal':'<span class="pill bad">tests FAILED</span> the log is in the box above - now click "Diagnose &amp; self-heal"')}
async function healIt(){const t=$('txt').value;if(!t.trim()){$('heal').textContent='Click "Run the project tests" first (or paste a failed log above).';return}
 $('heal').textContent='Agent working: diagnose, patch, verify...';const r=await api('/api/heal',{text:t,verify:$('verify').value,apply:$('writefix').checked,ai:$('useai').checked});
 if(r.error){$('heal').textContent=r.error;return}const h=r.heal,ok=h.status=='healed';
 $('heal').innerHTML=`<p><span class="pill mid">Diagnosis</span> ${esc(r.diagnosis.category)}: ${esc(r.diagnosis.root_cause)}</p><p><span class="pill ${ok?'ok':'mid'}">Self-heal: ${esc(h.status)}</span> ${esc(h.why||h.reason||'')}${r.rolled_back?' <b>(failed attempt rolled back)</b>':''}</p>${diffHtml(h.diff)}`+
 (r.after?`<p><span class="pill ${r.after.ok?'ok':'bad'}">Tests after repair: ${r.after.ok?'PASSED':'FAILED'}</span></p>`:'')+(r.usage?'<small>'+esc(r.usage)+'</small>':'')}
async function appr(){const a=await api('/api/approvals');$('appr').innerHTML=a.items.length?a.items.slice(0,8).map(i=>{return `<p>${i.tool=='revoke_secret'?'Revoke exposed secret':esc(i.tool)} <b>${esc(i.args.name||i.args.file||'')}</b> ${i.args.incident?'('+esc(i.args.incident)+')':''} - <b>${i.status}</b> ${i.status=='pending'?`<button onclick="dec('${i.id}',true)">Admin: Approve</button><button class=g onclick="dec('${i.id}',false)">Reject</button>`:''}${i.result?' <small>'+esc(i.result.status)+'</small>':''}</p>`}).join(''):'<p>Nothing waiting for the Admin.</p>'}
async function dec(id,ok){const r=await api('/api/approvals/decide',{id,approve:ok,by:$('adminname').value,admin_key:$('adminkey').value});if(r.error)$('incdetail').textContent='Admin action refused: '+r.error;appr();incs();mails()}
const SEVC={critical:'bad',high:'bad',medium:'mid',low:'ok'};
async function incs(){const a=await api('/api/incidents');$('incs').innerHTML=a.items.length?a.items.map(i=>`<p><span class="pill ${SEVC[i.severity]||'mid'}">${esc(i.severity)}</span> <b>${esc(i.id)}</b> ${esc(i.title)} - <span class="pill ${i.status=='auto-resolved'||i.status=='closed'?'ok':(i.status=='awaiting-admin'||i.status=='needs-human'?'bad':'mid')}">${esc(i.status)}</span> <button class=g onclick="showInc('${i.id}')">Open report</button>${i.block&&i.status!='closed'?`<button class=g onclick="rel('${i.id}')">Admin: release block</button>`:''}</p>`).join(''):'<p>No incidents yet.</p>'}
async function rel(id){const r=await api('/api/release-block',{incident:id,by:$('adminname').value,admin_key:$('adminkey').value});$('incdetail').textContent=r.error?'Admin action refused: '+r.error:'Block released: '+r.result.status;incs();mails()}
async function showInc(id){const r=await api('/api/incident?id='+encodeURIComponent(id));$('incdetail').innerHTML='<pre>'+esc(r.markdown||r.error)+'</pre>'}
async function sim(sc){await newSession();$('incdetail').textContent='Simulating a failure and letting the agent respond...';const r=await api('/api/simulate',{scenario:sc,ai:$('useai').checked});if(r.error){$('incdetail').textContent=r.error;return}
 incs();appr();mails();showInc(r.incident.id)}
async function mails(){const a=await api('/api/outbox');$('mails').innerHTML=a.items.length?a.items.map(m=>`<p><span class="pill ${m.status=='sent'?'ok':'mid'}">${esc(m.status)}</span> ${m.urgent?'<b>URGENT</b> ':''}${esc(m.subject)} <small>to: ${esc(m.to.join(', ')||'(none configured)')}${m.status!='sent'?' - '+esc(m.detail):''}</small></p>`).join(''):'<p>No emails yet.</p>'}
async function loadSamples(){const s=await api('/api/samples');const groups={};Object.keys(s).forEach(k=>{(groups[s[k].group]=groups[s[k].group]||[]).push(k)});
 $('samples').innerHTML=Object.keys(groups).map(g=>`<p style="margin:6px 0"><b>${esc(g)}</b> <small>(${groups[g].length})</small><br>`+groups[g].map(k=>`<button class=g data-k="${esc(k)}">${esc(s[k].title)}</button>`).join('')+'</p>').join('');
 document.querySelectorAll('#samples button').forEach(b=>b.onclick=async()=>{await newSession();$('txt').value=s[b.dataset.k].text;curName=s[b.dataset.k].name})}
async function loadFile(f){await newSession();f.text().then(t=>{$('txt').value=t;curName=f.name})}
$('file').onchange=e=>{if(e.target.files[0])loadFile(e.target.files[0])};
$('drop').ondragover=e=>e.preventDefault();$('drop').ondrop=e=>{e.preventDefault();if(e.dataTransfer.files[0])loadFile(e.dataTransfer.files[0])};
status();appr();incs();mails();loadSamples();
</script>"""
