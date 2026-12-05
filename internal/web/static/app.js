async function j(method, path, body){
  const r = await fetch(path, {method, headers:{'Content-Type':'application/json'}, body: body?JSON.stringify(body):undefined});
  const t = await r.text(); let d; try{d=JSON.parse(t)}catch(e){d={raw:t}}
  return {status:r.status, data:d};
}
function show(id){ document.querySelectorAll('.pane').forEach(p=>p.classList.add('hidden')); document.getElementById(id).classList.remove('hidden');
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active')); event.target.classList.add('active'); if(id==='platform') loadPlatform(); if(id==='user') loadUser(); if(id==='approvals') loadApprovals(); if(id==='demo') loadAdapters(); }
async function devLogin(){ const email=document.getElementById('email').value; const r=await j('POST','/auth/dev-login',{email}); if(r.status===200){document.getElementById('who').textContent='Logged in: '+r.data.user.email+' ('+r.data.user.role+')'; loadPlatform(); loadUser();} else alert(JSON.stringify(r.data)); }
async function logout(){ await j('POST','/auth/logout'); document.getElementById('who').textContent='Not logged in'; }
async function loadPlatform(){
  const t=await j('GET','/v1/tenants'); document.getElementById('tenants').innerHTML=(t.data.tenants||[]).map(x=>`<div>${x.name} <code>${x.id}</code></div>`).join('')||'—';
  const p=await j('GET','/v1/policies'); document.getElementById('policies').innerHTML=(p.data.policies||[]).map(x=>`<div>${x.name}: tools=${(x.allowed_tools||[]).join(',')} hosts=${(x.allowed_hosts||[]).join(',')}</div>`).join('')||'—';
  const a=await j('GET','/v1/agents'); document.getElementById('agents').innerHTML=(a.data.agents||[]).map(x=>`<div>${x.name} <code>${x.spiffe_id}</code> ${x.suspended?'SUSPENDED':''}</div>`).join('')||'—';
  loadAudit();
}
async function loadAudit(){ const a=await j('GET','/v1/audit'); document.getElementById('audit').textContent=JSON.stringify(a.data.audit||[],null,2).slice(0,6000); const m=document.getElementById('my-activity'); if(m) m.textContent=document.getElementById('audit').textContent; }
async function loadUser(){
  const g=await j('GET','/v1/grants'); document.getElementById('grants').innerHTML=(g.data.grants||[]).map(x=>`<div>${x.permission_set} → ${(x.services||[]).join(',')} ${x.revoked?'REVOKED':''} <code>${x.id}</code></div>`).join('')||'—';
  document.getElementById('ex-grant').value=(g.data.grants||[])[0]?.id||'';
  const a=await j('GET','/v1/agents'); document.getElementById('grant-agent').innerHTML=(a.data.agents||[]).map(x=>`<option value="${x.id}">${x.name}</option>`).join('');
  const c=await j('GET','/v1/connections'); document.getElementById('conns').innerHTML=(c.data.connections||[]).map(x=>`<div>${x.provider} <code>${x.id}</code> scopes=${(x.scopes||[]).join(',')}</div>`).join('')||'— (none — connect a demo account)';
}
async function loadApprovals(){
  const a=await j('GET','/v1/approvals?status=pending');
  const list=(a.data.approvals||[]);
  document.getElementById('approvals-list').innerHTML=list.map(x=>{
    const args=Object.entries(x.arguments||{}).map(([k,v])=>`${k}=${v}`).join(', ');
    const votes=(x.decisions||[]).map(d=>`${d.approver_email} (${d.decision})`).join(', ')||'none yet';
    return `<div class="card"><h3>${x.tool} <span class="tag">${x.action_class}</span> <span class="tag">${x.status}</span></h3>
    <div>Agent <code>${x.agent_id}</code> · grant <code>${x.grant_id}</code> · session <code>${x.session_id}</code></div>
    <div>Destination: <code>${x.destination}</code></div>
    <div>Arguments: <code>${args||'—'}</code></div>
    <div>Session history: ${x.session_history||'—'}</div>
    <div>Reason: ${x.reason||'—'} · expires ${x.expires_at}</div>
    <div>Approvals: ${votes} — ${x.decisions?x.decisions.length:0} of ${x.approvals_needed}</div>
    <button onclick="decideApproval('${x.id}',true)">Approve</button>
    <button onclick="decideApproval('${x.id}',false)">Deny</button></div>`;
  }).join('')||'— no pending approvals';
}
async function decideApproval(id, approve){
  const r=await j('POST',`/v1/approvals/${id}/${approve?'approve':'deny'}`, approve?null:{reason:'denied from UI'});
  if(r.status!==200) alert(r.status+': '+JSON.stringify(r.data)); else loadApprovals();
}
async function loadAdapters(){ const a=await j('GET','/v1/adapters'); document.getElementById('adapters').innerHTML=(a.data.adapters||[]).map(x=>`<div><b>${x.runtime}</b>: ${x.isolation}<br>egress: ${x.egress_control}; attestation: ${x.attestation}; bypass: ${x.bypass_risk}</div>`).join(''); }
async function createTenant(){ const n=document.getElementById('tn-name').value; const r=await j('POST','/v1/tenants',{name:n,slug:n.toLowerCase().replace(/\s+/g,'-')}); alert(r.status+': '+JSON.stringify(r.data)); loadPlatform(); }
async function createPolicy(){ const r=await j('POST','/v1/policies',{name:'policy-'+Date.now(),allowed_tools:[document.getElementById('pol-tool').value||'http.fetch'],allowed_hosts:[document.getElementById('pol-host').value||'api.github.com'],high_impact_tools:['email.send','money.spend','repo.delete'],max_calls_per_session:100}); alert(r.status+': '+JSON.stringify(r.data)); loadPlatform(); }
async function createGrant(){ const r=await j('POST','/v1/grants',{agent_id:document.getElementById('grant-agent').value,permission_set:document.getElementById('grant-ps').value||'Read GitHub issues',permissions:['repo:read'],services:[document.getElementById('grant-svc').value||'api.github.com'],expires_in_days:90}); alert(r.status+': '+JSON.stringify(r.data)); loadUser(); }
async function createConn(){ const r=await j('POST','/v1/connections',{provider:document.getElementById('conn-prov').value,refresh_token:document.getElementById('conn-rt').value||'demo-refresh-token',scopes:['read']}); alert(r.status+': '+JSON.stringify(r.data)); loadUser(); }
async function revoke(){ const r=await j('POST','/v1/revoke',{kind:document.getElementById('rev-kind').value,id:document.getElementById('rev-id').value,reason:document.getElementById('rev-reason').value||'revoked from UI'}); document.getElementById('rev-out').textContent=r.status+': '+JSON.stringify(r.data); loadAudit(); }
async function doExchange(){ const r=await j('POST','/v1/exchange',{grant_id:document.getElementById('ex-grant').value,audience:document.getElementById('ex-aud').value,tool:document.getElementById('ex-tool').value}); document.getElementById('demo-out').textContent=JSON.stringify(r,null,2); }
async function doGateway(){ const r=await j('POST','/v1/gateway/call',{grant_id:document.getElementById('ex-grant').value,audience:document.getElementById('ex-aud').value,tool:document.getElementById('ex-tool').value,method:'GET',url:document.getElementById('ex-url').value,placeholder:'oa_cred_demo_xxx'}); document.getElementById('demo-out').textContent=JSON.stringify(r,null,2).slice(0,4000); }
async function sandboxCreate(){ const r=await j('POST','/v1/sandbox/create',{adapter:'local',image:'demo:latest'}); document.getElementById('sb-out').textContent=JSON.stringify(r,null,2); }
fetch('/healthz').then(r=>r.json()).then(d=>{document.getElementById('mode').textContent='mode='+d.mode+' · '+d.version});
fetch('/v1/local/status').then(r=>r.json()).then(d=>{document.getElementById('mode').textContent+=' · keychain: '+d.keychain_backend});
loadPlatform();
