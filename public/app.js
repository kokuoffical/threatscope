// ThreatScope frontend
const $ = s => document.querySelector(s);
function goTab(name){
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.navbtn').forEach(b=>b.classList.toggle('active', b.dataset.tab===name));
  $('#tab-'+name).classList.add('active');
}
document.querySelectorAll('.navbtn').forEach(b=>b.onclick=()=>goTab(b.dataset.tab));
const esc = s => String(s==null?'':s).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

fetch('/api/health').then(r=>r.json()).then(d=>{ $('#health').innerHTML = '🟢 Server online · '+esc(d.app)+' · '+esc(d.time); }).catch(()=>{ $('#health').textContent='🔴 Server unreachable'; });

// ---------- RECON ----------
$('#reconBtn').onclick = async () => {
  const target = $('#reconInput').value.trim();
  const st = $('#reconStatus'), out = $('#reconResult');
  st.textContent = 'Running live recon on '+target+' … (DNS + WHOIS + geolocation)'; out.innerHTML='';
  try {
    const r = await fetch('/api/recon?target='+encodeURIComponent(target));
    const d = await r.json();
    if (!r.ok) throw new Error(d.error||'Recon failed');
    st.textContent = 'Recon complete for '+d.target;
    let html = '<div class="kv">';
    html += `<div><b>Target / Type</b>${esc(d.target)} (${esc(d.kind)})</div>`;
    if (d.geo) html += `<div><b>Location</b>${esc([d.geo.city,d.geo.region,d.geo.country].filter(Boolean).join(', ')||'—')}</div><div><b>ISP / Organisation</b>${esc(d.geo.org||'—')}</div><div><b>ASN / Timezone</b>${esc(d.geo.asn||'—')} · ${esc(d.geo.timezone||'—')}</div>`;
    if (d.rdap) html += `<div><b>Registrar</b>${esc(d.rdap.registrar||'—')}</div><div><b>Registered</b>${esc((d.rdap.events&&d.rdap.events.registration)||'—')}</div><div><b>Status</b>${esc((d.rdap.status||[]).join(', ')||'—')}</div>`;
    html += '</div>';
    const types = Object.keys(d.dns||{});
    if (types.length){
      html += '<h2>DNS Records (live)</h2><table><tr><th>Type</th><th>Records</th></tr>' +
        types.map(t=>`<tr><td><b>${esc(t)}</b></td><td>${d.dns[t].map(esc).join('<br>')}</td></tr>`).join('') + '</table>';
    }
    if (d.geo && d.geo.latitude) html += `<p>📍 Approx. server location: <a target="_blank" rel="noopener" href="https://www.google.com/maps?q=${d.geo.latitude},${d.geo.longitude}">View on map (${d.geo.latitude}, ${d.geo.longitude})</a></p>`;
    if (d.errors && d.errors.length) html += '<p class="status">Notes: '+d.errors.map(esc).join(' · ')+'</p>';
    out.innerHTML = html || '<p>No data returned.</p>';
  } catch(e){ st.textContent = '❌ '+e.message; }
};
$('#reconInput').addEventListener('keydown', e=>{ if(e.key==='Enter') $('#reconBtn').click(); });

// ---------- CVE ----------
async function loadCVE(){
  const kw = $('#cveInput').value.trim();
  const st = $('#cveStatus'), out = $('#cveResult'), bars = $('#cveBars');
  st.textContent = 'Fetching live CVEs from NVD… (first load can take ~15 seconds)'; out.innerHTML=''; bars.innerHTML='';
  try {
    const r = await fetch('/api/cve'+(kw?('?keyword='+encodeURIComponent(kw)):''));
    const d = await r.json();
    st.textContent = (d.live?'🟢 Live':'🟡 ')+' · Source: '+d.source+' · '+d.total+' result(s) found';
    const counts = {}; d.items.forEach(i=>counts[i.severity]=(counts[i.severity]||0)+1);
    const max = Math.max(1, ...Object.values(counts));
    bars.innerHTML = '<div class="panel"><h2>Severity Breakdown (this page)</h2>' +
      Object.entries(counts).map(([k,v])=>`<div class="bar-row"><label>${esc(k)}</label><div class="bar ${k==='CRITICAL'?'red':k==='HIGH'?'orange':k==='MEDIUM'?'amber':''}" style="width:${Math.round(v/max*60)}%"></div><span>${v}</span></div>`).join('') + '</div>';
    out.innerHTML = d.items.map(i=>`<div class="panel" style="margin-top:12px"><h3>${esc(i.id)} <span class="sev-${esc(i.severity)}">${esc(i.severity)}${i.score!=null?(' · CVSS '+i.score):''}</span></h3><p style="color:#a9c2e2;font-size:13px">Published: ${esc((i.published||'').slice(0,10))}${i.weaknesses&&i.weaknesses.length?(' · '+i.weaknesses.map(esc).join(', ')):''}</p><p>${esc(i.description)}</p></div>`).join('') || '<p>No CVEs found for that search.</p>';
  } catch(e){ st.textContent='❌ '+e.message; }
}
$('#cveBtn').onclick = loadCVE;
$('#cveInput').addEventListener('keydown', e=>{ if(e.key==='Enter') loadCVE(); });

// ---------- SIEM LOG ANALYZER ----------
const SAMPLE_LOG = [
'203.0.113.45 - - [30/Nov/2026:10:01:12 +0530] "GET /index.html HTTP/1.1" 200 2314 "-" "Mozilla/5.0"',
'198.51.100.23 - - [30/Nov/2026:10:02:03 +0530] "GET /products HTTP/1.1" 200 5310 "-" "Mozilla/5.0"',
'185.220.101.4 - - [30/Nov/2026:10:03:44 +0530] "POST /login HTTP/1.1" 401 512 "-" "curl/7.81.0"',
'185.220.101.4 - - [30/Nov/2026:10:03:46 +0530] "POST /login HTTP/1.1" 401 512 "-" "curl/7.81.0"',
'185.220.101.4 - - [30/Nov/2026:10:03:48 +0530] "POST /login HTTP/1.1" 401 512 "-" "curl/7.81.0"',
'185.220.101.4 - - [30/Nov/2026:10:03:51 +0530] "POST /login HTTP/1.1" 401 512 "-" "curl/7.81.0"',
'185.220.101.4 - - [30/Nov/2026:10:03:55 +0530] "POST /login HTTP/1.1" 401 512 "-" "curl/7.81.0"',
'185.220.101.4 - - [30/Nov/2026:10:03:59 +0530] "POST /login HTTP/1.1" 401 512 "-" "curl/7.81.0"',
'185.220.101.4 - - [30/Nov/2026:10:04:02 +0530] "POST /login HTTP/1.1" 401 512 "-" "curl/7.81.0"',
'185.220.101.4 - - [30/Nov/2026:10:04:05 +0530] "POST /login HTTP/1.1" 401 512 "-" "curl/7.81.0"',
'45.148.10.92 - - [30/Nov/2026:10:05:11 +0530] "GET /item?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 403 298 "-" "sqlmap/1.7"',
'45.148.10.92 - - [30/Nov/2026:10:05:19 +0530] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 301 "-" "Mozilla/5.0"',
'91.240.118.7 - - [30/Nov/2026:10:06:01 +0530] "GET /.env HTTP/1.1" 404 210 "-" "Nikto/2.5"',
'91.240.118.7 - - [30/Nov/2026:10:06:02 +0530] "GET /wp-admin HTTP/1.1" 404 210 "-" "Nikto/2.5"',
'91.240.118.7 - - [30/Nov/2026:10:06:03 +0530] "GET /phpmyadmin HTTP/1.1" 404 210 "-" "Nikto/2.5"',
'91.240.118.7 - - [30/Nov/2026:10:06:04 +0530] "GET /.git/config HTTP/1.1" 404 210 "-" "Nikto/2.5"',
'91.240.118.7 - - [30/Nov/2026:10:06:05 +0530] "GET /admin/config.php HTTP/1.1" 404 210 "-" "Nikto/2.5"',
'203.0.113.45 - - [30/Nov/2026:10:07:30 +0530] "GET /about HTTP/1.1" 200 1890 "-" "Mozilla/5.0"',
'192.0.2.77 - - [30/Nov/2026:10:08:14 +0530] "GET /../../etc/passwd HTTP/1.1" 400 226 "-" "Mozilla/5.0"'
].join('\n');

$('#sampleBtn').onclick = () => { $('#logText').value = SAMPLE_LOG; analyzeLog(SAMPLE_LOG); };
$('#logFile').addEventListener('change', e => { const f = e.target.files[0]; if(!f) return; const rd = new FileReader(); rd.onload = ()=>{ $('#logText').value = rd.result; analyzeLog(String(rd.result)); }; rd.readAsText(f); });
$('#analyzeBtn').onclick = () => analyzeLog($('#logText').value);

const PATTERNS = [
  { name:'SQL Injection Attempt', cls:'', re:/(union\s+select|or\s+1\s*=\s*1|'\s*or\s*'|drop\s+table|information_schema)/i, score:40 },
  { name:'XSS Attempt', cls:'', re:/(<script|%3cscript|onerror\s*=|alert\s*\()/i, score:35 },
  { name:'Path Traversal Attempt', cls:'med', re:/(\.\.\/\.\.|\.\.\\|etc\/passwd)/i, score:35 },
  { name:'Sensitive File / Scanner Probing', cls:'med', re:/(\/\.env|\/\.git|\/wp-admin|\/phpmyadmin|nikto|sqlmap|nmap|masscan)/i, score:25 },
  { name:'Failed Login (401/403)', cls:'low', re:/"\s(401|403)\s/, score:8 },
];
function analyzeLog(text){
  const st = $('#siemStatus'), out = $('#siemResult');
  const lines = String(text||'').split('\n').filter(l=>l.trim());
  if(!lines.length){ st.textContent='Paste a log, upload a file, or load the sample first.'; return; }
  const perIP = {}, alerts = []; let hits = 0;
  lines.forEach(line=>{
    const m = line.match(/(\d{1,3}(?:\.\d{1,3}){3})/); const ip = m?m[1]:'unknown';
    perIP[ip] = perIP[ip] || { ip, total:0, failed:0, score:0, types:new Set() };
    perIP[ip].total++;
    PATTERNS.forEach(p=>{ if(p.re.test(line)){ hits++; perIP[ip].score += p.score; perIP[ip].types.add(p.name); if(p.name.includes('Failed')) perIP[ip].failed++;
      if(p.score>=25) alerts.push({ ip, type:p.name, cls:p.cls, line:line.slice(0,180) }); } });
  });
  // Brute force: 5+ failed logins from one IP
  Object.values(perIP).forEach(r=>{ if(r.failed>=5){ r.score += 50; r.types.add('Brute Force Attack'); alerts.unshift({ ip:r.ip, type:'Brute Force Attack — '+r.failed+' failed logins', cls:'', line:'Multiple failed authentication attempts from a single IP in a short window.' }); } });
  const ranked = Object.values(perIP).sort((a,b)=>b.score-a.score);
  const maxScore = Math.max(10, ...ranked.map(r=>r.score));
  st.textContent = `Analyzed ${lines.length} log lines · ${hits} suspicious events · ${ranked.filter(r=>r.score>0).length} suspicious IP(s)`;
  let html = '<div class="panel"><h2>Top Suspicious IPs (by Threat Score)</h2><table><tr><th>IP Address</th><th>Requests</th><th>Failed Logins</th><th>Attack Types</th><th>Threat Score</th></tr>';
  html += ranked.slice(0,10).map(r=>`<tr><td><b>${esc(r.ip)}</b></td><td>${r.total}</td><td>${r.failed}</td><td>${[...r.types].map(esc).join(', ')||'—'}</td><td><div class="bar-row"><div class="bar ${r.score>=70?'red':r.score>=35?'orange':'amber'}" style="width:${Math.max(4,Math.round(r.score/maxScore*160))}px"></div><b>${r.score}</b></div></td></tr>`).join('') + '</table></div>';
  html += '<div class="panel" style="margin-top:14px"><h2>Alerts</h2>' + (alerts.length ? alerts.slice(0,25).map(a=>`<div class="alert ${a.cls}"><b>${esc(a.type)}</b> · IP: ${esc(a.ip)}<br><code>${esc(a.line)}</code></div>`).join('') : '<p>✅ No attacks detected in this log.</p>') + '</div>';
  const report = { generated:new Date().toISOString(), totalLines:lines.length, suspiciousEvents:hits, topIPs:ranked.slice(0,10).map(r=>({ip:r.ip,requests:r.total,failedLogins:r.failed,threatScore:r.score,attackTypes:[...r.types]})), alerts:alerts.slice(0,50) };
  html += `<p style="margin-top:14px"><button class="primary" id="dlReport">⬇ Download Incident Report (JSON)</button></p>`;
  out.innerHTML = html;
  const btn = $('#dlReport'); if(btn) btn.onclick = ()=>{ const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'})); a.download='threatscope-incident-report.json'; a.click(); };
}
