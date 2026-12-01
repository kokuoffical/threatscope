// ThreatScope — Cyber Threat Intelligence & SOC Analysis Platform
// Zero-dependency Node.js server (Node 18+). Railway-ready: uses process.env.PORT.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const PORT = process.env.PORT || 8080;
const PUBLIC = path.join(__dirname, 'public');
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'application/javascript', '.json': 'application/json', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };

function sendJSON(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
  res.end(body);
}
async function fetchJSON(url, opts = {}, timeoutMs = 12000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(url, { ...opts, signal: ctrl.signal, headers: { 'User-Agent': 'ThreatScope/1.0 (college project)', ...(opts.headers || {}) } });
    if (!r.ok) throw new Error('Upstream ' + r.status);
    return await r.json();
  } finally { clearTimeout(t); }
}
const DNS_TYPES = { A: 1, AAAA: 28, MX: 15, NS: 2, TXT: 16, CNAME: 5, SOA: 6 };
async function doh(name, type) {
  const data = await fetchJSON(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { Accept: 'application/dns-json' } }, 8000);
  return (data.Answer || []).map(a => a.data);
}
function cleanHost(input) {
  let h = String(input || '').trim().toLowerCase();
  h = h.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
  return h;
}
const isIP = s => /^\d{1,3}(\.\d{1,3}){3}$/.test(s);

async function handleRecon(req, res, q) {
  const input = cleanHost(q.get('target'));
  if (!input || !/^[a-z0-9.\-]+$/.test(input)) return sendJSON(res, 400, { error: 'Enter a valid domain or IPv4 address, e.g. google.com or 8.8.8.8' });
  const out = { target: input, kind: isIP(input) ? 'ip' : 'domain', dns: {}, ips: [], geo: null, rdap: null, errors: [] };
  if (!isIP(input)) {
    for (const t of Object.keys(DNS_TYPES)) {
      try { const recs = await doh(input, t); if (recs.length) out.dns[t] = recs; } catch (e) { out.errors.push('DNS ' + t + ' lookup failed'); }
    }
    out.ips = out.dns.A || [];
    try {
      const r = await fetchJSON(`https://rdap.org/domain/${encodeURIComponent(input)}`, {}, 8000);
      out.rdap = { registrar: (r.entities || []).map(e => (e.vcardArray && e.vcardArray[1] || []).filter(v => v[0] === 'fn').map(v => v[3])).flat()[0] || null,
        events: Object.fromEntries((r.events || []).map(e => [e.eventAction, e.eventDate])), status: r.status || [], nameservers: (r.nameservers || []).map(n => n.ldhName) };
    } catch (e) { out.errors.push('RDAP/WHOIS lookup failed'); }
  } else { out.ips = [input]; }
  const ip = out.ips[0];
  if (ip) {
    try { const g = await fetchJSON(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, {}, 8000);
      out.geo = { ip, city: g.city || null, region: g.region || null, country: g.country_name || null, org: g.org || null, asn: g.asn || null, timezone: g.timezone || null, latitude: g.latitude || null, longitude: g.longitude || null };
    } catch (e) { out.errors.push('IP geolocation failed'); }
  }
  sendJSON(res, 200, out);
}

async function handleCVE(req, res, q) {
  const keyword = (q.get('keyword') || '').trim().slice(0, 60);
  const now = Date.now(), start = new Date(now - 120 * 864e5).toISOString().split('.')[0] + '.000';
  const end = new Date(now).toISOString().split('.')[0] + '.000';
  let url = `https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20&pubStartDate=${start}&pubEndDate=${end}`;
  if (keyword) {
    // NVD returns oldest first — first ask for the total count, then fetch the LAST page (newest CVEs).
    try {
      const probe = await fetchJSON(`https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1&keywordSearch=${encodeURIComponent(keyword)}`, process.env.NVD_API_KEY ? { headers: { apiKey: process.env.NVD_API_KEY } } : {}, 15000);
      const startIndex = Math.max(0, (probe.totalResults || 20) - 20);
      url = `https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20&keywordSearch=${encodeURIComponent(keyword)}&startIndex=${startIndex}`;
    } catch (e) { url = `https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20&keywordSearch=${encodeURIComponent(keyword)}`; }
  }
  try {
    const data = await fetchJSON(url, process.env.NVD_API_KEY ? { headers: { apiKey: process.env.NVD_API_KEY } } : {}, 25000);
    const items = (data.vulnerabilities || []).map(v => {
      const c = v.cve; const m = c.metrics || {};
      const metric = (m.cvssMetricV31 && m.cvssMetricV31[0]) || (m.cvssMetricV30 && m.cvssMetricV30[0]) || (m.cvssMetricV2 && m.cvssMetricV2[0]) || null;
      return { id: c.id, published: c.published, modified: c.lastModified,
        description: ((c.descriptions || []).find(d => d.lang === 'en') || {}).value || '',
        score: metric ? metric.cvssData.baseScore : null, severity: metric ? (metric.cvssData.baseSeverity || metric.baseSeverity || 'UNKNOWN') : 'UNKNOWN',
        weaknesses: (c.weaknesses || []).map(w => ((w.description || []).find(d => d.lang === 'en') || {}).value).filter(Boolean) };
    });
    items.sort((a, b) => String(b.published).localeCompare(String(a.published)));
    sendJSON(res, 200, { total: data.totalResults || items.length, items, source: 'NVD (National Vulnerability Database)', live: true });
  } catch (e) {
    // Fallback sample data so the demo never breaks in class if NVD rate-limits.
    sendJSON(res, 200, { total: 3, live: false, source: 'Cached sample (NVD temporarily unavailable)', items: [
      { id: 'CVE-SAMPLE-01', published: new Date().toISOString(), description: 'Sample critical remote code execution vulnerability. Live NVD feed will appear here when the upstream API responds.', score: 9.8, severity: 'CRITICAL', weaknesses: ['CWE-79'] },
      { id: 'CVE-SAMPLE-02', published: new Date().toISOString(), description: 'Sample high-severity privilege escalation vulnerability.', score: 7.5, severity: 'HIGH', weaknesses: ['CWE-269'] },
      { id: 'CVE-SAMPLE-03', published: new Date().toISOString(), description: 'Sample medium-severity cross-site scripting vulnerability.', score: 6.1, severity: 'MEDIUM', weaknesses: ['CWE-79'] } ] });
  }
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  try {
    if (u.pathname === '/api/health') return sendJSON(res, 200, { status: 'ok', app: 'ThreatScope', time: new Date().toISOString() });
    if (u.pathname === '/api/recon') return await handleRecon(req, res, u.searchParams);
    if (u.pathname === '/api/cve') return await handleCVE(req, res, u.searchParams);
    if (u.pathname.startsWith('/api/')) return sendJSON(res, 404, { error: 'Unknown API route' });
    let file = u.pathname === '/' ? '/index.html' : u.pathname;
    const fp = path.join(PUBLIC, path.normalize(file).replace(/^(\.\.[\/\\])+/, ''));
    if (!fp.startsWith(PUBLIC) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(fp)] || 'application/octet-stream' });
    fs.createReadStream(fp).pipe(res);
  } catch (e) { sendJSON(res, 500, { error: 'Server error: ' + e.message }); }
});
server.listen(PORT, '0.0.0.0', () => console.log(`ThreatScope running on port ${PORT}`));
