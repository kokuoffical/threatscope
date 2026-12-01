# ThreatScope — Cyber Threat Intelligence & SOC Analysis Platform

A BCA project by **Rahul Kumar Singh** (Roll No. 202410101390014), BCA 5th Semester,
Shri Ramswaroop Memorial University (SRMU), Lucknow · Academic Session 2026–2027.

## What it does
1. **Recon Engine** — live DNS records (Cloudflare DNS-over-HTTPS), WHOIS/RDAP and IP
   geolocation for any domain or IP address.
2. **CVE Intelligence** — live vulnerability search/browse from the official
   NVD (National Vulnerability Database) with CVSS severity scores.
3. **SIEM Log Analyzer** — upload or paste a server log; ThreatScope detects
   brute-force attacks, SQL injection, XSS, path traversal and scanner probing,
   ranks attacker IPs by threat score, and exports an incident report (JSON).
4. **SOC Dashboard** — platform overview and live server status.

## Tech
- Node.js (18+, **zero dependencies** — no `npm install` failures possible)
- Vanilla HTML/CSS/JS frontend, Node `http` server, public security APIs

## Run locally
```bash
node server.js
# open http://localhost:8080
```

## Deploy on Railway (from GitHub)
1. Push this repo to GitHub.
2. Railway → New Project → Deploy from GitHub repo → select this repo.
3. Railway auto-detects Node, reads `railway.json` / `Procfile`, and runs `node server.js`.
   No environment variables are required. (Optional: `NVD_API_KEY` raises NVD rate limits.)
4. Railway → Settings → Networking → Generate Domain to get your live public URL.

The server listens on `process.env.PORT`, as Railway requires.

## Note
For education only: recon uses public data; the log analyzer runs on logs you own/provide.
