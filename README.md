# Secure-Nex – Web Vulnerability Scanner

Static front-end + one Netlify serverless function. Scans: security headers, TLS cert/protocol, cookie flags, exposed `.git`/`.env`, outdated server/JS-library versions, and 17 common TCP ports.

## Deploy on Netlify
1. Push this folder to GitHub.
2. Import in Netlify — publish dir `public`, functions dir `netlify/functions` (already set in `netlify.toml`).
3. Deploy.

## Notes
- Only scan targets you own or have written permission to test.
- Private/internal IPs are blocked (SSRF guard); 5 scans/min/IP best-effort limit.
- Version checks use a small built-in baseline; extend `OUTDATED` / `JS_LIBS` in `lib.js` or plug in the NVD API.
- No dependencies — uses Node.js built-ins only (`net`, `dns`, `tls`).
- Port scanning runs from Netlify's IPs; some hosts may block outbound TCP.
