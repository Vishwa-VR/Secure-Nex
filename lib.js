const net = require('net');
const dns = require('dns').promises;
const tls = require('tls');

const PORTS = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3',
  143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP',
  5432: 'PostgreSQL', 6379: 'Redis', 8080: 'HTTP-alt', 27017: 'MongoDB'
};
const RISKY = {
  21: ['medium', 'FTP sends credentials in plaintext.'],
  23: ['high', 'Telnet is unencrypted and should never be exposed.'],
  445: ['high', 'SMB exposed to the internet is a common ransomware entry point.'],
  1433: ['high', 'Database port exposed publicly.'],
  3306: ['high', 'Database port exposed publicly.'],
  3389: ['high', 'RDP exposed publicly is heavily brute-forced.'],
  5432: ['high', 'Database port exposed publicly.'],
  6379: ['high', 'Redis exposed publicly is often unauthenticated.'],
  27017: ['high', 'MongoDB exposed publicly is often unauthenticated.'],
  25: ['low', 'Open SMTP; verify it is not an open relay.'],
  110: ['low', 'POP3 is plaintext unless wrapped in TLS.'],
  143: ['low', 'IMAP is plaintext unless wrapped in TLS.']
};

// Minimum "safe" versions (simplified, educational). Real tools use CVE databases.
const OUTDATED = [
  { name: 'Apache', re: /Apache\/(\d+\.\d+\.\d+)/i, min: '2.4.58' },
  { name: 'nginx', re: /nginx\/(\d+\.\d+\.\d+)/i, min: '1.24.0' },
  { name: 'PHP', re: /PHP\/(\d+\.\d+\.\d+)/i, min: '8.1.0' },
  { name: 'OpenSSL', re: /OpenSSL\/(\d+\.\d+\.\d+)/i, min: '3.0.0' },
  { name: 'Microsoft-IIS', re: /IIS\/(\d+\.\d+)/i, min: '10.0' },
  { name: 'Express/Node', re: /Express/i, min: null }
];
const JS_LIBS = [
  { name: 'jQuery', re: /jquery[-.\/]v?(\d+\.\d+\.\d+)/i, min: '3.5.0' },
  { name: 'Bootstrap', re: /bootstrap[-.\/@]v?(\d+\.\d+\.\d+)/i, min: '4.3.1' },
  { name: 'AngularJS', re: /angular(?:\.min)?\.js\/?v?(\d+\.\d+\.\d+)|angularjs\/(\d+\.\d+\.\d+)/i, min: '99' }
];

function cmp(a, b) {
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d;
  }
  return 0;
}

function isPrivateIp(ip) {
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    return l === '::1' || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80') || l.startsWith('::ffff:127.') || l === '::';
  }
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

function probePort(host, port, timeout = 1500) {
  return new Promise(resolve => {
    const s = new net.Socket();
    let done = false;
    const fin = ok => { if (!done) { done = true; s.destroy(); resolve(ok); } };
    s.setTimeout(timeout);
    s.once('connect', () => fin(true));
    s.once('timeout', () => fin(false));
    s.once('error', () => fin(false));
    s.connect(port, host);
  });
}

function getCert(host) {
  return new Promise(resolve => {
    const s = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: 4000 }, () => {
      const c = s.getPeerCertificate();
      const out = { protocol: s.getProtocol(), authorized: s.authorized, authError: s.authorizationError, validTo: c && c.valid_to, issuer: c && c.issuer && c.issuer.O };
      s.end(); resolve(out);
    });
    s.on('error', () => resolve(null));
    s.on('timeout', () => { s.destroy(); resolve(null); });
  });
}

async function scan(rawTarget) {
  let url;
  try {
    url = new URL(/^https?:\/\//i.test(rawTarget) ? rawTarget : 'https://' + rawTarget);
  } catch { throw new Error('Invalid URL or hostname.'); }
  if (!/^https?:$/.test(url.protocol)) throw new Error('Only http/https targets are supported.');
  const host = url.hostname;

  // SSRF guard: resolve and refuse private / internal addresses.
  const addrs = await dns.lookup(host, { all: true }).catch(() => { throw new Error('Could not resolve host.'); });
  if (addrs.some(a => isPrivateIp(a.address))) throw new Error('Scanning private or internal addresses is blocked.');
  const ip = addrs[0].address;

  const findings = [];
  const add = (severity, category, title, detail, fix) => findings.push({ severity, category, title, detail, fix });

  // 1) HTTP request
  let res, body = '', headers = {}, finalUrl = url.href;
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 8000);
    res = await fetch(url.href, { redirect: 'follow', signal: ctrl.signal, headers: { 'User-Agent': 'VulnScan-Mini/1.0 (educational)' } });
    clearTimeout(t);
    finalUrl = res.url;
    res.headers.forEach((v, k) => (headers[k.toLowerCase()] = v));
    body = (await res.text()).slice(0, 300000);
  } catch { add('info', 'Connectivity', 'HTTP request failed', 'The site did not respond to an HTTP request within 8 seconds.'); }

  const isHttps = finalUrl.startsWith('https:');
  if (res) {
    if (!isHttps) add('high', 'Transport', 'Site is served over HTTP', 'Traffic can be read or modified in transit.', 'Redirect all traffic to HTTPS.');
    const H = [
      ['strict-transport-security', 'medium', 'Missing HSTS', 'Browsers may connect over plain HTTP first.', 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains', isHttps],
      ['content-security-policy', 'medium', 'Missing Content-Security-Policy', 'No browser-enforced defense against XSS and injection.', "Add a CSP, e.g. default-src 'self'", true],
      ['x-frame-options', 'low', 'Missing clickjacking protection', 'The page may be embedded in a hostile frame.', 'Add X-Frame-Options: DENY or CSP frame-ancestors', !/frame-ancestors/i.test(headers['content-security-policy'] || '')],
      ['x-content-type-options', 'low', 'Missing X-Content-Type-Options', 'Browsers may MIME-sniff responses.', 'Add X-Content-Type-Options: nosniff', true],
      ['referrer-policy', 'low', 'Missing Referrer-Policy', 'Full URLs may leak to other sites.', 'Add Referrer-Policy: strict-origin-when-cross-origin', true],
      ['permissions-policy', 'info', 'Missing Permissions-Policy', 'Browser features are not explicitly restricted.', 'Add a Permissions-Policy header', true]
    ];
    for (const [h, sev, title, detail, fix, cond] of H) if (cond && !headers[h]) add(sev, 'Headers', title, detail, fix);

    if (headers['access-control-allow-origin'] === '*') add('low', 'Configuration', 'Wildcard CORS', 'Any origin can read responses from this site.', 'Restrict Access-Control-Allow-Origin to trusted origins.');

    // Version disclosure
    const banner = [headers.server, headers['x-powered-by'], headers['x-aspnet-version']].filter(Boolean).join(' ');
    if (headers.server && /\d/.test(headers.server)) add('low', 'Information disclosure', 'Server header reveals version', `Server: ${headers.server}`, 'Hide version numbers in the Server header.');
    if (headers['x-powered-by']) add('low', 'Information disclosure', 'X-Powered-By header present', `X-Powered-By: ${headers['x-powered-by']}`, 'Remove the X-Powered-By header.');
    for (const o of OUTDATED) {
      const m = banner.match(o.re);
      if (m && o.min && m[1] && cmp(m[1], o.min) < 0) add('high', 'Outdated software', `${o.name} ${m[1]} looks outdated`, `Detected from response headers. Baseline: ${o.min} or newer.`, `Upgrade ${o.name} and check its security advisories.`);
    }
    for (const l of JS_LIBS) {
      const m = body.match(l.re);
      const v = m && (m[1] || m[2]);
      if (v && cmp(v, l.min) < 0) add('medium', 'Outdated software', `${l.name} ${v} is outdated`, `Found in page source. Baseline: ${l.min} or newer; older versions have known XSS issues.`, `Upgrade ${l.name}.`);
    }
    const gen = body.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i);
    if (gen) {
      add('info', 'Information disclosure', 'Generator meta tag', gen[1], 'Remove the generator tag.');
      const wp = gen[1].match(/WordPress\s+(\d+\.\d+(?:\.\d+)?)/i);
      if (wp && cmp(wp[1], '6.4') < 0) add('high', 'Outdated software', `WordPress ${wp[1]} is outdated`, 'Baseline: 6.4 or newer.', 'Update WordPress core, themes and plugins.');
    }
    if (isHttps && /(src|href)=["']http:\/\//i.test(body)) add('medium', 'Transport', 'Mixed content', 'The HTTPS page loads resources over HTTP.', 'Load all resources over HTTPS.');
    if (/<input[^>]+type=["']password["']/i.test(body) && !isHttps) add('high', 'Transport', 'Password form over HTTP', 'Credentials would be sent unencrypted.', 'Serve login pages over HTTPS only.');

    // Cookies
    const raw = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const c of raw) {
      const name = c.split('=')[0];
      const miss = [];
      if (!/;\s*secure/i.test(c) && isHttps) miss.push('Secure');
      if (!/;\s*httponly/i.test(c)) miss.push('HttpOnly');
      if (!/;\s*samesite/i.test(c)) miss.push('SameSite');
      if (miss.length) add('low', 'Cookies', `Cookie "${name}" missing ${miss.join(', ')}`, 'Weak cookie flags make theft and CSRF easier.', 'Set Secure; HttpOnly; SameSite=Lax (or Strict).');
    }

    // Exposed sensitive files (a few harmless GET checks)
    const origin = new URL(finalUrl).origin;
    const paths = [['/.git/HEAD', /ref:\s*refs\//], ['/.env', /(=|_KEY|PASSWORD|SECRET)/i]];
    await Promise.all(paths.map(async ([p, re]) => {
      try {
        const r = await fetch(origin + p, { redirect: 'manual', signal: AbortSignal.timeout(4000) });
        if (r.status === 200) {
          const t = (await r.text()).slice(0, 2000);
          if (re.test(t) && !/<html/i.test(t)) add('high', 'Exposed files', `${p} is publicly accessible`, 'Sensitive repository or configuration data may be exposed.', `Block access to ${p} in your server config.`);
        }
      } catch {}
    }));
  }

  // 2) TLS
  let cert = null;
  if (isHttps || !res) {
    cert = await getCert(host);
    if (cert) {
      if (!cert.authorized) add('high', 'TLS', 'Certificate is not trusted', String(cert.authError), 'Install a valid certificate from a trusted CA.');
      if (cert.validTo) {
        const days = Math.round((new Date(cert.validTo) - Date.now()) / 864e5);
        if (days < 0) add('high', 'TLS', 'Certificate expired', `Expired ${-days} days ago.`, 'Renew the certificate.');
        else if (days < 21) add('medium', 'TLS', 'Certificate expires soon', `${days} days remaining.`, 'Renew or enable auto-renewal.');
      }
      if (cert.protocol && /TLSv1(\.1)?$/.test(cert.protocol)) add('medium', 'TLS', `Legacy protocol ${cert.protocol} negotiated`, 'Old TLS versions are deprecated.', 'Allow only TLS 1.2 and 1.3.');
    }
  }

  // 3) Ports
  const entries = Object.entries(PORTS);
  const results = await Promise.all(entries.map(async ([p, svc]) => ({ port: +p, service: svc, open: await probePort(ip, +p) })));
  const open = results.filter(r => r.open);
  for (const r of open) {
    const risk = RISKY[r.port];
    if (risk) add(risk[0], 'Open ports', `Port ${r.port} (${r.service}) is open`, risk[1], 'Close the port or restrict it with a firewall / VPN.');
  }

  const order = { high: 0, medium: 1, low: 2, info: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  findings.forEach(f => counts[f.severity]++);
  const score = Math.max(0, 100 - counts.high * 20 - counts.medium * 8 - counts.low * 3);

  return {
    target: finalUrl, host, ip, scannedAt: new Date().toISOString(), score, counts, findings,
    ports: results, tls: cert, server: headers.server || null, status: res ? res.status : null
  };
}

module.exports = { scan };
