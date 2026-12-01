'use strict';
/**
 * Local helper for the Wi-Fi viewer (Windows only, no npm dependencies).
 *
 * - Listens on 127.0.0.1 only (never on the network).
 * - Serves the single index.html (CSS and JS are inline, allowed by a per-request CSP nonce).
 * - Runs legitimate Windows commands:  netsh wlan show interfaces
 *                                      netsh wlan show profiles
 *                                      netsh wlan show profile name="X" key=clear
 * - Protections: per-launch random session token, Host/Origin checks (blocks DNS
 *   rebinding and other websites), strict CSP, one profile at a time, profile
 *   names validated against the real list, no shell injection, nothing logged.
 * - Windows decides whether a key may be shown. This tool never bypasses that.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { execFile } = require('child_process');

if (process.platform !== 'win32') {
  console.error('This helper only works on Windows (it uses netsh).');
  process.exit(1);
}

const argv = process.argv.slice(2);
const portArg = argv.find((a) => a.startsWith('--port='));
const PORT = Number((portArg && portArg.split('=')[1]) || process.env.PORT) || 5174;
const HOST = '127.0.0.1';
const IS_ELEVATED_RESTART = argv.includes('--elevated');
const NO_OPEN = argv.includes('--no-open') || IS_ELEVATED_RESTART;
const TOKEN = crypto.randomBytes(32).toString('hex');

const STATIC = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8', inject: true },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8', inject: true },
};

/* ---------- process helpers ---------- */
function run(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { windowsHide: true, encoding: 'utf8', timeout: 20000, maxBuffer: 1024 * 1024, ...opts },
      (err, stdout, stderr) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout: stdout || '', stderr: stderr || '' }));
  });
}

// Runs netsh through cmd with UTF-8 code page so non-ASCII profile names survive.
// `argString` must only contain validated input (see validateProfileName).
function netsh(argString) {
  return run('cmd.exe', ['/d', '/s', '/c', `"chcp 65001>nul && netsh ${argString}"`], { windowsVerbatimArguments: true });
}

async function isElevated() {
  const r = await run('fltmc.exe', []); // succeeds only in an elevated session
  return r.code === 0;
}

/* ---------- parsers ---------- */
function parseInterfaces(text) {
  const blocks = [];
  let cur = null;
  for (const line of text.split(/\r?\n/)) {
    const i = line.indexOf(':');
    if (i < 0) continue;
    const key = line.slice(0, i).trim();
    const val = line.slice(i + 1).trim();
    if (key === 'Name') { cur = {}; blocks.push(cur); }
    if (cur && !(key in cur)) cur[key] = val;
  }
  return blocks;
}

function shapeInterface(b) {
  const state = b['State'] || 'unknown';
  const sig = parseInt((b['Signal'] || '').replace('%', ''), 10);
  const addrs = (os.networkInterfaces()[b['Name']] || []).filter((a) => a.family === 'IPv4' && !a.internal);
  return {
    name: b['Name'] || null,
    description: b['Description'] || null,
    state,
    connected: /^connected$/i.test(state),
    ssid: b['SSID'] || null,
    signal: Number.isFinite(sig) ? sig : null,
    radioType: b['Radio type'] || null,
    channel: b['Channel'] || null,
    receiveRate: b['Receive rate (Mbps)'] || null,
    transmitRate: b['Transmit rate (Mbps)'] || null,
    authentication: b['Authentication'] || null,
    cipher: b['Cipher'] || null,
    ipv4: addrs.length ? addrs[0].address : null,
  };
}

function parseProfiles(text) {
  const names = [];
  const re = /^\s*(?:All User Profile|User Profile)\s*:\s*(.+?)\s*$/i;
  for (const line of text.split(/\r?\n/)) { const m = line.match(re); if (m) names.push(m[1]); }
  if (!names.length) { // fallback for localized Windows: indented "label : value" lines
    for (const line of text.split(/\r?\n/)) { const m = line.match(/^\s{2,}[^:]+:\s+(.+?)\s*$/); if (m) names.push(m[1]); }
  }
  return [...new Set(names)];
}

/* ---------- operations ---------- */
async function getStatus() {
  const [r, elevated] = await Promise.all([netsh('wlan show interfaces'), isElevated()]);
  const interfaces = parseInterfaces(r.stdout).map(shapeInterface);
  if (!interfaces.length) {
    const reason = r.stdout.split(/\r?\n/).map((s) => s.trim()).find(Boolean) || 'No Wi-Fi interface found.';
    return { available: false, elevated, reason, interfaces: [], current: null, updatedAt: Date.now() };
  }
  const current = interfaces.find((i) => i.connected) || interfaces[0];
  return { available: true, elevated, interfaces, current, updatedAt: Date.now() };
}

async function listProfiles() {
  const r = await netsh('wlan show profiles');
  return parseProfiles(r.stdout);
}

function validateProfileName(name) {
  if (typeof name !== 'string' || !name.length || name.length > 255) return false;
  if (/[\u0000-\u001f"%]/.test(name)) return false; // control chars, quote and % are never passed to cmd
  return true;
}

async function getPassword(name) {
  if (!validateProfileName(name)) return { status: 400, body: { ok: false, code: 'BAD_NAME', message: 'This profile name contains characters the helper will not pass to Windows (quotes, % or control characters).' } };
  const known = await listProfiles();
  if (!known.includes(name)) return { status: 404, body: { ok: false, code: 'NOT_FOUND', message: 'That profile is not in the saved list. Scan again and retry.' } };

  const [r, elevated] = await Promise.all([netsh(`wlan show profile name="${name}" key=clear`), isElevated()]);
  const out = r.stdout;
  const key = (out.match(/^\s*Key Content\s*:\s*(.*)$/mi) || [])[1];
  const keyState = ((out.match(/^\s*Security key\s*:\s*(\w+)/mi) || [])[1] || '').toLowerCase();
  const auth = (out.match(/^\s*Authentication\s*:\s*(.+)$/mi) || [])[1];
  const cipher = (out.match(/^\s*Cipher\s*:\s*(.+)$/mi) || [])[1];

  if (key && key.trim()) return { status: 200, body: { ok: true, profile: name, password: key.trim(), authentication: (auth || '').trim(), cipher: (cipher || '').trim() } };
  if (keyState === 'absent') return { status: 422, body: { ok: false, code: 'OPEN_NETWORK', message: 'This profile has no stored security key. It is probably an open network.' } };
  if (!elevated) return { status: 403, body: { ok: false, code: 'NEEDS_ELEVATION', message: 'Windows did not allow this key to be read in a standard session. Restart the helper as Administrator and try again.' } };
  return { status: 422, body: { ok: false, code: 'NO_KEY', message: 'Windows returned no readable key for this profile. It may use enterprise (802.1X) sign-in, a certificate, or be protected by policy.' } };
}

async function elevate() {
  const q = (s) => s.replace(/'/g, "''");
  const ps = `Start-Process -FilePath '${q(process.execPath)}' -ArgumentList '"${q(__filename)}" --elevated --port=${PORT}' -WorkingDirectory '${q(__dirname)}' -Verb RunAs -ErrorAction Stop`;
  const r = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 120000 });
  return r.code === 0;
}

/* ---------- HTTP ---------- */
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

const csp = (nonce) => `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;

function send(res, status, body, type = 'application/json; charset=utf-8', nonce = crypto.randomBytes(16).toString('base64')) {
  res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Security-Policy': csp(nonce), 'Content-Type': type });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}
const hostOk = (req) => { const h = (req.headers.host || '').toLowerCase(); return h === `127.0.0.1:${PORT}` || h === `localhost:${PORT}`; };
const originOk = (req) => { const o = req.headers.origin; return !o || o === `http://127.0.0.1:${PORT}` || o === `http://localhost:${PORT}`; };
function tokenOk(req) {
  const t = req.headers['x-session-token'];
  if (typeof t !== 'string') return false;
  const a = Buffer.from(t), b = Buffer.from(TOKEN);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > 4096) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    if (!hostOk(req) || !originOk(req)) return send(res, 403, { ok: false, code: 'FORBIDDEN', message: 'Request rejected.' });
    const url = new URL(req.url, `http://${HOST}:${PORT}`);
    const p = url.pathname;

    if (req.method === 'GET' && STATIC[p]) {
      const s = STATIC[p];
      let data = fs.readFileSync(path.join(__dirname, s.file), 'utf8');
      const nonce = crypto.randomBytes(16).toString('base64');
      if (s.inject) data = data.replace('__SESSION_TOKEN__', TOKEN).replace(/__NONCE__/g, nonce);
      return send(res, 200, data, s.type, nonce);
    }
    if (req.method === 'GET' && p === '/api/health') return send(res, 200, { ok: true, elevated: await isElevated() });

    if (p.startsWith('/api/')) {
      if (!tokenOk(req)) return send(res, 401, { ok: false, code: 'BAD_TOKEN', message: 'Session expired. Reload the page.' });
      if (req.method === 'GET' && p === '/api/status') return send(res, 200, await getStatus());
      if (req.method === 'GET' && p === '/api/profiles') {
        const profiles = await listProfiles();
        return send(res, 200, { ok: true, profiles, elevated: await isElevated() });
      }
      if (req.method === 'POST' && p === '/api/profiles/password') {
        const body = await readJson(req);
        const r = await getPassword(body.name);
        return send(res, r.status, r.body);
      }
      if (req.method === 'POST' && p === '/api/elevate') {
        if (await isElevated()) return send(res, 200, { ok: true, alreadyElevated: true });
        const started = await elevate();
        if (!started) return send(res, 403, { ok: false, code: 'UAC_DENIED', message: 'Administrator permission was not granted. The helper keeps running in standard mode.' });
        send(res, 200, { ok: true, restarting: true });
        setTimeout(() => { server.close(); if (server.closeAllConnections) server.closeAllConnections(); process.exit(0); }, 400);
        return;
      }
    }
    send(res, 404, { ok: false, code: 'NOT_FOUND', message: 'Not found.' });
  } catch (e) {
    send(res, 500, { ok: false, code: 'HELPER_ERROR', message: 'The helper hit an unexpected error.' }); // details intentionally not echoed
  }
});

/* ---------- start ---------- */
let tries = 0;
function listen() {
  server.listen(PORT, HOST);
}
server.on('error', (e) => {
  if (e.code === 'EADDRINUSE') {
    if (IS_ELEVATED_RESTART && tries++ < 120) return setTimeout(listen, 500); // wait for the old helper to exit
    console.error(`Port ${PORT} is already in use. Close the other helper or run:  set PORT=5175 && node local-helper.js`);
    process.exit(1);
  }
  console.error('Server error:', e.message);
  process.exit(1);
});
server.on('listening', async () => {
  const url = `http://localhost:${PORT}/`;
  const elevated = await isElevated();
  console.log('');
  console.log('  Wi-Fi Local Viewer');
  console.log(`  Dashboard : ${url}`);
  console.log(`  Privilege : ${elevated ? 'Administrator' : 'Standard user'}`);
  console.log('  Bound to 127.0.0.1 only. Press Ctrl+C to stop.');
  console.log('');
  if (!NO_OPEN) execFile('explorer.exe', [url], () => {});
});
listen();
