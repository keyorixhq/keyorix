// verify-browser.mjs -- the Chromium and Firefox verifiers of scripts/tls-matrix/run.sh
// (ADR-126 section 3). One invocation = one case = one throwaway browser profile.
//
// usage: node verify-browser.mjs chromium|firefox <trust.pem|-> <port> <hostname> [expect-body]
//        node verify-browser.mjs chromium|firefox --version
//
// Opens https://<hostname>:<port>/ in a fresh browser whose ONLY extra trust anchor is
// <trust.pem> ("-" = none, the no-import control). The CA goes into an NSS database that
// lives inside the throwaway profile (HOME is the profile, so the user's own ~/.pki and
// Firefox profiles are never read or written); no system trust store is touched.
// ignoreHTTPSErrors and every "ignore certificate errors" flag are NOT used: the only way
// a page loads is that the browser's own verifier accepted the chain for <hostname>.
//
// Names: <hostname> is mapped to 127.0.0.1 for this one browser only. Chromium:
// --host-resolver-rules. Firefox: a one-case CONNECT proxy in this process that dials
// 127.0.0.1:<port> and refuses every other target. /etc/hosts is never touched.
//
// Output (stdout, one line) and exit code:
//   accept ...                  exit 0  the page loaded (HTTP 200 and body == expect-body
//                                       when given; any HTTP status when it is not)
//   reject: <ERR_CODE>: <text>  exit 1  the browser refused the certificate
//   error: <text>               exit 2  anything else (profile, launch, import, timeout,
//                                       an unexpected page): a harness error, never a reject
//
// Environment: TLS_MATRIX_TOOLS (directory made by setup.sh), TLS_MATRIX_PROFILES (where
// the throwaway profiles go; removed again at the end of each case).
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const TOOLS = process.env.TLS_MATRIX_TOOLS;
if (!TOOLS) fail('TLS_MATRIX_TOOLS is not set (run scripts/tls-matrix/browser/setup.sh)');
const PROFILES = process.env.TLS_MATRIX_PROFILES || os.tmpdir();
const TOOLS_CERTUTIL = path.join(TOOLS, 'nss/root/usr/bin/certutil');
const CERTUTIL = process.env.CERTUTIL || (fs.existsSync(TOOLS_CERTUTIL) ? TOOLS_CERTUTIL : 'certutil');
const LIBS = path.join(TOOLS, 'libs/root/usr/lib/x86_64-linux-gnu');

class Harness extends Error {}

function fail(msg) {
  console.log(`error: ${String(msg).replace(/\s+/g, ' ').slice(0, 300)}`);
  process.exit(2);
}

const [browserName, trust, portArg, host, expectBody] = process.argv.slice(2);
if (!['chromium', 'firefox'].includes(browserName)) fail('first argument must be chromium or firefox');

process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(TOOLS, 'browsers');
const pw = createRequire(path.join(TOOLS, 'pw/')) ('playwright-core');

// splitPEM returns every CERTIFICATE block of a PEM file.
function splitPEM(file) {
  const t = fs.readFileSync(file, 'utf8');
  return t.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
}

// makeNSS creates an empty NSS database in dir and imports every certificate of trust
// as a trusted CA for TLS servers ("C,,"). Returns nothing; throws on any failure.
function makeNSS(dir, trustFile) {
  fs.mkdirSync(dir, { recursive: true });
  const env = { ...process.env };
  const run = (...a) => execFileSync(CERTUTIL, a, { env, stdio: ['ignore', 'pipe', 'pipe'] });
  run('-N', '-d', `sql:${dir}`, '--empty-password');
  if (trustFile === '-') return;
  const certs = splitPEM(trustFile);
  if (certs.length === 0) throw new Error(`no certificate in ${trustFile}`);
  certs.forEach((pem, i) => {
    const f = path.join(dir, `ca-${i}.pem`);
    fs.writeFileSync(f, pem + '\n');
    run('-A', '-d', `sql:${dir}`, '-n', `tlsmatrix-${i}`, '-t', 'C,,', '-i', f);
    fs.rmSync(f);
  });
  const listed = run('-L', '-d', `sql:${dir}`).toString();
  if (!listed.includes('tlsmatrix-0')) throw new Error('the CA is not in the NSS database after import');
}

// connectProxy: accepts CONNECT <host>:<port> for exactly one target and dials loopback.
function connectProxy(allowHost, allowPort) {
  const srv = http.createServer((_, res) => { res.writeHead(403); res.end(); });
  srv.on('connect', (req, client, head) => {
    if (req.url !== `${allowHost}:${allowPort}`) {
      client.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      return;
    }
    const up = net.connect(Number(allowPort), '127.0.0.1', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) up.write(head);
      up.pipe(client);
      client.pipe(up);
    });
    up.on('error', () => client.destroy());
    client.on('error', () => up.destroy());
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(srv)));
}

function errorCode(msg) {
  const m = /net::(ERR_[A-Z0-9_]+)/.exec(msg) || /\b((?:SEC|SSL|MOZILLA_PKIX)_ERROR_[A-Z0-9_]+|NS_ERROR_[A-Z0-9_]+)\b/.exec(msg);
  return m ? m[1] : '';
}

// verifierReasons lists the "ERROR: ..." lines Chromium's certificate path builder logged.
function verifierReasons(file) {
  let text = '';
  try { text = fs.readFileSync(file, 'utf8'); } catch { return ''; }
  const seen = new Set();
  for (const m of text.matchAll(/ERROR: ([^\\"]+?)(?:\\n|")/g)) seen.add(m[1].trim());
  return [...seen].join('; ');
}

async function main() {
  fs.mkdirSync(PROFILES, { recursive: true });
  const base = fs.mkdtempSync(path.join(PROFILES, `${browserName}-`));
  const netlog = path.join(base, 'net.json');
  const home = path.join(base, 'home');
  const profile = path.join(base, 'profile');
  fs.mkdirSync(home);
  fs.mkdirSync(profile);
  const version = process.argv[3] === '--version';
  let ctx;
  let proxy;
  try {
    if (!version) {
      // Chromium reads the NSS database $HOME/.pki/nssdb; Firefox reads cert9.db in the profile.
      makeNSS(browserName === 'chromium' ? path.join(home, '.pki/nssdb') : profile, trust);
    }
    const env = { ...process.env, HOME: home };
    if (browserName === 'chromium') {
      const args = ['--no-proxy-server'];
      // the net log carries the verifier's own reason for a refusal ("Not permitted by name
      // constraints", "max_path_length reached"): ERR_CERT_INVALID alone does not say which
      if (!version) args.push(`--host-resolver-rules=MAP ${host} 127.0.0.1`, `--log-net-log=${netlog}`);
      ctx = await pw.chromium.launchPersistentContext(profile, { channel: 'chromium', headless: true, env, args, timeout: 90000 });
    } else {
      // the GTK libraries a minimal host lacks come from setup.sh's private directory, for Firefox only
      env.LD_LIBRARY_PATH = [LIBS, process.env.LD_LIBRARY_PATH].filter(Boolean).join(':');
      process.env.PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS = '1'; // its ldd check does not see LD_LIBRARY_PATH; setup.sh proved the browser starts
      const opts = { headless: true, env, timeout: 90000 };
      if (!version) {
        proxy = await connectProxy(host, portArg);
        opts.proxy = { server: `http://127.0.0.1:${proxy.address().port}` };
      }
      ctx = await pw.firefox.launchPersistentContext(profile, opts);
    }
    const browser = ctx.browser();
    const ver = `${browserName} ${browser ? browser.version() : ''}`.trim();
    if (version) { console.log(ver); return 0; }
    const page = await ctx.newPage();
    let resp;
    try {
      resp = await page.goto(`https://${host}:${portArg}/`, { timeout: 20000, waitUntil: 'load' });
    } catch (e) {
      const msg = String(e.message || e).split('\n')[0];
      const code = errorCode(msg);
      // only a browser-reported certificate/TLS error code is a reject; the caller decides
      // whether that code is the expected kind. A bare timeout or a refused connection has
      // no such code and stays a harness error.
      if (code && !/ERR_(CONNECTION|TIMED_OUT|NAME_NOT_RESOLVED|PROXY|TUNNEL|EMPTY_RESPONSE|ADDRESS)|NS_ERROR_(CONNECTION|PROXY|UNKNOWN_HOST|NET_)/.test(code)) {
        let detail = '';
        if (browserName === 'chromium') {
          await ctx.close().catch(() => {}); // flushes the net log
          ctx = undefined;
          detail = verifierReasons(netlog);
        }
        console.log(`reject: ${code}: ${msg.replace(/\s+/g, ' ').slice(0, 160)}${detail ? ` | verifier: ${detail}` : ''}`);
        return 1;
      }
      throw new Harness(`navigation failed without a certificate error: ${msg}`);
    }
    if (!resp) throw new Harness('navigation returned no response');
    const status = resp.status();
    const body = (await resp.text()).trim();
    if (expectBody !== undefined && (status !== 200 || body !== expectBody)) {
      throw new Harness(`loaded but unexpected page: HTTP ${status}, body ${JSON.stringify(body.slice(0, 40))}`);
    }
    console.log(`accept (HTTP ${status}, ${ver})`);
    return 0;
  } catch (e) {
    // a harness error (never a reject); the profile is still removed by the finally block
    console.log(`error: ${String(e.stderr ? `${e.message} ${e.stderr}` : (e.message || e)).replace(/\s+/g, ' ').slice(0, 300)}`);
    return 2;
  } finally {
    if (ctx) await ctx.close().catch(() => {});
    if (proxy) proxy.close();
    fs.rmSync(base, { recursive: true, force: true });
  }
}

main().then((rc) => process.exit(rc ?? 0), (e) => fail(e.message || e));
