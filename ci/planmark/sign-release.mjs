// Signs a PlanMark release. This is the only program that ever sees the signing key (PLANMARK_SIGNING_KEY).
// It runs in the "sign" job of planmark-release.yml, on a fresh machine where nothing else is installed or run:
// Node's own modules only, no packages, and it never executes anything that came from the build.
//
//   node sign-release.mjs <built folder> <signed folder>
//   env: PLANMARK_SIGNING_KEY (RSA, .NET XML), VERSION, CHANNEL (staged | now), MANIFEST_SHA256 (from the build job)
//
// It checks that the built files are the ones the build job reported, that they are the version that was asked for, and
// that the manifest holds only the fields it knows. Then it writes version.json + version.sig and checks them with the
// public key the program trusts.
// Same file in two places: planmark ci/builder/ (tested by npm run test:signing) and nile-builder ci/planmark/ (runs).
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const PUBLIC_N = '4HdT4rtsGj6rUD5BixpQ3AyzG1k48j80jqgjnyK41hKcuA4TE19+1vRlXNxZzqAeYgcDx6E23OO0Vfc6zGa8kdzQUX0SudjlpdlrYhelu3aJ6CpTvK0ynnVVe1DPcPxonn/JUhvAIuGVNh48oVGUiyNgojiZkcKyUuw6LZosKHEoQ60HPLxM5aVbiQ90EkOjM7t8y3u+rHpIWETREZn06CxX8sXMiSkEFJTsG68PaT1ARAOTzYwvh+q5dNU7y7Q0SRsWbTNuSSh1kVAYYsN4NCPLy8+u6oHDDhvTe0TD6Hgui7e0CoKrekpclhzZ9fukTlq8WEHEAjbKvuXZwDGRgQ==';
const FIELDS = ['app', 'version', 'date', 'file', 'sha256', 'size', 'launcher', 'setup', 'setupSha256', 'setupSize', 'notes', 'stagedUntil'];

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const url64 = (s) => Buffer.from(s, 'base64').toString('base64url');
const need = (c, m) => { if (!c) throw new Error(m); };

function readKey(xml) {
  const jwk = { kty: 'RSA' };
  for (const [tag, k] of Object.entries({ Modulus: 'n', Exponent: 'e', D: 'd', P: 'p', Q: 'q', DP: 'dp', DQ: 'dq', InverseQ: 'qi' })) {
    const m = new RegExp(`<${tag}>([^<]+)</${tag}>`).exec(xml);
    need(m, 'PLANMARK_SIGNING_KEY is not an RSA private key in .NET XML form');
    jwk[k] = url64(m[1]);
  }
  // never pass on the library's own error: it could describe the key
  try { return createPrivateKey({ key: jwk, format: 'jwk' }); } catch { throw new Error('PLANMARK_SIGNING_KEY could not be read'); }
}

// Checks the built folder and returns the manifest to sign
export function checkBuild(dir, { version, channel, manifestSha256, now = Date.now() }) {
  need(/^\d+(\.\d+){1,3}$/.test(version || ''), 'VERSION is missing or not a version');
  need(channel === 'staged' || channel === 'now', `CHANNEL must be staged or now, not "${channel}"`);
  need(/^[0-9a-f]{64}$/.test(manifestSha256 || ''), 'MANIFEST_SHA256 is missing');
  const app = `app-${version}.zip`, setup = 'PlanMark-Setup.exe';
  const got = readdirSync(dir).sort().join(', '), want = [app, setup, 'version.json'].sort().join(', ');
  need(got === want, `the build must hold exactly: ${want}; it holds: ${got}`);
  const raw = readFileSync(path.join(dir, 'version.json'));
  need(sha256(raw) === manifestSha256, 'version.json is not the file the build job reported');
  const m = JSON.parse(raw.toString('utf8').replace(/^\uFEFF/, ''));
  const extra = Object.keys(m).filter((k) => !FIELDS.includes(k));
  need(!extra.length, `unknown field in version.json: ${extra.join(', ')} (add it to sign-release.mjs)`);
  need(m.app === 'planmark', 'version.json is not for planmark');
  need(m.version === version, `the build is ${m.version}, not ${version}`);
  need(/^\d{4}-\d\d-\d\d$/.test(m.date), 'bad date');
  need(Number.isInteger(m.launcher) && m.launcher > 0, 'bad launcher');
  need(m.file === app && m.setup === setup, 'bad file names in version.json');
  for (const [f, h, s] of [[app, m.sha256, m.size], [setup, m.setupSha256, m.setupSize]]) {
    const b = readFileSync(path.join(dir, f));
    need(b.length > 0 && b.length === s && sha256(b) === h, `${f} does not match its size and hash in version.json`);
  }
  need(typeof m.notes?.ar === 'string' && typeof m.notes?.en === 'string', 'bad notes');
  if (channel === 'now') need(!('stagedUntil' in m), 'channel is now, but the build is staged');
  else {
    // 2.32.0 lost stagedUntil and reached every PC at once
    need(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(m.stagedUntil || ''), 'a staged release needs stagedUntil');
    const wait = Date.parse(m.stagedUntil) - now;
    need(wait > 0 && wait <= 24.5 * 3600e3, `stagedUntil is not within the next 24 hours: ${m.stagedUntil}`);
  }
  const out = {};
  for (const k of FIELDS) if (k in m) out[k] = m[k];
  out.notes = { ar: m.notes.ar, en: m.notes.en || m.notes.ar };
  return out;
}

export function signManifest(manifest, keyXml, publicN = PUBLIC_N) {
  const bytes = Buffer.from(JSON.stringify(manifest, null, 2), 'utf8');
  const sig = sign('sha256', bytes, readKey(keyXml)); // RSA PKCS#1 v1.5, what .NET's VerifyData(raw, "SHA256", sig) expects
  const pub = createPublicKey({ key: { kty: 'RSA', n: url64(publicN), e: 'AQAB' }, format: 'jwk' });
  need(verify('sha256', bytes, pub, sig), 'signature check failed: this key is not the one PlanMark trusts');
  return { bytes, sig: sig.toString('base64') };
}

if (process.argv[1] && path.basename(process.argv[1]) === 'sign-release.mjs') {
  try {
    const key = process.env.PLANMARK_SIGNING_KEY; delete process.env.PLANMARK_SIGNING_KEY;
    const [src, dest] = process.argv.slice(2);
    need(src && dest, 'usage: node sign-release.mjs <built folder> <signed folder>');
    need(key, 'PLANMARK_SIGNING_KEY secret is missing');
    const m = checkBuild(src, { version: process.env.VERSION, channel: process.env.CHANNEL, manifestSha256: process.env.MANIFEST_SHA256 });
    const { bytes, sig } = signManifest(m, key);
    mkdirSync(dest, { recursive: true });
    writeFileSync(path.join(dest, 'version.json'), bytes); writeFileSync(path.join(dest, 'version.sig'), sig);
    console.log(`signed PlanMark ${m.version}; signature OK; version.json ${sha256(bytes)}`);
  } catch (e) { console.error(`::error::not signed: ${e.message}`); process.exit(1); }
}
