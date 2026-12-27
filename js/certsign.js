// Certificate signing and checking for the QR code on every certificate.
//
// Each person issuing certificates gets a signing key made on their own device (ECDSA P-256, WebCrypto). The
// private half can't be copied off the device. When a certificate is issued, its key details are packed into
// a short token, signed, and put in the QR code with the public half of the key:
//     <payload>.<signature>.<public key>          (each base64url)
// The check page (verify.html) then asks the server if it still stands and who issued it (public.check_cert). The rest works with
// no server: it checks the signature, so anyone scanning the QR can see
// the details really came from the key printed on the certificate and haven't been changed. It proves the
// certificate matches what was issued with that key; the key's fingerprint, printed on the certificate and
// listed in the app's Settings, ties the key to the person.

const enc = new TextEncoder(), dec = new TextDecoder();
export const b64u = bytes => { let s = ''; const b = new Uint8Array(bytes); for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
export const unb64u = str => { const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4)); const out = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i); return out; };
const ALG = {name: 'ECDSA', namedCurve: 'P-256'}, SIG = {name: 'ECDSA', hash: 'SHA-256'};

export async function keyId(rawPub) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', rawPub));
  const hex = [...h.slice(0, 8)].map(x => x.toString(16).padStart(2, '0')).join('').toUpperCase();
  return hex.match(/.{4}/g).join('-');
}

// ---- the signing key, kept in this browser (IndexedDB) ----
function keyDb() {
  return new Promise(res => { try { const r = indexedDB.open('pvjp-keys', 1); r.onupgradeneeded = () => r.result.createObjectStore('keys'); r.onsuccess = () => res(r.result); r.onerror = () => res(null); } catch (e) { res(null); } });
}
let memKey = null;
async function loadKey(name) {
  const d = await keyDb(); if (!d) return memKey;
  return new Promise(res => { try { const g = d.transaction('keys').objectStore('keys').get(name); g.onsuccess = () => res(g.result || null); g.onerror = () => res(null); } catch (e) { res(null); } });
}
async function storeKey(name, val) {
  memKey = val;
  const d = await keyDb(); if (!d) return;
  await new Promise(res => { try { const t = d.transaction('keys', 'readwrite'); t.objectStore('keys').put(val, name); t.oncomplete = res; t.onerror = res; } catch (e) { res(); } });
}
// One key per person per device; `who` is a stable id for the person (their user id or registration number).
export async function signingKey(who = 'me') {
  const name = 'sign:' + who;
  let k = await loadKey(name);
  if (!k || !k.privateKey) {
    const pair = await crypto.subtle.generateKey(ALG, false, ['sign', 'verify']);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    k = {privateKey: pair.privateKey, publicRaw: b64u(raw), id: await keyId(raw), created: new Date().toISOString()};
    await storeKey(name, k);
  }
  return k;
}

// ---- payload ----
// Short keys keep the QR small enough to scan off a printed page.
export const PAYLOAD_KEYS = {v: 'Format', t: 'Certificate', n: 'Number', d: 'Issued', a: 'Location', w: 'Work', i: 'Issued by', r: 'Registration', e: 'Employer licence', c: 'Company', s: 'Result', f: 'Document fingerprint'};
export async function signPayload(payload, key) {
  const body = b64u(enc.encode(JSON.stringify(payload)));
  const sig = new Uint8Array(await crypto.subtle.sign(SIG, key.privateKey, enc.encode(body)));
  return `${body}.${b64u(sig)}.${key.publicRaw}`;
}
export async function verifyToken(token) {
  try {
    const [body, sig, pub] = String(token || '').trim().split('.');
    if (!body || !sig || !pub) return {ok: false, reason: 'This is not a certificate code.'};
    const raw = unb64u(pub);
    const key = await crypto.subtle.importKey('raw', raw, ALG, false, ['verify']);
    const ok = await crypto.subtle.verify(SIG, key, unb64u(sig), enc.encode(body));
    let payload = null; try { payload = JSON.parse(dec.decode(unb64u(body))); } catch (e) {}
    return {ok: ok && !!payload, payload, keyId: await keyId(raw), reason: ok ? '' : 'The details have been changed since the certificate was signed.'};
  } catch (e) { return {ok: false, reason: 'This code could not be read.'}; }
}
// claude.ai only passes a plain #name (letters, digits, hyphens) into a page, so the QR link carries the token
// as #c-<token> with its three other characters escaped: '-' as -0, '_' as -1 and '.' as -2.
const ESC = {'-': '-0', '_': '-1', '.': '-2'}, UNESC = {0: '-', 1: '_', 2: '.'};
export const tokenToHash = token => 'c-' + String(token).replace(/[-_.]/g, ch => ESC[ch]);
export const hashToToken = h => String(h || '').replace(/^#?c-/, '').replace(/-([0-2])/g, (_, d) => UNESC[d]);
export const tokenFromUrl = href => {
  const s = String(href || '');
  const c = s.match(/#c-([A-Za-z0-9-]+)/); if (c) return hashToToken(c[1]);
  const m = s.match(/[#&?]v=([A-Za-z0-9_\-.]+)/); return m ? m[1] : '';   // older links and pasted codes
};
