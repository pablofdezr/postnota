// Reads and writes postcifra files in the browser: version 1, AES-256-GCM, for keys.
// The format: https://github.com/pablofdezr/postcifra/blob/main/docs/FORMAT.md
//
// X25519, ML-KEM-1024 and the hashes come from the noble libraries; AES-GCM, from the browser.

import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { equalBytes } from "@noble/post-quantum/utils.js";

const MAGIC = utf8ToBytes("POSTCIF");
const AES = 1;
const HYBRID = 1;
const CT = 1568;
const STANZA = 1 + CT + 32 + 80;
const CHUNK = 64 * 1024;
const TAG = 16;

const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const label = (text, ...rest) => concatBytes(utf8ToBytes(text), ...rest);
const damaged = () => new Error("damaged");

/** A pair of keys made from 96 random bytes: 32 for X25519 and 64 for ML-KEM-1024. */
export function keyPair(seed) {
  const x = seed.slice(0, 32);
  const kem = ml_kem1024.keygen(seed.slice(32, 96));
  return { x, dk: kem.secretKey, public: concatBytes(x25519.getPublicKey(x), kem.publicKey) };
}

const context = (suite, ct, epk, pub) =>
  sha512(label("postcifra/v1/hybrid/x25519+ml-kem-1024", Uint8Array.of(suite), ct, epk, pub.slice(32), pub.slice(0, 32)));

function wrapKeys(ikm, ctx) {
  const part = (name) => hkdf(sha512, ikm, utf8ToBytes("postcifra/v1/wrap"), label(name, ctx), 32);
  return { key: part("key"), commitment: part("commit") };
}

function fileKeys(fileKey, salt) {
  const part = (name, n) => hkdf(sha512, fileKey, salt, utf8ToBytes(name), n);
  return { mac: part("postcifra/v1/header", 64), body: part("postcifra/v1/body", 32) };
}

async function aes(key) {
  const k = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt", "decrypt"]);
  const run = (how) => async (iv, data) => new Uint8Array(await crypto.subtle[how]({ name: "AES-GCM", iv }, k, data));
  return { seal: run("encrypt"), open: run("decrypt") };
}

function nonce(i, last) {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setBigUint64(3, BigInt(i));
  n[11] = last ? 1 : 0;
  return n;
}

/** Encrypts `data` for a public key: 32 bytes of X25519 and 1568 of ML-KEM-1024. */
export async function seal(data, pub) {
  const fileKey = random(32);
  const eph = random(32);
  const epk = x25519.getPublicKey(eph);
  const { cipherText: ct, sharedSecret } = ml_kem1024.encapsulate(pub.slice(32));
  // noble refuses a public key that would give an all-zero secret.
  const ikm = concatBytes(sharedSecret, x25519.getSharedSecret(eph, pub.slice(0, 32)));
  const { key, commitment } = wrapKeys(ikm, context(AES, ct, epk, pub));
  const wrapped = await (await aes(key)).seal(new Uint8Array(12), fileKey);

  const salt = random(32);
  const header = concatBytes(MAGIC, Uint8Array.of(1, AES, 0, 1, HYBRID), ct, epk, commitment, wrapped, salt);
  const keys = fileKeys(fileKey, salt);
  const cipher = await aes(keys.body);
  const parts = [header, hmac(sha512, keys.mac, header)];
  const count = Math.max(1, Math.ceil(data.length / CHUNK));
  for (let i = 0; i < count; i++) {
    parts.push(await cipher.seal(nonce(i, i === count - 1), data.slice(i * CHUNK, (i + 1) * CHUNK)));
  }
  return concatBytes(...parts);
}

async function unwrap(file, count, pair) {
  for (let i = 0; i < count; i++) {
    const s = file.slice(11 + i * STANZA, 11 + (i + 1) * STANZA);
    if (s[0] !== HYBRID) throw damaged();
    const [ct, epk, wrapped] = [s.slice(1, 1 + CT), s.slice(1 + CT, 33 + CT), s.slice(33 + CT)];
    let shared;
    try {
      shared = x25519.getSharedSecret(pair.x, epk);
    } catch {
      continue; // An all-zero secret: not a block that anyone honest wrote.
    }
    const ikm = concatBytes(ml_kem1024.decapsulate(ct, pair.dk), shared);
    const { key, commitment } = wrapKeys(ikm, context(AES, ct, epk, pair.public));
    if (!equalBytes(commitment, wrapped.slice(0, 32))) continue;
    return (await aes(key)).open(new Uint8Array(12), wrapped.slice(32)).catch(() => {
      throw damaged();
    });
  }
  throw damaged();
}

/** Opens a file with the pair that `keyPair` returns. Throws if a single bit has changed. */
export async function open(file, pair) {
  if (file.length < 11 || !equalBytes(file.slice(0, 7), MAGIC) || file[7] !== 1 || file[8] !== AES) throw damaged();
  const count = file[9] * 256 + file[10];
  const end = 11 + count * STANZA + 32;
  if (count < 1 || count > 1024 || file.length < end + 64 + TAG) throw damaged();
  const fileKey = await unwrap(file, count, pair);
  const keys = fileKeys(fileKey, file.slice(end - 32, end));
  if (!equalBytes(hmac(sha512, keys.mac, file.slice(0, end)), file.slice(end, end + 64))) throw damaged();

  const body = file.slice(end + 64);
  const cipher = await aes(keys.body);
  const chunks = Math.ceil(body.length / (CHUNK + TAG));
  const out = [];
  for (let i = 0; i < chunks; i++) {
    const piece = body.slice(i * (CHUNK + TAG), (i + 1) * (CHUNK + TAG));
    const plain = await cipher.open(nonce(i, i === chunks - 1), piece).catch(() => {
      throw damaged();
    });
    if (plain.length === 0 && chunks > 1) throw damaged();
    out.push(plain);
  }
  return concatBytes(...out);
}
