// How a note is encrypted. Everything here runs in the browser (and in the tests, with Node).
//
// The link carries a random 256-bit key after the #, a part that browsers never send. From it come
// two values: one encrypts the note and the other, `access`, is what the server asks for before
// handing the note over. The server only keeps a hash of `access`, and cannot go back from it to
// the key.

const utf8 = new TextEncoder();
const ROUNDS = 600_000;

export const random = (n) => crypto.getRandomValues(new Uint8Array(n));

export function toText(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function fromText(text, length) {
  if (!/^[\w-]*$/.test(text)) throw new Error("damaged");
  let bytes;
  try {
    bytes = Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  } catch {
    throw new Error("damaged");
  }
  if (length !== undefined && bytes.length !== length) throw new Error("damaged");
  return bytes;
}

export const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

export async function derive(secret, label, n) {
  const key = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  const how = { name: "HKDF", hash: "SHA-512", salt: new Uint8Array(), info: utf8.encode(label) };
  return new Uint8Array(await crypto.subtle.deriveBits(how, key, n * 8));
}

// Short and long notes look alike from outside: the length goes inside, and the rest is filler up
// to a multiple of 1 KiB.
export function pad(text) {
  const body = utf8.encode(text);
  const out = new Uint8Array(Math.ceil((body.length + 4) / 1024) * 1024);
  new DataView(out.buffer).setUint32(0, body.length);
  out.set(body, 4);
  return out;
}

export function unpad(bytes) {
  const n = bytes.length < 4 ? Infinity : new DataView(bytes.buffer, bytes.byteOffset).getUint32(0);
  if (n > bytes.length - 4) throw new Error("damaged");
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(4, 4 + n));
}

// The passphrase is mixed with the key of the link: neither is enough without the other.
async function keys(key, passphrase) {
  let secret = key;
  if (passphrase) {
    const pass = await crypto.subtle.importKey("raw", utf8.encode(passphrase.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
    const how = { name: "PBKDF2", hash: "SHA-512", salt: key, iterations: ROUNDS };
    const stretched = new Uint8Array(await crypto.subtle.deriveBits(how, pass, 512));
    secret = new Uint8Array(96);
    secret.set(key);
    secret.set(stretched, 32);
  }
  const raw = await derive(secret, "postnota/v1/key", 32);
  return {
    aes: await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]),
    access: await derive(secret, "postnota/v1/access", 32),
  };
}

// The nonce can be fixed because each key encrypts a single note.
const gcm = { name: "AES-GCM", iv: new Uint8Array(12), additionalData: utf8.encode("postnota/v1") };

export async function sealNote(text, passphrase = "") {
  const key = random(32);
  const { aes, access } = await keys(key, passphrase);
  const body = new Uint8Array(await crypto.subtle.encrypt(gcm, aes, pad(text)));
  return { key, body, lock: await sha256(access) };
}

export const accessTo = async (key, passphrase = "") => (await keys(key, passphrase)).access;

export async function openNote(body, key, passphrase = "") {
  const { aes } = await keys(key, passphrase);
  let plain;
  try {
    plain = await crypto.subtle.decrypt(gcm, aes, body);
  } catch {
    throw new Error("damaged");
  }
  return unpad(new Uint8Array(plain));
}
