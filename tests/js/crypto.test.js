import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { accessTo, derive, fromText, openNote, pad, random, sealNote, sha256, toText, unpad } from "../../static/crypto.js";
// The file that the site serves, not its source.
import { keyPair, open, seal } from "../../static/postcifra.js";

const text = "La contraseña es «faro-9» 🗼";

test("a note opens with its link, and the server's hash matches", async () => {
  const note = await sealNote(text);
  assert.equal(await openNote(note.body, note.key), text);
  assert.deepEqual(await sha256(await accessTo(note.key)), note.lock);
  await assert.rejects(openNote(note.body, random(32)), /damaged/);
});

test("with a passphrase, the link alone opens nothing", async () => {
  const note = await sealNote(text, "caña");
  assert.equal(await openNote(note.body, note.key, "caña"), text);
  // The same word typed on a system that writes the ñ as two characters.
  assert.equal(await openNote(note.body, note.key, "caña".normalize("NFD")), text);
  for (const wrong of ["", "cana"]) {
    await assert.rejects(openNote(note.body, note.key, wrong), /damaged/);
    assert.notDeepEqual(await sha256(await accessTo(note.key, wrong)), note.lock);
  }
});

test("changing any byte is noticed", async () => {
  const note = await sealNote("hola");
  for (let i = 0; i < note.body.length; i += 7) {
    const bad = note.body.slice();
    bad[i] ^= 1;
    await assert.rejects(openNote(bad, note.key), /damaged/);
  }
});

test("the size does not give the length away", async () => {
  const [a, b] = [await sealNote("sí"), await sealNote("x".repeat(1000))];
  assert.equal(a.body.length, b.body.length);
  for (const s of ["", "a", "x".repeat(1020), "x".repeat(1021), "ñ".repeat(10_000)]) assert.equal(unpad(pad(s)), s);
  assert.throws(() => unpad(new Uint8Array([0, 0, 0, 9, 1])), /damaged/);
});

test("text in links", () => {
  for (const n of [0, 1, 2, 3, 32]) assert.deepEqual(fromText(toText(random(n)), n).length, n);
  for (const bad of ["a b", "á", "a", "%00"]) assert.throws(() => fromText(bad, 32), /damaged/);
});

const armored = (file) =>
  Uint8Array.from(atob(readFileSync(new URL(`../vectors/${file}`, import.meta.url), "utf8").replace(/-----.*-----/g, "").replace(/\s/g, "")), (c) => c.charCodeAt(0));

test("opens the frozen files of postcifra", async () => {
  const [id, pub] = [armored("v1.identity"), armored("v1.pub")];
  // version, protection, X25519, ML-KEM-1024 / version, X25519, ML-KEM-1024
  const pair = { x: id.slice(2, 34), dk: id.slice(34, 34 + 3168), public: pub.slice(1, 1 + 1600) };
  const file = new Uint8Array(readFileSync(new URL("../vectors/v1.aes.postcifra", import.meta.url)));
  const want = new Uint8Array(readFileSync(new URL("../vectors/v1.txt", import.meta.url)));
  assert.deepEqual(await open(file, pair), want);
});

test("answers open with the seed of the request and nothing else", async () => {
  const pair = keyPair(await derive(random(32), "postnota/v1/request", 96));
  assert.equal(pair.public.length, 1600);
  for (const n of [0, 1, 65536, 65537, 200_000]) {
    const data = new Uint8Array(n).map((_, i) => i * 31);
    assert.deepEqual(await open(await seal(data, pair.public), pair), data);
  }
  const file = await seal(new TextEncoder().encode("hola"), pair.public);
  await assert.rejects(open(file, keyPair(random(96))), /damaged/);
  for (let i = 0; i < file.length; i += 13) {
    const bad = file.slice();
    bad[i] ^= 1;
    await assert.rejects(open(bad, pair), /damaged/, `byte ${i}`);
  }
  for (const n of [0, 5, 11, 1700, file.length - 1]) await assert.rejects(open(file.slice(0, n), pair), /damaged/);
});
