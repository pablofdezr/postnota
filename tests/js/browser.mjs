// Uses the site like a person would, in a real Chrome. Not part of CI:
//   chrome --headless=new --remote-debugging-port=9377 & node tests/js/browser.mjs http://127.0.0.1:4488 [folder for screenshots]
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";

const [site, shots] = process.argv.slice(2);
const DEBUG = "http://127.0.0.1:9377";

async function tab(url, { lang = "es", width = 1000, height = 900, dark = false } = {}) {
  const info = await (await fetch(`${DEBUG}/json/new?about:blank`, { method: "PUT" })).json();
  const ws = new WebSocket(info.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let n = 0;
  const pending = {};
  const problems = [];
  ws.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    if (m.id) pending[m.id](m.result ?? m);
    if (m.method === "Runtime.exceptionThrown") problems.push(m.params.exceptionDetails.exception?.description ?? "exception");
    if (m.method === "Log.entryAdded" && m.params.entry.source === "security") problems.push(m.params.entry.text);
  };
  const call = (method, params = {}) => new Promise((r) => ((pending[++n] = r), ws.send(JSON.stringify({ id: n, method, params }))));
  await call("Runtime.enable");
  await call("Log.enable");
  await call("Page.enable");
  const ua = (await (await fetch(`${DEBUG}/json/version`)).json())["User-Agent"];
  await call("Emulation.setUserAgentOverride", { userAgent: ua, acceptLanguage: lang });
  await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 2, mobile: width < 500 });
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: dark ? "dark" : "light" }] });
  const run = async (js) => {
    const r = await call("Runtime.evaluate", { expression: `(async()=>{const $=(i)=>document.getElementById(i);${js}})()`, awaitPromise: true, returnByValue: true, userGesture: true });
    assert(!r.exceptionDetails, r.exceptionDetails?.exception?.description);
    return r.result.value;
  };
  const until = async (js) => {
    for (let i = 0; i < 150; i++) {
      if (await run(`return Boolean(${js})`)) return;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`never: ${js}\n${await run("return document.querySelector('main').innerText")}`);
  };
  const page = {
    run,
    until,
    problems,
    go: async (to) => {
      await call("Page.navigate", { url: "about:blank" });
      await call("Page.navigate", { url: to });
      await until(`$("home") && (!$("home").hidden || !$("view").hidden)`);
    },
    title: () => run(`return $("view-title").textContent`),
    shot: async (name) => {
      assert(await run("return document.documentElement.scrollWidth <= document.documentElement.clientWidth"), `${name} overflows`);
      if (shots) writeFileSync(`${shots}/${name}.png`, Buffer.from((await call("Page.captureScreenshot", { captureBeyondViewport: true })).data, "base64"));
    },
    close: () => (ws.close(), fetch(`${DEBUG}/json/close/${info.id}`)),
  };
  await page.go(url);
  return page;
}

const secret = "usuario: ana\ncontraseña: <b>faro</b> & 9 🗼";
const write = (id, text) => `$(${JSON.stringify(id)}).value=${JSON.stringify(text)};`;

// A note
const ana = await tab(site);
await ana.shot("pn-home");
await ana.run(`${write("text", secret)} $("send-form").requestSubmit()`);
await ana.until(`!$("sent").hidden`);
await ana.shot("pn-sent");
const [link, manage] = await ana.run(`return [$("sent-link").value, $("sent-manage").href]`);
assert.match(link, /\/n\/[\w-]{22}#[\w-]{43}$/);

const luis = await tab(link, { dark: true });
await luis.shot("pn-ready");
await ana.go(manage);
assert.equal(await ana.title(), "Todavía no la ha leído nadie");
await luis.run(`$("open-form").requestSubmit()`);
await luis.until(`!$("opened").hidden`);
assert.equal(await luis.run(`return $("opened-text").textContent`), secret);
assert.equal(await luis.run("return location.hash"), "");
await luis.shot("pn-read");
await luis.go(link.split("#")[0]);
assert.equal(await luis.title(), "Esta nota ya se leyó");
await luis.go(link);
assert.equal(await luis.title(), "Esta nota ya se leyó");
await luis.shot("pn-gone");
await ana.go(manage);
assert.equal(await ana.title(), "Ya la han leído");

// With a passphrase
await ana.go(site);
await ana.run(`${write("text", "hola")} ${write("pass", "caña ")} $("send-form").requestSubmit()`);
await ana.until(`!$("sent").hidden`);
assert.equal(await ana.run(`return $("sent-pass").hidden`), false);
await luis.go(await ana.run(`return $("sent-link").value`));
await luis.run(`${write("open-passphrase", "cana")} $("open-form").requestSubmit()`);
await luis.until(`$("view-result").textContent.includes("9")`);
await luis.shot("pn-pass");
await luis.run(`${write("open-passphrase", "caña")} $("open-form").requestSubmit()`);
await luis.until(`!$("opened").hidden`);
assert.equal(await luis.run(`return $("opened-text").textContent`), "hola");

// Deleted before anyone reads it
await ana.go(site);
await ana.run(`${write("text", "hola")} $("send-form").requestSubmit()`);
await ana.until(`!$("sent").hidden`);
const [gone, remove] = await ana.run(`return [$("sent-link").value, $("sent-manage").href]`);
await luis.go(gone.slice(0, -5));
assert.equal(await luis.title(), "El enlace está incompleto");
await ana.go(remove);
await ana.run(`$("delete").click()`);
await ana.until(`$("view-title").textContent === "Borrada"`);
await luis.go(gone);
assert.equal(await luis.title(), "Aquí no hay nada");

// A request, in English and on a phone
const eve = await tab(site, { lang: "en", width: 390, height: 844 });
await eve.shot("pn-home-phone");
await eve.run(`$("tab-ask").click()`);
await eve.shot("pn-ask");
await eve.run(`$("ask-form").requestSubmit()`);
await eve.until(`!$("asked").hidden`);
await eve.shot("pn-asked");
const [ask, read] = await eve.run(`return [$("ask-link").value, $("read-link").value]`);
await eve.go(read);
assert.equal(await eve.title(), "No answer yet");
const [address, pin] = ask.split("#");
await luis.go(`${address}#${pin[0] === "A" ? "B" : "A"}${pin.slice(1)}`);
assert.equal(await luis.title(), "No escribas nada aquí");
await luis.go(ask);
await luis.shot("pn-reply");
await luis.run(`${write("reply", secret)} $("reply-form").requestSubmit()`);
await luis.until(`$("view-title").textContent === "Enviado"`);
await luis.go(ask);
assert.equal(await luis.title(), "Esta petición ya tiene respuesta");
await eve.until(`$("view-title").textContent === "The answer is here"`); // it checks on its own
await eve.run(`$("open-form").requestSubmit()`);
await eve.until(`!$("opened").hidden`);
assert.equal(await eve.run(`return $("opened-text").textContent`), secret);
await eve.shot("pn-answer");

for (const p of [ana, luis, eve]) {
  // Cloudflare adds scripts of its own to the page. They must not run: the policy blocks them.
  const ours = p.problems.filter((x) => !/^(Loading the script 'https:\/\/static\.cloudflareinsights|Executing inline script)/.test(x));
  console.log(`${p.problems.length - ours.length} scripts of others, blocked`);
  assert.deepEqual(ours, []);
  await p.close();
}
console.log("all good");
