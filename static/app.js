import { accessTo, derive, fromText, openNote, pad, random, sealNote, sha256, toText, unpad } from "./crypto.js?v={v}";

const es = {
  title: "postnota: notas que se leen una vez",
  subtitle: "Notas que se leen una sola vez",
  tabSend: "Enviar una nota",
  tabAsk: "Pedir un secreto",
  text: "Tu nota",
  expires: "Caduca en",
  passOptional: "Contraseña (opcional)",
  create: "Crear el enlace",
  sentTitle: "Tu enlace está listo",
  sentNote: "Envíaselo a una sola persona. La primera vez que se abre, la nota se borra, así que no la abras para probar.",
  linkToSend: "Enlace para enviar",
  linkToKeep: "Enlace para guardar",
  copy: "Copiar",
  sentPass: "Dile la contraseña por otro lado: por teléfono, por ejemplo. Nunca junto al enlace.",
  sentManage: "Ver si la han leído, o borrarla",
  another: "Escribir otra",
  askNote: "Para cuando eres tú quien necesita la contraseña. Envías un enlace, la otra persona escribe en él el secreto y solo tú puedes abrirlo. Quien vea el enlace por el camino no puede leer la respuesta.",
  askCreate: "Crear la petición",
  askedOne: "Envía este enlace",
  askedOneNote: "A la persona que tiene el secreto. Solo le deja escribir.",
  askedTwo: "Guarda este para ti",
  askedTwoNote: "Es el único que abre la respuesta. Si lo pierdes, nadie puede recuperarla.",
  askedGo: "Ir a la página donde llegará la respuesta",
  askAnother: "Pedir otro",
  howTitle: "Cómo funciona",
  how1: "Tu navegador cifra la nota con AES-256-GCM antes de enviarla. La clave va al final del enlace, detrás de la #, y los navegadores nunca envían esa parte a ningún servidor. El mío solo recibe bytes que no puede leer.",
  how2: "Abrir el enlace no gasta la nota: lo hace el botón. Así, la vista previa que hacen WhatsApp o Slack de un enlace no la destruye.",
  how3: "Cuando pides un secreto, la respuesta se cifra para una clave que tu navegador acaba de crear, con X25519 y ML-KEM-1024 a la vez. Es el formato de",
  how3b: ", pensado para resistir a los ordenadores cuánticos.",
  limitsTitle: "Lo que no puede hacer",
  limit1: "Quien tenga el enlace de una nota puede abrirla. Si alguien se adelanta, la otra persona verá que ya se leyó y cuándo.",
  limit2: "No impide que quien la lee copie el texto o le haga una foto.",
  limit3: "La página que cifra viene de mi servidor, así que tienes que fiarte de que es la publicada. El código es abierto, pero no lo ha auditado nadie independiente.",
  pass: "Contraseña",
  open: "Abrir la nota",
  reply: "El secreto",
  send: "Cifrar y enviar",
  copyText: "Copiar el texto",
  delete: "Borrarla ahora",
  home: "Escribir una nota",
  code: "Código",
};

const texts = {
  en: {
    lives: ["1 hour", "1 day", "7 days", "30 days"],
    copied: "Copied",
    working: "One moment…",
    ready: ["You have been sent a note", "It can be read once. When you open it, it is deleted from the server, so do it when you can read it calmly."],
    readyPass: "It needs the passphrase that the sender should have given you. After 10 wrong ones, the note is destroyed.",
    read: ["Your note", "It is no longer on the server. When you close this page, it is gone."],
    opened: ["This note was already read", "It was opened on {at}. If it was not you, tell whoever sent it: someone else may have the link."],
    destroyed: ["This note was destroyed", "Someone entered 10 wrong passphrases. Ask for another one."],
    missing: ["There is nothing here", "The note has expired, was deleted or never existed."],
    broken: ["The link is incomplete", "The end is missing, which is where the key is. Copy it again in full."],
    trouble: "It could not be loaded",
    write: ["You are being asked for a secret", "What you write is encrypted in your browser. Only whoever created this link can open it, and only once."],
    written: ["Sent", "Whoever asked for it can open it now. You can close this page."],
    answered: ["This request already has an answer", "If it was not you, tell whoever sent you the link."],
    swapped: ["Do not write anything here", "The key that the server has given does not match the one in the link. Ask for a new link."],
    waiting: ["No answer yet", "This page checks on its own. You can close it and come back with the same link until {expires}."],
    arrived: ["The answer is here", "It can be read once. When you open it, it is deleted from the server."],
    manageReady: ["Nobody has read it yet", "It expires on {expires}."],
    manageOpened: ["It has been read", "It was opened on {at}."],
    manageDestroyed: ["The note was destroyed", "Someone entered 10 wrong passphrases."],
    deleted: ["Deleted", "The link no longer opens anything."],
    wrongPass: "That is not the passphrase. Tries left: {left}.",
    errors: {
      damaged: "The note is damaged and cannot be opened.",
      too_many: "You have created too many notes. Try again in ten minutes.",
      full: "There is no room for more notes right now. Try again later.",
      bad_request: "The note is too long.",
      network: "The server did not answer. Check your connection and try again.",
    },
  },
  es: {
    lives: ["1 hora", "1 día", "7 días", "30 días"],
    copied: "Copiado",
    working: "Un momento…",
    ready: ["Te han enviado una nota", "Solo se puede leer una vez. Al abrirla se borra del servidor, así que hazlo cuando puedas leerla con calma."],
    readyPass: "Necesita la contraseña que te habrá dado quien la envía. Tras 10 equivocadas, la nota se destruye.",
    read: ["Tu nota", "Ya no está en el servidor. Cuando cierres esta página, desaparece."],
    opened: ["Esta nota ya se leyó", "Se abrió el {at}. Si no fuiste tú, avisa a quien te la envió: puede que alguien más tenga el enlace."],
    destroyed: ["Esta nota se ha destruido", "Alguien puso 10 contraseñas equivocadas. Pide otra."],
    missing: ["Aquí no hay nada", "La nota ha caducado, la han borrado o no ha existido nunca."],
    broken: ["El enlace está incompleto", "Le falta el final, que es donde va la clave. Cópialo otra vez entero."],
    trouble: "No se ha podido cargar",
    write: ["Te piden un secreto", "Lo que escribas se cifra en tu navegador. Solo puede abrirlo quien creó este enlace, y una sola vez."],
    written: ["Enviado", "Quien te lo pidió ya puede abrirlo. Puedes cerrar esta página."],
    answered: ["Esta petición ya tiene respuesta", "Si no fuiste tú, avisa a quien te envió el enlace."],
    swapped: ["No escribas nada aquí", "La clave que ha dado el servidor no coincide con la del enlace. Pide un enlace nuevo."],
    waiting: ["Aún no hay respuesta", "Esta página lo comprueba sola. Puedes cerrarla y volver con el mismo enlace hasta el {expires}."],
    arrived: ["Ha llegado la respuesta", "Solo se puede leer una vez. Al abrirla se borra del servidor."],
    manageReady: ["Todavía no la ha leído nadie", "Caduca el {expires}."],
    manageOpened: ["Ya la han leído", "Se abrió el {at}."],
    manageDestroyed: ["La nota se ha destruido", "Alguien puso 10 contraseñas equivocadas."],
    deleted: ["Borrada", "El enlace ya no abre nada."],
    wrongPass: "Esa no es la contraseña. Intentos que quedan: {left}.",
    errors: {
      damaged: "La nota está dañada y no se puede abrir.",
      too_many: "Has creado demasiadas notas. Prueba otra vez en diez minutos.",
      full: "Ahora mismo no caben más notas. Prueba más tarde.",
      bad_request: "La nota es demasiado larga.",
      network: "El servidor no ha respondido. Revisa tu conexión y prueba otra vez.",
    },
  },
};

const lang = (navigator.languages?.length ? navigator.languages : [navigator.language])
  .map((l) => String(l).slice(0, 2))
  .find((l) => l in texts) ?? "en";
const t = texts[lang];
const $ = (id) => document.getElementById(id);

document.documentElement.lang = lang;
if (lang === "es") {
  document.title = es.title;
  for (const el of document.querySelectorAll("[data-t]")) el.textContent = es[el.dataset.t] ?? el.textContent;
  for (const el of document.querySelectorAll("[data-a]")) el.setAttribute("aria-label", es[el.dataset.a]);
}

const fill = (text, values) => text.replace(/\{(\w+)\}/g, (_, k) => values[k]);
const date = (seconds) =>
  new Date(seconds * 1000).toLocaleString(lang, { day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" });

class ApiError extends Error {
  constructor(code, info = {}) {
    super(code);
    this.info = info;
  }
}

async function api(method, path, body) {
  let res;
  try {
    res = await fetch(`/api/notes${path}`, {
      method,
      headers: body && { "content-type": "application/json" },
      body: body && JSON.stringify(body),
    });
  } catch {
    throw new ApiError("network");
  }
  const data = res.status === 204 ? {} : await res.json().catch(() => undefined);
  if (res.ok && data) return data;
  throw new ApiError(data?.error ?? "network", data);
}

const explain = (e) => t.errors[e.message] ?? t.errors.network;

// The libraries of the second lock are only downloaded by whoever needs them.
const postcifra = () => import("./postcifra.js?v={v}");

/** Runs `job` when the form is sent, with the button off so that it is not sent twice. */
function onSubmit(form, output, job) {
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const button = form.querySelector("[type=submit]");
    if (button.disabled) return;
    button.disabled = true;
    output.className = "result";
    output.textContent = t.working;
    try {
      await job();
      output.textContent = "";
    } catch (error) {
      output.className = "result bad";
      output.textContent = error.said ?? explain(error);
    } finally {
      button.disabled = false;
    }
  });
}

for (const button of document.querySelectorAll("[data-copy]")) {
  const label = button.textContent;
  button.addEventListener("click", async () => {
    const from = $(button.dataset.copy);
    const text = from.value ?? from.textContent;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // No permission: selected, it can at least be copied by hand.
      if (from.select) from.select();
      else getSelection().selectAllChildren(from);
      return;
    }
    button.textContent = t.copied;
    setTimeout(() => (button.textContent = label), 1500);
  });
}

// The page to write in.

function home() {
  $("home").hidden = false;
  for (const select of document.querySelectorAll(".life")) {
    [3600, 86400, 604800, 2592000].forEach((s, i) => select.add(new Option(t.lives[i], s, i === 1, i === 1)));
  }

  const tabs = [$("tab-send"), $("tab-ask")];
  const choose = (tab) => {
    for (const other of tabs) {
      const on = other === tab;
      other.setAttribute("aria-selected", on);
      other.tabIndex = on ? 0 : -1;
      $(other.getAttribute("aria-controls")).hidden = !on;
    }
  };
  for (const [i, tab] of tabs.entries()) {
    tab.addEventListener("click", () => choose(tab));
    tab.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
      choose(tabs[1 - i]);
      tabs[1 - i].focus();
    });
  }
  choose(tabs[0]);

  const show = (form, done) => {
    form.hidden = true;
    done.hidden = false;
    done.querySelector("h2").focus();
  };
  for (const again of document.querySelectorAll(".again")) {
    again.addEventListener("click", () => {
      const panel = again.closest("[role=tabpanel]");
      panel.querySelector("form").hidden = false;
      panel.querySelector("form").nextElementSibling.hidden = true;
      panel.querySelector("textarea, select").focus();
    });
  }

  onSubmit($("send-form"), $("send-result"), async () => {
    const passphrase = $("pass").value.trim();
    const { key, body, lock } = await sealNote($("text").value, passphrase);
    const manage = random(32);
    const { id } = await api("POST", "", {
      body: toText(body),
      passphrase: passphrase !== "",
      lock: toText(lock),
      manage: toText(await sha256(manage)),
      lifetime: Number($("send-life").value),
    });
    $("sent-link").value = `${location.origin}/n/${id}#${toText(key)}`;
    $("sent-manage").href = `/m/${id}#${toText(manage)}`;
    $("sent-pass").hidden = passphrase === "";
    $("send-form").reset();
    show($("send-form"), $("sent"));
  });

  onSubmit($("ask-form"), $("ask-result"), async () => {
    const seed = random(32);
    const pair = await requestKeys(seed);
    const access = await derive(seed, "postnota/v1/request/access", 32);
    const { id } = await api("POST", "", {
      public: toText(pair.public),
      lock: toText(await sha256(access)),
      manage: toText(await sha256(access)),
      lifetime: Number($("ask-life").value),
    });
    // The link that is sent carries the hash of the public key: if the server handed out another
    // one, the page would notice before anything is written.
    $("ask-link").value = `${location.origin}/r/${id}#${toText(await sha256(pair.public))}`;
    $("read-link").value = `${location.origin}/x/${id}#${toText(seed)}`;
    $("read-go").href = `/x/${id}#${toText(seed)}`;
    show($("ask-form"), $("asked"));
  });
}

async function requestKeys(seed) {
  const { keyPair } = await postcifra();
  return keyPair(await derive(seed, "postnota/v1/request/keys", 96));
}

// The pages of a link.

function say([title, note], values = {}) {
  $("view").hidden = false;
  $("view-title").textContent = title;
  $("view-note").textContent = fill(note, values);
  for (const id of ["open-form", "reply-form", "opened", "manage", "view-home"]) $(id).hidden = true;
}

function end(message, values) {
  say(message, values);
  $("view-home").hidden = false;
}

/** The ends that any link can have. */
function failed(e) {
  if (e.message === "not_found") end(t.missing);
  else if (e.message === "opened") end(t.opened, { at: date(e.info.at) });
  else if (e.message === "destroyed") end(t.destroyed);
  else return false;
  return true;
}

/** Asks for the contents, once, and opens them with `decrypt`. */
async function take(id, access, decrypt) {
  const claim = toText(random(32));
  const ask = () => api("POST", `/${id}/open`, { access: toText(access), claim });
  // If the connection drops halfway, the same reader has a minute to ask again.
  const { body } = await ask().catch((e) => {
    if (e.message !== "network") throw e;
    return new Promise((r) => setTimeout(r, 1500)).then(ask);
  });
  const text = await decrypt(fromText(body));
  say(t.read);
  $("opened-text").textContent = text;
  $("opened").hidden = false;
  $("view-home").hidden = false;
  $("view-title").focus();
  // The key has done its job: out of the address bar and of the history.
  history.replaceState(null, "", location.pathname);
  api("POST", `/${id}/done`, { claim }).catch(() => {}); // Otherwise the server deletes it in a minute.
}

/** What the button that opens does. `attempt` gets what is in the passphrase field. */
function openWith(attempt) {
  onSubmit($("open-form"), $("view-result"), async () => {
    try {
      await attempt($("open-passphrase").value.trim());
    } catch (e) {
      if (e.message === "wrong_key" && e.info.left > 0) e.said = fill(t.wrongPass, { left: e.info.left });
      else if (e.message === "wrong_key" && e.info.left === 0) return end(t.destroyed);
      else if (e.message === "wrong_key") return end(t.broken);
      else if (failed(e)) return;
      throw e;
    }
  });
}

async function readNote(id, key) {
  const note = await api("GET", `/${id}`);
  if (note.state !== "ready") return failed(new ApiError(note.state, note)) || end(t.missing);
  say(t.ready);
  if (note.passphrase) {
    $("view-note").textContent += ` ${t.readyPass}`;
    $("open-pass").hidden = false;
    $("open-passphrase").required = true;
  }
  $("open-form").hidden = false;
  openWith(async (passphrase) => take(id, await accessTo(key, passphrase), (body) => openNote(body, key, passphrase)));
}

async function writeAnswer(id, pin) {
  const note = await api("GET", `/${id}`);
  if (note.state !== "waiting") return note.public ? end(t.answered) : end(t.missing);
  const pub = fromText(note.public, 1600);
  if (toText(await sha256(pub)) !== toText(pin)) return end(t.swapped);
  say(t.write);
  $("reply-form").hidden = false;
  onSubmit($("reply-form"), $("view-result"), async () => {
    const { seal } = await postcifra();
    const file = await seal(pad($("reply").value), pub);
    try {
      await api("POST", `/${id}/answer`, { body: toText(file) });
    } catch (e) {
      if (e.message === "answered") return end(t.answered);
      if (failed(e)) return;
      throw e;
    }
    $("reply").value = "";
    say(t.written);
    $("view-title").focus();
  });
}

async function readAnswer(id, seed) {
  openWith(async () => {
    const [{ open }, pair, access] = [await postcifra(), await requestKeys(seed), await derive(seed, "postnota/v1/request/access", 32)];
    await take(id, access, async (file) => unpad(await open(file, pair)));
  });
  let shown = "";
  const check = async () => {
    let note;
    try {
      note = await api("GET", `/${id}`);
    } catch (e) {
      // A failed check in the middle of the wait is not the end of it.
      if (shown && e.message === "network") return setTimeout(check, 10_000);
      throw e;
    }
    if (note.state === "ready") {
      say(t.arrived);
      $("open-form").hidden = false;
    } else if (note.state === "waiting") {
      if (shown !== "waiting") say(t.waiting, { expires: date(note.expires) });
      const again = () => check().catch((e) => failed(e));
      setTimeout(() => (document.hidden ? document.addEventListener("visibilitychange", again, { once: true }) : again()), 10_000);
    } else {
      failed(new ApiError(note.state, note));
    }
    shown = note.state;
  };
  await check();
}

async function manageNote(id, token) {
  const note = await api("GET", `/${id}`);
  const what = { ready: t.manageReady, opened: t.manageOpened, destroyed: t.manageDestroyed }[note.state] ?? t.missing;
  say(what, { at: date(note.at), expires: date(note.expires) });
  $("view-home").hidden = false;
  if (note.state !== "ready") return;
  $("manage").hidden = false;
  $("delete").addEventListener("click", async () => {
    $("delete").disabled = true;
    try {
      await api("DELETE", `/${id}`, { token: toText(token) });
      end(t.deleted);
    } catch (e) {
      $("delete").disabled = false;
      if (failed(e)) return;
      $("view-result").className = "result bad";
      $("view-result").textContent = explain(e);
    }
  });
}

async function link(kind, id) {
  let secret;
  try {
    secret = fromText(location.hash.slice(1), 32);
  } catch {
    // Reloading after reading gets here, because the key is no longer in the address.
    secret = undefined;
  }
  try {
    if (!secret) {
      const note = await api("GET", `/${id}`);
      return failed(new ApiError(note.state, note)) || end(t.broken);
    }
    await { n: readNote, r: writeAnswer, x: readAnswer, m: manageNote }[kind](id, secret);
  } catch (e) {
    if (!failed(e)) end([t.trouble, explain(e)]);
  }
}

// Pasting another link in the same tab only changes what goes after the #.
addEventListener("hashchange", () => location.reload());

const [, kind, id] = location.pathname.split("/");
if (kind) link(kind, id);
else home();
