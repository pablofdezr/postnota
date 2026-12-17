<p align="center">
  <a href="https://postnota.pablofr.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="static/logo-dark.svg">
      <img src="static/logo.svg" width="420" alt="postnota">
    </picture>
  </a>
</p>

<p align="center">
  Notes that can be read once. The server that stores them cannot read them.
</p>

<p align="center">
  <a href="https://github.com/pablofdezr/postnota/actions/workflows/ci.yml"><img src="https://github.com/pablofdezr/postnota/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  <a href="https://postnota.pablofr.com"><b>Write a note</b></a>
</p>

It does two things:

- **Send a note.** You write it, you get a link, and the first person who opens it reads it. After
  that the link only says that it was read, and when.
- **Ask for a secret.** You are the one who needs the password. You send a link, the other person
  writes in it, and only you can open the answer.

> [!WARNING]
> **It has not been audited.** The algorithms are standards, but the way they are combined is mine
> and nobody independent has reviewed it.

## What travels in the link

```
https://postnota.pablofr.com/n/0BfvOS5f5hHGWKKaqzvboA#IljSNOVForIVHtwfu_…
                               the id, the server      the key, which the browser
                               receives it             never sends to the server
```

### Send a note

1. The browser creates a random 32-byte key and derives two values from it with HKDF-SHA-512: the
   AES-256-GCM key that encrypts the note, and an access value.
2. The server receives the encrypted note and the SHA-256 of the access value.
3. Whoever has the link derives the same two values. The access value proves to the server that they
   have the key without showing it, and the server hands over the note and deletes it.

With a passphrase, it goes through 600,000 rounds of PBKDF2 and is mixed into the key, so the link
alone is not enough. After 10 wrong attempts the note is destroyed.

### Ask for a secret

1. Your browser creates an X25519 and an ML-KEM-1024 key pair from a 32-byte seed. The seed goes in
   the link that you keep. The server receives the public half.
2. The link that you send carries the SHA-256 of that public key. If the server handed out a
   different key, the page would refuse to write anything.
3. The answer is a [postcifra](https://github.com/pablofdezr/postcifra) file: opening it without the
   seed takes breaking both algorithms.

Seeing the link that you send is not enough to read the answer.

### When the note is deleted

- Opening the page does not delete it, pressing the button does. The previews that chat apps make of
  a link would destroy it otherwise.
- As soon as the browser confirms that it has decrypted the note, the server deletes it. If that
  confirmation never arrives, it does so a minute later. During that minute only the browser that
  opened it can ask again.
- SQLite overwrites what it deletes with zeros (`secure_delete`).
- Notes that nobody opens expire after 1 hour, 1 day, 7 days or 30 days.

## What it does not protect from

- **Whoever gets the link first.** It is the secret. If someone else opens it, the other person will
  see that it was read and when, but it was read.
- **The server lying to you.** The page that encrypts comes from it. A server that has been taken over
  could send a page that copies the key, and so could Cloudflare, which is in front of
  postnota.pablofr.com. Running your own only changes who you trust.
- **The reader**, who can copy the text.
- **Being seen using it.** The server knows when a note was created and opened, from which address,
  and its size rounded up to 1 KiB.

## Run your own

You need Rust 1.90 or later and a C compiler. It is one program with the page inside and one file
with the data.

```sh
cargo install --git https://github.com/pablofdezr/postnota
POSTNOTA_DB=notes.db PORT=3000 postnota
```

Put it behind a proxy with HTTPS: browsers do not offer their cryptography to pages without it,
except on `localhost`. The limit of notes per address reads `cf-connecting-ip`, the header that
Cloudflare sets. Without Cloudflare in front, anyone can write that header and skip the limit.

## API

Binary values are base64url without padding. Everything is encrypted before it gets here.

| Request | Body | Answer |
|---|---|---|
| `POST /api/notes` | `body` or `public`, `lock`, `manage`, `lifetime`, `passphrase` | `id`, `expires` |
| `GET /api/notes/{id}` | | `state`, `at`, `expires`, `passphrase`, `public` |
| `POST /api/notes/{id}/open` | `access`, `claim` | `body` |
| `POST /api/notes/{id}/done` | `claim` | |
| `POST /api/notes/{id}/answer` | `body` | |
| `DELETE /api/notes/{id}` | `token` | |

## Development

```sh
npm ci && npm test        # the cryptography of the browser
cargo test                # the server, and that the Rust program opens what the browser encrypts
npm run build             # rebuilds static/postcifra.js
```

`tests/js/browser.mjs` uses the whole site in a real Chrome.

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your choice. The Geist fonts have
[their own](static/geist-OFL.txt).
