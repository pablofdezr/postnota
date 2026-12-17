//! Where the notes wait to be read. They arrive encrypted and the key is never here.

use rusqlite::{Connection, OptionalExtension, Row, params};
use sha2::{Digest, Sha256};
use std::path::Path;
use subtle::ConstantTimeEq;

/// How long the first reader can ask again for a note, in case the connection drops halfway.
pub const GRACE: i64 = 60;
/// Wrong passphrases before a note is destroyed.
pub const TRIES: i64 = 10;
/// Notes and requests alive at once. Full, it would take about 1 GiB.
const MAX_ROWS: i64 = 20_000;

pub type Hash = [u8; 32];

pub fn hash(secret: &[u8]) -> Hash {
    Sha256::digest(secret).into()
}

pub struct Store(Connection);

pub struct New<'a> {
    pub id: &'a str,
    /// The public key, if this is a request: somebody else will write the note.
    pub public: Option<&'a [u8]>,
    pub body: Option<&'a [u8]>,
    pub passphrase: bool,
    /// Hash of what opens the note.
    pub lock: &'a Hash,
    /// Hash of what lets whoever wrote it delete it.
    pub manage: &'a Hash,
    pub expires: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum State {
    /// A request that nobody has answered.
    Waiting,
    Ready,
    /// When it was opened.
    Opened(i64),
    /// Too many wrong passphrases.
    Destroyed,
}

#[derive(Debug)]
pub struct Look {
    pub state: State,
    pub passphrase: bool,
    pub expires: i64,
    pub public: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Opening {
    Body(Vec<u8>),
    /// The key is not the right one. With a passphrase, how many tries are left.
    Wrong(Option<i64>),
    No(State),
}

struct Note {
    public: Option<Vec<u8>>,
    body: Option<Vec<u8>>,
    passphrase: bool,
    lock: Hash,
    manage: Hash,
    expires: i64,
    opened: Option<i64>,
    claim: Option<Hash>,
    tries: i64,
}

impl Note {
    fn read(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            public: r.get("public")?,
            body: r.get("body")?,
            passphrase: r.get("passphrase")?,
            lock: r.get("lock")?,
            manage: r.get("manage")?,
            expires: r.get("expires")?,
            opened: r.get("opened")?,
            claim: r.get("claim")?,
            tries: r.get("tries")?,
        })
    }

    fn state(&self) -> State {
        match (self.opened, &self.body) {
            (Some(at), _) => State::Opened(at),
            (None, _) if self.tries >= TRIES => State::Destroyed,
            (None, None) => State::Waiting,
            (None, Some(_)) => State::Ready,
        }
    }
}

type Result<T> = rusqlite::Result<T>;

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        Self::prepare(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<Self> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(db: Connection) -> Result<Self> {
        // secure_delete: what is deleted is overwritten with zeros. And no WAL, which would keep
        // old pages around.
        db.execute_batch(
            "PRAGMA secure_delete = ON;
             PRAGMA journal_mode = TRUNCATE;
             CREATE TABLE IF NOT EXISTS notes (
               id TEXT PRIMARY KEY,
               public BLOB,
               body BLOB,
               passphrase INTEGER NOT NULL,
               lock BLOB NOT NULL,
               manage BLOB NOT NULL,
               expires INTEGER NOT NULL,
               opened INTEGER,
               claim BLOB,
               tries INTEGER NOT NULL DEFAULT 0
             ) STRICT, WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS notes_expires ON notes (expires);",
        )?;
        Ok(Self(db))
    }

    fn find(&self, id: &str, now: i64) -> Result<Option<Note>> {
        self.0
            .query_row(
                "SELECT * FROM notes WHERE id = ? AND expires > ?",
                params![id, now],
                Note::read,
            )
            .optional()
    }

    /// `false` if there is no room for more.
    pub fn add(&self, n: &New<'_>) -> Result<bool> {
        let added = self.0.execute(
            "INSERT INTO notes (id, public, body, passphrase, lock, manage, expires)
             SELECT ?, ?, ?, ?, ?, ?, ? WHERE (SELECT count(*) FROM notes) < ?",
            params![
                n.id,
                n.public,
                n.body,
                n.passphrase,
                n.lock,
                n.manage,
                n.expires,
                MAX_ROWS
            ],
        )?;
        Ok(added == 1)
    }

    pub fn look(&self, id: &str, now: i64) -> Result<Option<Look>> {
        Ok(self.find(id, now)?.map(|n| Look {
            state: n.state(),
            passphrase: n.passphrase,
            expires: n.expires,
            public: n.public,
        }))
    }

    /// Stores the answer to a request. Only the first one counts.
    pub fn answer(&self, id: &str, body: &[u8], now: i64) -> Result<Option<bool>> {
        if self.find(id, now)?.is_none_or(|n| n.public.is_none()) {
            return Ok(None);
        }
        let stored = self.0.execute(
            "UPDATE notes SET body = ? WHERE id = ? AND body IS NULL AND opened IS NULL",
            params![body, id],
        )?;
        Ok(Some(stored == 1))
    }

    /// Hands a note over, once. `claim` is a random value of whoever is reading: for [`GRACE`]
    /// seconds, it lets them, and nobody else, ask again.
    pub fn take(&self, id: &str, access: &[u8], claim: &Hash, now: i64) -> Result<Option<Opening>> {
        let Some(n) = self.find(id, now)? else {
            return Ok(None);
        };
        let state = n.state();
        if matches!(state, State::Destroyed | State::Waiting) {
            return Ok(Some(Opening::No(state)));
        }
        if !same(&hash(access), &n.lock) {
            // Without a passphrase the key has 256 bits: there is nothing to guess, and counting
            // would let anyone who knows the address destroy the note.
            if !n.passphrase || n.opened.is_some() {
                return Ok(Some(Opening::Wrong(None)));
            }
            let left = TRIES - n.tries - 1;
            self.0.execute(
                "UPDATE notes SET tries = tries + 1, body = iif(?, body, NULL) WHERE id = ?",
                params![left > 0, id],
            )?;
            return Ok(Some(Opening::Wrong(Some(left))));
        }
        match (n.opened, n.body) {
            (None, Some(body)) => {
                self.0.execute(
                    "UPDATE notes SET opened = ?, claim = ? WHERE id = ?",
                    params![now, claim, id],
                )?;
                Ok(Some(Opening::Body(body)))
            }
            (Some(at), Some(body))
                if now < at + GRACE && n.claim.is_some_and(|c| same(&c, claim)) =>
            {
                Ok(Some(Opening::Body(body)))
            }
            _ => Ok(Some(Opening::No(state))),
        }
    }

    /// The reader has it: the contents go now, without waiting for [`GRACE`].
    pub fn done(&self, id: &str, claim: &Hash) -> Result<()> {
        self.0.execute(
            "UPDATE notes SET body = NULL, claim = NULL WHERE id = ? AND claim = ?",
            params![id, claim],
        )?;
        Ok(())
    }

    /// Deletes a note and every trace of it, for whoever wrote it or can open it.
    pub fn delete(&self, id: &str, token: &[u8], now: i64) -> Result<bool> {
        let Some(n) = self.find(id, now)? else {
            return Ok(false);
        };
        let token = hash(token);
        if !same(&token, &n.manage) && !same(&token, &n.lock) {
            return Ok(false);
        }
        self.0
            .execute("DELETE FROM notes WHERE id = ?", params![id])?;
        Ok(true)
    }

    /// Removes what has expired and the contents of what has been read.
    pub fn sweep(&self, now: i64) -> Result<()> {
        self.0
            .execute("DELETE FROM notes WHERE expires <= ?", params![now])?;
        self.0.execute(
            "UPDATE notes SET body = NULL, claim = NULL WHERE body IS NOT NULL AND opened <= ?",
            params![now - GRACE],
        )?;
        Ok(())
    }
}

fn same(a: &Hash, b: &Hash) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn note<'a>(id: &'a str, body: &'a [u8], lock: &'a Hash) -> New<'a> {
        New {
            id,
            public: None,
            body: Some(body),
            passphrase: false,
            lock,
            manage: &[9; 32],
            expires: 1000,
        }
    }

    #[test]
    fn a_dropped_connection_can_retry_for_a_minute_and_nobody_else_can() {
        let s = Store::in_memory().unwrap();
        s.add(&note("a", b"hola", &hash(b"key"))).unwrap();
        let (me, other) = ([1; 32], [2; 32]);
        let body = Opening::Body(b"hola".to_vec());
        assert_eq!(s.take("a", b"key", &me, 100).unwrap().unwrap(), body);
        assert_eq!(s.take("a", b"key", &me, 159).unwrap().unwrap(), body);
        let no = Opening::No(State::Opened(100));
        assert_eq!(s.take("a", b"key", &other, 101).unwrap().unwrap(), no);
        assert_eq!(s.take("a", b"key", &me, 160).unwrap().unwrap(), no);
    }

    #[test]
    fn what_is_read_or_expired_is_not_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.db");
        let secret = b"a-very-recognisable-secret".repeat(40);
        let in_file = || {
            std::fs::read(&path)
                .unwrap()
                .windows(26)
                .any(|w| w == b"a-very-recognisable-secret")
        };
        let s = Store::open(&path).unwrap();

        s.add(&note("read", &secret, &hash(b"key"))).unwrap();
        assert!(in_file());
        s.take("read", b"key", &[1; 32], 100).unwrap();
        s.sweep(159).unwrap();
        assert!(in_file());
        s.sweep(160).unwrap();
        assert!(!in_file());
        assert_eq!(
            s.look("read", 200).unwrap().unwrap().state,
            State::Opened(100)
        );

        s.add(&note("confirmed", &secret, &hash(b"key"))).unwrap();
        s.take("confirmed", b"key", &[1; 32], 100).unwrap();
        s.done("confirmed", &[2; 32]).unwrap();
        assert!(in_file());
        s.done("confirmed", &[1; 32]).unwrap();
        assert!(!in_file());

        s.add(&note("expired", &secret, &hash(b"key"))).unwrap();
        assert!(s.look("expired", 999).unwrap().is_some());
        assert!(s.look("expired", 1000).unwrap().is_none());
        assert!(s.take("expired", b"key", &[1; 32], 1000).unwrap().is_none());
        s.sweep(1000).unwrap();
        assert!(!in_file());
    }
}
