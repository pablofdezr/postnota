//! What the browser encrypts opens with the postcifra program. Needs Node.
#![allow(clippy::unwrap_used)]

use postcifra::{Identity, Unlock, decrypt};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn the_rust_program_opens_what_the_browser_seals() {
    let id = Identity::generate().unwrap();
    for text in ["", "Nos vemos a las nueve 🗼", &"x".repeat(70_000)] {
        let mut node = Command::new("node")
            .args(["tests/js/seal.js", text])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = node.stdin.take().unwrap();
        stdin.write_all(id.public().to_text().as_bytes()).unwrap();
        drop(stdin);
        let out = node.wait_with_output().unwrap();
        assert!(out.status.success());
        let mut opened = Vec::new();
        decrypt(&out.stdout[..], &mut opened, Unlock::Identity(&id)).unwrap();
        assert_eq!(opened, text.as_bytes());
    }
}
