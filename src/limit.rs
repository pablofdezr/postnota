//! So that nobody fills the server on their own.

use std::collections::HashMap;

const WINDOW: i64 = 600;
const MAX: u32 = 60;

/// Counts what each address creates, and forgets everything every ten minutes.
#[derive(Default)]
pub(crate) struct Limit {
    window: i64,
    seen: HashMap<Vec<u8>, u32>,
}

impl Limit {
    pub(crate) fn allow(&mut self, who: &[u8], now: i64) -> bool {
        if self.window != now / WINDOW {
            self.window = now / WINDOW;
            self.seen = HashMap::new();
        }
        // An IPv6 customer gets at least a /64: counting whole addresses would count nothing.
        let key = match std::str::from_utf8(who).map(str::parse::<std::net::Ipv6Addr>) {
            Ok(Ok(v6)) => v6.octets().iter().take(8).copied().collect(),
            _ => who.to_vec(),
        };
        let n = self.seen.entry(key).or_default();
        *n += 1;
        *n <= MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_address_has_its_own_count_and_it_resets() {
        let mut l = Limit::default();
        assert!((0..MAX).all(|_| l.allow(b"1.2.3.4", 5)));
        assert!(!l.allow(b"1.2.3.4", 599));
        assert!(l.allow(b"1.2.3.5", 599));
        assert!(l.allow(b"1.2.3.4", 600));
        assert!((0..MAX).all(|i| l.allow(format!("2001:db8::{i:x}").as_bytes(), 600)));
        assert!(!l.allow(b"2001:db8::ffff", 600));
        assert!(l.allow(b"2001:db8:0:1::1", 600));
    }
}
