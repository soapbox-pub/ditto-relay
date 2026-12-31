//! Fingerprints, by which relays compare what they have (08 §11.1).

use crate::cid;
use crate::json::Value;

/// Makes the fingerprint of a range from its ids, given in order, without keeping them all.
#[derive(Debug, Default)]
pub struct Fingerprint {
    piece: Vec<Value>,
    pieces: Vec<Value>,
}

impl Fingerprint {
    pub fn push(&mut self, id: &str) {
        self.piece.push(id.into());
        if id.ends_with("aa") {
            self.cut();
        }
    }

    fn cut(&mut self) {
        let piece = Value::Array(std::mem::take(&mut self.piece));
        self.pieces.push(cid::of(&piece).into());
    }

    pub fn finish(mut self) -> String {
        if !self.piece.is_empty() {
            self.cut();
        }
        cid::of(&Value::Array(self.pieces))
    }
}

/// The fingerprint of a range with these ids, in order.
pub fn fingerprint<S: AsRef<str>>(ids: &[S]) -> String {
    let mut fingerprint = Fingerprint::default();
    ids.iter().for_each(|id| fingerprint.push(id.as_ref()));
    fingerprint.finish()
}
