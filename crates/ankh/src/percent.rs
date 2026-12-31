//! Percent-encoding in the one form that Ankh's URIs and URLs have: whatever
//! must be escaped is, as uppercase `%XX`, and nothing else is.

/// Escapes every UTF-8 byte but letters, digits, `-._~` and those in `also`.
pub(crate) fn encode(s: &str, also: &[u8]) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if is_plain(b, also) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Undoes [`encode`]. `None` if this isn't what it writes.
pub(crate) fn decode(s: &str, also: &[u8]) -> Option<String> {
    let mut out = Vec::new();
    let mut rest = s.as_bytes();
    loop {
        rest = match rest {
            [] => break,
            [b'%', a, b, rest @ ..] => {
                let digit = |d: &u8| if d.is_ascii_lowercase() { None } else { (*d as char).to_digit(16) };
                let byte = (digit(a)? * 16 + digit(b)?) as u8;
                if is_plain(byte, also) {
                    return None;
                }
                out.push(byte);
                rest
            }
            [b, rest @ ..] if is_plain(*b, also) => {
                out.push(*b);
                rest
            }
            _ => return None,
        };
    }
    String::from_utf8(out).ok()
}

fn is_plain(b: u8, also: &[u8]) -> bool {
    b.is_ascii_alphanumeric() || b"-._~".contains(&b) || also.contains(&b)
}
