//! Gzip (RFC 1952), and the deflate in it (RFC 1951), of what Ankh sends:
//! JSON, over half of which is often signatures, keys and hashes. Nothing in
//! those was there before, and to look for it at each byte is most of what
//! compressing them takes elsewhere. Here they're passed over, and only
//! written in fewer bits, so a page of posts takes a fifth of the time that
//! it took, and comes out as short. What's text takes as long as it does
//! with others.

/// How far back what's referred to may be.
const WINDOW: usize = 32 << 10;
/// The shortest that's looked for, and the longest that one symbol says.
const SHORTEST: usize = 5;
const LONGEST: usize = 258;
/// So much is looked through before it's written, with codes of its own.
const BLOCK: usize = 64 << 10;
/// After so many bytes of which none was there before, those that are like a
/// hash are passed over.
const PATIENCE: usize = 24;
const HASH_BITS: u32 = 12;

/// The symbol that ends a block, after those of each byte.
const END: usize = 256;
const LITERALS: usize = 286;
const DISTANCES: usize = 30;
/// The longest code that's given: five fit in [what may be
/// added](Bits::add), with what's left of a byte.
const MOST_BITS: usize = 10;

/// What doesn't get shorter.
const SHORT: usize = 100;

/// What it starts with: that it's compressed by deflate, as fast as can be,
/// and nothing else of what it could say.
const HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 4, 255];

/// A text in gzip.
pub fn whole(text: &[u8]) -> Vec<u8> {
    let mut out = HEADER.to_vec();
    deflate(text, true, &mut out);
    out.extend(crc32fast::hash(text).to_le_bytes());
    out.extend((text.len() as u32).to_le_bytes());
    out
}

/// Text as some whole bytes of deflate, which refer to nothing before them,
/// and after which there may be more: so one that many are sent is
/// compressed once.
pub fn part(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if text.len() > SHORT {
        deflate(text, false, &mut out);
    } else {
        let size = text.len() as u16;
        out.push(0);
        out.extend(size.to_le_bytes());
        out.extend((!size).to_le_bytes());
        out.extend(text);
    }
    out
}

/// A text in gzip that's sent in [parts](part).
#[derive(Default)]
pub struct Parts {
    began: bool,
    sum: crc32fast::Hasher,
    size: u32,
}

impl Parts {
    /// What to send of a part: that, and before the first, what gzip starts
    /// with.
    pub fn add(&mut self, text: &[u8]) -> &'static [u8] {
        self.sum.update(text);
        self.size = self.size.wrapping_add(text.len() as u32);
        match std::mem::replace(&mut self.began, true) {
            true => &[],
            false => &HEADER,
        }
    }

    /// What to send after the last.
    pub fn end(mut self) -> Vec<u8> {
        let mut out = self.add(&[]).to_vec();
        // A last block, with nothing in it.
        out.extend([3, 0]);
        out.extend(self.sum.finalize().to_le_bytes());
        out.extend(self.size.to_le_bytes());
        out
    }
}

/// Add a text to what's compressed, which ends with it if it's the last, and
/// otherwise with a whole byte.
fn deflate(text: &[u8], last: bool, out: &mut Vec<u8>) {
    let start = out.len();
    let blocks = text.len().div_ceil(BLOCK).max(1);
    // No code is longer than a byte by more than a quarter, and those of a
    // block take less than 300 bytes to say.
    out.resize(start + text.len() * 5 / 4 + blocks * 400 + 16, 0);
    let mut bits = Bits {
        out: &mut out[start..],
        at: 0,
        last: 0,
        count: 0,
    };
    let (mut seen, mut found) = ([0; 1 << HASH_BITS], Vec::with_capacity(256));
    for block in 0..blocks {
        let from = block * BLOCK;
        let to = text.len().min(from + BLOCK);
        found.clear();
        let counts = look(text, from, to, &mut seen, &mut found);
        let last = last && block == blocks - 1;
        write(&text[from..to], &found, counts, last, &mut bits);
    }
    if !last {
        // A block that's stored, with nothing in it.
        bits.add(code(0, 3));
        bits.align();
        bits.add(code(0, 16));
        bits.add(code(0xffff, 16));
    }
    bits.align();
    let end = start + bits.at;
    out.truncate(end);
}

/// Where what starts with the same was last, by its hash.
type Seen = [u32; 1 << HASH_BITS];

/// Some bytes as they are, then so many that were there before, so far back.
struct Found {
    literals: u32,
    length: u16,
    distance: u16,
}

fn word(text: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(text[at..at + 8].try_into().expect("8 bytes"))
}

/// Whether 8 bytes may all be of a hash: none is a space or a quote, nor of
/// another alphabet.
fn is_dense(word: u64) -> bool {
    const EACH: u64 = u64::MAX / 255;
    (word | word.wrapping_sub(EACH * b'+' as u64)) & (EACH << 7) == 0
}

/// How many bytes after two places are the same, up to an end.
fn same(text: &[u8], a: usize, b: usize, end: usize) -> usize {
    let mut n = 0;
    while b + n + 8 <= end {
        let differ = word(text, a + n) ^ word(text, b + n);
        if differ != 0 {
            return n + differ.trailing_zeros() as usize / 8;
        }
        n += 8;
    }
    while b + n < end && text[a + n] == text[b + n] {
        n += 1;
    }
    n
}

/// Look for what was there before in part of a text, and count the others.
fn look(
    text: &[u8],
    from: usize,
    to: usize,
    seen: &mut Seen,
    found: &mut Vec<Found>,
) -> [u32; LITERALS] {
    assert!(to <= text.len());
    let mut counts = [0; LITERALS];
    // How far it got, up to where that's in what was found, and how many
    // bytes there were since of which none was there before.
    let (mut at, mut written, mut missed) = (from, from, 0);
    while at + 8 <= to {
        let here = word(text, at);
        let start = here << (64 - 8 * SHORTEST);
        let hash = start.wrapping_mul(0x9e37_79b1_85eb_ca87) >> (64 - HASH_BITS);
        let before = std::mem::replace(&mut seen[hash as usize], at as u32) as usize;
        if word(text, before) << (64 - 8 * SHORTEST) != start
            || before >= at
            || at - before > WINDOW
        {
            counts[here as usize & 0xff] += 1;
            (at, missed) = (at + 1, missed + 1);
            if missed == PATIENCE {
                missed = 0;
                while at + 8 <= to && is_dense(word(text, at)) {
                    for byte in word(text, at).to_le_bytes() {
                        counts[usize::from(byte)] += 1;
                    }
                    at += 8;
                }
            }
            continue;
        }
        let distance = at - before;
        let mut start = at;
        while start > written && start > distance && text[start - 1] == text[start - 1 - distance] {
            start -= 1;
            counts[usize::from(text[start])] -= 1;
        }
        at += SHORTEST + same(text, before + SHORTEST, at + SHORTEST, to);
        let (mut literals, mut left) = ((start - written) as u32, at - start);
        while left > 0 {
            // What's left after that mustn't be too short to say.
            let length = match left {
                ..=LONGEST => left,
                _ => LONGEST.min(left - 3),
            };
            left -= length;
            found.push(Found {
                literals: std::mem::take(&mut literals),
                length: length as u16,
                distance: distance as u16,
            });
        }
        (written, missed) = (at, 0);
    }
    for byte in &text[at..to] {
        counts[usize::from(*byte)] += 1;
    }
    counts
}

/// A symbol, how many more bits say which it is of those that it stands for,
/// and those bits.
type Said = (usize, u32, u32);

fn of_length(length: u16) -> Said {
    match u32::from(length) - 3 {
        n @ 0..4 => (257 + n as usize, 0, 0),
        255 => (285, 0, 0),
        n => {
            let more = n.ilog2() - 2;
            let symbol = 257 + 4 * more + (n >> more);
            (symbol as usize, more, n & ((1 << more) - 1))
        }
    }
}

fn of_distance(distance: u16) -> Said {
    match u32::from(distance) - 1 {
        n @ 0..2 => (n as usize, 0, 0),
        n => {
            let more = n.ilog2() - 1;
            let symbol = 2 * more + (n >> more);
            (symbol as usize, more, n & ((1 << more) - 1))
        }
    }
}

/// Some bits, in the highest, and how many they are, in the lowest.
type Code = u64;

fn code(bits: u32, count: u32) -> Code {
    match count {
        0 => 0,
        _ => u64::from(bits) << (64 - count) | u64::from(count),
    }
}

fn length_of(code: Code) -> u32 {
    code as u32 & 31
}

/// The codes of some symbols, by how often each is there: as Huffman's are,
/// but none longer than `most` bits.
fn codes<const N: usize>(mut counts: [u32; N], most: usize) -> [Code; N] {
    // Some who read it refuse fewer than two.
    let used = counts.iter().filter(|count| **count > 0).count();
    let unused = counts.iter_mut().filter(|count| **count == 0);
    unused
        .take(2_usize.saturating_sub(used))
        .for_each(|count| *count = 1);
    let mut order: Vec<u32> = Vec::with_capacity(N);
    for (symbol, count) in counts.iter().enumerate() {
        if *count > 0 {
            order.push(count << 9 | symbol as u32);
        }
    }
    order.sort_unstable();
    let mut many = depths(order.iter().map(|one| one >> 9).collect());
    // Those too long become the longest, and for the room that takes, others
    // get longer.
    for length in most + 1..many.len() {
        many[most] += std::mem::take(&mut many[length]);
    }
    let taken: u32 = (1..=most)
        .map(|length| many[length] << (most - length))
        .sum();
    for _ in 1 << most..taken {
        let length = (1..most).rev().find(|length| many[*length] > 0);
        let length = length.expect("there's room for all");
        many[length] -= 1;
        many[length + 1] += 2;
        many[most] -= 1;
    }
    let mut lengths = [0; N];
    let mut rarest = order.iter();
    for length in (1..=most).rev() {
        for one in rarest.by_ref().take(many[length] as usize) {
            lengths[(one & 511) as usize] = length;
        }
    }
    // Those of a length go by the order of their symbols.
    let mut next = [0_u32; 16];
    for length in 1..=most {
        next[length] = (next[length - 1] + many[length - 1]) << 1;
    }
    lengths.map(|length| {
        let bits = next[length];
        next[length] += 1;
        match length as u32 {
            0 => 0,
            length => code(bits.reverse_bits() >> (32 - length), length),
        }
    })
}

/// How many leaves of Huffman's tree are how deep, by what two or more weigh,
/// the lightest first: as Moffat and Katajainen do it, in place.
fn depths(mut a: Vec<u32>) -> [u32; 33] {
    let n = a.len();
    // Each becomes what a node weighs, and then where its parent is.
    let (mut node, mut leaf) = (0, 0);
    for next in 0..n - 1 {
        let mut lightest = |a: &mut [u32]| {
            if leaf >= n || (node < next && a[node] < a[leaf]) {
                node += 1;
                std::mem::replace(&mut a[node - 1], next as u32)
            } else {
                leaf += 1;
                a[leaf - 1]
            }
        };
        a[next] = lightest(&mut a) + lightest(&mut a);
    }
    // Then how deep it is.
    a[n - 2] = 0;
    for next in (0..n - 2).rev() {
        a[next] = a[a[next] as usize] + 1;
    }
    let (mut many, mut nodes) = ([0; 33], n - 1);
    let (mut free, mut depth) = (1, 0);
    while free > 0 {
        let here = a[..nodes].iter().rev();
        let here = here.take_while(|node| **node == depth).count();
        nodes -= here;
        many[depth.min(32) as usize] += (free - here) as u32;
        (free, depth) = (2 * here, depth + 1);
    }
    many
}

/// Bits that are written. The last of them are still in `last`, where
/// they're the highest: what's below those doesn't count.
struct Bits<'o> {
    out: &'o mut [u8],
    at: usize,
    last: u64,
    count: u32,
}

impl Bits<'_> {
    /// Add some, of which there may be 59 until they're [written](Self::flush):
    /// the lowest are where a code says how long it is.
    fn add(&mut self, code: Code) {
        self.last = self.last >> length_of(code) | code;
        self.count += length_of(code);
    }

    fn say(&mut self, codes: &[Code], (symbol, more, bits): Said) {
        self.add(codes[symbol]);
        self.add(code(bits, more));
    }

    /// Write those that are, and go on after the last byte that's full.
    fn flush(&mut self) {
        let bits = self.last >> ((64 - self.count) & 63);
        self.out[self.at..self.at + 8].copy_from_slice(&bits.to_le_bytes());
        self.at += self.count as usize / 8;
        self.count &= 7;
    }

    fn literals(&mut self, text: &[u8], codes: &[Code; LITERALS]) {
        let (fives, rest) = text.as_chunks::<5>();
        // At hand, rather than in `self`.
        let (mut last, mut count, mut at) = (self.last, self.count, self.at);
        for five in fives {
            for byte in five {
                let code = codes[usize::from(*byte)];
                // The bits of a code are above the 32 lowest.
                last = last >> (code & 63) | code;
                count += code as u32;
            }
            let bits = last >> ((64 - count) & 63);
            self.out[at..at + 8].copy_from_slice(&bits.to_le_bytes());
            at += count as usize / 8;
            count &= 7;
        }
        (self.last, self.count, self.at) = (last, count, at);
        rest.iter()
            .for_each(|byte| self.add(codes[usize::from(*byte)]));
        self.flush();
    }

    /// Go on with a whole byte.
    fn align(&mut self) {
        self.flush();
        if self.count > 0 {
            self.add(code(0, 8 - self.count));
            self.flush();
        }
    }
}

/// The lengths of codes, as a block starts with them: each, or that the last
/// is there so many times more, or that there's none for so many.
fn runs(lengths: &[u32]) -> Vec<Said> {
    let mut out = Vec::with_capacity(lengths.len());
    for run in lengths.chunk_by(|a, b| a == b) {
        let (length, mut left) = (run[0] as usize, run.len() as u32);
        if length > 0 {
            out.push((length, 0, 0));
            left -= 1;
        }
        while left > 0 {
            let (symbol, more, least, most) = match (length, left) {
                (_, ..3) => (length, 0, 1, 1),
                (0, 3..11) => (17, 3, 3, 10),
                (0, _) => (18, 7, 11, 138),
                _ => (16, 2, 3, 6),
            };
            let now = left.min(most);
            out.push((symbol, more, now - least));
            left -= now;
        }
    }
    out
}

/// Write part of a text, in which that was found, and of the others there
/// are so many.
fn write(text: &[u8], found: &[Found], mut literals: [u32; LITERALS], last: bool, out: &mut Bits) {
    /// In which order a block has how long the codes of the lengths are.
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut distances = [0; DISTANCES];
    literals[END] = 1;
    for one in found {
        literals[of_length(one.length).0] += 1;
        distances[of_distance(one.distance).0] += 1;
    }
    let (literals, distances) = (codes(literals, MOST_BITS), codes(distances, MOST_BITS));
    let all: Vec<u32> = literals
        .iter()
        .chain(&distances)
        .map(|code| length_of(*code))
        .collect();
    let runs = runs(&all);
    let mut counts = [0; ORDER.len()];
    runs.iter().for_each(|(symbol, ..)| counts[*symbol] += 1);
    let lengths = codes(counts, 7);
    for (bits, count) in [
        (u32::from(last) | 2 << 1, 3),
        (LITERALS as u32 - 257, 5),
        (DISTANCES as u32 - 1, 5),
        (ORDER.len() as u32 - 4, 4),
    ] {
        out.add(code(bits, count));
    }
    out.flush();
    for symbol in ORDER {
        out.add(code(length_of(lengths[symbol]), 3));
        out.flush();
    }
    for run in runs {
        out.say(&lengths, run);
        out.flush();
    }
    let mut at = 0;
    for one in found {
        let end = at + one.literals as usize;
        out.literals(&text[at..end], &literals);
        out.say(&literals, of_length(one.length));
        out.say(&distances, of_distance(one.distance));
        out.flush();
        at = end + usize::from(one.length);
    }
    out.literals(&text[at..], &literals);
    out.add(literals[END]);
    out.flush();
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::read::{DeflateDecoder, GzDecoder};

    use super::*;

    fn read(mut from: impl Read) -> Vec<u8> {
        let mut out = Vec::new();
        from.read_to_end(&mut out).expect("it can be read");
        out
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as usize % n
        }
    }

    /// Something of what there may be: hashes, text, what was there before,
    /// the same byte many times, and anything at all.
    fn something(r: &mut Random, size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < size {
            let n = 1 + r.below(600);
            match r.below(6) {
                0 | 1 => out.extend((0..n).map(|_| b"AZaz09-_bcdefghi"[r.below(16)])),
                2 => out.extend((0..n).map(|_| b"  aeiou nrst\",:{}"[r.below(17)])),
                3 if !out.is_empty() => {
                    let from = r.below(out.len());
                    let to = out.len().min(from + n * (1 + r.below(4)));
                    out.extend_from_within(from..to);
                }
                4 => out.extend(vec![r.below(256) as u8; n]),
                _ => out.extend((0..n / 8).map(|_| r.below(256) as u8)),
            }
        }
        out.truncate(size);
        out
    }

    #[test]
    fn can_be_read_back() {
        let r = &mut Random(0x9e37_79b9);
        let sizes = (0..40).chain([255, 256, 257, 258, 259, 260, 261, 262, 300, 5_000]);
        let around = [BLOCK, 2 * BLOCK].into_iter().flat_map(|n| n - 9..n + 10);
        let sizes: Vec<usize> = sizes.chain(around).collect();
        for size in sizes {
            let texts = [
                something(r, size),
                vec![b'a'; size],
                (0..size).map(|n| (n % 7) as u8).collect(),
                (0..size).map(|_| r.below(256) as u8).collect(),
            ];
            for text in texts {
                let packed = whole(&text);
                assert!(read(GzDecoder::new(&packed[..])) == text, "{size}");
                assert!(packed.len() <= size + size / 50 + 130, "{size}");
            }
        }
        for _ in 0..200 {
            let size = r.below(200_000);
            let text = something(r, size);
            assert!(read(GzDecoder::new(&whole(&text)[..])) == text, "{size}");
        }
    }

    #[test]
    fn joins_parts() {
        let r = &mut Random(7);
        for count in 0..12 {
            let parts: Vec<Vec<u8>> = (0..count)
                .map(|_| {
                    let size = [0, 1, SHORT, SHORT + 1, 2_000, 70_000][r.below(6)];
                    something(r, size)
                })
                .collect();
            let (mut all, mut out) = (Parts::default(), Vec::new());
            for part in &parts {
                out.extend(all.add(part));
                out.extend(super::part(part));
                // All that was sent can be read.
                let mut so_far = Vec::new();
                let _ = DeflateDecoder::new(&out[HEADER.len()..]).read_to_end(&mut so_far);
                assert!(so_far.ends_with(part));
            }
            out.extend(all.end());
            assert!(read(GzDecoder::new(&out[..])) == parts.concat());
        }
    }

    /// What was made for: a page of records, whose signatures can't get
    /// shorter than three quarters.
    #[test]
    fn makes_pages_as_short_as_others_do() {
        let r = &mut Random(3);
        let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let words = [
            "river", "stone", "bread", "falcon", "delta", "papyrus", "a", "of",
        ];
        let mut page = String::from(r#"{"records":["#);
        for _ in 0..20 {
            let mut hash = |n| -> String {
                (0..n)
                    .map(|_| char::from(letters[r.below(letters.len())]))
                    .collect()
            };
            let (id, sig) = (hash(52), hash(888));
            let text: Vec<&str> = (0..30).map(|_| words[r.below(words.len())]).collect();
            page += &format!(
                r#"{{"author":"did:key:uoCQFBQUFBQUFBQUFBQUFBQUF_Z8Q4fIlT6h9pem3OhTwZg","body":{{"text":"{}"}},"id":"bafkrei{id}","published":"2026-12-31T10:{}:00.000Z","sig":"{sig}"}},"#,
                text.join(" "),
                10 + r.below(50),
            );
        }
        let mut other = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut other, page.as_bytes()).unwrap();
        let (ours, other) = (whole(page.as_bytes()).len(), other.finish().unwrap().len());
        assert!(ours < other, "{ours} bytes, and {other}");
    }
}
