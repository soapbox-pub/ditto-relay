//! HashWX 1.0, the hash that proofs of work are made with (02 §7.1), written
//! from its [specification](https://github.com/tevador/hashwx/blob/v1.0.0/doc/specification.md),
//! whose sections the comments name. It interprets its programs, which is
//! enough to check a proof; looking for one is far faster compiled.

const PROGRAMS: usize = 32;
const MEMORY: usize = 16384;
/// How many times all the programs run, first writing memory and then reading it (3.2, 3.3).
const PASSES: usize = 4;
/// How many times programs may start over in one pass (3.2).
const BRANCHES: u32 = 32;

/// Appendix D.1.
const SHALLOW: &str = "\
    02143675 03416752 04567123 06375214 10452376 13025476 13520476 13627054 13720645 13720654 13725406 13726054 \
    14503276 14572306 14603725 14672035 14672053 14702653 14703625 14752306 14753206 14763052 15670234 15670243 \
    15706234 15706243 15760324 15760423 16472053 16570243 17320654 17326045 17326054 17462035 17463052 17506234 \
    17506243 17560234 17560243 17605243 17642053 17643052 17650234 20463715 23017645 23106745 23170645 23170654 \
    24071653 24173650 24571306 24573106 24671035 24753106 25067341 25167034 25167304 25170634 25176034 25607134 \
    25670134 25760143 25760314 25760341 25760413 26157304 26157403 26157430 26175340 26175430 27105643 27143605 \
    27143650 27150643 27156034 27156304 27156340 27165304 27165403 27310654 27650341 30416725 30426751 30526741 \
    30615472 32016745 32017645 32105476 32106745 32107654 32157406 32160754 32716045 32716054 34071652 34617025 \
    34627051 34672051 34720651 35076421 35607124 35627041 35670124 35670241 35670421 35716042 35726014 35760124 \
    36507124 36705421 36715402 37412650 37516042 37516402 37615042 37615240 37615402 40321675 40326715 42051376 \
    42063715 42063751 42103675 42107635 42153076 42176053 42673015 42703615 42751306 43012675 43016752 43025176 \
    43026715 43027615 43027651 43062715 43527106 43572106 43602715 43620751 43627015 43627051 45061732 45302176 \
    45317206 45327106 45372106 46320715 46327015 46371052 46751230 47301625 47302651 47561203 50326471 50341276 \
    50342176 50461273 50461732 50463721 50473612 50742631 52041376 52043176 52067341 52067413 52106734 52317406 \
    52403176 52743106 52760341 53026741 53402176 53420176 53741206 53742106 54062713 54063172 54302176 54317206 \
    54607123 54607132 54761320 56041723 56043712 56043721 56402713 56403721 56741203 60315472 60315724 60325471 \
    60375412 60451273 60451372 60451723 60451732 60452371 60452731 60475312 60475321 60541273 60542173 60542731 \
    60543172 60543271 60745312 62043751 62157340 62403715 63015472 63527401 64317025 64502371 64571230 64571320 \
    64572130 65042173 65047321 67315204 67315402 67315420 67541230 70452613 70543612 72143650 72165340 72165430 \
    72560134 73415206 73516420 73526410 73615402 73650412 74651023 74651230 75041623 75316240 75316420 75326140 \
    76045213 76045312 76305412 76315420 76325410 76451032 76451230 76451320 76452130 76452310 76453120 76453210 \
    76540312 76541230 76541320 76542130";

/// Appendix D.2.
const DEEP: &str = "\
    02713456 03172456 04127356 05123746 06123475 10723456 17023456 20713456 27013456 30172456 37102456 40127356 \
    47120356 50123746 57123046 60123475 67123405 67123450 72013456 73102456 74120356 75123046 76123405 76123450";

/// Entry `n` of a table of 8 digits each, with a space after each.
fn entry(table: &str, n: u64) -> [usize; 8] {
    let at = n as usize * 9;
    let digits = &table.as_bytes()[at..at + 8];
    std::array::from_fn(|i| usize::from(digits[i] - b'0'))
}

/// Which of a program's 7 arithmetic instructions multiply: template `n` of the 35 in Appendix B,
/// which are the ways to put three M's in seven places, in order.
fn template(n: u64) -> [bool; 7] {
    let ways = (0..5).flat_map(|a| (a + 1..6).flat_map(move |b| (b + 1..7).map(move |c| [a, b, c])));
    let places = ways.into_iter().nth(n as usize).expect("there are 35");
    std::array::from_fn(|i| places.contains(&i))
}

fn sip_round([mut a, mut b, mut c, mut d]: [u64; 4]) -> [u64; 4] {
    a = a.wrapping_add(b);
    c = c.wrapping_add(d);
    b = b.rotate_right(51) ^ a;
    d = d.rotate_right(48) ^ c;
    a = a.rotate_right(32);
    c = c.wrapping_add(b);
    a = a.wrapping_add(d);
    b = b.rotate_right(47) ^ c;
    d = d.rotate_right(43) ^ a;
    [a, b, c.rotate_right(32), d]
}

/// The generator of pseudorandom numbers (Appendix A).
struct Siphash {
    key: [u64; 2],
    state: [u64; 4],
    given: usize,
}

impl Siphash {
    fn new(key: [u64; 2], salt: u64) -> Self {
        let mut v = [0x736f6d6570736575 ^ key[0], 0x646f72616e646f6d ^ key[1], 0x6c7967656e657261 ^ key[0], 0x7465646279746573 ^ key[1]];
        v[3] ^= salt;
        v = sip_round(v);
        v[0] ^= salt;
        v[2] ^= 0xbb;
        Siphash { key, state: sip_round(sip_round(sip_round(v))), given: 0 }
    }

    fn next(&mut self) -> u64 {
        if self.given == 4 {
            let mut v: [u64; 4] = std::array::from_fn(|i| self.state[i] ^ self.key[i % 2]);
            for _ in 0..4 {
                v = sip_round(v);
            }
            self.state = v;
            self.given = 0;
        }
        self.given += 1;
        self.state[4 - self.given]
    }
}

#[derive(Clone, Copy)]
enum Op {
    MulOr,
    MulXor,
    MulAdd,
    XorRor,
    AddRor,
    SubRor,
    XorAsr,
    AddAsr,
    SubAsr,
    XorLsr,
    AddLsr,
    SubLsr,
}

const MULTIPLY: [Op; 3] = [Op::MulOr, Op::MulXor, Op::MulAdd];
const SHIFT: [Op; 9] = [Op::XorRor, Op::AddRor, Op::SubRor, Op::XorAsr, Op::AddAsr, Op::SubAsr, Op::XorLsr, Op::AddLsr, Op::SubLsr];

#[derive(Clone, Copy)]
struct Instruction {
    op: Op,
    dst: usize,
    src: usize,
    imm: u32,
}

/// A program, but for the instructions that all have (2.2).
struct Program {
    rmcg_dst: usize,
    rmcg_imm: u32,
    body: [Instruction; 7],
}

impl Program {
    /// 2.3.
    fn generate(rng: &mut Siphash, deep: bool) -> Self {
        let r: [u64; 16] = std::array::from_fn(|_| rng.next());
        let mut dst = [0; 8];
        for i in 1..8 {
            let j = ((r[i - 1] >> 32) % (i as u64 + 1)) as usize;
            dst[i] = dst[j];
            dst[j] = i;
        }
        let from = if deep { entry(DEEP, r[7] % 24) } else { entry(SHALLOW, r[7] % 256) };
        let multiplies = template(r[7] % 35);
        let body = std::array::from_fn(|j| {
            let low = r[j] & 0xffff_ffff;
            let op = if multiplies[j] { MULTIPLY[(low % 3) as usize] } else { SHIFT[(low % 9) as usize] };
            let number = r[9 + j];
            let imm = match op {
                Op::MulOr | Op::MulXor | Op::MulAdd => [1, 9, 33][(number % 3) as usize],
                Op::XorRor | Op::AddRor | Op::SubRor => 1 + (number % 63) as u32,
                _ => 1 + (number % 3) as u32,
            };
            Instruction { op, dst: dst[j + 1], src: dst[from[j + 1]], imm }
        });
        Program { rmcg_dst: dst[0], rmcg_imm: 1 + (r[8] % 63) as u32, body }
    }
}

/// A hash function, made from a seed (2).
pub struct HashWx {
    programs: Vec<Program>,
    key: [u64; 2],
}

impl HashWx {
    pub fn new(seed: &[u8; 32]) -> Self {
        let word = |i: usize| u64::from_le_bytes(seed[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
        let mut rng = Siphash::new([word(0), word(1)], u64::MAX);
        let programs = (0..PROGRAMS).map(|i| Program::generate(&mut rng, i % 6 == 0)).collect();
        HashWx { programs, key: [word(2), word(3)] }
    }

    /// The hash of a nonce (3).
    pub fn hash(&self, nonce: u64) -> u64 {
        let mut rng = Siphash::new(self.key, nonce);
        let mut r: [u64; 8] = std::array::from_fn(|_| rng.next());
        let r8 = ((r[0] ^ r[4]) & !7) | 3;
        let mut memory = vec![0; MEMORY + 8];
        memory[MEMORY..].copy_from_slice(&r8.to_le_bytes());
        let mut stored = MEMORY;
        for reads in [false, true] {
            for _ in 0..PASSES {
                let mut branches = BRANCHES;
                for (i, program) in self.programs.iter().enumerate() {
                    let last = i == PROGRAMS - 1;
                    loop {
                        if !reads {
                            stored -= 64;
                            for (word, value) in memory[stored..stored + 64].as_chunks_mut::<8>().0.iter_mut().zip(r.iter().rev()) {
                                word.copy_from_slice(&value.to_le_bytes());
                            }
                        }
                        let mixed = r[program.rmcg_dst].wrapping_mul(r8).rotate_right(program.rmcg_imm);
                        r[program.rmcg_dst] = mixed;
                        for i in &program.body {
                            let src = if reads { load(&memory, r[i.src]) } else { r[i.src] };
                            r[i.dst] = i.run(r[i.dst], src);
                        }
                        // The last program goes on until none may (2.3.2).
                        if branches == 0 || !(last || mixed >> 5 & 1 == 0) {
                            break;
                        }
                        branches -= 1;
                    }
                }
            }
        }
        let [a, b, c, d, e, f, g, h] = r;
        sip_round([a, b, c, d])[3] ^ sip_round([e, f, g, h])[3] ^ r8
    }
}

fn load(memory: &[u8], address: u64) -> u64 {
    let at = address as usize % MEMORY;
    u64::from_le_bytes(memory[at..at + 8].try_into().expect("8 bytes"))
}

impl Instruction {
    fn run(&self, dst: u64, src: u64) -> u64 {
        let imm = u64::from(self.imm);
        let ror = dst.rotate_right(self.imm);
        let asr = (dst as i64 >> self.imm) as u64;
        let lsr = dst >> self.imm;
        match self.op {
            Op::MulOr => (dst | imm).wrapping_mul(src),
            Op::MulXor => (dst ^ imm).wrapping_mul(src),
            Op::MulAdd => dst.wrapping_add(imm).wrapping_mul(src),
            Op::XorRor => ror ^ src,
            Op::AddRor => ror.wrapping_add(src),
            Op::SubRor => ror.wrapping_sub(src),
            Op::XorAsr => asr ^ src,
            Op::AddAsr => asr.wrapping_add(src),
            Op::SubAsr => asr.wrapping_sub(src),
            Op::XorLsr => lsr ^ src,
            Op::AddLsr => lsr.wrapping_add(src),
            Op::SubLsr => lsr.wrapping_sub(src),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appendix F.
    #[test]
    fn its_test_vectors() {
        let first = b"This is a test seed for hashwx\0\0";
        let second = b"Lorem ipsum dolor sit amet\0\0\0\0\0\0";
        for (seed, nonce, hash) in [
            (first, 0, 0x973684176f8ee362),
            (first, 123456, 0x401983bb07d69b07),
            (second, 123456, 0x4af38d834a9a8d3d),
            (second, 987654321123456789, 0x6a8a5514432e17a3),
        ] {
            assert_eq!(HashWx::new(seed).hash(nonce), hash);
        }
    }

    #[test]
    fn its_tables_are_whole() {
        assert_eq!((SHALLOW.len() + 1, DEEP.len() + 1), (256 * 9, 24 * 9));
        assert_eq!(template(34), [false, false, false, false, true, true, true]);
    }
}
