//! The gadget library of the draft's "Construction": forms, domains under construction, and the
//! `commit`, `field`, `range`, `tfield`, `relate`, `const`, `eq`, `prod`, `add`, `sub` and
//! `nonzero` expansions.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// FxHash-style hasher for the column index. Its keys are column names the derivation
/// itself generates, never input, so SipHash's flooding resistance buys nothing here.
#[derive(Default)]
struct NameHasher(u64);

impl Hasher for NameHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(8) {
            let mut w = [0u8; 8];
            w[..c.len()].copy_from_slice(c);
            self.0 =
                (self.0.rotate_left(5) ^ u64::from_le_bytes(w)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
}

/// A form: the XOR of `(column, shift)` reads and a constant bit. XOR cancels equal reads; the
/// reads are kept sorted by (column, shift), the order the description writes them in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lin {
    pub t: Vec<(u32, u8)>,
    pub k: bool,
}

impl Lin {
    pub fn constant(k: bool) -> Self {
        Lin { t: Vec::new(), k }
    }

    pub fn read(col: usize) -> Self {
        Lin {
            t: vec![(col as u32, 0)],
            k: false,
        }
    }

    /// `self XOR o`.
    pub fn x(&self, o: &Lin) -> Lin {
        let (mut i, mut j) = (0, 0);
        let mut t = Vec::with_capacity(self.t.len() + o.t.len());
        while i < self.t.len() && j < o.t.len() {
            match self.t[i].cmp(&o.t[j]) {
                std::cmp::Ordering::Less => {
                    t.push(self.t[i]);
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    t.push(o.t[j]);
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    i += 1;
                    j += 1;
                }
            }
        }
        t.extend_from_slice(&self.t[i..]);
        t.extend_from_slice(&o.t[j..]);
        Lin { t, k: self.k ^ o.k }
    }

    /// `self XOR 1`.
    pub fn not(&self) -> Lin {
        Lin {
            t: self.t.clone(),
            k: !self.k,
        }
    }

    /// `self XOR bit` for a constant.
    pub fn xk(&self, bit: bool) -> Lin {
        Lin {
            t: self.t.clone(),
            k: self.k ^ bit,
        }
    }

    /// The next-row form `x'`: every read at shift 1.
    pub fn nxt(&self) -> Lin {
        assert!(
            self.t.iter().all(|&(_, s)| s == 0),
            "next of a shifted form"
        );
        Lin {
            t: self.t.iter().map(|&(c, _)| (c, 1)).collect(),
            k: self.k,
        }
    }

    pub fn to_form(&self) -> crate::export::Form {
        (
            self.t.iter().map(|&(c, s)| (c as usize, s)).collect(),
            self.k,
        )
    }
}

pub fn zero() -> Lin {
    Lin::constant(false)
}

pub fn one() -> Lin {
    Lin::constant(true)
}

/// `const(v, w)`: the w forms that are the constant bits of v, low bit first.
pub fn cst(v: u64, w: usize) -> Vec<Lin> {
    (0..w)
        .map(|i| Lin::constant(i < 64 && v >> i & 1 == 1))
        .collect()
}

pub fn zeros(n: usize) -> Vec<Lin> {
    vec![Lin::constant(false); n]
}

pub fn nxts(xs: &[Lin]) -> Vec<Lin> {
    xs.iter().map(Lin::nxt).collect()
}

pub fn xor_all<'a>(xs: impl IntoIterator<Item = &'a Lin>) -> Lin {
    xs.into_iter().fold(Lin::default(), |a, b| a.x(b))
}

/// Bitwise XOR of two equal-length lists.
pub fn xors(xs: &[Lin], ys: &[Lin]) -> Vec<Lin> {
    assert_eq!(xs.len(), ys.len());
    xs.iter().zip(ys).map(|(a, b)| a.x(b)).collect()
}

pub fn cat(parts: &[&[Lin]]) -> Vec<Lin> {
    parts.iter().flat_map(|p| p.iter().cloned()).collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Committed,
    Range(u64, u64),
    /// Bit `bit` of the public field named `group`.
    Bit(u8, String),
}

pub struct Rel {
    pub name: String,
    pub a: Lin,
    pub b: Lin,
    pub c: Lin,
}

/// One domain under construction.
pub struct Sys {
    pub n: u64,
    pub names: Vec<String>,
    pub kinds: Vec<Kind>,
    index: HashMap<String, usize, BuildHasherDefault<NameHasher>>,
    pub rels: Vec<Rel>,
}

impl Sys {
    pub fn new(n: u64) -> Self {
        Sys {
            n,
            names: Vec::new(),
            kinds: Vec::new(),
            index: HashMap::default(),
            rels: Vec::new(),
        }
    }

    fn push(&mut self, name: String, kind: Kind) -> Lin {
        let at = self.names.len();
        assert!(
            self.index.insert(name.clone(), at).is_none(),
            "column {name} twice"
        );
        self.names.push(name);
        self.kinds.push(kind);
        Lin::read(at)
    }

    pub fn col_index(&self, name: &str) -> usize {
        *self
            .index
            .get(name)
            .unwrap_or_else(|| panic!("no column {name}"))
    }

    /// The form reading the column called `name`.
    pub fn lin(&self, name: &str) -> Lin {
        Lin::read(self.col_index(name))
    }

    pub fn commit(&mut self, name: &str) -> Lin {
        self.push(name.to_string(), Kind::Committed)
    }

    fn commit_owned(&mut self, name: String) -> Lin {
        self.push(name, Kind::Committed)
    }

    pub fn field(&mut self, name: &str, w: usize) -> Vec<Lin> {
        (0..w)
            .map(|i| self.commit_owned(format!("{name}.{i}")))
            .collect()
    }

    /// A public column that is 1 on rows `lo <= z < hi`; an empty range is stored as `(0, 0)`.
    pub fn rng(&mut self, name: &str, lo: u64, hi: u64) -> Lin {
        let (lo, hi) = if hi <= lo { (0, 0) } else { (lo, hi) };
        self.push(name.to_string(), Kind::Range(lo, hi))
    }

    /// Public columns `name.0 .. name.(w-1)`, bit `i` of the public field `name`.
    pub fn tfield(&mut self, name: &str, w: usize) -> Vec<Lin> {
        (0..w)
            .map(|i| self.push(format!("{name}.{i}"), Kind::Bit(i as u8, name.to_string())))
            .collect()
    }

    /// `A AND B = C`.
    pub fn relate3(&mut self, name: &str, a: &Lin, b: &Lin, c: &Lin) {
        self.rels.push(Rel {
            name: name.to_string(),
            a: a.clone(),
            b: b.clone(),
            c: c.clone(),
        });
    }

    /// `A AND B = 0`.
    pub fn relate(&mut self, name: &str, a: &Lin, b: &Lin) {
        self.relate3(name, a, b, &Lin::default());
    }

    /// Commits p and appends `a AND b = p`.
    pub fn product(&mut self, a: &Lin, b: &Lin, name: &str) -> Lin {
        let p = self.commit(name);
        self.relate3(name, a, b, &p);
        p
    }

    /// For each i, `gate AND (xs_i XOR ys_i) = 0`.
    pub fn eq_gated(&mut self, gate: &Lin, xs: &[Lin], ys: &[Lin], name: &str) {
        assert_eq!(xs.len(), ys.len(), "{name}");
        for (i, (x, y)) in xs.iter().zip(ys).enumerate() {
            self.relate(&format!("{name}[{i}]"), gate, &x.x(y));
        }
    }

    /// Commits the carries and returns the sum bits and the final carry.
    pub fn add(&mut self, xs: &[Lin], ys: &[Lin], cin: &Lin, name: &str) -> (Vec<Lin>, Lin) {
        assert_eq!(xs.len(), ys.len(), "{name}");
        let mut c = cin.clone();
        let mut out = Vec::with_capacity(xs.len());
        for (i, (x, y)) in xs.iter().zip(ys).enumerate() {
            let carry = format!("{name}.c{}", i + 1);
            let nxt = self.commit(&carry);
            self.relate3(&carry, &x.x(&c), &y.x(&c), &nxt.x(&c));
            out.push(x.x(y).x(&c));
            c = nxt;
        }
        (out, c)
    }

    /// `add(xs, NOT ys, 1)`: the final carry is 1 iff `xs >= ys`.
    pub fn sub(&mut self, xs: &[Lin], ys: &[Lin], name: &str) -> (Vec<Lin>, Lin) {
        let not_ys: Vec<Lin> = ys.iter().map(Lin::not).collect();
        self.add(xs, &not_ys, &Lin::constant(true), name)
    }

    /// Returns the last `o`.
    pub fn nonzero(&mut self, xs: &[Lin], name: &str) -> Lin {
        let mut o = xs[0].clone();
        for (i, x) in xs.iter().enumerate().skip(1) {
            let step = format!("{name}.o{i}");
            let nxt = self.commit(&step);
            self.relate3(&step, &o, x, &o.x(x).x(&nxt));
            o = nxt;
        }
        o
    }
}
