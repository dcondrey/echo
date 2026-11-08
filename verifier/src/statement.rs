//! The statement bytes (draft, "Proof Format"): layout, description digest, instance.

use sha2::{Digest, Sha256};

use crate::export::{Descriptor, Field, Form, Lookup, Relation};
use crate::layout::Layout;

const LAYOUT_TAG: &[u8] = b"ECHO-wave61-native-step1";
const DESCRIPTION_TAG: &[u8] = b"ECHO-wave62-packed-relation-6";
const UTF8_DFA: &str = "UTF8-DFA-RFC3629";

fn u64le(b: &mut Vec<u8>, x: u64) {
    b.extend_from_slice(&x.to_le_bytes());
}

fn form(b: &mut Vec<u8>, f: &Form) {
    u64le(b, f.0.len() as u64);
    for &(c, s) in &f.0 {
        u64le(b, c as u64);
        b.push(s);
    }
    b.push(u8::from(f.1));
}

/// The UTF-8 automaton of RFC 3629, section 4: state 0 accepts, 8 rejects, and states 1..7 expect
/// one continuation byte in the given range before moving to the next state.
pub fn utf8_dfa(state: u8, byte: u8) -> u8 {
    if state == 0 {
        return match byte {
            0x00..=0x7F => 0,
            0xC2..=0xDF => 1,
            0xE0 => 2,
            0xE1..=0xEC | 0xEE..=0xEF => 3,
            0xED => 4,
            0xF0 => 5,
            0xF1..=0xF3 => 6,
            0xF4 => 7,
            _ => 8,
        };
    }
    let (lo, hi, next) = match state {
        1 => (0x80, 0xBF, 0),
        2 => (0xA0, 0xBF, 1),
        3 => (0x80, 0xBF, 1),
        4 => (0x80, 0x9F, 1),
        5 => (0x90, 0xBF, 3),
        6 => (0x80, 0xBF, 3),
        7 => (0x80, 0x8F, 3),
        _ => return 8,
    };
    if (lo..=hi).contains(&byte) {
        next
    } else {
        8
    }
}

/// The named constant's field: 4096 rows, row `256 s + b` holding `s | b << 4 | dfa(s, b) << 12`,
/// `offset 0, upto 0, start 1` with the 4095 nonzero rows.
pub fn utf8_dfa_values() -> Vec<u64> {
    (1..4096u64)
        .map(|r| {
            let (s, b) = ((r >> 8) as u8, r as u8);
            u64::from(s) | u64::from(b) << 4 | u64::from(utf8_dfa(s, b)) << 12
        })
        .collect()
}

/// The field's constant name, if it is one.
pub fn constant_name(f: &Field) -> Option<&'static str> {
    (f.offset == 0 && f.upto == 0 && f.start == 1 && f.values == utf8_dfa_values())
        .then_some(UTF8_DFA)
}

pub fn description_bytes(rel: &Relation) -> Vec<u8> {
    let mut b = DESCRIPTION_TAG.to_vec();
    u64le(&mut b, rel.domains.len() as u64);
    for d in &rel.domains {
        u64le(&mut b, d.name.len() as u64);
        b.extend_from_slice(d.name.as_bytes());
        u64le(&mut b, d.n_cols as u64);
        for t in &d.transparent {
            match t {
                None => b.push(0),
                Some(Descriptor::Range { .. }) => b.push(1),
                Some(Descriptor::Bit { bit, field }) => {
                    b.push(2);
                    b.push(*bit);
                    u64le(&mut b, *field as u64);
                }
            }
        }
        u64le(&mut b, d.fields.len() as u64);
        for f in &d.fields {
            match constant_name(f) {
                None => b.push(0),
                Some(name) => {
                    b.push(1);
                    u64le(&mut b, name.len() as u64);
                    b.extend_from_slice(name.as_bytes());
                }
            }
        }
        u64le(&mut b, d.rels.len() as u64);
        for r in &d.rels {
            for f in r {
                form(&mut b, f);
            }
        }
        match &d.chain {
            None => b.push(0),
            Some(ch) => {
                b.push(1);
                u64le(&mut b, ch.inp as u64);
                u64le(&mut b, ch.block as u64);
                u64le(&mut b, ch.fin as u64);
            }
        }
    }
    u64le(&mut b, rel.lookups.len() as u64);
    for lk in &rel.lookups {
        lookup_description(&mut b, lk);
    }
    u64le(&mut b, rel.row0.terms.len() as u64);
    for &(d, c, e) in &rel.row0.terms {
        u64le(&mut b, d as u64);
        u64le(&mut b, c as u64);
        u64le(&mut b, u64::from(e));
    }
    u64le(&mut b, rel.row0.konst.len() as u64);
    for &e in &rel.row0.konst {
        u64le(&mut b, u64::from(e));
    }
    b
}

fn lookup_description(b: &mut Vec<u8>, lk: &Lookup) {
    u64le(b, lk.name.len() as u64);
    b.extend_from_slice(lk.name.as_bytes());
    u64le(b, lk.sets.len() as u64);
    for (d, forms) in &lk.sets {
        u64le(b, *d as u64);
        u64le(b, forms.len() as u64);
        for f in forms {
            form(b, f);
        }
    }
    for side in &lk.sides {
        u64le(b, side.len() as u64);
        for blk in side {
            u64le(b, blk.set as u64);
            u64le(b, u64::from(blk.twist));
            match &blk.gate {
                None => b.push(0),
                Some(g) => {
                    b.push(1);
                    form(b, g);
                }
            }
        }
    }
    u64le(b, lk.public.len() as u64);
}

pub fn layout_bytes(layout: &Layout) -> Vec<u8> {
    let mut b = LAYOUT_TAG.to_vec();
    u64le(&mut b, layout.log_elems as u64);
    u64le(&mut b, layout.log_inv_rate as u64);
    u64le(&mut b, crate::LOG_PAD as u64);
    u64le(&mut b, crate::LOG_SLICE as u64);
    u64le(&mut b, layout.extra_cells as u64);
    b
}

/// `layout || SHA-256(description) || device_key || instance`.
pub fn statement_bytes(layout: &Layout, rel: &Relation) -> Vec<u8> {
    let mut b = layout_bytes(layout);
    b.extend_from_slice(&Sha256::digest(description_bytes(rel)));
    b.extend_from_slice(&rel.device.public_key);
    for d in &rel.domains {
        u64le(&mut b, d.lb as u64);
        for t in d.transparent.iter().flatten() {
            if let Descriptor::Range { lo, hi, neg } = t {
                u64le(&mut b, *lo);
                u64le(&mut b, *hi);
                b.push(u8::from(*neg));
            }
        }
        for f in d.fields.iter().filter(|f| constant_name(f).is_none()) {
            u64le(&mut b, f.offset);
            u64le(&mut b, f.upto);
            u64le(&mut b, f.start);
            u64le(&mut b, f.values.len() as u64);
            let width = f
                .values
                .iter()
                .map(|v| (8 - v.leading_zeros() / 8) as usize)
                .max()
                .unwrap_or(0)
                .max(1);
            b.push(width as u8);
            for v in &f.values {
                b.extend_from_slice(&v.to_le_bytes()[..width]);
            }
        }
    }
    for lk in &rel.lookups {
        for blk in lk.sides.iter().flatten() {
            u64le(&mut b, blk.rows_log.map_or(0, |a| a as u64 + 1));
        }
        for r in &lk.public {
            for x in [
                r.start,
                r.count,
                r.addr.0 as u64,
                r.addr.1 as u64,
                r.ts.0 as u64,
                r.ts.1 as u64,
                r.ts.2,
            ] {
                u64le(&mut b, x);
            }
            b.extend(r.value.iter().map(|&v| u8::from(v)));
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_automaton_accepts_valid_utf8_and_rejects_the_rfc_3629_exclusions() {
        let run = |bytes: &[u8]| bytes.iter().fold(0u8, |s, &b| utf8_dfa(s, b));
        assert_eq!(run("héllo €".as_bytes()), 0);
        assert_eq!(run(&[0xF0, 0x9F, 0x98, 0x80]), 0);
        // overlong, surrogate, above U+10FFFF, stray continuation
        assert_eq!(run(&[0xC0, 0x80]), 8);
        assert_eq!(run(&[0xED, 0xA0, 0x80]), 8);
        assert_eq!(run(&[0xF4, 0x90, 0x80, 0x80]), 8);
        assert_eq!(run(&[0x80]), 8);
        // a truncated sequence is not accepting
        assert_ne!(run(&[0xE2, 0x82]), 0);
    }

    #[test]
    fn the_constant_is_recognised_by_content_only() {
        let f = Field {
            name: "anything".into(),
            offset: 0,
            upto: 0,
            start: 1,
            values: utf8_dfa_values(),
        };
        assert_eq!(constant_name(&f), Some(UTF8_DFA));
        let mut g = f.clone();
        g.values[7] ^= 1;
        assert_eq!(constant_name(&g), None);
    }
}
