//! The lookups over the public domains (`attach`), the checkpoint binding gadget
//! (`build_binding`) and the memory argument (`memory_spec`).

use std::collections::HashMap;

use super::domains::Q;
use super::sys::{Lin, Sys, cat, cst, nxts, xors, zero, zeros};
use super::{BYTE_W, DFA_W, Shape, WE, WP, WR, WT, bitlen, size};
use crate::export::PublicRun;

pub const STATE: usize = 1600;
pub const RATE: usize = 1344;
pub const BLOCK: u64 = 168;
const SLOTS: usize = 9;
const SLOT_W: usize = 4;
const RECORD: usize = 18;
const REC_BITS: usize = RECORD * 8;
const FIN_ROWS: u64 = 2048;
const TAG_LEN: usize = 21;
const SESSION_AT: usize = 21;
const BLIND_AT: usize = 53;
const L0_AT: usize = 85;
const CBLIND_AT: usize = 21;
const GENESIS: &[u8; TAG_LEN] = b"echo-bind-v3/genesis\0";
const CONTENT_TAG: &[u8; TAG_LEN] = b"echo-bind-v3/content\0";

/// A lookup before its domains are numbered: table segments and queries, as built.
pub struct Spec {
    pub name: &'static str,
    pub table: Vec<Seg>,
    pub queries: Vec<SpecQuery>,
}

pub struct Seg {
    pub domain: &'static str,
    pub coords: Vec<Lin>,
    pub mult: Vec<Lin>,
}

pub struct SpecQuery {
    pub domain: &'static str,
    pub gate: Option<Lin>,
    pub coords: Vec<Lin>,
}

/// A memory query: (domain, gate, coordinates, prefix rows).
pub type MemQuery = (&'static str, Option<Lin>, Vec<Lin>, Option<u64>);

/// A table segment: (domain, valid, coordinates).
type TableSeg = (&'static str, Lin, Vec<Lin>);

/// A query: (domain, gate, coordinates).
type RawQuery = (&'static str, Option<Lin>, Vec<Lin>);

/// A lookup table with its segments and `k`.
type TableDef = (&'static str, Vec<TableSeg>, Option<usize>);

pub struct Memory {
    pub sides: [Vec<MemQuery>; 2],
    pub public: Vec<PublicRun>,
}

pub type Doms = HashMap<&'static str, Sys>;

/// One lookup: table segments (domain, valid, coordinates) and queries (domain, gate,
/// coordinates); commits the multiplicity bits, `k` of them or the bit length of the queried rows.
fn build_spec(
    name: &'static str,
    segs: Vec<TableSeg>,
    qs: Vec<RawQuery>,
    doms: &mut Doms,
    k: Option<usize>,
) -> Spec {
    let width = segs[0].2.len();
    assert!(segs.iter().all(|s| s.2.len() == width), "{name}");
    assert!(qs.iter().all(|q| q.2.len() == width), "{name}");
    let k = k.unwrap_or_else(|| bitlen(qs.iter().map(|q| doms[q.0].n).sum()));
    let table = segs
        .into_iter()
        .enumerate()
        .map(|(si, (domain, valid, coords))| {
            let d = doms.get_mut(domain).expect("segment domain");
            let mult = (0..k)
                .map(|j| d.commit(&format!("lk.m.{name}.{si}.{j}")))
                .collect();
            Seg {
                domain,
                coords: std::iter::once(valid).chain(coords).collect(),
                mult,
            }
        })
        .collect();
    let queries = qs
        .into_iter()
        .map(|(domain, gate, vec)| SpecQuery {
            domain,
            gate,
            coords: std::iter::once(Lin::constant(true)).chain(vec).collect(),
        })
        .collect();
    Spec {
        name,
        table,
        queries,
    }
}

/// The queries the five first domains contribute, by source domain, and the table coordinates
/// of VIEW and FB.
pub struct Queries {
    pub step: Vec<Q>,
    pub fin: Vec<Q>,
    pub fbyte: Vec<Q>,
    pub event: Vec<Q>,
    pub content: Vec<Q>,
    pub view_table: Vec<Lin>,
    pub fb_table: Vec<Lin>,
}

/// Creates DFA and LKPUB and the lookups EVENT, CONTENT, VIEW, FB and DFA. Takes the five
/// domains in `doms`; the queries stay with their sources.
pub fn attach(sh: &Shape, doms: &mut Doms, p: &Queries) -> Vec<Spec> {
    let mut d = Sys::new(size(4096));
    let mut pb = Sys::new(size(2));
    let dfa_coords = d.tfield("dfa", DFA_W + 8 + DFA_W);
    let sent_coords = pb.tfield("csent", WP + BYTE_W + 1);
    let view_coords = pb.tfield("vtail", WR + WP + 1);
    let v_dfa = d.rng("VALID", 0, 4096);
    let v_sent = pb.rng("VALID_CSENT", 0, 1);
    let v_view = pb.rng("VALID_VTAIL", 1, 2);
    doms.insert("dfa", d);
    doms.insert("lkpub", pb);

    let se = doms.get_mut("event").unwrap();
    let ev_idx = se.tfield("lk.idx", WE);
    let mut ev_coords = ev_idx;
    ev_coords.extend([se.lin("kind.obs"), se.lin("kind.rep")]);
    for (k, w) in [
        ("cr", WR),
        ("ck", WP),
        ("removed", WP),
        ("B", WP),
        ("L", WP),
        ("j", WP),
    ] {
        ev_coords.extend((0..w).map(|i| se.lin(&format!("{k}.{i}"))));
    }
    ev_coords.extend(["flag", "has_sel", "foc"].map(|x| se.lin(x)));
    for (i, w) in [WR, WP, WR, WP].into_iter().enumerate() {
        ev_coords.extend((0..w).map(|j| se.lin(&format!("s{i}.{j}"))));
    }
    ev_coords.extend([se.lin(&format!("nz L.o{}", WP - 1)), se.lin("rep*fd")]);
    let v_ev = se.rng("lk.VALID", 0, sh.e + 2);
    let sc = doms.get_mut("content").unwrap();
    let c_idx = sc.tfield("lk.addr", WP);
    let mut c_coords = c_idx;
    c_coords.extend((0..8).map(|i| sc.lin(&format!("byte.{i}"))));
    c_coords.extend(zeros(BYTE_W - 8));
    c_coords.push(sc.lin("start"));
    let v_c = sc.lin("ACTIVE");
    let v_fin = doms["final"].lin("ACTIVE");
    let v_fb = doms["fbyte"].lin("ACTIVE");

    // the queries, in the order STEP, FINAL, FBYTE, EVENT, CONTENT
    let mut queries: HashMap<&'static str, Vec<RawQuery>> = HashMap::new();
    let mut push = |dom: &'static str, qs: &[Q]| {
        for q in qs {
            queries
                .entry(q.lookup)
                .or_default()
                .push((dom, q.gate.clone(), q.vec.clone()));
        }
    };
    push("step", &p.step);
    push("final", &p.fin);
    push("fbyte", &p.fbyte);
    push("event", &p.event);
    push("content", &p.content);

    let tables: Vec<TableDef> = vec![
        ("EVENT", vec![("event", v_ev, ev_coords)], None),
        (
            "CONTENT",
            vec![("content", v_c, c_coords), ("lkpub", v_sent, sent_coords)],
            None,
        ),
        (
            "VIEW",
            vec![
                ("final", v_fin, p.view_table.clone()),
                ("lkpub", v_view, view_coords),
            ],
            Some(2),
        ),
        ("FB", vec![("fbyte", v_fb, p.fb_table.clone())], Some(1)),
        ("DFA", vec![("dfa", v_dfa, dfa_coords)], None),
    ];
    tables
        .into_iter()
        .map(|(t, segs, k)| build_spec(t, segs, queries.remove(t).unwrap_or_default(), doms, k))
        .collect()
}

/// A row-0 equation: the XOR of the `(domain, column)` bits of row 0 and a constant.
pub type Equation = (Vec<(&'static str, usize)>, bool);

pub struct Chain {
    pub domain: &'static str,
    pub fin: &'static str,
}

pub fn build_binding(
    sh: &Shape,
    doms: &mut Doms,
    legacy_r7: bool,
) -> (Vec<Spec>, Vec<Chain>, Vec<Equation>) {
    let (e_cnt, c) = (sh.e, sh.c);
    // RBLK: the record chain
    let n_r = sh.rb;
    let mut sr = Sys::new(n_r);
    let r_in = sr.field("in", STATE);
    let r_blk = sr.field("block", RATE);
    let w_a = n_r.trailing_zeros() as usize;
    let cc = sr.field("c", WE);
    let mm = sr.field("m", SLOT_W);
    let active = sr.commit("active");
    let tag = sr.rng("TAG", 0, 1);
    sr.tfield("rk.idx", w_a);
    let chain = tag.x(&active);
    sr.relate("active prefix", &active.nxt(), &active.x(&tag).not());
    sr.relate("m <= 9 (a)", &mm[3], &mm[1]);
    sr.relate("m <= 9 (b)", &mm[3], &mm[2]);
    let nzm = sr.nonzero(&mm, "m.nz");
    sr.relate("m >= 1", &active, &nzm.not());
    sr.eq_gated(&tag, &mm, &cst(0, SLOT_W), "tag m");
    sr.eq_gated(&tag, &cc, &cst(0, WE), "tag c");
    let mm_ext = cat(&[&mm, &zeros(WE - SLOT_W)]);
    let (s, cy) = sr.add(&cc, &mm_ext, &zero(), "c+m");
    sr.eq_gated(&chain, &nxts(&cc), &s, "cursor");
    sr.relate("cursor overflow", &chain, &cy);
    let last = sr.product(&active, &active.nxt().not(), "last");
    sr.eq_gated(&last, &nxts(&cc), &cst(e_cnt, WE), "ends at E");
    let (m0, m1, m2, m3) = (&mm[0], &mm[1], &mm[2], &mm[3]);

    fn or(sr: &mut Sys, a: &Lin, b: &Lin, name: &str) -> Lin {
        let p = sr.product(a, b, name);
        a.x(b).x(&p)
    }
    let p01 = sr.product(m1, m0, "m.p01");
    let p21 = sr.product(m2, m1, "m.p21");
    let mut lt: Vec<Lin> = vec![Lin::default(); SLOTS];
    lt[0] = nzm.clone();
    let t = or(&mut sr, m1, m2, "m.1|2");
    lt[1] = or(&mut sr, m3, &t, "m.ge2");
    lt[3] = or(&mut sr, m2, m3, "m.ge4");
    lt[2] = or(&mut sr, &lt[3].clone(), &p01, "m.ge3");
    let t = sr.product(m2, &m0.x(m1).x(&p01), "m.2&(0|1)");
    lt[4] = or(&mut sr, m3, &t, "m.ge5");
    lt[5] = or(&mut sr, m3, &p21, "m.ge6");
    let t = sr.product(&p21, m0, "m.p210");
    lt[6] = or(&mut sr, m3, &t, "m.ge7");
    lt[7] = m3.clone();
    lt[8] = sr.product(m3, m0, "m.p30");
    let q: Vec<Lin> = (0..SLOTS)
        .map(|j| sr.product(&active, &lt[j], &format!("q{j}")))
        .collect();
    let slots: Vec<&[Lin]> = (0..SLOTS)
        .map(|j| &r_blk[REC_BITS * j..REC_BITS * (j + 1)])
        .collect();
    for j in 0..SLOTS {
        for (i, bit) in slots[j].iter().enumerate() {
            sr.relate(&format!("zero slot {j}[{i}]"), &active.x(&q[j]), bit);
        }
    }
    if !legacy_r7 {
        for (i, bit) in r_blk.iter().enumerate().skip(SLOTS * REC_BITS) {
            sr.relate(&format!("zero trailer[{i}]"), &active, bit);
        }
    }

    // CBLK: the content chain (its active rows are public)
    let n_cb = c / BLOCK;
    let n_c = size(n_cb + 2);
    let mut sb = Sys::new(n_c);
    let c_in = sb.field("in", STATE);
    let c_blk = sb.field("block", RATE);
    let w_b = n_c.trailing_zeros() as usize;
    let tagc = sb.rng("TAG", 0, 1);
    let actc = sb.rng("ACTIVE", 1, n_cb + 1);
    sb.tfield("ck.idx", w_b);

    // CKPT: one row per checkpoint
    let m_ck = sh.n - 1;
    let n_k = size(m_ck + 2);
    let mut sk = Sys::new(n_k);
    let valid = sk.rng("VALID", 0, m_ck + 1);
    let firstk = sk.rng("FIRST", 0, 1);
    let lastk = sk.rng("LAST", m_ck, m_ck + 1);
    let nn = sk.field("n", WE);
    let aa = sk.field("a", w_a);
    let bb = sk.field("b", w_b);
    let ee = sk.field("end", WP);
    let qq = sk.field("q", 8);
    let hb: Vec<Lin> = (0..4)
        .flat_map(|i| sk.tfield(&format!("h{i}"), 64))
        .collect();
    let gb: Vec<Lin> = (0..4)
        .flat_map(|i| sk.tfield(&format!("g{i}"), 64))
        .collect();
    for i in 0..4 {
        sk.tfield(&format!("sess{i}"), 64);
    }
    sk.eq_gated(&firstk, &nn, &cst(0, WE), "n0 = 0");
    sk.eq_gated(&lastk, &nn, &cst(e_cnt, WE), "n_m = E");
    let (_, ge) = sk.sub(&nxts(&nn), &nn, "n mono");
    sk.relate("counts nondecreasing", &valid.nxt(), &ge.not());

    let shl = |bits: &[Lin], k: usize| -> Vec<Lin> {
        let mut v = zeros(k);
        v.extend(bits.iter().cloned());
        v.truncate(WP);
        let pad = WP.saturating_sub(k + bits.len());
        v.extend(zeros(pad));
        v
    };
    let (s1, cy1) = sk.add(&shl(&bb, 7), &shl(&bb, 5), &zero(), "b<<7+b<<5");
    let (s2, cy2) = sk.add(&s1, &shl(&bb, 3), &zero(), "+b<<3");
    let (s3, cy3) = sk.add(&ee, &cat(&[&qq, &zeros(WP - 8)]), &zero(), "end+q");
    for (name, cyx) in [("168b (a)", &cy1), ("168b (b)", &cy2), ("end+q", &cy3)] {
        sk.relate(&format!("{name} overflow"), &lastk, cyx);
    }
    sk.eq_gated(&lastk, &s2, &s3, "168 b = end + q");
    let (_, geq) = sk.sub(&cst(BLOCK - 1, 8), &qq, "167-q");
    sk.relate("q <= 167", &lastk, &geq.not());

    // EVENT additions
    let se = doms.get_mut("event").unwrap();
    let (rep, obs) = (se.lin("kind.rep"), se.lin("kind.obs"));
    let rec_tag = cat(&[&[obs.clone(), rep.clone(), se.lin("foc")], &zeros(5)]);
    fn row32(se: &mut Sys, head_c: u64, name: &str, what: &str) -> Vec<Lin> {
        let r: Vec<Lin> = (0..WR).map(|i| se.lin(&format!("{name}.{i}"))).collect();
        let head = se
            .nonzero(&xors(&r, &cst(head_c, WR)), &format!("rec.{what}.nh"))
            .not();
        let mut out: Vec<Lin> = (0..WR)
            .map(|i| {
                let p = se.product(&r[i], &head, &format!("rec.{what}.rh{i}"));
                r[i].x(&head).x(&p)
            })
            .collect();
        out.extend(std::iter::repeat_n(head, 32 - WR));
        out
    }
    fn u24(se: &mut Sys, name: &str, kind: &Lin) -> Vec<Lin> {
        let top = se.lin(&format!("{name}.24"));
        se.relate(&format!("rec.{name} < 2^24"), kind, &top);
        (0..24).map(|i| se.lin(&format!("{name}.{i}"))).collect()
    }
    let nz_l = se.lin(&format!("nz L.o{}", WP - 1));
    let bbl: Vec<Lin> = (0..WP)
        .map(|i| {
            let b = se.lin(&format!("B.{i}"));
            se.product(&b, &nz_l, &format!("rec.bl{i}"))
        })
        .collect();
    let mut rec_rep = rec_tag.clone();
    rec_rep.extend(row32(se, sh.head(), "cr", "cut"));
    rec_rep.extend(u24(se, "ck", &rep));
    rec_rep.extend(u24(se, "removed", &rep));
    rec_rep.extend(bbl);
    rec_rep.extend(zeros(32 - WP));
    rec_rep.extend(u24(se, "L", &rep));
    let mut rec_obs = rec_tag;
    rec_obs.extend(row32(se, sh.head(), "s0", "anchor"));
    rec_obs.extend(u24(se, "s1", &obs));
    rec_obs.extend(row32(se, sh.head(), "s2", "focus"));
    rec_obs.extend(u24(se, "s3", &obs));
    rec_obs.extend(zeros(24));
    assert!(rec_rep.len() == REC_BITS && rec_obs.len() == REC_BITS);
    let e_idx: Vec<Vec<Lin>> = (0..SLOTS)
        .map(|j| se.tfield(&format!("rk.i{j}"), WE))
        .collect();

    // CONTENT additions
    let sc = doms.get_mut("content").unwrap();
    let cb = sc.field("cb", w_b);
    let ct = sc.field("ct", 8);
    let (first, nxt_act) = (sc.lin("FIRST"), sc.lin("ACTIVE").nxt());
    sc.eq_gated(&first, &cb, &cst(1, w_b), "cb0");
    sc.eq_gated(&first, &ct, &cst(0, 8), "ct0");
    let nz_at = sc.nonzero(&xors(&ct, &cst(BLOCK - 1, 8)), "ct.at");
    let at = nz_at.not();
    let wrap = sc.product(&nxt_act, &at, "ct.wrap");
    let (inc, _) = sc.add(&ct, &cst(1, 8), &zero(), "ct+1");
    sc.eq_gated(&wrap, &nxts(&ct), &cst(0, 8), "ct wrap");
    sc.eq_gated(&nxt_act.x(&wrap), &nxts(&ct), &inc, "ct step");
    let (cbs, _) = sc.add(
        &cb,
        &cat(&[std::slice::from_ref(&at), &zeros(w_b - 1)]),
        &zero(),
        "cb+at",
    );
    sc.eq_gated(&nxt_act, &nxts(&cb), &cbs, "cb step");

    let fin_domain = || {
        let mut s = Sys::new(FIN_ROWS);
        s.commit("fin");
        s
    };
    let ck_idx_c: Vec<Lin> = (0..w_b).map(|i| sb.lin(&format!("ck.idx.{i}"))).collect();
    let r_idx: Vec<Lin> = (0..w_a).map(|i| sr.lin(&format!("rk.idx.{i}"))).collect();
    let out_r: Vec<Lin> = (0..256).map(|i| r_in[i].nxt().x(&r_blk[i].nxt())).collect();
    let out_c: Vec<Lin> = (0..256).map(|i| c_in[i].nxt().x(&c_blk[i].nxt())).collect();
    let cc_next = nxts(&cc);
    let sc = &doms["content"];
    let byte_bits: Vec<Lin> = (0..8).map(|i| sc.lin(&format!("byte.{i}"))).collect();
    let content_active = sc.lin("ACTIVE");
    let se = &doms["event"];
    let ev_first_rec = se.lin("FIRST").x(&se.lin("REC"));
    let lk_idx: Vec<Lin> = (0..WE).map(|i| se.lin(&format!("lk.idx.{i}"))).collect();
    let end_bits: Vec<Lin> = (0..WP).map(|i| se.lin(&format!("end.{i}"))).collect();
    doms.insert("rblk", sr);
    doms.insert("cblk", sb);
    doms.insert("ckpt", sk);
    doms.insert("rfin", fin_domain());
    doms.insert("cfin", fin_domain());

    let mut rec_segs = Vec::new();
    for (j, idx) in e_idx.iter().enumerate() {
        for (valid, rec) in [(&rep, &rec_rep), (&obs, &rec_obs)] {
            rec_segs.push((
                "event",
                valid.clone(),
                cat(&[idx, &cst(j as u64, SLOT_W), rec]),
            ));
        }
    }
    let rec_qs = (0..SLOTS)
        .map(|j| {
            (
                "rblk",
                Some(q[j].clone()),
                cat(&[&cc, &cst(j as u64, SLOT_W), slots[j]]),
            )
        })
        .collect();
    let cbyte_qs = (0..BLOCK as usize)
        .map(|t| {
            (
                "cblk",
                Some(actc.clone()),
                cat(&[&ck_idx_c, &cst(t as u64, 8), &c_blk[8 * t..8 * t + 8]]),
            )
        })
        .collect();
    let specs = vec![
        build_spec("REC", rec_segs, rec_qs, doms, Some(1)),
        build_spec(
            "FLUSH",
            vec![("ckpt", valid.clone(), nn.clone())],
            vec![("rblk", Some(active.x(&q[8])), cc_next.clone())],
            doms,
            Some(1),
        ),
        build_spec(
            "HCHK",
            vec![("rblk", chain, cat(&[&r_idx, &cc_next, &out_r]))],
            vec![("ckpt", Some(valid.clone()), cat(&[&aa, &nn, &hb]))],
            doms,
            None,
        ),
        build_spec(
            "GCHK",
            vec![("cblk", tagc.x(&actc), cat(&[&ck_idx_c, &out_c]))],
            vec![("ckpt", Some(lastk.clone()), cat(&[&bb, &gb]))],
            doms,
            None,
        ),
        build_spec(
            "ENDCK",
            vec![("event", ev_first_rec, cat(&[&lk_idx, &end_bits]))],
            vec![("ckpt", Some(lastk.clone()), cat(&[&nn, &ee]))],
            doms,
            None,
        ),
        build_spec(
            "CBYTE",
            vec![("content", content_active, cat(&[&cb, &ct, &byte_bits]))],
            cbyte_qs,
            doms,
            Some(1),
        ),
    ];

    let mut eqs: Vec<Equation> = Vec::new();
    for dom in ["rblk", "cblk"] {
        for i in 0..RATE {
            eqs.push((vec![(dom, i), (dom, STATE + i)], false));
        }
        for i in RATE..STATE {
            eqs.push((vec![(dom, i)], false));
        }
    }
    let ckpt = &doms["ckpt"];
    let event = &doms["event"];
    let (rblk_block, cblk_block) = (STATE, STATE);
    for byte in 0..BLOCK as usize {
        for i in 0..8 {
            let bit = 8 * byte + i;
            let gterm = ("rblk", rblk_block + bit);
            if byte < TAG_LEN {
                eqs.push((vec![gterm], GENESIS[byte] >> i & 1 == 1));
            } else if byte < BLIND_AT {
                let t = byte - SESSION_AT;
                let col = ckpt.col_index(&format!("sess{}.{}", t / 8, 8 * (t % 8) + i));
                eqs.push((vec![gterm, ("ckpt", col)], false));
            } else if byte < L0_AT {
                eqs.push((
                    vec![
                        gterm,
                        ("cblk", cblk_block + 8 * (byte - BLIND_AT + CBLIND_AT) + i),
                    ],
                    false,
                ));
            } else if byte < L0_AT + 4 {
                let j = 8 * (byte - L0_AT) + i;
                if j < WP {
                    eqs.push((
                        vec![gterm, ("event", event.col_index(&format!("L.{j}")))],
                        false,
                    ));
                } else {
                    eqs.push((vec![gterm], false));
                }
            } else {
                eqs.push((vec![gterm], false));
            }
            if byte < TAG_LEN {
                eqs.push((
                    vec![("cblk", cblk_block + bit)],
                    CONTENT_TAG[byte] >> i & 1 == 1,
                ));
            } else if byte >= CBLIND_AT + 32 {
                eqs.push((vec![("cblk", cblk_block + bit)], false));
            }
        }
    }
    let chains = vec![
        Chain {
            domain: "rblk",
            fin: "rfin",
        },
        Chain {
            domain: "cblk",
            fin: "cfin",
        },
    ];
    (specs, chains, eqs)
}

fn bits_of(v: u64, w: usize) -> Vec<bool> {
    (0..w).map(|i| v >> i & 1 == 1).collect()
}

const NONE: u64 = u64::MAX;

fn value_bits(v: [u64; 4]) -> Vec<bool> {
    let widths = [WP, WP, WR];
    let mut out = Vec::new();
    for (x, w) in v[..3].iter().zip(widths) {
        let x = if *x == NONE { (1u64 << w) - 1 } else { *x };
        out.extend(bits_of(x, w));
    }
    out.push(v[3] != 0);
    out
}

pub fn memory_spec(sh: &Shape, doms: &Doms) -> Memory {
    let (head, tail, dummy) = (sh.head(), sh.tail(), sh.dummy());
    let step = &doms["step"];
    let fin = &doms["final"];
    let field = |d: &Sys, prefix: &str, w: usize| -> Vec<Lin> {
        (0..w).map(|i| d.lin(&format!("{prefix}.{i}"))).collect()
    };
    let vws = [WP, WP, WR];
    let vfield = |d: &Sys, pre: &str, last: &str| -> Vec<Lin> {
        let mut v = Vec::new();
        for (i, w) in vws.iter().enumerate() {
            v.extend(field(d, &format!("{pre}{i}"), *w));
        }
        v.push(d.lin(last));
        v
    };
    let step_rv = vfield(step, "rv", "rv3");
    let step_wv = vfield(step, "wv", "wv3");
    let fin_v = vfield(fin, "v", "v3");
    let rs = vec![
        (
            "step",
            None,
            cat(&[&field(step, "addr", WR), &step_rv, &field(step, "rts", WT)]),
            None,
        ),
        (
            "final",
            Some(fin.lin("ACTIVE")),
            cat(&[&field(fin, "cell", WR), &fin_v, &field(fin, "ts", WT)]),
            None,
        ),
    ];
    let mut ws = vec![(
        "step",
        None,
        cat(&[&field(step, "addr", WR), &step_wv, &field(step, "clk", WT)]),
        None,
    )];
    let nz = step.lin("ev.nzL");
    let l0 = field(step, "ev.L", WP);
    let pick = |if_nz: bool, if_z: bool| -> Lin {
        if if_nz == if_z {
            Lin::constant(if_nz)
        } else if if_nz {
            nz.clone()
        } else {
            nz.not()
        }
    };
    let tail_v = value_bits([0, 0, tail, 1]);
    let free = value_bits([NONE, 0, NONE, 0]);
    let mut head_v: Vec<Lin> = value_bits([0, 0, 0, 1])[..2 * WP]
        .iter()
        .map(|&b| pick(false, b))
        .collect();
    head_v.extend(bits_of(tail, WR).into_iter().map(|b| pick(false, b)));
    head_v.push(Lin::constant(true));
    let mut cell0_v: Vec<Lin> = tail_v
        .iter()
        .zip(&free)
        .map(|(&t, &f)| pick(t, f))
        .collect();
    for i in 0..WP {
        cell0_v[WP + i] = l0[i].x(&pick(false, free[WP + i]));
    }
    let first = step.lin("FIRST");
    ws.push((
        "step",
        Some(first.clone()),
        cat(&[&cst(head, WR), &head_v, &cst(head + 1, WT)]),
        Some(128),
    ));
    ws.push((
        "step",
        Some(first),
        cat(&[&cst(0, WR), &cell0_v, &cst(1, WT)]),
        Some(128),
    ));
    let mut public: Vec<(u64, u64, Vec<bool>)> = Vec::new();
    if sh.r() > 1 {
        public.push((1, sh.r() - 1, value_bits([NONE, 0, NONE, 0])));
    }
    for a in [tail, dummy] {
        public.push((a, 1, value_bits([0, 0, NONE, 1])));
    }
    let public = public
        .into_iter()
        .map(|(start, count, v)| {
            let ts_first = WR + v.len();
            let mut value = vec![false; WR];
            value.extend(v);
            value.extend(vec![false; WT]);
            PublicRun {
                start,
                count,
                value,
                addr: (0, WR),
                ts: (ts_first, WT, 1),
            }
        })
        .collect();
    Memory {
        sides: [rs, ws],
        public,
    }
}
