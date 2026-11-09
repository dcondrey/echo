//! STEP, EVENT, CONTENT, FINAL and FBYTE with the final-selection scalars: the functions
//! `build_step`, `build_event`, `build_content`, `build_final` and `build_scalars` of the
//! reference program, in its order of gadget calls.

use super::sys::{Lin, Sys, cat, cst, nxts, one, xor_all, xors, zero};
use super::{BYTE_W, DFA_W, MAX_DOCUMENT, MAX_INSERTED, Shape, WE, WP, WR, WT};

/// A lookup query: the lookup's name, its gate (`None` is ungated) and the coordinate list
/// without the leading constant 1.
pub struct Q {
    pub lookup: &'static str,
    pub gate: Option<Lin>,
    pub vec: Vec<Lin>,
}

fn q(lookup: &'static str, gate: Option<Lin>, vec: Vec<Lin>) -> Q {
    Q { lookup, gate, vec }
}

const SA: usize = 0;
const SF: usize = 1;
const CUT: usize = 2;
const SAL: usize = 3;
const DEL: usize = 4;
const IAL: usize = 5;
const LINK: usize = 6;
const PAD: usize = 7;
const PH: [&str; 8] = ["SA", "SF", "CUT", "SAL", "DEL", "IAL", "LINK", "PAD"];

const EVW: [(&str, usize); 6] = [
    ("cr", WR),
    ("ck", WP),
    ("removed", WP),
    ("B", WP),
    ("L", WP),
    ("j", WP),
];
const SW: [usize; 4] = [WR, WP, WR, WP];
const VWS: [usize; 3] = [WP, WP, WR];

/// A content lookup slot: the address is `addr` when gated and the sentinel `C` otherwise.
fn content_slot(
    s: &mut Sys,
    qs: &mut Vec<Q>,
    c: u64,
    gate: &Lin,
    addr_bits: &[Lin],
    carry: &Lin,
    name: &str,
) -> (Vec<Lin>, Lin) {
    s.relate(&format!("{name} no overflow"), gate, carry);
    let la = s.field(&format!("{name}.addr"), WP);
    s.eq_gated(gate, &la, addr_bits, &format!("{name} addr"));
    s.eq_gated(&gate.not(), &la, &cst(c, WP), &format!("{name} sentinel"));
    let b = s.field(&format!("{name}.byte"), BYTE_W);
    let st = s.commit(&format!("{name}.start"));
    qs.push(q(
        "CONTENT",
        None,
        cat(&[&la, &b, std::slice::from_ref(&st)]),
    ));
    (b, st)
}

pub struct Step {
    pub sys: Sys,
    pub queries: Vec<Q>,
}

pub fn build_step(sh: &Shape) -> Step {
    let (e_cnt, c) = (sh.e, sh.c);
    let mut qs = Vec::new();
    let mut s = Sys::new(super::size(sh.t() + 1));
    let sel: Vec<Lin> = PH.iter().map(|p| s.commit(&format!("ph.{p}"))).collect();
    let e = s.field("e", WE);
    let fresh = s.commit("fresh");
    let qq = s.field("q", WR);
    let left = s.field("left", WP);
    let cmp = s.field("cmp", WP);
    let counter = s.field("counter", WR);
    let db = s.field("db", BYTE_W);
    let addr = s.field("addr", WR);
    let rv: Vec<Vec<Lin>> = (0..3).map(|i| s.field(&format!("rv{i}"), VWS[i])).collect();
    let rv3 = s.commit("rv3");
    let rts = s.field("rts", WT);
    let wv: Vec<Vec<Lin>> = (0..3).map(|i| s.field(&format!("wv{i}"), VWS[i])).collect();
    let wv3 = s.commit("wv3");
    let k_obs = s.commit("ev.obs");
    let k_rep = s.commit("ev.rep");
    let evn: Vec<Vec<Lin>> = EVW
        .iter()
        .map(|&(k, w)| s.field(&format!("ev.{k}"), w))
        .collect();
    let (ev_cr, ev_ck, ev_removed, ev_b, ev_l, ev_j) =
        (&evn[0], &evn[1], &evn[2], &evn[3], &evn[4], &evn[5]);
    let flag = s.commit("ev.flag");
    let has_sel = s.commit("ev.has_sel");
    let sv: Vec<Vec<Lin>> = (0..4)
        .map(|i| s.field(&format!("ev.s{i}"), SW[i]))
        .collect();
    let foc = s.commit("ev.foc");
    let nz_l = s.commit("ev.nzL");
    let fd_ev = s.commit("ev.fd");
    let mut ev_vec = e.clone();
    ev_vec.extend([k_obs.clone(), k_rep.clone()]);
    for v in &evn {
        ev_vec.extend(v.iter().cloned());
    }
    ev_vec.extend([flag.clone(), has_sel.clone(), foc.clone()]);
    for v in &sv {
        ev_vec.extend(v.iter().cloned());
    }
    ev_vec.extend([nz_l.clone(), fd_ev.clone()]);
    qs.push(q("EVENT", None, ev_vec));

    let first = s.rng("FIRST", 0, 1);
    let nl = s.rng("NOT_LAST", 0, s.n - 1);
    let clk = s.tfield("clk", WT);

    s.relate3("one-hot", &one(), &xor_all(&sel), &one());
    for i in 0..PH.len() {
        for j in i + 1..PH.len() {
            s.relate(&format!("excl {} {}", PH[i], PH[j]), &sel[i], &sel[j]);
        }
    }

    s.relate("first SA", &first, &sel[SA].not());
    s.eq_gated(&first, &e, &cst(0, WE), "first e");
    s.relate("first fresh", &first, &fresh);
    s.eq_gated(&first, &left, &cst(0, WP), "first left");
    s.eq_gated(&first, &cmp, &cst(0, WP), "first cmp");
    s.eq_gated(&first, &db, &cst(super::UNSET, BYTE_W), "first db");
    let mut fc = vec![nz_l.clone()];
    fc.extend(cst(0, WR).into_iter().skip(1));
    s.eq_gated(&first, &counter, &fc, "first counter");

    s.relate("fresh kind", &fresh, &k_obs.x(&k_rep).not());
    s.relate("fresh SA", &fresh, &sel[SA].x(&k_obs));
    s.relate("fresh CUT", &fresh, &sel[CUT].x(&k_rep));
    s.eq_gated(&fresh, &left, ev_removed, "fresh left");
    s.eq_gated(&fresh, &cmp, &cst(0, WP), "fresh cmp");
    s.eq_gated(&fresh, &db, &cst(super::UNSET, BYTE_W), "fresh db");

    s.eq_gated(&sel[SA], &addr, &sv[0], "SA addr");
    s.eq_gated(&sel[SF], &addr, &sv[2], "SF addr");
    s.eq_gated(&sel[CUT].x(&sel[LINK]), &addr, ev_cr, "CUT/LINK addr");
    s.eq_gated(&sel[SAL].x(&sel[IAL]), &addr, &counter, "ALLOC addr");
    s.eq_gated(&sel[DEL], &addr, &qq, "DEL addr");
    s.eq_gated(&sel[PAD], &addr, &cst(sh.dummy(), WR), "PAD addr");
    s.relate("selection present", &sel[SA].x(&sel[SF]), &has_sel.not());

    let gpos = sel[SA].x(&sel[SF]).x(&sel[CUT]);
    let pk = s.field("pk", WP);
    s.eq_gated(&sel[SA], &pk, &sv[1], "pk SA");
    s.eq_gated(&sel[SF], &pk, &sv[3], "pk SF");
    s.eq_gated(&sel[CUT], &pk, ev_ck, "pk CUT");
    let not_head = s.nonzero(&xors(&addr, &cst(sh.head(), WR)), "addr!=HEAD");
    let head = not_head.not();
    let gh = s.product(&gpos, &head, "gpos*head");
    s.eq_gated(&gh, &pk, &cst(0, WP), "HEAD k");
    let gnh = gpos.x(&gh);
    let nz_pk = s.nonzero(&pk, "nz pk");
    s.relate("k >= 1", &gnh, &nz_pk.not());
    let (dlen, len_ge_k) = s.sub(&rv[1], &pk, "len-k");
    s.relate("k <= len", &gnh, &len_ge_k.not());
    let nat_len = s.nonzero(&rv[1].iter().map(Lin::not).collect::<Vec<_>>(), "len!=NONE");
    s.relate("len nat", &gnh, &nat_len.not());
    s.relate("live", &gpos, &rv3.not());
    let nat_base = s.nonzero(
        &rv[0].iter().map(Lin::not).collect::<Vec<_>>(),
        "base!=NONE",
    );
    s.relate("base nat", &gpos.x(&sel[DEL]), &nat_base.not());
    let eqk = s.nonzero(&dlen, "nz len-k").not();
    let (base_k, base_k_cy) = s.add(&rv[0], &pk, &zero(), "base+k");
    let start1 = content_slot(&mut s, &mut qs, c, &gpos, &base_k, &base_k_cy, "pos");
    let gek = s.product(&gpos, &eqk, "gpos*eqk");
    s.relate("k == len or start", &gpos.x(&gek), &start1.1.not());

    let t1 = s.product(&not_head, &len_ge_k, "split.t1");
    let t2 = s.product(&t1, &eqk, "split.t2");
    let split = t1.x(&t2);
    let cs = s.product(&sel[CUT], &split, "CUT*split");

    let gal = sel[SAL].x(&sel[IAL]);
    let (_, addr_ge_r) = s.sub(&addr, &cst(sh.r(), WR), "addr-R");
    s.relate("addr < R", &gal, &addr_ge_r);
    let free = cat(&[
        &cst((1 << WP) - 1, WP),
        &cst(0, WP),
        &cst((1 << WR) - 1, WR),
        &[zero()],
    ]);
    let rv_all = cat(&[&rv[0], &rv[1], &rv[2], std::slice::from_ref(&rv3)]);
    s.eq_gated(&gal, &rv_all, &free, "alloc FREE");
    s.relate("SAL follows CUT", &sel[SAL].nxt(), &sel[CUT].not());
    s.relate("row 0 not SAL", &first, &sel[SAL]);

    let nz_qt = s.nonzero(&xors(&qq, &cst(sh.tail(), WR)), "q!=TAIL");
    s.relate("q != TAIL", &sel[DEL], &nz_qt.not());
    s.relate("DEL live", &sel[DEL], &rv3.not());
    s.relate("DEL len nat", &sel[DEL], &nat_len.not());
    let nz_left_nat = s.nonzero(&left.iter().map(Lin::not).collect::<Vec<_>>(), "left!=NONE");
    s.relate("DEL left nat", &sel[DEL], &nz_left_nat.not());
    let (_, kill) = s.sub(&left, &rv[1], "left-len");
    let take = s.field("take", WP);
    s.eq_gated(&kill, &take, &rv[1], "take=len");
    s.eq_gated(&kill.not(), &take, &left, "take=left");
    let dk = s.product(&sel[DEL], &kill, "DEL*kill");
    let ds = sel[DEL].x(&dk);
    let (base_t, base_t_cy) = s.add(&rv[0], &take, &zero(), "base+take");
    let start2 = content_slot(&mut s, &mut qs, c, &ds, &base_t, &base_t_cy, "shrink");
    s.relate("shrink start", &ds, &start2.1.not());
    let (len_t, _) = s.sub(&rv[1], &take, "len-take");
    let (nleft, _) = s.sub(&left, &take, "left-take");
    let dfd = s.product(&sel[DEL], &fd_ev, "DEL*fd");
    let (jmc, j_ge_cmp) = s.sub(ev_j, &cmp, "j-cmp");
    let (cmpt, _) = s.add(&cmp, &take, &zero(), "cmp+take");
    let not_j: Vec<Lin> = ev_j.iter().map(Lin::not).collect();
    let (_, cmpt_gt_j) = s.add(&cmpt, &not_j, &zero(), "cmp+take-j-1");
    let hit = s.product(&j_ge_cmp, &cmpt_gt_j, "hit");
    let hitg = s.product(&dfd, &hit, "DEL*fd*hit");
    let (dba, dba_cy) = s.add(&rv[0], &jmc, &zero(), "base+j-cmp");
    let byte3 = content_slot(&mut s, &mut qs, c, &hitg, &dba, &dba_cy, "dbyte");

    let same = xor_all([&sel[SA], &sel[SF], &sel[PAD], &sel[CUT], &cs]);
    s.eq_gated(&same.x(&cs).x(&dk).x(&sel[LINK]), &wv[0], &rv[0], "wv0=rv0");
    s.eq_gated(
        &cs,
        &cat(&[&wv[1], &wv[2], std::slice::from_ref(&wv3)]),
        &cat(&[&pk, &counter, &[one()]]),
        "CUT split wv",
    );
    s.eq_gated(&same.x(&dk).x(&sel[LINK]), &wv[1], &rv[1], "wv1=rv1");
    s.eq_gated(&same.x(&dk).x(&ds), &wv[2], &rv[2], "wv2=rv2");
    s.relate("wv3=rv3", &same.x(&sel[LINK]), &wv3.x(&rv3));
    s.relate("kill wv3", &dk, &wv3);
    s.relate("live wv3", &ds.x(&sel[SAL]).x(&sel[IAL]), &wv3.not());
    let sal_n = sel[SAL].nxt();
    s.eq_gated(&sal_n, &nxts(&wv[0]), &base_k, "SAL wv0");
    s.eq_gated(&sal_n, &nxts(&wv[1]), &dlen, "SAL wv1");
    s.eq_gated(&sal_n, &nxts(&wv[2]), &rv[2], "SAL wv2");
    s.eq_gated(
        &sel[IAL],
        &cat(&[&wv[0], &wv[1], &wv[2]]),
        &cat(&[ev_b, ev_l, &qq]),
        "IAL wv",
    );
    s.eq_gated(
        &ds,
        &cat(&[&wv[0], &wv[1]]),
        &cat(&[&base_t, &len_t]),
        "shrink wv",
    );
    let lnk_n = sel[LINK].nxt();
    let ln1 = s.product(&lnk_n, &nz_l.nxt(), "LINK'*nzL'");
    s.eq_gated(&ln1, &nxts(&wv[2]), &addr, "LINK next=prev addr");
    s.eq_gated(&lnk_n.x(&ln1), &nxts(&wv[2]), &nxts(&qq), "LINK next=q");
    s.relate("LINK follows IAL", &ln1, &sel[IAL].not());
    s.relate("row 0 not LINK", &first, &sel[LINK]);
    let (lc, lcl) = (lnk_n.clone(), ln1.clone());
    let s01 = nxts(&cat(&[&sv[0], &sv[1]]));
    s.eq_gated(
        &lc,
        &s01,
        &nxts(&cat(&[&sv[2], &sv[3]])),
        "collapsed both ends",
    );
    s.eq_gated(
        &lcl,
        &s01,
        &cat(&[&addr, &nxts(ev_l)]),
        "collapsed end at insertion",
    );
    s.eq_gated(
        &lc.x(&lcl),
        &s01,
        &nxts(&cat(&[ev_cr, ev_ck])),
        "collapsed end at cut",
    );
    s.relate("collapsed flag", &lc, &foc.x(&flag).nxt());

    let gnp = s.product(&sel[IAL].x(&sel[LINK]), &fd_ev, "noop gate");
    let nz_db = s.nonzero(&xors(&db, &cst(super::UNSET, BYTE_W)), "db!=UNSET");
    s.relate("db set", &gnp, &nz_db.not());
    let (bj, bj_cy) = s.add(ev_b, ev_j, &zero(), "B+j");
    let byte4 = content_slot(&mut s, &mut qs, c, &gnp, &bj, &bj_cy, "noop");
    let nz_dc = s.nonzero(&xors(&db, &byte4.0), "db!=c");
    s.relate("db differs", &gnp, &nz_dc.not());

    let not_rts: Vec<Lin> = rts.iter().map(Lin::not).collect();
    let (_, clk_gt) = s.add(&clk, &not_rts, &zero(), "clk-rts-1");
    s.relate3("rts < clock", &one(), &clk_gt, &one());

    let endf = sel[SF].x(&sel[LINK]);
    let (ne, _) = s.add(&e, &cst(0, WE), &endf, "e+end");
    let (_, ne_le_e) = s.sub(&cst(e_cnt, WE), &ne, "E-ne");
    let nf = s.product(&endf, &ne_le_e, "next fresh");
    let nz_left = s.nonzero(&left, "nz left");
    let nz_nleft = s.nonzero(&nleft, "nz left-take");
    let a = sel[CUT].x(&cs).x(&sel[SAL]);
    let a_d = s.product(&a, &nz_left, "after(left) DEL");
    let a_i = s.product(&a.x(&a_d), &nz_l, "after(left) IAL");
    let d_d = s.product(&sel[DEL], &nz_nleft, "after(nleft) DEL");
    let d_i = s.product(&sel[DEL].x(&d_d), &nz_l, "after(nleft) IAL");
    let t: Vec<Lin> = vec![
        zero(),
        sel[SA].clone(),
        zero(),
        cs.clone(),
        a_d.x(&d_d),
        a_i.x(&d_i),
        a.x(&a_d).x(&a_i).x(&sel[DEL].x(&d_d).x(&d_i)).x(&sel[IAL]),
        sel[PAD].x(&endf).x(&nf),
    ];
    let gnf = s.product(&nl, &nf.not(), "NL*!nextfresh");
    for (p, name) in PH.iter().enumerate() {
        s.relate(&format!("next phase {name}"), &gnf, &sel[p].nxt().x(&t[p]));
    }
    s.relate("next fresh", &nl, &fresh.nxt().x(&nf));
    s.eq_gated(&nl, &nxts(&e), &ne, "next e");
    let (nctr, _) = s.add(
        &counter,
        &cst(0, WR),
        &sel[SAL].x(&sel[IAL]),
        "counter+alloc",
    );
    s.eq_gated(&nl, &nxts(&counter), &nctr, "next counter");
    let qs_ = s.product(&nl, &cs, "NL*cs");
    let qr = s.product(&nl, &sel[CUT].x(&cs).x(&dk), "NL*(cut no split|kill)");
    s.eq_gated(&qs_, &nxts(&qq), &counter, "next q=counter");
    s.eq_gated(&qr, &nxts(&qq), &rv[2], "next q=next");
    s.eq_gated(&nl.x(&qs_).x(&qr), &nxts(&qq), &qq, "next q=q");
    let gd = s.product(&gnf, &sel[DEL], "gnf*DEL");
    s.eq_gated(&gd, &nxts(&left), &nleft, "next left DEL");
    s.eq_gated(&gnf.x(&gd), &nxts(&left), &left, "next left");
    let gc = s.product(&gnf, &dfd, "gnf*DELfd");
    s.eq_gated(&gc, &nxts(&cmp), &cmpt, "next cmp DEL");
    s.eq_gated(&gnf.x(&gc), &nxts(&cmp), &cmp, "next cmp");
    let gb = s.product(&gnf, &hitg, "gnf*hit");
    s.eq_gated(&gb, &nxts(&db), &byte3.0, "next db hit");
    s.eq_gated(&gnf.x(&gb), &nxts(&db), &db, "next db");
    let last = s.rng("LAST", s.n - 1, s.n);
    s.relate("last PAD", &last, &sel[PAD].not());
    s.eq_gated(&last, &e, &cst(e_cnt + 1, WE), "last e");
    Step {
        sys: s,
        queries: qs,
    }
}

pub struct Event {
    pub sys: Sys,
    pub docc: Vec<Lin>,
    pub queries: Vec<Q>,
}

pub fn build_event(sh: &Shape) -> Event {
    let (c, e_cnt) = (sh.c, sh.e);
    let n_real = e_cnt + 2;
    let mut qs = Vec::new();
    let mut s = Sys::new(super::size(n_real));
    let kind: Vec<Lin> = ["obs", "rep", "init", "done"]
        .iter()
        .map(|k| s.commit(&format!("kind.{k}")))
        .collect();
    let (k_obs, k_rep, k_init, k_done) = (&kind[0], &kind[1], &kind[2], &kind[3]);
    let f: Vec<Vec<Lin>> = EVW.iter().map(|&(k, w)| s.field(k, w)).collect();
    s.commit("flag");
    let has_sel = s.commit("has_sel");
    let sv: Vec<Vec<Lin>> = (0..4).map(|i| s.field(&format!("s{i}"), SW[i])).collect();
    let foc = s.commit("foc");
    let docc = s.field("doc", WP);
    let insc = s.field("ins", WP);
    let first = s.rng("FIRST", 0, 1);
    let rec = s.rng("REC", 1, n_real - 1);
    let done = s.rng("DONE_ROW", n_real - 1, n_real);
    let recn = s.rng("REC_NEXT", 0, n_real - 2);
    let _lastrec = s.rng("LAST_RECORD", n_real - 2, n_real - 1);

    s.relate("boundary init", &first, &k_init.not());
    s.relate("boundary done", &done, &k_done.not());
    s.relate("record kind", &rec, &k_obs.x(k_rep).not());
    s.relate("obs rep exclusive", k_obs, k_rep);
    s.relate(
        "selection present",
        &k_init.x(k_obs).x(k_rep),
        &has_sel.not(),
    );
    s.eq_gated(
        &first,
        &cat(&[&sv[0], &sv[1], &sv[2], &sv[3], std::slice::from_ref(&foc)]),
        &cat(&[
            &cst(sh.head(), WR),
            &cst(0, WP),
            &cst(sh.head(), WR),
            &cst(0, WP),
            &cst(1, 1),
        ]),
        "initial selection",
    );

    let l = &f[4];
    s.eq_gated(&first, &docc, l, "doc0 = L0");
    s.eq_gated(&first, &insc, &cst(0, WP), "ins0");
    let (_, le_md) = s.sub(&cst(MAX_DOCUMENT, WP), l, "L0<=MAXDOC");
    s.relate("L0 <= MAX_DOCUMENT", &first, &le_md.not());
    let (_, le_c) = s.sub(&cst(c, WP), l, "L0<=C");
    s.relate("L0 <= C", &first, &le_c.not());
    let st0 = content_slot(&mut s, &mut qs, c, &first, l, &zero(), "L0start");
    s.relate("L0 start bit", &first, &st0.1.not());

    let sel_all = cat(&[&sv[0], &sv[1], &sv[2], &sv[3], std::slice::from_ref(&foc)]);
    let diff: Vec<Lin> = sel_all.iter().map(|a| a.nxt().x(a)).collect();
    let nzd = s.nonzero(&diff, "sel changed");
    s.relate("observation changes selection", &k_obs.nxt(), &nzd.not());

    let rep = k_rep;
    let nz_r = s.nonzero(&f[2], "nz removed");
    let nz_l = s.nonzero(l, "nz L");
    let eq_rl = s.nonzero(&xors(&f[2], l), "removed!=L").not();
    let inner = s.product(&nz_r, &eq_rl, "nzR*eqRL");
    let fd = s.product(rep, &inner, "rep*fd");
    let not_j: Vec<Lin> = f[5].iter().map(Lin::not).collect();
    let (_, j_lt_l) = s.add(l, &not_j, &zero(), "L-j-1");
    s.relate("j < L", &fd, &j_lt_l.not());
    let rz = s.product(rep, &nz_r.not(), "rep*!nzR");
    s.relate("nonempty", &rz, &nz_l.not());
    let gl = s.product(rep, &nz_l, "rep*nzL");
    let (bl, bl_cy) = s.add(&f[3], l, &zero(), "B+L");
    s.relate("B+L no overflow", &gl, &bl_cy);
    let (_, ge) = s.sub(&cst(c, WP), &bl, "C-(B+L)");
    s.relate("B+L <= C", &gl, &ge.not());
    let sb = content_slot(&mut s, &mut qs, c, &gl, &f[3], &zero(), "Bstart");
    let sbl = content_slot(&mut s, &mut qs, c, &gl, &bl, &bl_cy, "BLstart");
    s.relate("start[B]", &gl, &sb.1.not());
    s.relate("start[B+L]", &gl, &sbl.1.not());
    let repn = rep.nxt();
    let rmn = nxts(&f[2]);
    let ln = nxts(l);
    let (dmr, doc_ge) = s.sub(&docc, &rmn, "doc-rm");
    s.relate("removed <= doc", &repn, &doc_ge.not());
    let (ndoc, ndoc_cy) = s.add(&dmr, &ln, &zero(), "doc-rm+L");
    s.relate("doc no overflow", &repn, &ndoc_cy);
    let (_, ndoc_ok) = s.sub(&cst(MAX_DOCUMENT, WP), &ndoc, "doc<=MAX");
    s.relate("document limit", &repn, &ndoc_ok.not());
    s.eq_gated(&repn, &nxts(&docc), &ndoc, "doc step");
    let (nins, nins_cy) = s.add(&insc, &ln, &zero(), "ins+L");
    s.relate("ins no overflow", &repn, &nins_cy);
    let (_, nins_ok) = s.sub(&cst(MAX_INSERTED, WP), &nins, "ins<=MAX");
    s.relate("cumulative inserted", &repn, &nins_ok.not());
    s.eq_gated(&repn, &nxts(&insc), &nins, "ins step");
    let keep = s.product(&recn, &repn.not(), "obs next");
    s.eq_gated(
        &keep,
        &nxts(&cat(&[&docc, &insc])),
        &cat(&[&docc, &insc]),
        "registers on obs",
    );

    let endc = s.field("end", WP);
    s.eq_gated(&first, &endc, l, "end0 = L0");
    let bln = nxts(&bl);
    let gln = gl.nxt();
    let (_, ge) = s.sub(&endc, &bln, "end-bl");
    let keep_e = s.product(&gln, &ge, "end.keep");
    let take = s.product(&recn, &gln.x(&keep_e), "end.take");
    s.eq_gated(&take, &nxts(&endc), &bln, "end take");
    s.eq_gated(&recn.x(&take), &nxts(&endc), &endc, "end keep");
    Event {
        sys: s,
        docc,
        queries: qs,
    }
}

pub struct Content {
    pub sys: Sys,
    pub queries: Vec<Q>,
}

pub fn build_content(sh: &Shape) -> Content {
    let c = sh.c;
    let mut s = Sys::new(super::size(c + 1));
    let byte = s.field("byte", 8);
    let st = s.field("dfa", DFA_W);
    let start = s.commit("start");
    let first = s.rng("FIRST", 0, 1);
    s.rng("ACTIVE", 0, c);
    let end = s.rng("END", c, c + 1);
    s.relate3("start bit", &byte[7], &byte[6].not(), &start.not());
    s.eq_gated(&first, &st, &cst(0, DFA_W), "dfa start");
    s.eq_gated(&end, &st, &cst(0, DFA_W), "dfa accept");
    let vec = cat(&[&st, &byte, &nxts(&st)]);
    let gate = s.lin("ACTIVE");
    Content {
        sys: s,
        queries: vec![q("DFA", Some(gate), vec)],
    }
}

pub struct Final {
    pub fin: Sys,
    pub fbyte: Sys,
    pub fin_queries: Vec<Q>,
    pub fbyte_queries: Vec<Q>,
    /// The VIEW table coordinates of FINAL and the FB table coordinates of FBYTE.
    pub view_table: Vec<Lin>,
    pub fb_table: Vec<Lin>,
}

pub fn build_final(sh: &Shape) -> Final {
    let (fn_, nb, c) = (sh.f, sh.nb, sh.c);
    let n_cells = sh.r() + 3;
    let mut s = Sys::new(super::size(n_cells));
    let n = s.n;
    let v: Vec<Vec<Lin>> = (0..3).map(|i| s.field(&format!("v{i}"), VWS[i])).collect();
    let v3 = s.commit("v3");
    let o = s.field("rank", WP);
    s.field("ts", WT);
    let special = s.rng("SPECIAL", sh.r(), n);
    let act = s.rng("ACTIVE", 0, n_cells);
    let head_row = s.rng("HEAD_ROW", sh.r(), sh.r() + 1);
    let lastc = s.rng("LAST_CELL", n_cells - 1, n_cells);
    let cell_id = s.tfield("cell", WR);

    let elig = s.product(&v3, &special.not(), "eligible");
    s.eq_gated(&elig.x(&act), &o, &cst(0, WP), "dead rank 0");
    let nz_len = s.nonzero(&v[1], "nz len");
    s.relate("len >= 1", &elig, &nz_len.not());
    let (ol, ol_cy) = s.add(&o, &v[1], &zero(), "rank+len");
    s.relate("rank+len no overflow", &elig, &ol_cy);
    let (_, ok) = s.sub(&cst(fn_, WP), &ol, "Fn-(rank+len)");
    s.relate("rank+len <= |F|", &elig, &ok.not());
    let view_table = cat(&[&cell_id, &o, std::slice::from_ref(&elig)]);
    let fin_q = vec![
        q("VIEW", Some(elig.clone()), cat(&[&v[2], &ol, &[one()]])),
        q(
            "VIEW",
            Some(head_row.clone()),
            cat(&[&v[2], &cst(0, WP), &[one()]]),
        ),
        q("FB", Some(elig.clone()), cat(&[&o, &v[0], &[one()]])),
    ];
    let tot_c = s.field("acc_len", WP);
    let cnt_c = s.field("acc_live", WP);
    let nl = s.rng("NOT_LAST", 0, n - 1);
    let first = s.rng("FIRST", 0, 1);
    let (tsum, tcy) = s.add(&tot_c, &v[1], &zero(), "acc+len");
    let (csum, _) = s.add(&cnt_c, &cst(0, WP), &one(), "count+1");
    let ge = s.product(&nl, &elig, "NL*elig");
    s.relate("acc no overflow", &elig, &tcy);
    let acc = cat(&[&tot_c, &cnt_c]);
    s.eq_gated(&ge, &nxts(&acc), &cat(&[&tsum, &csum]), "acc live");
    s.eq_gated(&nl.x(&ge), &nxts(&acc), &acc, "acc dead");
    s.eq_gated(&first, &acc, &cst(0, 2 * WP), "acc start");
    let le = s.product(&lastc, &elig, "last*elig");
    let totals = cat(&[&cst(fn_, WP), &cst(nb, WP)]);
    s.eq_gated(&le, &cat(&[&tsum, &csum]), &totals, "totals (last live)");
    s.eq_gated(&lastc.x(&le), &acc, &totals, "totals (last dead)");

    let mut sf = Sys::new(super::size(fn_.max(1)));
    let a = sf.field("a", WP);
    let b = sf.commit("b");
    let fb_act = sf.rng("ACTIVE", 0, fn_);
    let fb_first = sf.rng("FIRST", 0, u64::from(fn_ > 0));
    let fb_next = sf.rng("NEXT_ACTIVE", 0, fn_.saturating_sub(1));
    let fbits = sf.tfield("F", 8);
    let idx = sf.tfield("idx", WP);
    sf.relate("first flag", &fb_first, &b.not());
    let (a1, _) = sf.add(&a, &cst(0, WP), &one(), "a+1");
    let gs = sf.product(&fb_next, &b.nxt().not(), "step gate");
    sf.eq_gated(&gs, &nxts(&a), &a1, "address step");
    let (_, ge_c) = sf.sub(&a, &cst(c, WP), "a-C");
    sf.relate("a < C", &fb_act, &ge_c);
    let st = sf.commit("start");
    let fb_q = vec![q(
        "CONTENT",
        Some(fb_act.clone()),
        cat(&[&a, &fbits, &[zero()], &[st]]),
    )];
    let fc = sf.field("acc_flags", WP);
    let (fsum, _) = sf.add(&fc, &cst(0, WP), &b, "acc+flag");
    sf.eq_gated(&fb_next, &nxts(&fc), &fsum, "acc step");
    sf.eq_gated(&fb_first, &fc, &cst(0, WP), "acc start");
    let last_fb = sf.rng("LAST_BYTE", fn_.wrapping_sub(1), fn_);
    sf.eq_gated(&last_fb, &fsum, &cst(nb, WP), "flags = live");
    let fb_table = cat(&[&idx, &a, &[b]]);
    Final {
        fin: s,
        fbyte: sf,
        fin_queries: fin_q,
        fbyte_queries: fb_q,
        view_table,
        fb_table,
    }
}

/// The final-selection scalars on EVENT (`build_scalars`).
pub fn build_scalars(sh: &Shape, ev: &mut Event) {
    let se = &mut ev.sys;
    let done = se.lin("DONE_ROW");
    let last = se.lin("LAST_RECORD");
    se.eq_gated(&done, &ev.docc, &cst(sh.f, WP), "doc = |F|");
    let hs = se.lin("has_sel");
    se.relate("selection present", &last, &hs.not());
    let foc = se.lin("foc");
    se.relate("focused", &last, &foc.xk(sh.foc));
    for (j, (ci, ki)) in [(0usize, 1usize), (2, 3)].into_iter().enumerate() {
        let cell: Vec<Lin> = (0..WR).map(|i| se.lin(&format!("s{ci}.{i}"))).collect();
        let k: Vec<Lin> = (0..WP).map(|i| se.lin(&format!("s{ki}.{i}"))).collect();
        let p = if j == 0 { sh.p0 } else { sh.p1 };
        let not_head = se.nonzero(&xors(&cell, &cst(sh.head(), WR)), &format!("sel{j}.nh"));
        if p != 0 {
            se.relate(&format!("sel{j} not HEAD"), &last, &not_head.not());
        }
        let gate = se.product(&last, &not_head, &format!("sel{j}.gate"));
        let (rank, ge) = se.sub(&cst(p, WP), &k, &format!("sel{j}.P-k"));
        se.relate(&format!("sel{j} no underflow"), &gate, &ge.not());
        ev.queries
            .push(q("VIEW", Some(gate), cat(&[&cell, &rank, &[one()]])));
    }
}
