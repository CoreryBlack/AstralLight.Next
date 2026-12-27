//! Paired single-reader companion to the unmodified E/pure workload.
//! Run in a fresh process for the isolated process root.
use super::{evaluate_with_final, ns, oracle, request, Allow, Bench, RequestRootScope, E};
use std::{cell::Cell, io::Write, time::Instant};

#[test]
#[ignore = "release single-reader timing, requires a dedicated output file"]
fn single_allow_lifecycle() {
    assert!(!std::hint::black_box(cfg!(debug_assertions)));
    let file = std::fs::File::create_new(std::env::var_os("ASTRAL_SINGLE_CSV").unwrap()).unwrap();
    let b = Bench::new();
    let req = request();
    let mut rows = Vec::with_capacity(4097);
    let timed = || {
        let read = Cell::new(0);
        let check = Cell::new(0);
        let checked = Cell::new(0);
        let t = Instant::now();
        let scope = RequestRootScope::new(b.owner.handle(), Default::default());
        let root = scope.extension();
        let created = ns(t);
        let session = b
            .authority
            .verifier()
            .verify_and_bind(&b.credentials[0], 110, &root)
            .unwrap();
        let bound = ns(t);
        let result = evaluate_with_final(
            &root,
            &session,
            &req,
            || Some(std::hint::black_box(110)),
            || read.set(ns(t)),
            |guard, record, constraints, clock| {
                check.set(ns(t));
                let result = guard.try_final_time_for_test(record, constraints, clock);
                checked.set(ns(t));
                result
            },
        );
        let returned = ns(t);
        drop((session, root, scope));
        let end = ns(t);
        oracle(&result, 4, 110, Allow);
        let stamps = [
            0,
            created,
            bound,
            read.get(),
            check.get(),
            checked.get(),
            returned,
            end,
        ];
        assert!(stamps.windows(2).all(|v| v[0] <= v[1]));
        stamps
    };
    rows.push(timed());
    for _ in 0..512 {
        std::hint::black_box(timed());
    }
    for _ in 0..4096 {
        rows.push(timed());
    }
    let mut out = std::io::BufWriter::new(file);
    writeln!(out,"sample,root_ns,session_ns,read_ns,dependencies_ns,final_ns,decision_ns,release_ns,total_ns,original_e_ns").unwrap();
    for (i, row) in rows.iter().enumerate() {
        write!(out, "{i}").unwrap();
        for pair in row.windows(2) {
            write!(out, ",{}", pair[1] - pair[0]).unwrap();
        }
        write!(out, ",{},", row[7]).unwrap();
        if i > 0 {
            let t = Instant::now();
            let (e, _) = b.read(E, 4, &req, 110, 110, || {});
            let elapsed = ns(t);
            oracle(&e, 4, 110, Allow);
            write!(out, "{elapsed}").unwrap();
        }
        writeln!(out).unwrap();
    }
    out.flush().unwrap();
}
