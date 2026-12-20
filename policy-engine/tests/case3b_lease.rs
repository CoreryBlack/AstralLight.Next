#![cfg(feature = "test-support")]

use astral_types::unified_authorization::AuthorizationId;
use policy_engine::unified_request_fence::{LocalFenceError, LocalFenceScope, LocalRequestFence};
use std::{
    process::Command,
    thread,
    time::{Duration, Instant},
};

fn id(x: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([x; 16])
}
fn scope(x: u8) -> LocalFenceScope {
    LocalFenceScope::Card {
        tenant: id(1),
        card: id(x),
    }
}
fn ready() -> LocalRequestFence {
    let f = LocalRequestFence::new_with_required_service_lease(8, 8).unwrap();
    let cp = f.recovery_checkpoint().unwrap();
    assert!(matches!(
        f.observe(&[scope(2)]),
        Err(LocalFenceError::Blocked)
    ));
    assert_eq!(
        f.record_externally_reconciled(&cp),
        Err(LocalFenceError::Blocked)
    );
    f.install_recovery_service_lease(&cp, Instant::now(), Duration::from_secs(3))
        .unwrap();
    f.record_externally_reconciled(&cp).unwrap();
    f
}

#[test]
fn leased_request_lifetime() {
    let f = ready();
    let first = f.observe(&[scope(2)]).unwrap();
    let held = first.clone();
    let unrelated = f.observe(&[scope(3)]).unwrap();
    f.recheck(&first).unwrap();
    thread::scope(|s| {
        s.spawn(|| f.begin(id(4), [42; 32], &[scope(2)]).unwrap())
            .join()
            .unwrap()
    });
    let outcome = f.recheck(&first);
    assert!(matches!(
        outcome,
        Err(LocalFenceError::Changed | LocalFenceError::Blocked)
    ));
    assert!(matches!(
        f.observe(&[scope(2)]),
        Err(LocalFenceError::Blocked)
    ));
    assert_eq!(f.operation_drained(id(4), [42; 32]), Ok(false));
    drop(first);
    assert_eq!(f.operation_drained(id(4), [42; 32]), Ok(false));
    drop(held);
    assert_eq!(f.operation_drained(id(4), [42; 32]), Ok(true));
    f.recheck(&unrelated).unwrap();
    println!("LEASE before=Ok second={outcome:?} drain=false,false,true unrelated=Ok");
}

#[test]
fn cold_start() {
    if std::env::var_os("CASE3B_TEST_CHILD").is_some() {
        let f = ready();
        let obs = f.observe(&[scope(2)]).unwrap();
        f.recheck(&obs).unwrap();
        println!(
            "COLD pid={} initial=Blocked lease_and_fixture_reconciliation=Ok",
            std::process::id()
        );
        return;
    }
    for _ in 0..2 {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cold_start", "--nocapture"])
            .env("CASE3B_TEST_CHILD", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out);
        let buf = String::from_utf8(out.stdout).unwrap();
        println!(
            "{}",
            buf.lines().find(|line| line.contains("COLD pid=")).unwrap()
        );
    }
}

#[test]
fn lease_expiry_between_reads() {
    let f = ready();
    let held = f.observe(&[scope(2)]).unwrap();
    f.recheck(&held).unwrap();
    thread::sleep(Duration::from_millis(3100));
    assert_eq!(f.recheck(&held), Err(LocalFenceError::Blocked));
    assert!(matches!(
        f.observe(&[scope(2)]),
        Err(LocalFenceError::Blocked)
    ));
    println!("EXPIRY before=Ok after=Blocked new=Blocked");
}
