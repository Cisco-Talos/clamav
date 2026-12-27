use super::*;
use crate::fanotify::{Fanotify, FanotifyResponse, Response};
use std::{
    fs::File,
    os::fd::{AsFd, AsRawFd},
};

use crate::test_support::fake_fanotify as fake;

fn event(mask: u64) -> DecodedEvent {
    DecodedEvent {
        mask,
        fd: -1,
        pid: 123,
        info: vec![],
    }
}

// Mutants: error always denies, infected allows, or skipped denies-on-error.
#[test]
fn permission_decision_matrix() {
    for mask in [0x0004_0000, 0x0001_0000, 0x0002_0000] {
        for deny_on_error in [false, true] {
            for (result, expected) in [
                (ScanResult::Clean, Verdict::Allow),
                (ScanResult::Infected, Verdict::Deny),
                (
                    ScanResult::Error,
                    if deny_on_error {
                        Verdict::Deny
                    } else {
                        Verdict::Allow
                    },
                ),
                (ScanResult::Skipped, Verdict::Allow),
            ] {
                assert_eq!(
                    decide(&event(mask), result, deny_on_error),
                    expected,
                    "mask={mask:#x}, result={result:?}, deny_on_error={deny_on_error}"
                );
            }
        }
    }
}

// Mutant: interpreting any scan failure/detection as a permission response.
#[test]
fn notifications_and_control_events_never_get_permission_replies() {
    for mask in [
        0,
        0x1,
        0x20,
        0x8,
        0x100,
        0x200,
        0x40,
        0x80,
        0x4000,
        0x8000,
        0x4000_0100,
        0x8000_0000_0000_0000,
    ] {
        for result in [
            ScanResult::Clean,
            ScanResult::Infected,
            ScanResult::Error,
            ScanResult::Skipped,
        ] {
            for deny in [false, true] {
                assert_eq!(decide(&event(mask), result, deny), Verdict::NoResponse);
            }
        }
    }
}

// Mutant: equality instead of bit testing drops combined permission events.
#[test]
fn permission_bits_survive_combined_masks() {
    let combined = event(0x0004_0000 | 0x0800_0000 | 0x4000_0000 | 0x8);
    assert_eq!(
        decide(&combined, ScanResult::Infected, false),
        Verdict::Deny
    );
    assert_eq!(decide(&combined, ScanResult::Clean, true), Verdict::Allow);
}

// Tests the routing with a fake; the event loop owns the actual dispatch.
// Mutant: any exclusion falling through to scanning panics before respond.
#[test]
fn every_owner_exclusion_returns_immediate_allow_without_scan_dispatch() {
    let fan = fake::FakeFanotify::default();
    let group = fan.init(crate::fanotify::GroupKind::Content).unwrap();
    let file = File::open("/dev/null").unwrap();
    for exclusion in [
        Decision::ExcludeSelf,
        Decision::ExcludeOwner,
        Decision::ExcludeForSafety {
            errno: Some(libc::EIO),
        },
        Decision::ExcludeForSafety { errno: None },
    ] {
        for mask in [0x0004_0000, 0x0001_0000, 0x0002_0000, 0x0804_0000] {
            // Scan is deliberately a panic branch: this result must bypass it.
            match owner_short_circuit(&exclusion, &event(mask), false) {
                Some(Verdict::AllowImmediate) => fan
                    .respond(
                        &group,
                        &FanotifyResponse {
                            fd: file.as_fd(),
                            response: Response::Allow,
                        },
                    )
                    .unwrap(),
                other => panic!("unexpected scan dispatch or verdict: {other:?}"),
            }
        }
    }
    let calls = fan.calls.lock().unwrap();
    assert_eq!(calls.len(), 17);
    for call in &calls[1..] {
        assert_eq!(
            *call,
            fake::Call::Respond {
                fd: file.as_raw_fd(),
                response: Response::Allow,
                kind: crate::fanotify::GroupKind::Content,
            }
        );
    }
}

#[test]
fn unknown_owner_on_a_permission_event_denies_under_deny_on_error() {
    for errno in [Some(libc::EIO), None] {
        let safety = Decision::ExcludeForSafety { errno };
        assert_eq!(
            owner_short_circuit(&safety, &event(0x0004_0000), true),
            Some(Verdict::Deny)
        );
        // Without OnAccessDenyOnError the C behaviour stands: allow.
        assert_eq!(
            owner_short_circuit(&safety, &event(0x0004_0000), false),
            Some(Verdict::AllowImmediate)
        );
        // A configured exclusion is never an error.
        assert_eq!(
            owner_short_circuit(&Decision::ExcludeOwner, &event(0x0004_0000), true),
            Some(Verdict::AllowImmediate)
        );
        // Notifications (FAN_OPEN) get no reply either way; every permission
        // bit, not only EXEC_PERM, is denied.
        assert_eq!(
            owner_short_circuit(&safety, &event(0x20), true),
            Some(Verdict::NoResponse)
        );
        for perm in [0x0001_0000, 0x0002_0000] {
            assert_eq!(
                owner_short_circuit(&safety, &event(perm), true),
                Some(Verdict::Deny)
            );
        }
    }
}

// Mutant: exclusion creates an ALLOW for a non-permission event.
#[test]
fn excluded_notifications_are_dropped_without_a_response() {
    for exclusion in [
        Decision::ExcludeSelf,
        Decision::ExcludeOwner,
        Decision::ExcludeForSafety {
            errno: Some(libc::ERANGE),
        },
    ] {
        for mask in [0x1, 0x20, 0x8, 0x4000_0100] {
            assert_eq!(
                owner_short_circuit(&exclusion, &event(mask), false),
                Some(Verdict::NoResponse)
            );
        }
    }
}

// Mutant: scan-eligible owner accidentally skips the scan for any event class.
#[test]
fn eligible_owner_continues_to_scan_for_both_event_classes() {
    for mask in [0x0004_0000, 0x1, 0x8, 0x4000_0100] {
        assert_eq!(
            owner_short_circuit(&Decision::Scan, &event(mask), false),
            None
        );
    }
}

#[test]
fn existing_owner_filter_decisions_feed_policy_without_a_second_lookup() {
    use crate::excludes::owner::{OwnerFilter, PwLookup, Sleeper, UserName};
    struct NoLookup;
    impl PwLookup for NoLookup {
        fn getpwuid(&self, _: u32) -> std::io::Result<Option<UserName>> {
            panic!("UID exclusions must not need a passwd lookup");
        }
    }
    struct NoSleep;
    impl Sleeper for NoSleep {
        fn sleep(&self, _: std::time::Duration) {
            panic!("unexpected retry");
        }
    }
    let filter = OwnerFilter {
        excluded_uids: vec![7],
        exclude_root: true,
        excluded_names: vec![],
        self_pid: 42,
        lookup: NoLookup,
        sleeper: NoSleep,
    };
    for (uid, pid) in [(0, 123), (7, 123), (1000, 42)] {
        assert_eq!(
            owner_short_circuit(&filter.check(uid, pid), &event(0x0004_0000), false),
            Some(Verdict::AllowImmediate)
        );
    }
    assert_eq!(
        owner_short_circuit(&filter.check(1000, 123), &event(0x0004_0000), false),
        None
    );
}

// A vanished producer is scanned by C when fail-closed ownership is disabled.
#[test]
fn vanished_permission_owner_without_deny_continues_to_scan() {
    for mask in [
        libc::FAN_OPEN_EXEC_PERM,
        libc::FAN_OPEN_PERM,
        libc::FAN_ACCESS_PERM,
    ] {
        assert_eq!(
            owner_short_circuit(&Decision::VanishedOwner, &event(mask), false),
            None
        );
        assert_eq!(
            owner_short_circuit(&Decision::VanishedOwner, &event(mask), true),
            Some(Verdict::Deny)
        );
    }
}
