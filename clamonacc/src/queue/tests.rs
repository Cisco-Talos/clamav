use super::*;
use crate::fanotify::{decoder, Fanotify, FanotifyResponse, Response};
use crate::test_support::fake_fanotify;
use fake_fanotify::{Call, FakeFanotify};
use std::{
    fs::File,
    os::fd::{AsFd, AsRawFd},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;

fn event(id: i32, permission: bool) -> Event {
    let fd: std::os::fd::OwnedFd = File::open("/dev/null").unwrap().into();
    Event {
        metadata: decoder::DecodedEvent {
            mask: if permission {
                libc::FAN_OPEN_EXEC_PERM
            } else {
                libc::FAN_CLOSE_WRITE
            },
            fd: fd.as_raw_fd(),
            pid: id,
            info: vec![],
        },
        fd: Some(fd),
    }
}
async fn pending<T>(f: impl std::future::Future<Output = T>) {
    assert!(tokio::time::timeout(Duration::from_millis(25), f)
        .await
        .is_err());
}
#[tokio::test]
async fn fifo_each_lane_and_strict_exec_priority() {
    let (h, mut q) = new(4, 4, 1);
    for (id, lane) in [
        (1, Lane::Normal),
        (2, Lane::Exec),
        (3, Lane::Normal),
        (4, Lane::Exec),
    ] {
        h.try_enqueue(event(id, lane == Lane::Exec), lane).unwrap();
    }
    for id in [2, 4, 1, 3] {
        let job = q.recv().await.unwrap();
        assert_eq!(job.event().metadata.pid, id);
    }
    assert!(q.close().await.is_empty());
}
#[tokio::test]
async fn normal_backpressure_preserves_event_until_capacity_available() {
    let (h, mut q) = new(1, 1, 1);
    h.try_enqueue(event(1, false), Lane::Normal).unwrap();
    let reached = Arc::new(Semaphore::new(0));
    let signal = reached.clone();
    let producer = tokio::spawn(async move {
        let mut next = Some(event(2, false));
        signal.add_permits(1);
        h.enqueue_normal(&mut next).await.unwrap();
        assert!(next.is_none());
    });
    reached.acquire().await.unwrap().forget();
    pending(async {
        while !producer.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let first = q.recv().await.unwrap();
    assert_eq!(first.event().metadata.pid, 1);
    drop(first);
    producer.await.unwrap();
    assert_eq!(q.recv().await.unwrap().event().metadata.pid, 2);
}
#[tokio::test]
async fn cancelled_admission_keeps_caller_custody() {
    let (h, mut q) = new(1, 1, 1);
    h.try_enqueue(event(1, false), Lane::Normal).unwrap();
    let mut next = Some(event(2, false));
    pending(h.enqueue_normal(&mut next)).await;
    assert_eq!(next.unwrap().metadata.pid, 2);
    assert_eq!(q.close().await.len(), 1);
}
#[tokio::test]
async fn exec_overflow_returns_live_event_with_loud_context() {
    let (h, mut q) = new(1, 1, 1);
    h.try_enqueue(event(1, true), Lane::Exec).unwrap();
    let e = h.try_enqueue(event(2, true), Lane::Exec).unwrap_err();
    assert_eq!((e.lane, e.reason), (Lane::Exec, Rejection::Full));
    assert_eq!(e.event.metadata.pid, 2);
    assert!(std::fs::metadata(format!(
        "/proc/self/fd/{}",
        e.event.fd.as_ref().unwrap().as_raw_fd()
    ))
    .is_ok());
    assert!(format!("{e}").contains("Exec"));
    assert_eq!(q.close().await.len(), 1);
}
#[tokio::test]
async fn shutdown_waits_for_jobs_and_returns_all_permission_custody() {
    let (h, mut q) = new(2, 2, 2);
    h.try_enqueue(event(1, true), Lane::Exec).unwrap();
    let active = q.recv().await.unwrap();
    h.try_enqueue(event(2, true), Lane::Exec).unwrap();
    h.try_enqueue(event(3, false), Lane::Normal).unwrap();
    let fake = FakeFanotify::default();
    let group = fake.init(crate::fanotify::GroupKind::Content).unwrap();
    pending(q.close()).await; // cancellation closes admission but retains queued events
    let e = h.try_enqueue(event(4, true), Lane::Exec).unwrap_err();
    assert_eq!(e.reason, Rejection::Closed);
    for ev in [active.event(), &e.event] {
        fake.respond(
            &group,
            &FanotifyResponse {
                fd: ev.fd.as_ref().unwrap().as_fd(),
                response: Response::Allow,
            },
        )
        .unwrap();
    }
    drop(active);
    let remaining = q.close().await;
    assert_eq!(remaining.len(), 2);
    assert_eq!(
        remaining.iter().map(|e| e.metadata.pid).collect::<Vec<_>>(),
        vec![2, 3]
    );
    fake.respond(
        &group,
        &FanotifyResponse {
            fd: remaining[0].fd.as_ref().unwrap().as_fd(),
            response: Response::Allow,
        },
    )
    .unwrap();
    assert_eq!(
        fake.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| matches!(c, Call::Respond { .. }))
            .count(),
        3
    );
    assert!(q.close().await.is_empty());
    assert!(q.recv().await.is_none());
}
#[tokio::test]
async fn max_threads_bound_survives_cancelled_recv_and_prioritises_at_dispatch() {
    let (h, mut q) = new(4, 4, 2);
    for id in 1..=3 {
        h.try_enqueue(event(id, false), Lane::Normal).unwrap();
    }
    let a = q.recv().await.unwrap();
    let b = q.recv().await.unwrap();
    pending(q.recv()).await;
    h.try_enqueue(event(4, true), Lane::Exec).unwrap();
    drop(a);
    let c = q.recv().await.unwrap();
    assert_eq!(c.event().metadata.pid, 4);
    pending(q.recv()).await;
    drop(b);
    drop(c);
    assert_eq!(q.recv().await.unwrap().event().metadata.pid, 3);
    assert!(q.close().await.is_empty());
}
#[tokio::test]
async fn sender_disconnect_drains_both_lanes_and_finishes_recv() {
    let (h, mut q) = new(1, 1, 1);
    h.try_enqueue(event(1, false), Lane::Normal).unwrap();
    h.try_enqueue(event(2, true), Lane::Exec).unwrap();
    drop(h);
    assert_eq!(q.recv().await.unwrap().event().metadata.pid, 2);
    assert_eq!(q.recv().await.unwrap().event().metadata.pid, 1);
    assert!(q.recv().await.is_none());
}
#[tokio::test]
async fn permission_cannot_enter_cancellable_normal_lane() {
    let (h, mut q) = new(1, 1, 1);
    let e = h.try_enqueue(event(1, true), Lane::Normal).unwrap_err();
    assert_eq!(e.reason, Rejection::WrongLane);
    let mut ev = Some(e.event);
    assert_eq!(h.enqueue_normal(&mut ev).await, Err(Rejection::WrongLane));
    assert!(ev.is_some());
    assert!(q.close().await.is_empty());
}
#[tokio::test]
async fn closed_normal_admission_returns_caller_event() {
    let (h, mut q) = new(1, 1, 1);
    q.close().await;
    let mut ev = Some(event(1, false));
    assert_eq!(h.enqueue_normal(&mut ev).await, Err(Rejection::Closed));
    assert!(ev.is_some());
}
#[test]
fn rejects_zero_capacity_or_threads() {
    for args in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
        assert!(std::panic::catch_unwind(|| new(args.0, args.1, args.2)).is_err());
    }
}

#[tokio::test]
async fn receiver_drop_wakes_blocked_producer_without_taking_event() {
    let (handle, queue) = new(1, 1, 1);
    handle.try_enqueue(event(1, false), Lane::Normal).unwrap();
    let sender = handle.clone();
    let producer = tokio::spawn(async move {
        let mut next = Some(event(2, false));
        assert_eq!(
            sender.enqueue_normal(&mut next).await,
            Err(Rejection::Closed)
        );
        assert_eq!(next.unwrap().metadata.pid, 2);
    });
    pending(async {
        while !producer.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    drop(queue);
    tokio::time::timeout(Duration::from_secs(1), producer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        handle
            .try_enqueue(event(3, true), Lane::Exec)
            .unwrap_err()
            .reason,
        Rejection::Closed
    );
}

#[tokio::test]
async fn waiting_receiver_wakes_on_last_sender_disconnect() {
    let (handle, mut queue) = new(1, 1, 1);
    let second = handle.clone();
    drop(handle);
    pending(queue.recv()).await;
    let consumer = tokio::spawn(async move {
        assert!(queue.recv().await.is_none());
    });
    tokio::task::yield_now().await;
    drop(second);
    tokio::time::timeout(Duration::from_secs(1), consumer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contending_producers_keep_capacity_and_deliver_every_event_once() {
    let (handle, mut queue) = new(3, 2, 2);
    let mut producers = Vec::new();
    for id in 0..40 {
        let sender = handle.clone();
        producers.push(tokio::spawn(async move {
            let mut next = Some(event(id, false));
            sender.enqueue_normal(&mut next).await.unwrap();
            assert!(next.is_none());
        }));
    }
    drop(handle);
    let mut delivered = Vec::new();
    while let Some(job) = tokio::time::timeout(Duration::from_secs(1), queue.recv())
        .await
        .unwrap()
    {
        delivered.push(job.event().metadata.pid);
    }
    for producer in producers {
        producer.await.unwrap();
    }
    delivered.sort_unstable();
    assert_eq!(delivered, (0..40).collect::<Vec<_>>());
}
#[test]
fn a_queue_too_large_to_reserve_is_refused_rather_than_aborted() {
    for (normal, exec, lane) in [
        (Semaphore::MAX_PERMITS, 1, "normal"),
        (1, Semaphore::MAX_PERMITS, "exec"),
    ] {
        let error = try_new(normal, exec, 1).err().expect("cannot be reserved");
        assert!(
            error
                .to_string()
                .contains(&format!("reserving {lane} event queue storage")),
            "{error}"
        );
    }
}
#[tokio::test]
async fn enqueueing_nothing_is_a_no_op_and_a_closed_queue_refuses_with_custody_kept() {
    let (handle, mut queue) = new(1, 1, 1);
    let mut nothing: Option<Event> = None;
    handle.enqueue_normal(&mut nothing).await.unwrap();
    assert!(queue.close().await.is_empty());
    let mut event = Some(event(7, false));
    assert_eq!(
        handle.enqueue_normal(&mut event).await,
        Err(Rejection::Closed)
    );
    assert_eq!(event.as_ref().unwrap().metadata.pid, 7);
    let refused = handle
        .try_enqueue(event.unwrap(), Lane::Normal)
        .err()
        .map(|refused| refused.reason);
    assert_eq!(refused, Some(Rejection::Closed));
}
/// A user can fill both lanes and a read batch. What the scans themselves
/// open must still be there then, or files go unscanned.
#[test]
fn full_lanes_leave_the_descriptors_everything_else_needs() {
    for threads in [1, 5, 20, 1000] {
        for watched in [1, 50] {
            let reserve = reserve(threads, watched);
            // A catch-up walk holds its event, its session and ten directories.
            assert!(reserve >= 170 + 12 * threads as u64 + watched as u64);
            for descriptors in [reserve + 32, reserve + 500, 65536, 1 << 20] {
                if descriptors < reserve + 32 {
                    continue;
                }
                let lane = capacity(descriptors, reserve) as u64;
                assert!((16..=16384).contains(&lane));
                assert!(2 * lane + reserve <= descriptors);
            }
        }
    }
    assert_eq!(capacity(1024, reserve(5, 1)), 354);
    // Too low a limit still gives a queue; an unlimited one no absurd ring.
    assert_eq!(capacity(9, reserve(5, 1)), 16);
    assert_eq!(capacity(u64::MAX, reserve(5, 1)), 16384);
}
#[test]
fn the_mounts_kept_are_those_present_and_a_share_of_the_limit() {
    assert_eq!(mounts_kept(1024, 30), 158);
    assert_eq!(mounts_kept(65536, 30), 8222);
    assert_eq!(mounts_kept(u64::MAX, 30), 8222);
}
