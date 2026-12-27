//! Bounded priority admission and worker custody.
use crate::{error::ClamonaccError, fanotify::Event};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::sync::{Notify, Semaphore};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Exec,
    Normal,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    Full,
    Closed,
    WrongLane,
}
#[derive(Debug)]
#[must_use = "rejected events retain permission-response ownership"]
pub struct QueueFull {
    pub event: Event,
    pub lane: Lane,
    pub reason: Rejection,
}
impl std::fmt::Display for QueueFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} lane {:?}; event retained for response",
            self.lane, self.reason
        )
    }
}
impl std::error::Error for QueueFull {}
/// Cloneable producer. Failed admission always returns the original event.
pub struct EventQueueHandle {
    shared: Arc<Shared>,
}
struct State {
    normal: VecDeque<Event>,
    exec: VecDeque<Event>,
    closed: bool,
    producers: usize,
}
struct Shared {
    state: Mutex<State>,
    normal_space: Semaphore,
    exec_space: Semaphore,
    ready: Notify,
}
impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn close(&self) {
        self.state().closed = true;
        self.normal_space.close();
        self.exec_space.close();
        self.ready.notify_one();
    }
}
impl Clone for EventQueueHandle {
    fn clone(&self) -> Self {
        self.shared.state().producers += 1;
        Self {
            shared: self.shared.clone(),
        }
    }
}
impl Drop for EventQueueHandle {
    fn drop(&mut self) {
        let mut state = self.shared.state();
        state.producers -= 1;
        if state.producers == 0 {
            self.shared.ready.notify_one();
        }
    }
}
/// Single dispatcher; close and respond to returned permissions before dropping.
/// Strict exec priority may starve notifications while exec traffic is continuous.
/// Channel closure supplies cooperative cancellation without an extra token crate.
#[must_use = "close the queue and respond to returned permission events before dropping"]
pub struct EventQueue {
    shared: Arc<Shared>,
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    max_threads: u32,
}
/// Keep this guard alive through scanning AND the permission response. Its private
/// permit prevents moving the event out and releasing capacity before completion.
#[must_use = "finish handling and responding before releasing the job"]
pub struct Job {
    event: Event,
    _slot: tokio::sync::OwnedSemaphorePermit,
}
/// Panicking convenience for tests; production startup uses try_new to report
/// a failed storage reservation. Capacities and max_threads must be positive
/// and fit Tokio's semaphore bound.
#[cfg(test)]
pub fn new(
    cap_normal: usize,
    cap_exec: usize,
    max_threads: usize,
) -> (EventQueueHandle, EventQueue) {
    try_new(cap_normal, cap_exec, max_threads).expect("reserving event queue storage")
}
/// The descriptors to keep out of the lanes. Every queued event holds one, and
/// any user can fill the lanes: what is counted here must be left even then,
/// or a scan cannot connect to clamd and its file goes unscanned.
///
/// `kept` is what stays open for the scanner's whole life: one for each watch
/// root and one for each mount (`mounts_kept`).
pub fn reserve(max_threads: usize, kept: usize) -> u64 {
    // One read of the group: 4096 bytes of 24-byte events.
    const BATCH: u64 = 170;
    // A scan's event, its session, its own connection, and either the files a
    // move or copy opens or the up to ten directories of a catch-up walk.
    const SCAN: u64 = 16;
    // The groups, the runtime, the log, the standard streams, the watch tree.
    const REST: u64 = 64;
    (max_threads as u64)
        .saturating_mul(SCAN)
        .saturating_add(BATCH + REST)
        .saturating_add(kept as u64)
}
/// How many mounts may keep a descriptor: those there are at startup, and a
/// share of the limit for those that come later. The watch tree keeps one for
/// each mount it meets, so without a bound mounts could use up the reserve.
pub fn mounts_kept(descriptors: u64, present: usize) -> usize {
    present.saturating_add((descriptors / 8).min(8192) as usize)
}
/// The least room a lane is given, whatever the limit.
pub const LEAST: u64 = 16;
/// The room of each lane: an equal share of what the reserve leaves. While a
/// lane is full no event is read, not even an excluded user's, which needs no
/// scan, so the lanes are as large as the limit lets them be.
pub fn capacity(descriptors: u64, reserve: u64) -> usize {
    const MOST: u64 = 16384;
    (descriptors.saturating_sub(reserve) / 2).clamp(LEAST, MOST) as usize
}
/// Reserve the actual two event rings before admitting work. No enqueue grows
/// either ring: each stored event consumes one of its fixed capacity permits.
/// A failed second reservation drops the first without publishing a producer.
pub fn try_new(
    cap_normal: usize,
    cap_exec: usize,
    max_threads: usize,
) -> Result<(EventQueueHandle, EventQueue), ClamonaccError> {
    assert!(
        cap_normal > 0 && cap_exec > 0 && max_threads > 0,
        "queue capacities and MaxThreads must be positive"
    );
    assert!(
        cap_normal <= Semaphore::MAX_PERMITS
            && cap_exec <= Semaphore::MAX_PERMITS
            && max_threads <= Semaphore::MAX_PERMITS
            && max_threads <= u32::MAX as usize,
        "queue capacity or MaxThreads exceeds semaphore bound"
    );
    let reserve = |capacity, lane| {
        let mut ring = VecDeque::new();
        ring.try_reserve_exact(capacity)
            .map_err(|source| ClamonaccError::Io {
                context: format!("reserving {lane} event queue storage"),
                source: std::io::Error::other(source),
            })?;
        Ok::<_, ClamonaccError>(ring)
    };
    let normal = reserve(cap_normal, "normal")?;
    let exec = reserve(cap_exec, "exec")?;
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            normal,
            exec,
            closed: false,
            producers: 1,
        }),
        normal_space: Semaphore::new(cap_normal),
        exec_space: Semaphore::new(cap_exec),
        ready: Notify::new(),
    });
    Ok((
        EventQueueHandle {
            shared: shared.clone(),
        },
        EventQueue {
            shared,
            slots: Arc::new(Semaphore::new(max_threads)),
            max_threads: max_threads as u32,
        },
    ))
}
fn permission(event: &Event) -> bool {
    crate::fanotify::GroupKind::permission_mask(event.metadata.mask)
}
impl EventQueueHandle {
    /// Admit without waiting; a refused event comes back to the caller. To wait
    /// for room use enqueue_normal or enqueue_exec, which keep it in custody.
    pub fn try_enqueue(&self, event: Event, lane: Lane) -> Result<(), QueueFull> {
        if lane == Lane::Normal && permission(&event) {
            return Err(QueueFull {
                event,
                lane,
                reason: Rejection::WrongLane,
            });
        }
        let mut state = self.shared.state();
        if state.closed {
            return Err(QueueFull {
                event,
                lane,
                reason: Rejection::Closed,
            });
        }
        let space = match lane {
            Lane::Exec => &self.shared.exec_space,
            Lane::Normal => &self.shared.normal_space,
        };
        let permit = match space.try_acquire() {
            Ok(permit) => permit,
            Err(_) => {
                return Err(QueueFull {
                    event,
                    lane,
                    reason: Rejection::Full,
                })
            }
        };
        match lane {
            Lane::Exec => state.exec.push_back(event),
            Lane::Normal => state.normal.push_back(event),
        }
        permit.forget();
        self.shared.ready.notify_one();
        Ok(())
    }
    /// Wait for bounded capacity. Cancellation or closure leaves caller custody
    /// intact; take the event only after reservation, with no intervening await.
    /// None is an already-submitted no-op. Permission traffic uses enqueue_exec.
    pub async fn enqueue_normal(&self, event: &mut Option<Event>) -> Result<(), Rejection> {
        if event.as_ref().is_some_and(permission) {
            return Err(Rejection::WrongLane);
        }
        self.enqueue(event, Lane::Normal).await
    }
    /// The same wait for the execution lane. The caller still holds the event
    /// when this is cancelled or refused, and must then answer it.
    pub async fn enqueue_exec(&self, event: &mut Option<Event>) -> Result<(), Rejection> {
        self.enqueue(event, Lane::Exec).await
    }
    async fn enqueue(&self, event: &mut Option<Event>, lane: Lane) -> Result<(), Rejection> {
        if event.is_none() {
            return Ok(());
        }
        let space = match lane {
            Lane::Exec => &self.shared.exec_space,
            Lane::Normal => &self.shared.normal_space,
        };
        let slot = space.acquire().await.map_err(|_| Rejection::Closed)?;
        let mut state = self.shared.state();
        if state.closed {
            return Err(Rejection::Closed);
        }
        let ring = match lane {
            Lane::Exec => &mut state.exec,
            Lane::Normal => &mut state.normal,
        };
        ring.push_back(event.take().expect("exclusively borrowed event"));
        slot.forget();
        self.shared.ready.notify_one();
        Ok(())
    }
}
impl EventQueue {
    /// Reserve a worker slot BEFORE removing an event so cancellation cannot
    /// lose a queued permission. Choose exec first at each dispatch boundary.
    pub async fn recv(&mut self) -> Option<Job> {
        let slot = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .expect("private semaphore never closed");
        loop {
            let ready = self.shared.ready.notified();
            {
                let mut state = self.shared.state();
                let event = if let Some(event) = state.exec.pop_front() {
                    self.shared.exec_space.add_permits(1);
                    Some(event)
                } else if let Some(event) = state.normal.pop_front() {
                    self.shared.normal_space.add_permits(1);
                    Some(event)
                } else {
                    None
                };
                if let Some(event) = event {
                    return Some(Job { event, _slot: slot });
                }
                if state.closed || state.producers == 0 {
                    return None;
                }
            }
            ready.await;
        }
    }
    /// Stop admission, await active jobs (including their responses), then hand
    /// both lanes back to the closer, exec first. Returned length is drain count.
    /// Caller MUST respond to all returned permissions before releasing them.
    /// Cancellation is safe: receivers stay closed and retain all pending events;
    /// call close again to finish. Active jobs must finish in independent tasks.
    pub async fn close(&mut self) -> Vec<Event> {
        self.shared.close();
        let _idle = self
            .slots
            .acquire_many(self.max_threads)
            .await
            .expect("private semaphore never closed");
        let mut state = self.shared.state();
        let mut remaining = Vec::with_capacity(state.exec.len() + state.normal.len());
        remaining.extend(state.exec.drain(..));
        remaining.extend(state.normal.drain(..));
        remaining
    }
}
impl Drop for EventQueue {
    fn drop(&mut self) {
        self.shared.close();
        let mut state = self.shared.state();
        state.exec.clear();
        state.normal.clear();
    }
}
impl Job {
    pub fn event(&self) -> &Event {
        &self.event
    }
}
#[cfg(test)]
mod tests;
