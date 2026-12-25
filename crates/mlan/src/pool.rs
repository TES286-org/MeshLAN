//! Byte-buffer pools for the daemon's receive paths.
//!
//! A pooled buffer crosses from the reader that filled it to the
//! engine loop that consumes it and returns through the pool, so the
//! next read reuses the same allocation. The pool bounds how many
//! buffers exist: a reader at the cap waits for the engine loop to
//! return one instead of letting a queue backlog grow memory with it.

use std::sync::{Arc, Mutex};

/// The recycle pool of byte buffers with a minimum capacity.
///
/// On Linux, the underlay receive slots and the TAP read slots cross
/// to the engine loop as the datagram's or frame's own storage, so a
/// burst needs no copy and no allocation once the pool has warmed. The
/// engine loop returns the buffers of one event in a batch, and the
/// readers take them back.
#[derive(Clone)]
pub struct BufferPool {
    /// The free list and the count of buffers the pool owns.
    state: Arc<Mutex<PoolState>>,
    /// Wakes a taker that waits at the cap for a returned buffer. The
    /// takers enable the notification before checking the list, so a
    /// return that lands between the check and the wait still wakes
    /// them.
    available: Arc<tokio::sync::Notify>,
    /// The minimum capacity a pooled buffer keeps.
    slot_bytes: usize,
    /// How many buffers exist at most, counting held and free ones.
    cap: usize,
}

/// The free buffers and how many the pool owns.
struct PoolState {
    /// Buffers returned and ready for a reader.
    free: Vec<Vec<u8>>,
    /// How many buffers exist and have not been dropped. A fresh
    /// allocation needs this below the cap; a buffer the free list
    /// cannot take back is dropped and releases its count.
    outstanding: usize,
}

impl BufferPool {
    /// Build an empty pool of buffers that each keep at least
    /// `slot_bytes` of capacity, with at most `cap` buffers in all.
    pub fn new(slot_bytes: usize, cap: usize) -> BufferPool {
        BufferPool {
            state: Arc::new(Mutex::new(PoolState {
                free: Vec::with_capacity(cap),
                outstanding: 0,
            })),
            available: Arc::new(tokio::sync::Notify::new()),
            slot_bytes,
            cap,
        }
    }

    /// Lock the pool once and fill the empty slots: a returned buffer
    /// when the free list holds one, a fresh allocation while the pool
    /// is below its cap. Returns whether any slot still waits because
    /// the cap holds and no buffer is free.
    #[cfg(target_os = "linux")]
    fn fill_some(&self, slots: &mut [Option<Vec<u8>>]) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for slot in slots.iter_mut() {
            if slot.is_some() {
                continue;
            }
            if let Some(buffer) = state.free.pop() {
                *slot = Some(buffer);
            } else if state.outstanding < self.cap {
                state.outstanding += 1;
                *slot = Some(Vec::with_capacity(self.slot_bytes));
            } else {
                return true;
            }
        }
        false
    }

    /// Fill every empty slot: returned buffers first, fresh allocations
    /// while the pool is below its cap, and otherwise a wait on the
    /// returned buffers, which the engine loop's returns wake. One
    /// lock covers a whole batch.
    #[cfg(target_os = "linux")]
    pub(crate) async fn fill(&self, slots: &mut [Option<Vec<u8>>]) {
        if !self.fill_some(slots) {
            return;
        }
        loop {
            // Enable the wait before checking the slots: a return that
            // lands between the check and the await then still wakes
            // this task.
            let notified = self.available.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            if !self.fill_some(slots) {
                return;
            }
            // The cap holds: the engine loop holds the slots in its
            // queue. The kernel drops what the socket buffer cannot
            // hold in the meantime, as it would under any saturation.
            notified.await;
        }
    }

    /// Return one buffer the engine loop has consumed.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn return_buffer(&self, buffer: Vec<u8>) {
        self.return_buffers(std::iter::once(buffer));
    }

    /// Return a batch of buffers the engine loop has consumed. The
    /// buffers keep their capacity and lose their bytes; a buffer that
    /// cannot serve a pooled slot is dropped and releases its place
    /// under the cap. One wake serves the whole batch.
    pub fn return_buffers(&self, buffers: impl IntoIterator<Item = Vec<u8>>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stored = false;
        for mut buffer in buffers {
            if buffer.capacity() < self.slot_bytes || state.free.len() >= self.cap {
                state.outstanding = state.outstanding.saturating_sub(1);
                continue;
            }
            buffer.clear();
            state.free.push(buffer);
            stored = true;
        }
        if stored {
            drop(state);
            self.available.notify_waiters();
        }
    }
}

impl std::fmt::Debug for BufferPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("BufferPool")
            .field("slot_bytes", &self.slot_bytes)
            .field("cap", &self.cap)
            .field("outstanding", &state.outstanding)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::BufferPool;

    /// A returned buffer below the slot capacity is dropped instead of
    /// poisoning the pool, and its place under the cap is released.
    #[tokio::test]
    async fn a_buffer_below_the_slot_capacity_is_dropped() {
        let pool = BufferPool::new(16, 1);
        let mut slots = [None];
        pool.fill(&mut slots).await;
        let held = slots[0].take().expect("the pool filled the slot");
        pool.return_buffers([Vec::with_capacity(8)]);
        let mut next = [None];
        tokio::time::timeout(std::time::Duration::from_millis(100), pool.fill(&mut next))
            .await
            .expect("the dropped buffer released its place under the cap");
        assert_eq!(
            next[0].as_ref().map(Vec::capacity),
            Some(16),
            "the pool handed out a fresh slot of the right capacity"
        );
        drop(held);
    }
}
