//! A queue the hub can push to without waiting.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use tokio::sync::Notify;

/// How an item joins a [`Queue`], including which waiting items it makes
/// obsolete. Implementations must keep the queue bounded.
pub(crate) trait Enqueue: Sized {
    /// Add `self` to `queue`, dropping whatever must give way.
    fn enqueue(self, queue: &mut VecDeque<Self>);
}

/// A FIFO whose producer never waits for a slot. If the hub waited, it could
/// deadlock with a consumer that is itself waiting for a slot in the hub
/// mailbox.
pub(crate) struct Queue<T> {
    items: Mutex<VecDeque<T>>,
    ready: Notify,
}

impl<T> Default for Queue<T> {
    fn default() -> Self {
        Self {
            items: Mutex::default(),
            ready: Notify::new(),
        }
    }
}

impl<T: Enqueue> Queue<T> {
    /// Add `item` by its own [`Enqueue`] rule.
    pub(crate) fn push(&self, item: T) {
        item.enqueue(&mut self.items.lock().unwrap_or_else(PoisonError::into_inner));
        self.ready.notify_one();
    }

    /// The oldest waiting item, if any.
    pub(crate) fn try_next(&self) -> Option<T> {
        self.items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
    }

    /// Wait for the oldest item. Cancel-safe; for a single consumer.
    pub(crate) async fn next(&self) -> T {
        loop {
            if let Some(item) = self.try_next() {
                return item;
            }
            self.ready.notified().await;
        }
    }
}
