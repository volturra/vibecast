//! App callbacks waiting to run for one session.

use std::collections::VecDeque;

use serde_json::Value;
use tokio::sync::watch;
use vibecast_sdk::{AppContext, PlaybackState};

use crate::queue::Enqueue;

/// Maximum callbacks queued for one session before the hub drops new ones.
/// Senders control how many arrive, so the queue must stay bounded.
pub(crate) const MAX_QUEUED_APP_JOBS: usize = 256;

/// Counts a message or playback rate as done when dropped, whether the app has handled it or the
/// queue had no room for it.
pub(crate) struct MessageTicket(pub watch::Sender<u64>);

impl Drop for MessageTicket {
    fn drop(&mut self) {
        self.0.send_modify(|done| *done += 1);
    }
}

/// A unit of app-callback work run on a session's dedicated, ordered task so a
/// slow app (HTTP auth, token exchange, ...) never blocks the hub mailbox. Jobs
/// for one session run in the order the hub enqueues them.
pub(crate) enum AppJob {
    /// A sender connected to the app transport.
    SenderConnected { ctx: AppContext, sender_id: String },
    /// The last sender disconnected from the app transport.
    SenderDisconnected { ctx: AppContext, sender_id: String },
    /// A sender chose a playback rate, for the current media or a later `LOAD`.
    PlaybackRateChanged {
        ctx: AppContext,
        rate: f64,
        ticket: MessageTicket,
    },
    /// A custom-namespace message arrived.
    Message {
        ctx: AppContext,
        namespace: String,
        data: Value,
        ticket: MessageTicket,
    },
    /// Canonical playback state changed.
    PlaybackUpdate {
        ctx: AppContext,
        state: PlaybackState,
        /// The latest load when the state was taken.
        load_id: u64,
    },
    /// The session is being torn down (final job).
    Stop { ctx: AppContext },
}

impl Enqueue for AppJob {
    /// A playback update replaces the one queued just before it (the app still
    /// hears the latest state), unless one of them reports an ending that the
    /// other does not: an ending may lack the position last played. Once [`MAX_QUEUED_APP_JOBS`] are waiting, an update
    /// also replaces the newest waiting one, preferably one that reports no
    /// ending. So does a disconnect or a playback rate, among its own kind. Other
    /// sender-driven jobs are dropped, and `Stop` is still queued.
    fn enqueue(self, queue: &mut VecDeque<Self>) -> bool {
        let full = queue.len() >= MAX_QUEUED_APP_JOBS;
        match &self {
            AppJob::Stop { .. } => {}
            AppJob::PlaybackUpdate { state: new, .. } => {
                let replaces_last = matches!(
                    queue.back(),
                    Some(AppJob::PlaybackUpdate { state: last, .. })
                        if (last.idle_reason.is_none() && new.idle_reason.is_none())
                            || (last.idle_reason, &last.content_id)
                                == (new.idle_reason, &new.content_id)
                );
                if replaces_last {
                    queue.pop_back();
                } else if full {
                    let newest = |endings: bool| {
                        queue.iter().rposition(|job| {
                            matches!(job, AppJob::PlaybackUpdate { state, .. }
                                if endings || state.idle_reason.is_none())
                        })
                    };
                    if let Some(index) = newest(false).or_else(|| newest(true)) {
                        queue.remove(index);
                    }
                }
            }
            AppJob::SenderDisconnected { .. } | AppJob::PlaybackRateChanged { .. } => {
                let same_kind =
                    |job: &AppJob| std::mem::discriminant(job) == std::mem::discriminant(&self);
                if let Some(index) = queue.iter().rposition(same_kind).filter(|_| full) {
                    queue.remove(index);
                }
            }
            AppJob::SenderConnected { .. } | AppJob::Message { .. } => {
                if full {
                    // At debug: a sender chooses how many it sends.
                    tracing::debug!(
                        limit = MAX_QUEUED_APP_JOBS,
                        "app is not keeping up; dropping a sender message or connect callback"
                    );
                    return false;
                }
            }
        }
        queue.push_back(self);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use vibecast_messages::{IdleReason, PlayerState};
    use vibecast_sdk::{NoopSenderChannel, ReceiverContext};

    use super::*;
    use crate::queue::Queue;

    fn ctx() -> AppContext {
        AppContext::new(
            "sess",
            "transport",
            "APP",
            reqwest::Client::new(),
            ReceiverContext::new("vibecast", "Model", "dev", PathBuf::new()),
            Arc::new(NoopSenderChannel),
        )
    }

    fn message(index: usize) -> AppJob {
        ticketed_message(index, &watch::channel(0).0)
    }

    fn ticketed_message(index: usize, done: &watch::Sender<u64>) -> AppJob {
        AppJob::Message {
            ticket: MessageTicket(done.clone()),
            ctx: ctx(),
            namespace: "ns".into(),
            data: index.into(),
        }
    }

    #[tokio::test]
    async fn a_full_queue_drops_sender_messages_but_keeps_stop() {
        let jobs = Queue::default();
        for index in 0..MAX_QUEUED_APP_JOBS + 5 {
            jobs.push(message(index));
        }
        jobs.push(AppJob::Stop { ctx: ctx() });

        for expected in 0..MAX_QUEUED_APP_JOBS {
            match jobs.next().await {
                AppJob::Message { data, .. } => assert_eq!(data, expected),
                _ => panic!("expected message {expected}"),
            }
        }
        assert!(matches!(jobs.next().await, AppJob::Stop { .. }));
        assert!(jobs.try_next().is_none());
    }

    #[test]
    fn dropped_and_taken_messages_both_count_as_done() {
        let done = watch::channel(0).0;
        let jobs = Queue::default();
        for index in 0..MAX_QUEUED_APP_JOBS + 5 {
            jobs.push(ticketed_message(index, &done));
        }
        assert_eq!(*done.borrow(), 5);
        drop(jobs.try_next());
        assert_eq!(*done.borrow(), 6);
    }

    fn update(current_time: f64, idle_reason: Option<IdleReason>) -> AppJob {
        AppJob::PlaybackUpdate {
            ctx: ctx(),
            state: PlaybackState {
                content_id: None,
                player_state: PlayerState::Playing,
                current_time,
                duration: None,
                idle_reason,
                playback_rate: 1.0,
                media_dropped: false,
            },
            load_id: 1,
        }
    }

    fn update_times(jobs: &Queue<AppJob>) -> Vec<f64> {
        std::iter::from_fn(|| jobs.try_next())
            .filter_map(|job| match job {
                AppJob::PlaybackUpdate { state, .. } => Some(state.current_time),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn waiting_playback_updates_collapse_to_the_latest_but_keep_each_ending() {
        let jobs = Queue::default();
        jobs.push(update(1.0, None));
        jobs.push(update(2.0, None));
        jobs.push(update(2.5, Some(IdleReason::Finished)));
        jobs.push(update(3.0, Some(IdleReason::Finished)));
        jobs.push(update(4.0, None));
        jobs.push(update(5.0, None));
        assert_eq!(update_times(&jobs), [2.0, 3.0, 5.0]);
    }

    #[test]
    fn a_full_queue_keeps_the_latest_rate_and_disconnect_and_stays_bounded() {
        let done = watch::channel(0).0;
        let jobs = Queue::default();
        let push_both = |index: u32| {
            jobs.push(AppJob::PlaybackRateChanged {
                ctx: ctx(),
                rate: index.into(),
                ticket: MessageTicket(done.clone()),
            });
            jobs.push(AppJob::SenderDisconnected {
                ctx: ctx(),
                sender_id: index.to_string(),
            });
        };
        push_both(0);
        for index in 0..MAX_QUEUED_APP_JOBS {
            jobs.push(message(index));
        }
        push_both(1);
        push_both(2);
        assert_eq!(
            *done.borrow(),
            2,
            "a LOAD does not wait for a replaced rate"
        );
        let left: Vec<_> = std::iter::from_fn(|| jobs.try_next()).collect();
        assert_eq!(left.len(), MAX_QUEUED_APP_JOBS);
        let [.., AppJob::PlaybackRateChanged { rate, .. }, AppJob::SenderDisconnected { sender_id, .. }] =
            left.as_slice()
        else {
            panic!("the latest rate and disconnect are gone");
        };
        assert_eq!((*rate, sender_id.as_str()), (2.0, "2"));
    }

    #[test]
    fn a_full_queue_swaps_its_newest_playback_update() {
        let jobs = Queue::default();
        jobs.push(update(1.0, None));
        jobs.push(message(0));
        jobs.push(update(1.5, Some(IdleReason::Finished)));
        for index in 3..MAX_QUEUED_APP_JOBS {
            jobs.push(message(index));
        }
        jobs.push(update(2.0, None));
        assert_eq!(update_times(&jobs), [1.5, 2.0]);
    }
}
