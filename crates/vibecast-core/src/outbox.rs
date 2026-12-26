//! Player commands on their way to the player.

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::oneshot;
use vibecast_player_api::{Player, PlayerCommand};

use crate::queue::{Enqueue, Queue};

/// Entries that may wait for a stalled player. Commands replace each other, so
/// only sessions started and stopped during the stall can add up to this.
const MAX_QUEUED_PLAYER_COMMANDS: usize = 256;

#[allow(clippy::large_enum_variant)] // nearly every entry is a command
enum Outgoing {
    Command(PlayerCommand),
    /// Acknowledge once every earlier command has been sent.
    Flush(oneshot::Sender<()>),
}

/// Whether `newer` makes an undelivered `older` command pointless.
fn supersedes(newer: &PlayerCommand, older: &PlayerCommand) -> bool {
    use PlayerCommand::{Load, Pause, Play, PlaybackRate, Seek, Stop, UpdateTitle, Volume};
    newer.session_id() == older.session_id()
        && match newer {
            // The volume outlives the media.
            Load { .. } | Stop { .. } => !matches!(older, Volume { .. }),
            Play { .. } | Pause { .. } => matches!(older, Play { .. } | Pause { .. }),
            Seek { .. } => matches!(older, Seek { .. }),
            PlaybackRate { .. } => matches!(older, PlaybackRate { .. }),
            UpdateTitle { .. } => matches!(older, UpdateTitle { .. }),
            Volume { .. } => matches!(older, Volume { .. }),
        }
}

impl Enqueue for Outgoing {
    fn enqueue(self, queue: &mut VecDeque<Self>) -> bool {
        let mut volume = None;
        if let Outgoing::Command(newer) = &self {
            queue.retain(
                |queued| !matches!(queued, Outgoing::Command(older) if supersedes(newer, older)),
            );
            if queue.len() >= MAX_QUEUED_PLAYER_COMMANDS {
                tracing::warn!("player is not taking commands; dropping the oldest");
                queue.pop_front();
            }
            // A player may ignore a volume for a session it has not loaded yet.
            if matches!(newer, PlayerCommand::Load { .. }) {
                volume = queue
                    .iter()
                    .position(|queued| {
                        matches!(queued, Outgoing::Command(older @ PlayerCommand::Volume { .. })
                            if older.session_id() == newer.session_id())
                    })
                    .and_then(|index| queue.remove(index));
            }
        }
        queue.push_back(self);
        queue.extend(volume);
        true
    }
}

/// Hands commands to the player in order without the hub waiting for it: a
/// player can be slow to take them, or be waiting to deliver a report to the
/// hub.
#[derive(Clone, Default)]
pub(crate) struct PlayerOutbox(Arc<Queue<Outgoing>>);

impl PlayerOutbox {
    /// Queue `command`, replacing waiting ones it makes pointless.
    pub(crate) fn send(&self, command: PlayerCommand) {
        self.0.push(Outgoing::Command(command));
    }

    /// Wait until the player has taken every command queued so far.
    pub(crate) async fn flush(&self) {
        let (done, flushed) = oneshot::channel();
        self.0.push(Outgoing::Flush(done));
        let _ = flushed.await;
    }

    /// Deliver queued commands to `player` until cancelled.
    pub(crate) async fn deliver(self, player: Arc<dyn Player>) {
        loop {
            match self.0.next().await {
                Outgoing::Command(command) => player.send(command).await,
                Outgoing::Flush(done) => {
                    let _ = done.send(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiting(outbox: &PlayerOutbox) -> Vec<String> {
        std::iter::from_fn(|| outbox.0.try_next())
            .map(|item| match item {
                Outgoing::Command(command) => {
                    let value = serde_json::to_value(&command).unwrap();
                    format!(
                        "{}:{}",
                        value["type"].as_str().unwrap(),
                        command.session_id()
                    )
                }
                Outgoing::Flush(_) => "flush".to_string(),
            })
            .collect()
    }

    fn seek(session_id: &str, position: f64) -> PlayerCommand {
        PlayerCommand::Seek {
            session_id: session_id.into(),
            position,
        }
    }

    #[test]
    fn waiting_commands_collapse_to_the_final_state() {
        let outbox = PlayerOutbox::default();
        for step in 0..1000 {
            outbox.send(seek("a", f64::from(step)));
            outbox.send(PlayerCommand::Pause {
                session_id: "a".into(),
            });
            outbox.send(PlayerCommand::Play {
                session_id: "a".into(),
            });
        }
        assert_eq!(waiting(&outbox), ["seek:a", "play:a"]);
    }

    #[test]
    fn a_waiting_rate_and_title_are_replaced_and_do_not_outlive_their_media() {
        let outbox = PlayerOutbox::default();
        let send_both = || {
            outbox.send(PlayerCommand::PlaybackRate {
                session_id: "a".into(),
                rate: 1.5,
            });
            outbox.send(PlayerCommand::UpdateTitle {
                session_id: "a".into(),
                title: "Chapter".into(),
            });
        };
        send_both();
        send_both();
        assert_eq!(waiting(&outbox), ["playbackrate:a", "updatetitle:a"]);

        send_both();
        outbox.send(PlayerCommand::Load {
            session_id: "a".into(),
            load_id: 1,
            media: Default::default(),
        });
        assert_eq!(waiting(&outbox), ["load:a"]);
    }

    #[test]
    fn stop_replaces_waiting_playback_but_keeps_volume_and_other_sessions() {
        let outbox = PlayerOutbox::default();
        outbox.send(PlayerCommand::Stop {
            session_id: "a".into(),
        });
        outbox.send(PlayerCommand::Volume {
            session_id: "b".into(),
            level: 0.5,
            muted: false,
        });
        outbox.send(seek("b", 1.0));
        outbox.send(PlayerCommand::Stop {
            session_id: "b".into(),
        });
        assert_eq!(waiting(&outbox), ["stop:a", "volume:b", "stop:b"]);
    }

    #[test]
    fn a_waiting_volume_follows_the_load_that_replaces_its_media() {
        let outbox = PlayerOutbox::default();
        let load = |load_id| PlayerCommand::Load {
            session_id: "a".into(),
            load_id,
            media: Default::default(),
        };
        outbox.send(load(1));
        outbox.send(PlayerCommand::Volume {
            session_id: "a".into(),
            level: 0.5,
            muted: false,
        });
        outbox.send(load(2));
        assert_eq!(waiting(&outbox), ["load:a", "volume:a"]);
    }
}
