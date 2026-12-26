//! Player child processes. Each runs in its own process group, so signals also
//! reach the player of a wrapper script.

use std::process::ExitStatus;

use rustix::process::{kill_process_group, test_kill_process_group, Pid, Signal};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

/// A player that takes its whole process group with it: on [`Self::kill`], on
/// drop, after [`Self::finish`], and when [`Self::try_wait`] finds that it has
/// exited. Only [`Self::wait`] leaves the rest of the group to the caller.
pub(crate) struct PlayerProcess(Child);

impl PlayerProcess {
    pub(crate) fn spawn(cmd: &mut Command) -> std::io::Result<Self> {
        cmd.process_group(0).kill_on_drop(true).spawn().map(Self)
    }

    pub(crate) fn id(&self) -> Option<u32> {
        self.0.id()
    }

    pub(crate) fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let pid = self.id();
        let status = self.0.try_wait()?;
        if let (Some(pid), Some(_)) = (pid, status) {
            if group_exists(pid) {
                let _ = signal_group(pid, Signal::KILL);
            }
        }
        Ok(status)
    }

    pub(crate) async fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.0.wait().await
    }

    pub(crate) async fn kill(&mut self) {
        self.kill_group();
        let _ = self.wait().await;
    }

    /// Wait for the player to exit, then end what it left running.
    pub(crate) async fn finish(&mut self) -> std::io::Result<ExitStatus> {
        let pid = self.id();
        let status = self.wait().await;
        if let Some(pid) = pid {
            if group_exists(pid) {
                let _ = signal_group(pid, Signal::KILL);
            }
        }
        status
    }

    pub(crate) fn stdin(&mut self) -> Option<ChildStdin> {
        self.0.stdin.take()
    }

    pub(crate) fn stdout(&mut self) -> Option<ChildStdout> {
        self.0.stdout.take()
    }

    pub(crate) fn stderr(&mut self) -> Option<ChildStderr> {
        self.0.stderr.take()
    }

    pub(crate) fn kill_group(&self) {
        // No id once the child is reaped: the pid may belong to another process.
        if let Some(pid) = self.id() {
            let _ = signal_group(pid, Signal::KILL);
        }
    }
}

impl Drop for PlayerProcess {
    fn drop(&mut self) {
        self.kill_group();
    }
}

pub(crate) fn signal_group(pid: u32, sig: Signal) -> Result<(), String> {
    let pgid = group_id(pid)?;
    kill_process_group(pgid, sig).map_err(|err| format!("signalling player failed: {err}"))
}

pub(crate) fn group_exists(pid: u32) -> bool {
    group_id(pid).is_ok_and(|pgid| test_kill_process_group(pgid).is_ok())
}

fn group_id(pid: u32) -> Result<Pid, String> {
    i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| format!("invalid player pid {pid}"))
}
