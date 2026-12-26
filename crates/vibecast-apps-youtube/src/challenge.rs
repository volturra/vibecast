//! Solves YouTube's stream-URL challenges with the player's own JavaScript.
//!
//! Clients that load YouTube's player JavaScript, such as TV and web, get
//! stream URLs with two challenges. A `signatureCipher` carries a scrambled
//! signature `s`. The URL's `n` parameter also needs a transform: googlevideo
//! throttles or rejects requests that send the raw value. Both transforms are
//! obfuscated functions in the player JavaScript.
//!
//! yt-dlp's EJS solver (vendored in `js/`, see its README) finds those functions
//! by AST shape and exposes them. Here it runs with the player in an embedded
//! QuickJS engine. The engine runs on its own thread, one per loaded player,
//! and keeps the extracted functions, so once the player loads, each challenge
//! costs one function call. QuickJS has no I/O here: no filesystem, network
//! or module loader. Memory is capped. So is run time, except in the few
//! native QuickJS loops that never check the time limit (such as
//! `Array.prototype.reverse` on a huge array-like). Such an engine cannot be
//! stopped: callers give up on it, and [`ChallengeSolver::is_usable`] reports
//! it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rquickjs::{CatchResultExt as _, CaughtError, Context, Function, Object, Runtime};
use thiserror::Error;
use tokio::sync::oneshot;

const ACORN: &str = include_str!("../js/acorn.js");
const ASTRING: &str = include_str!("../js/astring.js");
const EJS_CORE: &str = include_str!("../js/yt.solver.core.js");

/// Makes acorn and astring available to the EJS core script via `require`, as
/// yt-dlp's runtime harness does with meriyah and astring.
const SHIM: &str = r#"
// acorn checks every function body for a "use strict" directive by running an
// anchored regex over `input.slice(start)`. QuickJS does not stop at a failed
// `^`: past the string literals that open the body, if any, it tries the match
// at every later offset, so each check scans the rest of the multi-MB player.
// Answer `false` without the scan unless those literals hold the directive.
const prologue =
  /(?:\s|;|\/\/.*|\/\*[^]*?\*\/|'(?:\\[^]|[^'\\])*'|"(?:\\[^]|[^"\\])*")*/y;
const QuickParser = acorn.Parser.extend((Parser) => class extends Parser {
  strictDirective(start) {
    prologue.lastIndex = start;
    return prologue.exec(this.input)[0].includes("use strict") && super.strictDirective(start);
  }
});
function require(name) {
  const lib = {
    meriyah: {
      parse: (source) => QuickParser.parse(source, { ecmaVersion: "latest", sourceType: "script" }),
    },
    astring: { generate: astring.generate },
  };
  const result = lib[name];
  if (!result) {
    throw `Missing library: ${name}`;
  }
  return result;
}
"#;

/// Preprocesses a player and keeps its solver functions on `globalThis`.
///
/// EJS runs the rewritten player with `Function("_result", code)(result)`. The
/// player puts its solver functions on `result`, which EJS does not return.
/// Catch it at that call: evaluating the multi-MB player again would add
/// seconds to every load.
const PREPARE: &str = r#"
(function (player) {
  const RealFunction = Function;
  globalThis.Function = (...source) => {
    globalThis.Function = RealFunction;
    const run = RealFunction(...source);
    return (result) => {
      globalThis.__vibecastSolvers = result;
      run(result);
    };
  };
  jsc.default({ type: "player", player, requests: [] });
})
"#;

/// A made-up challenge of each kind. EJS installs both functions even when it
/// found no transform; they then throw. Solving these at load rejects a
/// player whose challenges we cannot solve.
const PROBES: [(ChallengeKind, &str); 2] = [
    (ChallengeKind::N, "vibecastProbe0"),
    (ChallengeKind::Sig, "0123456789abcdefghijklmnopqrstuvwxyz"),
];

/// QuickJS recurses on the native stack while it parses and runs deeply nested
/// code, so the engine thread gets a larger stack than QuickJS may use.
const THREAD_STACK: usize = 16 * 1024 * 1024;
const ENGINE_STACK: usize = 12 * 1024 * 1024;

/// Resource caps for one engine.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) memory: usize,
    /// Loading the solver libraries, then preprocessing, running and probing
    /// one player.
    pub(crate) prepare: Duration,
    /// Solving one job: the challenges of one kind in one player response.
    pub(crate) solve: Duration,
    /// How far past `prepare` or `solve` an engine may run before callers
    /// give up on it. Some native work, such as a garbage collection, delays
    /// the interrupt; this allows for it.
    pub(crate) grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            // The player is several MB of JavaScript, and its AST takes a few
            // hundred MB while it is preprocessed.
            memory: 768 * 1024 * 1024,
            // A desktop needs about 15 s. Slow ARM TV boxes need several times
            // that.
            prepare: Duration::from_secs(180),
            solve: Duration::from_secs(10),
            grace: Duration::from_secs(30),
        }
    }
}
/// How much memory a loaded engine may use on top of what the player itself
/// takes. Solving a challenge needs a few kilobytes; `Limits::memory` is that
/// high only for preprocessing.
const SOLVE_MEMORY: usize = 64 * 1024 * 1024;
/// How often a caller waiting for solutions checks for a stuck engine.
const STUCK_CHECK_INTERVAL: Duration = Duration::from_millis(100);
/// Engine messages can quote the challenge input. Cap their length so that
/// errors stay short.
const MAX_MESSAGE_LEN: usize = 200;
/// Solutions are about as long as their challenges, at most a few hundred
/// characters. Copying one out of the engine escapes its memory cap, so a
/// longer one is refused and its challenge fails.
const MAX_SOLUTION_LEN: usize = 4096;

/// Which of the two player transforms to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChallengeKind {
    /// The `n` throttling parameter.
    N,
    /// The `s` value of a `signatureCipher`.
    Sig,
}

impl ChallengeKind {
    fn key(self) -> &'static str {
        match self {
            Self::N => "n",
            Self::Sig => "sig",
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum ChallengeError {
    #[error("could not start the JavaScript engine thread")]
    Spawn(#[source] std::io::Error),
    #[error("JavaScript engine failed: {0}")]
    Engine(String),
    #[error("player JavaScript has no working {kind} challenge function: {reason}")]
    MissingFunction { kind: &'static str, reason: String },
    #[error("the player returned an oversized solution")]
    OversizedSolution,
    /// An n function that hits its own exception handler returns a string
    /// ending in the challenge (yt-dlp rejects it too).
    #[error("the player returned the challenge unsolved")]
    Echoed,
    #[error("JavaScript engine exceeded its time limit")]
    Timeout,
    #[error("JavaScript engine thread stopped")]
    WorkerStopped,
    #[error("the player could not solve the stream challenges")]
    Unsolved,
}

/// The per-challenge outcome. One bad challenge does not fail the others,
/// unless it uses up the time of its job.
pub(crate) type Solution = Result<String, ChallengeError>;

struct Job {
    kind: ChallengeKind,
    challenges: Vec<String>,
    reply: oneshot::Sender<Vec<Solution>>,
}

/// When the engine must finish what it is running; `None` while it is idle.
type Deadline = Arc<Mutex<Option<Instant>>>;

/// Held by an engine until its memory is freed, so that whoever keeps a weak
/// reference can tell when it is gone. A stuck or leaked engine never is.
pub(crate) type EngineToken = Arc<()>;

/// A handle to one loaded player. Dropping it ends its engine thread once the
/// running job is done; a stuck engine never ends (see the module doc).
pub(crate) struct ChallengeSolver {
    jobs: std_mpsc::Sender<Job>,
    thread: JoinHandle<()>,
    deadline: Deadline,
    limits: Limits,
}

impl std::fmt::Debug for ChallengeSolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeSolver").finish_non_exhaustive()
    }
}

impl ChallengeSolver {
    /// Parses and preprocesses `player_js` on a new engine thread. Fails if
    /// the player lacks either transform.
    pub(crate) async fn load(
        player_js: String,
        limits: Limits,
        token: EngineToken,
    ) -> Result<Self, ChallengeError> {
        let (ready_tx, ready_rx) = oneshot::channel();
        let (jobs, job_rx) = std_mpsc::channel();
        let deadline = Deadline::default();
        let thread = std::thread::Builder::new()
            .name("youtube-jsc".to_owned())
            .stack_size(THREAD_STACK)
            .spawn({
                let deadline = deadline.clone();
                move || {
                    run_worker(player_js, limits, deadline, token, ready_tx, job_rx);
                }
            })
            .map_err(ChallengeError::Spawn)?;
        tokio::time::timeout(limits.prepare + limits.grace, ready_rx)
            .await
            .map_err(|_| ChallengeError::Timeout)?
            .map_err(|_| ChallengeError::WorkerStopped)??;
        Ok(Self {
            jobs,
            thread,
            deadline,
            limits,
        })
    }

    /// Whether the engine can still solve challenges: its thread is alive and
    /// not stuck in native code past its time limit.
    pub(crate) fn is_usable(&self) -> bool {
        let stuck = self
            .deadline
            .lock()
            .unwrap()
            .is_some_and(|deadline| Instant::now() >= deadline + self.limits.grace);
        !stuck && !self.thread.is_finished()
    }

    /// Solves `challenges` and returns one result per challenge, in order.
    pub(crate) async fn solve(
        &self,
        kind: ChallengeKind,
        challenges: Vec<String>,
    ) -> Result<Vec<Solution>, ChallengeError> {
        if challenges.is_empty() {
            return Ok(Vec::new());
        }
        let (reply, mut response) = oneshot::channel();
        self.jobs
            .send(Job {
                kind,
                challenges,
                reply,
            })
            .map_err(|_| ChallengeError::WorkerStopped)?;
        // Give up only once `is_usable` does, so that the cache stops
        // handing out this engine.
        loop {
            match tokio::time::timeout(STUCK_CHECK_INTERVAL, &mut response).await {
                Ok(solutions) => return solutions.map_err(|_| ChallengeError::WorkerStopped),
                Err(_) if self.is_usable() => {}
                Err(_) => return Err(ChallengeError::Timeout),
            }
        }
    }
}

fn run_worker(
    player_js: String,
    limits: Limits,
    deadline: Deadline,
    token: EngineToken,
    ready: oneshot::Sender<Result<(), ChallengeError>>,
    jobs: std_mpsc::Receiver<Job>,
) {
    let engine = match Engine::prepare(&player_js, limits, deadline, token) {
        Ok(engine) => engine,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    drop(player_js);
    if ready.send(Ok(())).is_err() {
        return;
    }
    while let Ok(job) = jobs.recv() {
        // The resolve was abandoned while its job was queued.
        if job.reply.is_closed() {
            continue;
        }
        let solutions = engine.solve(job.kind, &job.challenges);
        let _ = job.reply.send(solutions);
    }
}

/// Frees its runtime, unless objects have leaked inside it: QuickJS asserts
/// that there are none, and a failed assertion aborts the whole process.
struct RuntimeGuard {
    runtime: Runtime,
    token: EngineToken,
}

impl Drop for RuntimeGuard {
    fn drop(&mut self) {
        self.runtime.run_gc();
        let usage = self.runtime.memory_usage();
        // QuickJS does not notice leaked strings, but their memory is lost too.
        if usage.obj_count > 0 || usage.js_func_count > 0 || usage.malloc_size > EMPTY_ENGINE_MEMORY
        {
            tracing::warn!("the YouTube player's JavaScript engine leaked; not freeing it");
            std::mem::forget(self.runtime.clone());
            // Its memory still counts toward the limit on engines.
            std::mem::forget(self.token.clone());
        }
    }
}

/// An engine that still holds more than this after its context is gone has
/// leaked. Without a leak, a megabyte or two is left after a large player,
/// mostly QuickJS's table of names.
const EMPTY_ENGINE_MEMORY: i64 = 16 * 1024 * 1024;
/// How long the jobs a player left behind may run when its engine ends.
const DRAIN_LIMIT: Duration = Duration::from_secs(1);

struct Engine {
    // Dropped before the runtime, which it uses.
    context: Context,
    runtime: RuntimeGuard,
    deadline: Deadline,
    /// Set when the running code was interrupted at its deadline.
    interrupted: Arc<AtomicBool>,
    limits: Limits,
    /// How much memory a loaded engine may use before it collects cycles.
    gc_threshold: usize,
}

impl Drop for Engine {
    /// Lets go of what a pending exception and queued promise jobs hold, which
    /// [`RuntimeGuard`] would take for a leak. It still does so if a job throws:
    /// rquickjs keeps that exception as long as the runtime.
    fn drop(&mut self) {
        let _ = self.with_deadline(Instant::now() + DRAIN_LIMIT, |ctx| {
            ctx.catch();
            let _ = ctx.drain_jobs();
            Ok(())
        });
    }
}

impl Engine {
    fn prepare(
        player_js: &str,
        limits: Limits,
        deadline: Deadline,
        token: EngineToken,
    ) -> Result<Self, ChallengeError> {
        let runtime = Runtime::new().map_err(engine_error)?;
        runtime.set_memory_limit(limits.memory);
        runtime.set_max_stack_size(ENGINE_STACK);
        let interrupted = Arc::new(AtomicBool::new(false));
        runtime.set_interrupt_handler(Some(Box::new({
            let deadline = deadline.clone();
            let interrupted = interrupted.clone();
            move || {
                let due = deadline
                    .lock()
                    .unwrap()
                    .is_some_and(|deadline| Instant::now() >= deadline);
                if due {
                    interrupted.store(true, Ordering::Relaxed);
                }
                due
            }
        })));
        let context = Context::full(&runtime).map_err(engine_error)?;
        let mut engine = Self {
            context,
            runtime: RuntimeGuard { runtime, token },
            deadline,
            interrupted,
            limits,
            gc_threshold: 0,
        };

        let astring = format!(
            "var astring = (function () {{\nvar exports = {{}};\n{ASTRING}\nreturn exports;\n}})();"
        );
        let deadline = Instant::now() + limits.prepare;
        engine.with_deadline(deadline, |ctx| {
            for source in [ACORN, astring.as_str(), SHIM, EJS_CORE] {
                ctx.eval::<(), _>(source)
                    .catch(&ctx)
                    .map_err(caught_error)?;
            }
            let prepare: Function = ctx.eval(PREPARE).catch(&ctx).map_err(caught_error)?;
            prepare
                .call::<_, ()>((player_js,))
                .catch(&ctx)
                .map_err(caught_error)
        })?;
        for (kind, probe) in PROBES {
            match engine.solve_one(kind, probe, deadline) {
                Ok(_) => {}
                Err(ChallengeError::Timeout) => return Err(ChallengeError::Timeout),
                Err(error) => {
                    return Err(ChallengeError::MissingFunction {
                        kind: kind.key(),
                        reason: error.to_string(),
                    })
                }
            }
        }
        // Free the parser's AST and the source copies.
        let runtime = &engine.runtime.runtime;
        runtime.run_gc();
        let used = usize::try_from(runtime.memory_usage().malloc_size).unwrap_or(limits.memory);
        let limit = limits.memory.min(used.saturating_add(SOLVE_MEMORY));
        runtime.set_memory_limit(limit);
        engine.gc_threshold = used + limit.saturating_sub(used) / 2;
        Ok(engine)
    }

    fn solve(&self, kind: ChallengeKind, challenges: &[String]) -> Vec<Solution> {
        // Preprocessing leaves QuickJS's threshold above the memory limit, and
        // each collection moves it.
        self.runtime.runtime.set_gc_threshold(self.gc_threshold);
        let deadline = Instant::now() + self.limits.solve;
        challenges
            .iter()
            .map(|challenge| self.solve_one(kind, challenge, deadline))
            .collect()
    }

    fn solve_one(&self, kind: ChallengeKind, challenge: &str, deadline: Instant) -> Solution {
        if Instant::now() >= deadline {
            return Err(ChallengeError::Timeout);
        }
        self.with_deadline(deadline, |ctx| {
            let solvers: Object = ctx
                .globals()
                .get("__vibecastSolvers")
                .catch(&ctx)
                .map_err(caught_error)?;
            let function: Function = solvers.get(kind.key()).catch(&ctx).map_err(caught_error)?;
            let solution = function
                .call::<_, rquickjs::String>((challenge,))
                .and_then(|solution| solution.to_cstring()?.validate())
                .catch(&ctx)
                .map_err(caught_error)?;
            if solution.len() > MAX_SOLUTION_LEN {
                return Err(ChallengeError::OversizedSolution);
            }
            if solution.as_str().ends_with(challenge) {
                return Err(ChallengeError::Echoed);
            }
            Ok(solution.as_str().to_owned())
        })
    }

    /// Runs `f` in the context, interrupting it at `deadline`.
    fn with_deadline<R>(
        &self,
        deadline: Instant,
        f: impl FnOnce(rquickjs::Ctx<'_>) -> Result<R, ChallengeError>,
    ) -> Result<R, ChallengeError> {
        self.interrupted.store(false, Ordering::Relaxed);
        *self.deadline.lock().unwrap() = Some(deadline);
        let result = self.context.with(f);
        *self.deadline.lock().unwrap() = None;
        if result.is_err() && self.interrupted.load(Ordering::Relaxed) {
            return Err(ChallengeError::Timeout);
        }
        result
    }
}

fn engine_error(error: rquickjs::Error) -> ChallengeError {
    ChallengeError::Engine(truncate(error.to_string().as_bytes()))
}

/// Describes a thrown value. The player controls it, so only the start of its
/// text is copied out of the engine.
fn caught_error(error: CaughtError<'_>) -> ChallengeError {
    let text = |value: rquickjs::Value<'_>| {
        let text = value.as_string()?.clone().to_cstring().ok()?;
        Some(truncate(text.as_bytes()))
    };
    // `truncate` keeps line breaks out of the log.
    let message = match error {
        CaughtError::Error(error) => return engine_error(error),
        CaughtError::Exception(exception) => {
            let part = |key| exception.get(key).ok().and_then(text);
            let message = part("message").unwrap_or_else(|| "unknown exception".to_owned());
            match part("stack") {
                Some(stack) => format!("{message} ({})", stack.trim()),
                None => message,
            }
        }
        CaughtError::Value(value) => {
            let kind = value.type_name();
            text(value).unwrap_or_else(|| format!("threw a value of type {kind}"))
        }
    };
    ChallengeError::Engine(message)
}

fn truncate(message: &[u8]) -> String {
    let start = String::from_utf8_lossy(&message[..message.len().min(MAX_MESSAGE_LEN)])
        .replace(char::is_control, " ");
    if message.len() <= MAX_MESSAGE_LEN {
        return start;
    }
    format!("{}…", start.trim_end_matches(char::REPLACEMENT_CHARACTER))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const SYNTHETIC_PLAYER: &str = include_str!("../testdata/synthetic_player.js");

    /// Loads `player` with the default limits.
    pub(crate) async fn load(player: String) -> Result<ChallengeSolver, ChallengeError> {
        ChallengeSolver::load(player, Limits::default(), EngineToken::default()).await
    }

    /// [`SYNTHETIC_PLAYER`] with `code` run first in its n function.
    pub(crate) fn player_with_n_prelude(code: &str) -> String {
        let start = "var unthrottle = function (value) {";
        assert!(SYNTHETIC_PLAYER.contains(start));
        SYNTHETIC_PLAYER.replace(start, &format!("{start} {code}"))
    }

    /// Native QuickJS code that runs for years without checking the time limit.
    pub(crate) const NATIVE_LOOP: &str = "Array.prototype.reverse.call({length: 2 ** 53 - 1});";

    fn hex(value: &str) -> String {
        (0..value.len())
            .step_by(2)
            .map(|i| char::from(u8::from_str_radix(&value[i..i + 2], 16).unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn solves_sig_and_n_with_the_player_functions() {
        let solver = load(SYNTHETIC_PLAYER.to_owned()).await.unwrap();

        let n = solver
            .solve(ChallengeKind::N, vec!["abcdef".into(), "xyz".into()])
            .await
            .unwrap();
        assert_eq!(n[0].as_ref().unwrap(), "fedcba_6");
        assert_eq!(n[1].as_ref().unwrap(), "zyx_3");

        // Reversed, then first and last swapped back.
        let sig = solver
            .solve(ChallengeKind::Sig, vec!["abcdef".into(), "a+b/c=d".into()])
            .await
            .unwrap();
        assert_eq!(sig[0].as_ref().unwrap(), "aedcbf");
        assert_eq!(sig[1].as_ref().unwrap(), "a=c/b+d");

        assert!(solver
            .solve(ChallengeKind::N, Vec::new())
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn rejects_a_player_without_the_transforms() {
        let player = SYNTHETIC_PLAYER.replace(r#"url.mark("alr", "yes");"#, "url.mark();");
        assert_missing(load(player).await, "n");

        // The n transform works and the signature transform throws.
        let start = "var unscramble = function (value) {";
        assert!(SYNTHETIC_PLAYER.contains(start));
        let player = SYNTHETIC_PLAYER.replace(start, &format!("{start} throw \"no luck\";"));
        let error = assert_missing(load(player).await, "sig");
        assert!(error.contains("no luck"), "{error}");
    }

    /// Asserts that a load failed for want of the `kind` function, and returns
    /// the error's text.
    fn assert_missing(loaded: Result<ChallengeSolver, ChallengeError>, kind: &str) -> String {
        let error = loaded.unwrap_err();
        assert!(
            matches!(&error, ChallengeError::MissingFunction { kind: missing, .. } if *missing == kind),
            "{error:?}"
        );
        error.to_string()
    }

    #[tokio::test]
    async fn runs_the_player_once() {
        let start = "g.player = {";
        assert!(SYNTHETIC_PLAYER.contains(start));
        let player = SYNTHETIC_PLAYER.replace(
            start,
            &format!("if (globalThis.ran) throw \"ran twice\"; globalThis.ran = true; {start}"),
        );
        load(player).await.unwrap();
    }

    #[tokio::test]
    async fn parses_functions_that_open_with_string_literals() {
        // Octal literals are a syntax error in strict mode only.
        let player = |body: &str| {
            let start = "var unscramble =";
            SYNTHETIC_PLAYER.replace(start, &format!("function f() {{ {body} }}\n  {start}"))
        };
        load(player("\"it's\"; /* ; */ 'plain'; return 010;"))
            .await
            .unwrap();
        let error = load(player("'plain'; \"use strict\"; return 010;")).await;
        assert!(
            matches!(&error, Err(ChallengeError::Engine(message)) if message.contains("Invalid number")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn rejects_javascript_that_is_not_a_player() {
        let error = load("this is not javascript".to_owned()).await.unwrap_err();
        assert!(matches!(error, ChallengeError::Engine(_)), "{error:?}");
    }

    #[tokio::test]
    async fn interrupts_a_player_that_never_returns() {
        let limits = Limits {
            prepare: Duration::from_secs(2),
            ..Limits::default()
        };
        assert_loads_within(limits).await;
        let started = Instant::now();
        let player = player_with_n_prelude("for (;;) {}");
        let error = ChallengeSolver::load(player, limits, EngineToken::default())
            .await
            .unwrap_err();
        assert!(matches!(error, ChallengeError::Timeout), "{error:?}");
        // The engine stopped; the caller did not have to give up on it.
        assert!(started.elapsed() < limits.prepare + limits.grace);
    }

    /// Asserts that a working player loads within `limits`, so that a bad one
    /// failing at them is not down to the time or memory the libraries take.
    async fn assert_loads_within(limits: Limits) {
        ChallengeSolver::load(SYNTHETIC_PLAYER.to_owned(), limits, EngineToken::default())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn gives_up_on_a_player_stuck_in_native_code() {
        let limits = Limits {
            prepare: Duration::from_secs(2),
            grace: Duration::from_secs(1),
            ..Limits::default()
        };
        assert_loads_within(limits).await;
        let load = ChallengeSolver::load(
            player_with_n_prelude(NATIVE_LOOP),
            limits,
            EngineToken::default(),
        );
        let error = tokio::time::timeout(Duration::from_secs(20), load)
            .await
            .expect("the load never returned")
            .unwrap_err();
        assert!(matches!(error, ChallengeError::Timeout), "{error:?}");
    }

    #[tokio::test]
    async fn one_time_limit_covers_all_challenges_of_a_job() {
        let solver = ChallengeSolver::load(
            player_with_n_prelude("if (value.startsWith(\"bad\")) for (;;) {}"),
            Limits {
                solve: Duration::from_secs(1),
                ..Limits::default()
            },
            EngineToken::default(),
        )
        .await
        .unwrap();

        let started = Instant::now();
        let mut challenges = vec!["xyz".to_owned()];
        challenges.extend((0..8).map(|i| format!("bad{i}")));
        let n = solver.solve(ChallengeKind::N, challenges).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(n[0].as_ref().unwrap(), "zyx_3");
        assert!(n[1..]
            .iter()
            .all(|result| matches!(result, Err(ChallengeError::Timeout))));
        // The interrupted engine still works.
        let n = solver.solve(ChallengeKind::N, vec!["xyz".into()]).await;
        assert_eq!(n.unwrap()[0].as_ref().unwrap(), "zyx_3");
    }

    #[tokio::test]
    async fn abandoned_jobs_do_not_hold_up_later_ones() {
        let solver = ChallengeSolver::load(
            player_with_n_prelude("if (value === \"bad\") for (;;) {}"),
            Limits {
                solve: Duration::from_secs(1),
                ..Limits::default()
            },
            EngineToken::default(),
        )
        .await
        .unwrap();

        let started = Instant::now();
        // The first of these runs into its limit; the rest wait in the queue.
        for _ in 0..5 {
            let job = solver.solve(ChallengeKind::N, vec!["bad".into()]);
            assert!(tokio::time::timeout(Duration::from_millis(50), job)
                .await
                .is_err());
        }
        let n = solver.solve(ChallengeKind::N, vec!["xyz".into()]).await;
        assert_eq!(n.unwrap()[0].as_ref().unwrap(), "zyx_3");
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[tokio::test]
    async fn rejects_a_player_whose_n_function_echoes_its_input() {
        let player = player_with_n_prelude("return \"enhanced_except_\" + value;");
        assert_missing(load(player).await, "n");
    }

    #[tokio::test]
    async fn an_error_after_the_deadline_is_not_a_timeout() {
        // `reverse` does not check the time limit, so the throw right after it
        // comes late and is still the reason the challenge failed.
        let solver = ChallengeSolver::load(
            player_with_n_prelude(
                "if (value === \"late\") {
                   Array.prototype.reverse.call({length: 5e6});
                   throw \"thrown late\";
                 }",
            ),
            Limits {
                solve: Duration::from_millis(5),
                ..Limits::default()
            },
            EngineToken::default(),
        )
        .await
        .unwrap();
        let n = solver.solve(ChallengeKind::N, vec!["late".into()]).await;
        let error = n.unwrap().remove(0).unwrap_err();
        assert!(
            matches!(&error, ChallengeError::Engine(message) if message.contains("thrown late")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn oversized_results_and_errors_do_not_leave_the_engine() {
        let solver = load(player_with_n_prelude(
            "if (value === \"big\") return \"x\".padEnd(1 << 20);
             if (value === \"throw\") throw new Error(\"\u{e9}\".padEnd(1 << 20, \"\u{e9}\"));
             if (value === \"raw\") throw \"thrown\\ntext\";",
        ))
        .await
        .unwrap();
        let challenges = ["big", "throw", "raw", "xyz"].map(str::to_owned).to_vec();
        let n = solver.solve(ChallengeKind::N, challenges).await.unwrap();
        let message = |index: usize| match &n[index] {
            Err(ChallengeError::Engine(message)) => message.as_str(),
            other => panic!("{other:?}"),
        };
        assert!(
            matches!(n[0], Err(ChallengeError::OversizedSolution)),
            "{:?}",
            n[0]
        );
        assert!(message(1).contains("\u{e9}\u{e9}"), "{}", message(1));
        assert!(message(1).len() < 2 * MAX_MESSAGE_LEN);
        assert!(message(2).ends_with("thrown text"), "{}", message(2));
        assert_eq!(n[3].as_ref().unwrap(), "zyx_3");
    }

    #[tokio::test]
    async fn caps_engine_memory() {
        let player = SYNTHETIC_PLAYER.replace(
            "g.player = {",
            "var hog = []; for (;;) { hog.push(new Array(1 << 16).fill(1)); }\n  g.player = {",
        );
        let limits = Limits {
            memory: 64 * 1024 * 1024,
            ..Limits::default()
        };
        assert_loads_within(limits).await;
        let error = ChallengeSolver::load(player, limits, EngineToken::default())
            .await
            .unwrap_err();
        assert!(
            matches!(&error, ChallengeError::Engine(message) if message.contains("out of memory")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_loaded_engine_keeps_only_a_little_spare_memory() {
        let solver = load(player_with_n_prelude(
            "if (value === \"hog\") new Uint8Array(128 * 1024 * 1024);",
        ))
        .await
        .unwrap();
        let challenges = vec!["hog".into(), "xyz".into()];
        let n = solver.solve(ChallengeKind::N, challenges).await.unwrap();
        let error = n[0].as_ref().unwrap_err().to_string();
        assert!(error.contains("out of memory"), "{error}");
        assert_eq!(n[1].as_ref().unwrap(), "zyx_3");
    }

    fn engine(player_js: &str, token: EngineToken) -> Result<Engine, ChallengeError> {
        Engine::prepare(player_js, Limits::default(), Deadline::default(), token)
    }

    #[test]
    fn describes_what_a_player_threw() {
        let engine = engine(SYNTHETIC_PLAYER, EngineToken::default()).unwrap();
        let thrown = |code: &str| {
            let run =
                |ctx: rquickjs::Ctx<'_>| ctx.eval::<(), _>(code).catch(&ctx).map_err(caught_error);
            engine.context.with(run).unwrap_err().to_string()
        };
        let error = thrown("function culprit() { throw new Error(\"broken\"); } culprit();");
        assert!(error.contains("broken (at culprit"), "{error}");
        let error = thrown("throw { code: 5 };");
        assert!(error.contains("a value of type object"), "{error}");
    }

    #[test]
    fn an_object_leaked_in_the_engine_does_not_abort_the_process() {
        let engine = engine(SYNTHETIC_PLAYER, EngineToken::default()).unwrap();
        engine.context.with(|ctx| {
            let object = Object::new(ctx.clone()).unwrap();
            std::mem::forget(rquickjs::Persistent::save(&ctx, object));
        });
        drop(engine);
    }

    #[test]
    fn an_engine_whose_player_leaks_counts_as_running() {
        // QuickJS leaks the first value when `stackTraceLimit` is set again.
        const LEAK: &str = "Error.stackTraceLimit = {}; Error.stackTraceLimit = 1;";
        for code in [
            LEAK.to_owned(),
            "Error.stackTraceLimit = \"x\".repeat(32e6); Error.stackTraceLimit = 1;".to_owned(),
            // A pending job must not hide the leak, even one that never ran.
            format!("{LEAK} Promise.resolve().then(function () {{}});"),
            format!("{LEAK} queueMicrotask(function () {{ throw 1; }}); queueMicrotask(function () {{}});"),
        ] {
            let token = EngineToken::default();
            let engine = engine(SYNTHETIC_PLAYER, token.clone()).unwrap();
            engine.context.with(|ctx| ctx.eval::<(), _>(code)).unwrap();
            drop(engine);
            assert!(Arc::strong_count(&token) > 1);
        }
    }

    #[test]
    fn an_engine_without_a_leak_is_freed() {
        for code in [
            "",
            "Promise.resolve().then(function () {});",
            "Promise.resolve().then(function () { throw {}; }).then(function () {});",
        ] {
            let token = EngineToken::default();
            let engine = engine(SYNTHETIC_PLAYER, token.clone()).unwrap();
            engine.context.with(|ctx| ctx.eval::<(), _>(code)).unwrap();
            drop(engine);
            assert_eq!(Arc::strong_count(&token), 1, "{code}");
        }

        // Reading the thrown error's message throws once more.
        let token = EngineToken::default();
        let engine = engine(SYNTHETIC_PLAYER, token.clone()).unwrap();
        let code = "var e = new Error();
             Object.defineProperty(e, \"message\", {get() { throw {}; }}); throw e;";
        let run = |ctx: rquickjs::Ctx<'_>| {
            let result = ctx.eval::<(), _>(code).catch(&ctx).map_err(caught_error);
            assert!(ctx.has_exception());
            result
        };
        assert!(engine.context.with(run).is_err());
        drop(engine);
        assert_eq!(Arc::strong_count(&token), 1);
    }

    #[test]
    fn an_endless_chain_of_jobs_does_not_keep_the_engine_running() {
        let engine = engine(SYNTHETIC_PLAYER, EngineToken::default()).unwrap();
        let code = "(function again() { Promise.resolve().then(again); })();";
        engine.context.with(|ctx| ctx.eval::<(), _>(code)).unwrap();
        let started = Instant::now();
        drop(engine);
        assert!(started.elapsed() < DRAIN_LIMIT * 10);
    }

    #[test]
    fn cycles_that_solving_leaves_behind_are_collected() {
        let player = player_with_n_prelude(
            "if (value === \"cycle\") { var a = [new Array(1e5).fill(0)]; a.push(a); }",
        );
        let engine = engine(&player, EngineToken::default()).unwrap();
        // As preprocessing a full-size player leaves it.
        engine.runtime.runtime.set_gc_threshold(usize::MAX);
        for _ in 0..200 {
            let n = engine.solve(ChallengeKind::N, &["cycle".to_owned()]);
            assert_eq!(n[0].as_ref().unwrap(), "elcyc_5");
        }
    }

    /// Checks the engine against yt-dlp's EJS test vectors for player
    /// `3661b2b3` (`test/test_jsc/test_ejs_integration.py`). Download it from
    /// `https://www.youtube.com/s/player/3661b2b3/tv-player-ias.vflset/tv-player-ias.js`
    /// and point `VIBECAST_PLAYER_3661B2B3` at the file.
    #[tokio::test]
    #[ignore = "needs a downloaded YouTube player"]
    async fn live_matches_yt_dlp_vectors() {
        let path = std::env::var("VIBECAST_PLAYER_3661B2B3").unwrap();
        let started = Instant::now();
        let solver = load(std::fs::read_to_string(path).unwrap()).await.unwrap();
        eprintln!("loaded in {:?}", started.elapsed());
        let n = solver
            .solve(ChallengeKind::N, vec!["rYKKd90cGmViBQaX".into()])
            .await
            .unwrap();
        assert_eq!(n[0].as_ref().unwrap(), "tgcTVQWa8TJ");
        let sig = solver
            .solve(
                ChallengeKind::Sig,
                vec![hex(
                    "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F\
                     202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F\
                     404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F\
                     606162636465666768696A",
                )],
            )
            .await
            .unwrap();
        assert_eq!(
            sig[0].as_ref().unwrap(),
            &hex(
                "696867666564636261605F5E5D5C5B5A595857565554535251504F4E4D4C4B4A\
                 494847464544434241403F3E3D023B3A393837363534333231302F2E2D2C2B2A\
                 292827262524232221201F1E1D1C1B1A191817161514131211100F0E0D0C0B0A\
                 0908070605"
            )
        );
    }
}
