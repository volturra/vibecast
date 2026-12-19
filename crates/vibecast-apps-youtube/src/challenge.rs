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
//! and keeps the solved functions, so once the player loads, each challenge
//! costs one function call. QuickJS has no I/O here: no filesystem, network
//! or module loader. Memory and run time are capped.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};

use rquickjs::{CatchResultExt as _, Context, Function, Object, Runtime};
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
// `^`: when the body does not open with a string literal, it tries the match
// at every later offset, so each check scans the rest of the multi-MB player. A
// directive can only start with a quote. Answer `false` without the scan
// otherwise.
const directiveSpace = /(?:\s|\/\/.*|\/\*[^]*?\*\/)*/y;
const QuickParser = acorn.Parser.extend((Parser) => class extends Parser {
  strictDirective(start) {
    directiveSpace.lastIndex = start;
    const first = this.input[start + directiveSpace.exec(this.input)[0].length];
    return (first === "'" || first === '"') && super.strictDirective(start);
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
if (typeof structuredClone !== "function") {
  globalThis.structuredClone = (x) => JSON.parse(JSON.stringify(x));
}
"#;

/// Preprocesses a player and keeps its solver functions on `globalThis`.
/// EJS installs both functions even when it found no transform; they then
/// throw. Try each once so a player we cannot solve fails here, at load.
const PREPARE: &str = r#"
(function (player) {
  const output = jsc.default({
    type: "player",
    player,
    requests: [],
    output_preprocessed: true,
  });
  if (output.type === "error") {
    throw output.error;
  }
  const solvers = { n: null, sig: null };
  Function("_result", output.preprocessed_player)(solvers);
  globalThis.__vibecastSolvers = solvers;
  const works = (solver, input) => {
    try {
      return typeof solver === "function" && typeof solver(input) === "string";
    } catch (error) {
      return false;
    }
  };
  return (works(solvers.n, "vibecastProbe0") ? 1 : 0)
    | (works(solvers.sig, "0123456789abcdefghijklmnopqrstuvwxyz") ? 2 : 0);
})
"#;

/// QuickJS recurses on the native stack while it parses and runs deeply nested
/// code, so the engine thread gets a larger stack than QuickJS may use.
const THREAD_STACK: usize = 16 * 1024 * 1024;
const ENGINE_STACK: usize = 12 * 1024 * 1024;

/// Resource caps for one engine.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) memory: usize,
    /// Parsing and preprocessing one player.
    pub(crate) prepare: Duration,
    /// Solving one challenge.
    pub(crate) solve: Duration,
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
            solve: Duration::from_secs(5),
        }
    }
}
/// Engine messages can quote the challenge input. Cap their length so that
/// errors stay short.
const MAX_MESSAGE_LEN: usize = 200;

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
    #[error("player JavaScript has no working {0} challenge function")]
    MissingFunction(&'static str),
    #[error("JavaScript engine exceeded its time limit")]
    Timeout,
    #[error("JavaScript engine thread stopped")]
    WorkerStopped,
    #[error("the player solved none of the stream challenges")]
    Unsolved,
}

/// The per-challenge outcome. One bad challenge does not fail the others.
pub(crate) type Solution = Result<String, ChallengeError>;

struct Job {
    kind: ChallengeKind,
    challenges: Vec<String>,
    reply: oneshot::Sender<Vec<Solution>>,
}

/// A handle to one loaded player. Dropping the last clone stops its engine
/// thread.
#[derive(Clone)]
pub(crate) struct ChallengeSolver {
    jobs: std_mpsc::Sender<Job>,
}

impl std::fmt::Debug for ChallengeSolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeSolver").finish_non_exhaustive()
    }
}

impl ChallengeSolver {
    /// Parses and preprocesses `player_js` on a new engine thread. Fails if
    /// the player lacks either transform.
    pub(crate) async fn load(player_js: String) -> Result<Self, ChallengeError> {
        Self::load_with(player_js, Limits::default()).await
    }

    pub(crate) async fn load_with(
        player_js: String,
        limits: Limits,
    ) -> Result<Self, ChallengeError> {
        let (ready_tx, ready_rx) = oneshot::channel();
        let (jobs, job_rx) = std_mpsc::channel();
        std::thread::Builder::new()
            .name("youtube-jsc".to_owned())
            .stack_size(THREAD_STACK)
            .spawn(move || run_worker(player_js, limits, ready_tx, job_rx))
            .map_err(ChallengeError::Spawn)?;
        ready_rx
            .await
            .map_err(|_| ChallengeError::WorkerStopped)??;
        Ok(Self { jobs })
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
        let (reply, response) = oneshot::channel();
        self.jobs
            .send(Job {
                kind,
                challenges,
                reply,
            })
            .map_err(|_| ChallengeError::WorkerStopped)?;
        response.await.map_err(|_| ChallengeError::WorkerStopped)
    }
}

fn run_worker(
    player_js: String,
    limits: Limits,
    ready: oneshot::Sender<Result<(), ChallengeError>>,
    jobs: std_mpsc::Receiver<Job>,
) {
    let engine = match Engine::prepare(&player_js, limits) {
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
        let solutions = engine.solve(job.kind, &job.challenges);
        let _ = job.reply.send(solutions);
    }
}

struct Engine {
    context: Context,
    runtime: Runtime,
    deadline: Rc<Cell<Option<Instant>>>,
    limits: Limits,
}

impl Engine {
    fn prepare(player_js: &str, limits: Limits) -> Result<Self, ChallengeError> {
        let runtime = Runtime::new().map_err(engine_error)?;
        runtime.set_memory_limit(limits.memory);
        runtime.set_max_stack_size(ENGINE_STACK);
        let deadline = Rc::new(Cell::new(None::<Instant>));
        let watched = deadline.clone();
        runtime.set_interrupt_handler(Some(Box::new(move || {
            watched
                .get()
                .is_some_and(|deadline| Instant::now() >= deadline)
        })));
        let context = Context::full(&runtime).map_err(engine_error)?;
        let engine = Self {
            context,
            runtime,
            deadline,
            limits,
        };

        let astring = format!(
            "var astring = (function () {{\nvar exports = {{}};\n{ASTRING}\nreturn exports;\n}})();"
        );
        let found = engine.with_deadline(limits.prepare, |ctx| {
            for source in [ACORN, astring.as_str(), SHIM, EJS_CORE] {
                ctx.eval::<(), _>(source)
                    .catch(&ctx)
                    .map_err(caught_error)?;
            }
            let prepare: Function = ctx.eval(PREPARE).catch(&ctx).map_err(caught_error)?;
            prepare
                .call::<_, u32>((player_js,))
                .catch(&ctx)
                .map_err(caught_error)
        })?;
        if found & 1 == 0 {
            return Err(ChallengeError::MissingFunction("n"));
        }
        if found & 2 == 0 {
            return Err(ChallengeError::MissingFunction("sig"));
        }
        // Free the parser's AST and the source copies.
        engine.runtime.run_gc();
        Ok(engine)
    }

    fn solve(&self, kind: ChallengeKind, challenges: &[String]) -> Vec<Solution> {
        challenges
            .iter()
            .map(|challenge| {
                self.with_deadline(self.limits.solve, |ctx| {
                    let solvers: Object = ctx
                        .globals()
                        .get("__vibecastSolvers")
                        .catch(&ctx)
                        .map_err(caught_error)?;
                    let function: Function =
                        solvers.get(kind.key()).catch(&ctx).map_err(caught_error)?;
                    function
                        .call::<_, String>((challenge.as_str(),))
                        .catch(&ctx)
                        .map_err(caught_error)
                })
            })
            .collect()
    }

    /// Runs `f` in the context, interrupting it once `timeout` elapses.
    fn with_deadline<R>(
        &self,
        timeout: Duration,
        f: impl FnOnce(rquickjs::Ctx<'_>) -> Result<R, ChallengeError>,
    ) -> Result<R, ChallengeError> {
        let deadline = Instant::now() + timeout;
        self.deadline.set(Some(deadline));
        let result = self.context.with(f);
        self.deadline.set(None);
        if result.is_err() && Instant::now() >= deadline {
            return Err(ChallengeError::Timeout);
        }
        result
    }
}

fn engine_error(error: rquickjs::Error) -> ChallengeError {
    ChallengeError::Engine(truncate(error.to_string()))
}

fn caught_error(error: rquickjs::CaughtError<'_>) -> ChallengeError {
    ChallengeError::Engine(truncate(error.to_string()))
}

fn truncate(mut message: String) -> String {
    if message.len() > MAX_MESSAGE_LEN {
        let mut end = MAX_MESSAGE_LEN;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        message.push('…');
    }
    message
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const SYNTHETIC_PLAYER: &str = include_str!("../testdata/synthetic_player.js");

    fn hex(value: &str) -> String {
        (0..value.len())
            .step_by(2)
            .map(|i| char::from(u8::from_str_radix(&value[i..i + 2], 16).unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn solves_sig_and_n_with_the_player_functions() {
        let solver = ChallengeSolver::load(SYNTHETIC_PLAYER.to_owned())
            .await
            .unwrap();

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
        let error = ChallengeSolver::load(player).await.unwrap_err();
        assert!(
            matches!(error, ChallengeError::MissingFunction("n")),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn rejects_javascript_that_is_not_a_player() {
        let error = ChallengeSolver::load("this is not javascript".to_owned())
            .await
            .unwrap_err();
        assert!(matches!(error, ChallengeError::Engine(_)), "{error:?}");
    }

    #[tokio::test]
    async fn interrupts_a_player_that_never_returns() {
        let player = SYNTHETIC_PLAYER.replace(
            "var unthrottle = function (value) {",
            "var unthrottle = function (value) {\n    for (;;) {}",
        );
        let limits = Limits {
            prepare: Duration::from_secs(2),
            ..Limits::default()
        };
        let error = ChallengeSolver::load_with(player, limits)
            .await
            .unwrap_err();
        assert!(matches!(error, ChallengeError::Timeout), "{error:?}");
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
        let error = ChallengeSolver::load_with(player, limits)
            .await
            .unwrap_err();
        assert!(matches!(error, ChallengeError::Engine(_)), "{error:?}");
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
        let solver = ChallengeSolver::load(std::fs::read_to_string(path).unwrap())
            .await
            .unwrap();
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
