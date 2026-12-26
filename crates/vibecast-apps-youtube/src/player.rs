//! The YouTube TV client's player JavaScript and session config, as the
//! resolver needs them: fetched from `youtube.com/tv`, cached (one player at a
//! time), and used to solve stream-URL challenges.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Weak};
use std::time::Duration;

use regex::Regex;
use tokio::sync::{watch, Mutex};
use tokio::time::Instant;
use url::Url;
use vibecast_sdk::{try_read_body_bounded, validate_outbound_url, BodyError};

use crate::challenge::{ChallengeError, ChallengeKind, ChallengeSolver, EngineToken, Limits};
use crate::error::ResolveError;

/// The YouTube TV app on a Samsung Tizen TV, as yt-dlp's default
/// `tv_samsung` client presents it. Its stream URLs carry player-JS challenges
/// but need no GVS PO token. Without `deviceMake`, YouTube serves the TV
/// client SABR-only formats with no URLs. The current `7.x` TV app version
/// gets SABR-only formats for some videos too.
pub(crate) const CLIENT_NAME: &str = "TVHTML5";
pub(crate) const CLIENT_NAME_HEADER: &str = "7";
pub(crate) const CLIENT_VERSION: &str = "5.20260707";
pub(crate) const DEVICE_MAKE: &str = "Samsung";
pub(crate) const DEVICE_MODEL: &str = "UKS9800";
pub(crate) const OS_NAME: &str = "Tizen";
pub(crate) const OS_VERSION: &str = "2.4.0";
pub(crate) const USER_AGENT: &str = "Mozilla/5.0 (SMART-TV; Linux; Tizen 2.4.0) \
     AppleWebKit/538.1 (KHTML, like Gecko) Version/2.4.0 TV Safari/538.1";
/// How long one fetched TV config stays current; the next resolve after that
/// refreshes it in the background, picking up a newer player.
const CONFIG_TTL: Duration = Duration::from_secs(60 * 60);
/// The wait after a player or first TV config fetch failed for good (see
/// `is_transient`), or after any failed TV config refresh.
const FAILED_RETRY_AFTER: Duration = Duration::from_secs(10 * 60);
/// The shorter wait after a player or first TV config download failed
/// transiently (see `is_transient`).
const DOWNLOAD_RETRY_AFTER: Duration = Duration::from_secs(15);

/// A player path as the TV page gives it, e.g.
/// `/s/player/e03ac44d/tv-player-ias.vflset/tv-player-ias.js`. The id names
/// the player version.
static PLAYER_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#""(?:PLAYER_JS_URL|jsUrl)"\s*:\s*"(/s/player/([0-9a-fA-F]{8,})/[A-Za-z0-9_./-]+\.js)""#,
    )
    .expect("valid regex")
});
static VISITOR_DATA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(?:VISITOR_DATA|visitorData)"\s*:\s*"([A-Za-z0-9_%=-]+)""#).expect("valid regex")
});
static SIGNATURE_TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:signatureTimestamp|sts)\s*:\s*([0-9]{5,8})"#).expect("valid regex")
});

#[derive(Clone)]
pub(crate) struct PlayerEndpoints {
    /// The TV app page that carries the client config (`ytcfg`).
    pub(crate) tv_page: String,
    /// The origin player JavaScript paths are relative to.
    pub(crate) origin: String,
}

impl Default for PlayerEndpoints {
    fn default() -> Self {
        Self {
            tv_page: "https://www.youtube.com/tv".to_owned(),
            origin: "https://www.youtube.com".to_owned(),
        }
    }
}

/// What one player request needs from the TV session.
#[derive(Clone)]
pub(crate) struct TvSession {
    /// The visitor identity the TV page handed out. Without one, YouTube
    /// bot-checks the player request.
    pub(crate) visitor_data: Option<String>,
    pub(crate) player: Arc<LoadedPlayer>,
}

/// A downloaded, preprocessed player JavaScript version.
pub(crate) struct LoadedPlayer {
    path: String,
    pub(crate) signature_timestamp: u32,
    solver: ChallengeSolver,
}

#[derive(Clone)]
struct TvConfig {
    player_path: String,
    visitor_data: Option<String>,
    /// When to fetch the TV page again.
    refresh_at: Instant,
}

/// The TV page and player JavaScript are a few megabytes at most; a larger
/// body is refused.
const MAX_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;
/// How long the player download may take: several megabytes, so on a slow
/// connection longer than the HTTP client allows a request by default.
const PLAYER_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// How many JavaScript engines may run at once: the one in use, the one
/// loading, and a few that nothing can free: stuck in native code, or leaked.
/// Only an engine that is loading, or was when it got stuck or leaked, may use
/// all of `Limits::memory`.
const MAX_ENGINES: usize = 4;

/// Cache of the TV config and the current player, shared by every session of
/// the YouTube app. YouTube rotates players every few days, so holding one at
/// a time is enough.
#[derive(Default)]
pub(crate) struct PlayerCache {
    endpoints: PlayerEndpoints,
    state: Mutex<CacheState>,
    /// `fetch_config` and `load` bump it each time they finish.
    changes: watch::Sender<u64>,
    limits: Limits,
}

impl std::fmt::Debug for PlayerCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlayerCache").finish_non_exhaustive()
    }
}

#[derive(Default)]
struct CacheState {
    config: Option<TvConfig>,
    /// A TV config fetch is under way.
    fetching: bool,
    /// Set when a fetch fails with no config yet.
    config_failed: Option<ConfigFailure>,
    /// The player in use. After a rotation it keeps serving until the newer
    /// one is ready: YouTube keeps accepting older players' ciphers for the
    /// signature timestamp they report.
    player: Option<Arc<LoadedPlayer>>,
    /// The last player that failed to load.
    failed: Option<PlayerFailure>,
    /// Every load and engine thread still running. A player is not loaded
    /// again while it has an entry: either that load is still under way, or
    /// its engine is stuck and the next would get stuck too.
    engines: Vec<EngineEntry>,
}

/// A failed TV config fetch.
#[derive(Clone, Copy)]
struct ConfigFailure {
    retry_at: Instant,
    /// The protocol error, if it was one (an unrecognized or oversized page).
    protocol: Option<&'static str>,
    /// See `is_transient`.
    transient: bool,
}

/// A failed player load.
struct PlayerFailure {
    path: String,
    retry_at: Instant,
    /// See `is_transient`.
    transient: bool,
}

struct EngineEntry {
    /// The player it runs.
    path: String,
    /// Its load has not recorded an outcome yet.
    loading: bool,
    /// Dead once the engine thread has ended.
    token: Weak<()>,
}

impl PlayerCache {
    #[cfg(test)]
    pub(crate) fn with_endpoints(endpoints: PlayerEndpoints) -> Self {
        Self {
            endpoints,
            ..Self::default()
        }
    }

    /// Makes the next session refresh the TV config.
    #[cfg(test)]
    pub(crate) async fn expire_config(&self) {
        if let Some(config) = self.state.lock().await.config.as_mut() {
            config.refresh_at = Instant::now();
        }
    }

    /// Waits for the TV config fetch under way to end.
    #[cfg(test)]
    pub(crate) async fn config_fetched(&self) {
        let mut changes = self.changes.subscribe();
        while self.state.lock().await.fetching {
            changes.changed().await.expect("the cache owns the sender");
        }
    }

    /// The current TV session. The TV config and players load in tasks of
    /// their own, outside the lock: a cancelled resolve never abandons one
    /// half done, and a slow refresh holds up no one while a config is in
    /// use. Callers with no config or player yet wait for it, unless its last
    /// attempt failed within its retry window or stuck engines block its load.
    ///
    /// `http` needs a request timeout: nothing else ends a TV config fetch
    /// that hangs, and callers with no config yet wait for it.
    pub(crate) async fn session(
        self: &Arc<Self>,
        http: &reqwest::Client,
    ) -> Result<TvSession, ResolveError> {
        loop {
            // Subscribed before the state is read, so a fetch or load
            // finishing in between still wakes the wait below.
            let mut changes = self.changes.subscribe();
            let mut state = self.state.lock().await;
            let now = Instant::now();
            let config_failed = state
                .config_failed
                .filter(|failure| state.config.is_none() && now < failure.retry_at);
            let config_due = state
                .config
                .as_ref()
                .is_none_or(|config| now >= config.refresh_at);
            if config_due && config_failed.is_none() && !state.fetching {
                state.fetching = true;
                tokio::spawn(self.clone().fetch_config(http.clone()));
            }
            let Some(config) = state.config.clone() else {
                if let Some(failure) = config_failed {
                    return Err(failure.protocol.map_or(
                        ResolveError::ConfigUnavailable {
                            transient: failure.transient,
                        },
                        ResolveError::Protocol,
                    ));
                }
                drop(state);
                let _ = changes.changed().await;
                continue;
            };

            if state
                .player
                .as_ref()
                .is_some_and(|player| !player.solver.is_usable())
            {
                tracing::warn!("the YouTube player's JavaScript engine stopped working");
                state.player = None;
            }
            let wanted = config.player_path;
            let current = state
                .player
                .as_ref()
                .is_some_and(|player| player.path == wanted);
            let player_failed = state
                .failed
                .as_ref()
                .filter(|failure| failure.path == wanted && now < failure.retry_at)
                .map(|failure| failure.transient);
            state
                .engines
                .retain(|engine| engine.loading || engine.token.strong_count() > 0);
            if !current
                && player_failed.is_none()
                && state.engines.len() < MAX_ENGINES
                && state.engines.iter().all(|engine| engine.path != wanted)
            {
                let token = EngineToken::default();
                state.engines.push(EngineEntry {
                    path: wanted.clone(),
                    loading: true,
                    token: Arc::downgrade(&token),
                });
                tokio::spawn(self.clone().load(http.clone(), wanted, token));
            }
            if let Some(player) = state.player.clone() {
                return Ok(TvSession {
                    visitor_data: config.visitor_data,
                    player,
                });
            }
            if let Some(transient) = player_failed {
                return Err(ResolveError::PlayerUnavailable { transient });
            }
            if !state.engines.iter().any(|engine| engine.loading) {
                // Stuck or leaked engines stand in the way of a load.
                return Err(ResolveError::PlayerUnavailable { transient: false });
            }
            drop(state);
            // The cache owns the sender, so this only returns once a fetch or
            // load finishes; the next pass reads its outcome.
            let _ = changes.changed().await;
        }
    }

    /// Replaces the visitor identity `rejected` with `accepted`, which got a
    /// player request past the bot check, until the next config refresh.
    pub(crate) async fn keep_visitor(&self, rejected: Option<&str>, accepted: &str) {
        if let Some(config) = self.state.lock().await.config.as_mut() {
            if config.visitor_data.as_deref() == rejected {
                config.visitor_data = Some(accepted.to_owned());
            }
        }
    }

    /// Fetches the TV config. A failed refresh keeps the config in use, and
    /// its player, until the next attempt.
    async fn fetch_config(self: Arc<Self>, http: reqwest::Client) {
        let cache = self.clone();
        let fetched = tokio::spawn(async move { fetch_tv_config(&http, &cache.endpoints).await })
            .await
            .unwrap_or(Err(ResolveError::ConfigUnavailable { transient: false }));
        let mut state = self.state.lock().await;
        state.fetching = false;
        match fetched {
            Ok(config) => {
                state.config = Some(config);
                state.config_failed = None;
            }
            Err(error) => {
                tracing::warn!(%error, "could not fetch the YouTube TV config");
                match state.config.as_mut() {
                    Some(stale) => stale.refresh_at = Instant::now() + FAILED_RETRY_AFTER,
                    // Report an unrecognized page as a protocol error, not an
                    // outage.
                    None => {
                        let protocol = match error {
                            ResolveError::Protocol(message) => Some(message),
                            _ => None,
                        };
                        let transient = is_transient(&error);
                        state.config_failed = Some(ConfigFailure {
                            retry_at: Instant::now() + retry_after(transient),
                            protocol,
                            transient,
                        });
                    }
                }
            }
        }
        drop(state);
        self.changes
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    async fn load(self: Arc<Self>, http: reqwest::Client, path: String, token: EngineToken) {
        // Run in a task of its own so that even a panic ends in an outcome
        // that wakes the waiting sessions.
        let loaded = tokio::spawn({
            let path = path.clone();
            let cache = self.clone();
            async move { load_player(&http, &cache.endpoints, &path, cache.limits, token).await }
        })
        .await
        .unwrap_or(Err(ResolveError::PlayerUnavailable { transient: false }));
        let mut state = self.state.lock().await;
        if let Some(engine) = state.engines.iter_mut().find(|engine| engine.path == path) {
            engine.loading = false;
        }
        match loaded {
            Ok(player) => {
                // A load that finishes after a newer config named another
                // player only stands in until that one is ready.
                let wanted = state
                    .config
                    .as_ref()
                    .is_none_or(|config| config.player_path == path);
                if wanted || state.player.is_none() {
                    state.player = Some(Arc::new(player));
                }
            }
            Err(error) => {
                tracing::warn!(player = %path, %error, "could not load the YouTube player");
                let transient = is_transient(&error);
                state.failed = Some(PlayerFailure {
                    path,
                    retry_at: Instant::now() + retry_after(transient),
                    transient,
                });
            }
        }
        drop(state);
        self.changes
            .send_modify(|count| *count = count.wrapping_add(1));
    }
}

/// Whether a failed download is a network or server failure, a timeout or
/// rate limiting, which the next attempt likely gets past.
fn is_transient(error: &ResolveError) -> bool {
    let ResolveError::Http(error) = error else {
        return false;
    };
    error.status().is_none_or(|status| {
        !status.is_client_error()
            || status == reqwest::StatusCode::REQUEST_TIMEOUT
            || status == reqwest::StatusCode::TOO_MANY_REQUESTS
    })
}

/// How long to wait after a failed fetch or player load before trying again.
fn retry_after(transient: bool) -> Duration {
    if transient {
        DOWNLOAD_RETRY_AFTER
    } else {
        FAILED_RETRY_AFTER
    }
}

async fn fetch_tv_config(
    http: &reqwest::Client,
    endpoints: &PlayerEndpoints,
) -> Result<TvConfig, ResolveError> {
    let page = fetch_text(http.get(&endpoints.tv_page)).await?;
    parse_tv_config(&page)
}

/// Sends a request as the TV app and reads its text body.
async fn fetch_text(request: reqwest::RequestBuilder) -> Result<String, ResolveError> {
    let response = request
        .header("User-Agent", USER_AGENT)
        .send()
        .await?
        .error_for_status()?;
    let body = read_body(response, MAX_DOWNLOAD_BYTES).await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Reads a response body, refusing one over `max_bytes`.
pub(crate) async fn read_body(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ResolveError> {
    try_read_body_bounded(response, max_bytes)
        .await
        .map_err(|error| match error {
            BodyError::TooLarge(_) => ResolveError::Protocol("YouTube sent an oversized response"),
            BodyError::Read(error) => error.into(),
        })
}

fn parse_tv_config(page: &str) -> Result<TvConfig, ResolveError> {
    let player_path = capture(&PLAYER_PATH, page).ok_or(ResolveError::Protocol(
        "TV config has no recognized player URL",
    ))?;
    Ok(TvConfig {
        player_path: player_path.to_owned(),
        visitor_data: capture(&VISITOR_DATA, page).map(str::to_owned),
        refresh_at: Instant::now() + CONFIG_TTL,
    })
}

async fn load_player(
    http: &reqwest::Client,
    endpoints: &PlayerEndpoints,
    player_path: &str,
    limits: Limits,
    token: EngineToken,
) -> Result<LoadedPlayer, ResolveError> {
    let request = http
        .get(format!("{}{player_path}", endpoints.origin))
        .timeout(PLAYER_DOWNLOAD_TIMEOUT);
    let code = fetch_text(request).await?;
    let signature_timestamp = capture(&SIGNATURE_TIMESTAMP, &code)
        .and_then(|sts| sts.parse().ok())
        .ok_or(ResolveError::Protocol(
            "player JavaScript has no signature timestamp",
        ))?;
    let started = Instant::now();
    let solver = ChallengeSolver::load(code, limits, token).await?;
    tracing::info!(
        player = %player_path,
        signature_timestamp,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "loaded YouTube player JavaScript"
    );
    Ok(LoadedPlayer {
        path: player_path.to_owned(),
        signature_timestamp,
        solver,
    })
}

fn capture<'a>(pattern: &Regex, haystack: &'a str) -> Option<&'a str> {
    pattern
        .captures(haystack)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str())
}

/// A stream URL still to be decoded with the player's challenge functions.
pub(crate) struct EncodedUrl {
    url: Url,
    /// The scrambled signature and the query key to put its solution under.
    signature: Option<(String, String)>,
}

impl EncodedUrl {
    /// Reads a format's plain `url`, or its `signatureCipher`. `None` when it
    /// has neither, or the URL is not one a stream may come from: other than
    /// HTTP(S), or on this device or another restricted address.
    pub(crate) fn parse(url: Option<&str>, signature_cipher: Option<&str>) -> Option<Self> {
        if let Some(url) = url {
            return Some(Self {
                url: validate_outbound_url(url, false).ok()?,
                signature: None,
            });
        }
        let mut base = None;
        let mut scrambled = None;
        let mut key = None;
        for (name, value) in url::form_urlencoded::parse(signature_cipher?.as_bytes()) {
            match name.as_ref() {
                "url" => base = Some(value.into_owned()),
                "s" => scrambled = Some(value.into_owned()),
                "sp" => key = Some(value.into_owned()),
                _ => {}
            }
        }
        Some(Self {
            url: validate_outbound_url(&base?, false).ok()?,
            signature: Some((scrambled?, key.unwrap_or_else(|| "signature".to_owned()))),
        })
    }

    fn n(&self) -> Option<String> {
        query_n(&self.url)
    }

    /// The URL with the solved `n` and signature, or `None` when either is
    /// missing from the solutions.
    fn decoded(
        self,
        n_solutions: &HashMap<String, String>,
        sig_solutions: &HashMap<String, String>,
    ) -> Option<String> {
        let Self { mut url, signature } = self;
        let n = match query_n(&url) {
            Some(n) => Some(n_solutions.get(&n)?.clone()),
            None => None,
        };
        let signature = match signature {
            Some((scrambled, key)) => Some((key, sig_solutions.get(&scrambled)?.clone())),
            None => None,
        };
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(key, _)| key != "n" && signature.as_ref().is_none_or(|(sp, _)| key != sp))
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        {
            let mut query = url.query_pairs_mut();
            query.clear().extend_pairs(pairs);
            if let Some(n) = &n {
                query.append_pair("n", n);
            }
            if let Some((key, value)) = &signature {
                query.append_pair(key, value);
            }
        }
        Some(url.into())
    }
}

fn query_n(url: &Url) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == "n")
        .map(|(_, value)| value.into_owned())
}

/// What [`LoadedPlayer::decode`] made of its URLs.
#[derive(Debug)]
pub(crate) struct DecodedUrls {
    /// One per URL, in order. A URL whose challenge cannot be solved is
    /// `None`: googlevideo would reject or throttle it.
    pub(crate) urls: Vec<Option<String>>,
    /// Why challenges failed, if any did.
    pub(crate) failure: Option<ChallengeError>,
}

/// How many challenges failed, and how many of those at the time limit.
#[derive(Default)]
struct Failures {
    failed: usize,
    timed_out: usize,
}

impl LoadedPlayer {
    /// Decodes each URL with the player's challenge functions. Fails when
    /// there are URLs but none decodes: the player's functions are broken,
    /// not the stream missing.
    pub(crate) async fn decode(
        &self,
        urls: Vec<Option<EncodedUrl>>,
    ) -> Result<DecodedUrls, ChallengeError> {
        let mut failures = Failures::default();
        let n_solutions = self
            .solve_all(
                ChallengeKind::N,
                urls.iter().flatten().filter_map(EncodedUrl::n),
                &mut failures,
            )
            .await?;
        let sig_solutions = self
            .solve_all(
                ChallengeKind::Sig,
                urls.iter()
                    .flatten()
                    .filter_map(|url| url.signature.as_ref().map(|(s, _)| s.clone())),
                &mut failures,
            )
            .await?;
        let urls: Vec<Option<String>> = urls
            .into_iter()
            .map(|url| url?.decoded(&n_solutions, &sig_solutions))
            .collect();
        let failure = match failures {
            Failures { failed: 0, .. } => None,
            // At the time limit every other response would fail too.
            Failures { failed, timed_out } if failed == timed_out => Some(ChallengeError::Timeout),
            _ => Some(ChallengeError::Unsolved),
        };
        match failure {
            Some(error) if urls.iter().all(Option::is_none) => Err(error),
            failure => Ok(DecodedUrls { urls, failure }),
        }
    }

    async fn solve_all(
        &self,
        kind: ChallengeKind,
        challenges: impl Iterator<Item = String>,
        failures: &mut Failures,
    ) -> Result<HashMap<String, String>, ChallengeError> {
        let challenges: Vec<String> = challenges.collect::<HashSet<_>>().into_iter().collect();
        let solutions = self.solver.solve(kind, challenges.clone()).await?;
        let mut solved = HashMap::with_capacity(challenges.len());
        let (mut failed, mut timed_out) = (0, 0);
        for (challenge, solution) in challenges.into_iter().zip(solutions) {
            match solution {
                Ok(value) => {
                    solved.insert(challenge, value);
                }
                Err(error) => {
                    failed += 1;
                    timed_out += usize::from(matches!(error, ChallengeError::Timeout));
                }
            }
        }
        if failed > 0 {
            // The error text can quote the challenge, so log only the counts.
            tracing::warn!(
                ?kind,
                failed,
                timed_out,
                "could not solve some YouTube stream challenges"
            );
        }
        failures.failed += failed;
        failures.timed_out += timed_out;
        Ok(solved)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::challenge::tests::{
        load as load_solver, player_with_n_prelude, NATIVE_LOOP, SYNTHETIC_PLAYER,
    };
    use wiremock::matchers::{header_regex, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    pub(crate) const PLAYER_PATH: &str = "/s/player/deadbeef/tv-player-ias.vflset/tv-player-ias.js";

    /// A TV page whose config names [`PLAYER_PATH`].
    pub(crate) fn tv_page(visitor_data: Option<&str>) -> String {
        let visitor = visitor_data
            .map(|value| format!(r#""visitorData":"{value}","#))
            .unwrap_or_default();
        format!(
            r#"<script>ytcfg.set({{"INNERTUBE_CONTEXT":{{"client":{{{visitor}"clientName":"TVHTML5"}}}},"WEB_PLAYER_CONTEXT_CONFIGS":{{"WEB_PLAYER_CONTEXT_CONFIG_ID_LIVING_ROOM_WATCH":{{"jsUrl":"{PLAYER_PATH}"}}}}}});</script>"#
        )
    }

    pub(crate) fn endpoints(base: &str) -> PlayerEndpoints {
        PlayerEndpoints {
            tv_page: format!("{base}/tv"),
            origin: base.to_owned(),
        }
    }

    /// Answers a TV app's request for its page with [`tv_page`].
    pub(crate) fn tv_page_mock(visitor_data: Option<&str>) -> Mock {
        Mock::given(method("GET"))
            .and(path("/tv"))
            .and(header_regex("User-Agent", "SMART-TV; Linux; Tizen"))
            .respond_with(ResponseTemplate::new(200).set_body_string(tv_page(visitor_data)))
    }

    pub(crate) fn player_js_mock(player_path: &str, response: ResponseTemplate) -> Mock {
        Mock::given(method("GET"))
            .and(path(player_path))
            .respond_with(response)
    }

    async fn mount_player(server: &MockServer, player_path: &str, code: &str) {
        player_js_mock(
            player_path,
            ResponseTemplate::new(200).set_body_string(code),
        )
        .mount(server)
        .await;
    }

    async fn loaded_player(code: String) -> LoadedPlayer {
        LoadedPlayer {
            path: PLAYER_PATH.to_owned(),
            signature_timestamp: 20802001,
            solver: load_solver(code).await.unwrap(),
        }
    }

    fn stream_url(n: &str) -> Option<EncodedUrl> {
        EncodedUrl::parse(Some(&format!("https://media.example/a?n={n}")), None)
    }

    #[test]
    fn reads_the_player_and_visitor_from_the_tv_page() {
        let config = parse_tv_config(&tv_page(Some("Cgt2aXNpdG9y%3D%3D"))).unwrap();
        assert_eq!(config.player_path, PLAYER_PATH);
        assert_eq!(config.visitor_data.as_deref(), Some("Cgt2aXNpdG9y%3D%3D"));

        let config = parse_tv_config(&tv_page(None)).unwrap();
        assert_eq!(config.visitor_data, None);

        // Only same-origin player paths are fetched.
        let foreign = tv_page(None).replace(PLAYER_PATH, "https://evil.example/s/player/x.js");
        assert!(matches!(
            parse_tv_config(&foreign),
            Err(ResolveError::Protocol(_))
        ));
        assert!(parse_tv_config("<html></html>").is_err());
    }

    #[test]
    fn parses_plain_urls_and_signature_ciphers() {
        let plain =
            EncodedUrl::parse(Some("https://media.example/a?itag=251&n=abc"), None).unwrap();
        assert_eq!(plain.n().as_deref(), Some("abc"));
        assert!(plain.signature.is_none());

        let cipher = "s=AB%3DC&sp=sig&url=https%3A%2F%2Fmedia.example%2Fa%3Fitag%3D251%26n%3Dxyz";
        let cipher = EncodedUrl::parse(None, Some(cipher)).unwrap();
        assert_eq!(cipher.n().as_deref(), Some("xyz"));
        assert_eq!(
            cipher.signature,
            Some(("AB=C".to_owned(), "sig".to_owned()))
        );

        let default_key =
            EncodedUrl::parse(None, Some("s=abc&url=https%3A%2F%2Fmedia.example%2Fa")).unwrap();
        assert_eq!(
            default_key.signature,
            Some(("abc".to_owned(), "signature".to_owned()))
        );

        assert!(EncodedUrl::parse(None, None).is_none());
        assert!(
            EncodedUrl::parse(None, Some("sp=sig&url=https%3A%2F%2Fmedia.example%2Fa")).is_none()
        );
        assert!(EncodedUrl::parse(None, Some("s=abc&sp=sig")).is_none());
    }

    #[tokio::test]
    async fn decodes_urls_with_the_player_and_drops_unsolved_ones() {
        let player = loaded_player(SYNTHETIC_PLAYER.to_owned()).await;
        let decoded = player
            .decode(vec![
                EncodedUrl::parse(
                    None,
                    Some("s=abcdef&sp=sig&url=https%3A%2F%2Fmedia.example%2Fa%3Fitag%3D251%26n%3Dxyz"),
                ),
                EncodedUrl::parse(Some("https://media.example/b?itag=140&n=xyz&clen=10"), None),
                EncodedUrl::parse(Some("https://media.example/c?itag=18"), None),
                None,
            ])
            .await
            .unwrap()
            .urls;
        assert_eq!(
            decoded[0].as_deref(),
            Some("https://media.example/a?itag=251&n=zyx_3&sig=aedcbf")
        );
        assert_eq!(
            decoded[1].as_deref(),
            Some("https://media.example/b?itag=140&clen=10&n=zyx_3")
        );
        assert_eq!(
            decoded[2].as_deref(),
            Some("https://media.example/c?itag=18")
        );
        assert_eq!(decoded[3], None);

        // An unsolved challenge drops its URL: googlevideo would reject it.
        let url = EncodedUrl::parse(Some("https://media.example/b?n=xyz"), None).unwrap();
        assert_eq!(url.decoded(&HashMap::new(), &HashMap::new()), None);
    }

    /// Moves tokio's clock forward by `wait` without waiting.
    async fn advance(wait: Duration) {
        tokio::time::pause();
        tokio::time::advance(wait).await;
        tokio::time::resume();
    }

    /// How often the server was asked for `path`.
    async fn requests(server: &MockServer, path: &str) -> usize {
        let requests = server.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|request| request.url.path() == path)
            .count()
    }

    #[tokio::test]
    async fn a_failed_player_download_is_retried_once_its_wait_is_over() {
        // A server error or rate limit is not the player's fault: a short
        // wait. A missing player gets the long one.
        for (status, transient, wait) in [
            (503, true, DOWNLOAD_RETRY_AFTER),
            (429, true, DOWNLOAD_RETRY_AFTER),
            (404, false, FAILED_RETRY_AFTER),
        ] {
            let server = MockServer::start().await;
            tv_page_mock(None).mount(&server).await;
            player_js_mock(PLAYER_PATH, ResponseTemplate::new(status))
                .up_to_n_times(1)
                .with_priority(1)
                .mount(&server)
                .await;
            mount_player(&server, PLAYER_PATH, SYNTHETIC_PLAYER).await;
            let cache = Arc::new(PlayerCache::with_endpoints(endpoints(&server.uri())));
            let http = reqwest::Client::new();

            for _ in 0..2 {
                let session = cache.session(&http).await;
                assert!(
                    matches!(
                        session,
                        Err(ResolveError::PlayerUnavailable { transient: reported }) if reported == transient
                    ),
                    "{status}"
                );
            }
            advance(wait / 2).await;
            assert!(cache.session(&http).await.is_err(), "{status}");
            assert_eq!(requests(&server, PLAYER_PATH).await, 1);
            advance(wait / 2).await;
            assert!(cache.session(&http).await.is_ok(), "{status}");
        }
    }

    #[tokio::test]
    async fn a_failed_first_config_fetch_is_retried_once_its_wait_is_over() {
        for (failure, wait) in [
            (ResponseTemplate::new(503), DOWNLOAD_RETRY_AFTER),
            (
                ResponseTemplate::new(200).set_body_string("<html></html>"),
                FAILED_RETRY_AFTER,
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(path("/tv"))
                .respond_with(failure)
                .up_to_n_times(1)
                .with_priority(1)
                .mount(&server)
                .await;
            tv_page_mock(None).mount(&server).await;
            mount_player(&server, PLAYER_PATH, SYNTHETIC_PLAYER).await;
            let cache = Arc::new(PlayerCache::with_endpoints(endpoints(&server.uri())));
            let http = reqwest::Client::new();

            assert!(cache.session(&http).await.is_err());
            advance(wait / 2).await;
            assert!(cache.session(&http).await.is_err());
            assert_eq!(requests(&server, "/tv").await, 1);
            advance(wait / 2).await;
            assert!(cache.session(&http).await.is_ok(), "{wait:?}");
        }
    }

    #[tokio::test]
    async fn a_player_download_may_outlast_the_clients_timeout() {
        let server = MockServer::start().await;
        tv_page_mock(None).mount(&server).await;
        player_js_mock(
            PLAYER_PATH,
            ResponseTemplate::new(200)
                .set_body_string(SYNTHETIC_PLAYER)
                .set_delay(Duration::from_millis(1500)),
        )
        .mount(&server)
        .await;
        let cache = Arc::new(PlayerCache::with_endpoints(endpoints(&server.uri())));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(1))
            .build()
            .unwrap();
        assert!(cache.session(&http).await.is_ok());
    }

    const NEWER_PLAYER_PATH: &str = "/s/player/cafebabe/tv-player-ias.vflset/tv-player-ias.js";

    /// Makes the cached TV config name another player, as a refresh does.
    async fn rotate(cache: &PlayerCache, path: &str) {
        let mut state = cache.state.lock().await;
        state.config.as_mut().unwrap().player_path = path.to_owned();
    }

    #[tokio::test]
    async fn the_old_player_serves_until_the_newer_one_is_ready() {
        let server = MockServer::start().await;
        tv_page_mock(None).mount(&server).await;
        mount_player(&server, PLAYER_PATH, SYNTHETIC_PLAYER).await;
        player_js_mock(
            NEWER_PLAYER_PATH,
            ResponseTemplate::new(200)
                .set_body_string(SYNTHETIC_PLAYER)
                .set_delay(Duration::from_millis(300)),
        )
        .expect(1)
        .mount(&server)
        .await;
        let cache = Arc::new(PlayerCache::with_endpoints(endpoints(&server.uri())));
        let http = reqwest::Client::new();

        cache.session(&http).await.unwrap();
        rotate(&cache, NEWER_PLAYER_PATH).await;
        let mut changes = cache.changes.subscribe();
        let session = cache.session(&http).await.unwrap();
        assert_eq!(session.player.path, PLAYER_PATH);
        changes.changed().await.unwrap();
        let session = cache.session(&http).await.unwrap();
        assert_eq!(session.player.path, NEWER_PLAYER_PATH);
    }

    #[tokio::test]
    async fn a_session_waits_for_its_player_when_the_config_changed_back_to_it() {
        let server = MockServer::start().await;
        tv_page_mock(None).mount(&server).await;
        player_js_mock(
            PLAYER_PATH,
            ResponseTemplate::new(200)
                .set_body_string(SYNTHETIC_PLAYER)
                .set_delay(Duration::from_secs(1)),
        )
        .expect(1)
        .mount(&server)
        .await;
        player_js_mock(NEWER_PLAYER_PATH, ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let cache = Arc::new(PlayerCache::with_endpoints(endpoints(&server.uri())));
        let http = reqwest::Client::new();

        // The first player is still loading while the newer one fails.
        tokio::spawn({
            let (cache, http) = (cache.clone(), http.clone());
            async move { cache.session(&http).await.map(|_| ()) }
        });
        while cache.state.lock().await.engines.is_empty() {
            tokio::task::yield_now().await;
        }
        rotate(&cache, NEWER_PLAYER_PATH).await;
        assert!(cache.session(&http).await.is_err());
        rotate(&cache, PLAYER_PATH).await;
        let session = cache.session(&http).await.unwrap();
        assert_eq!(session.player.path, PLAYER_PATH);
    }

    #[tokio::test]
    async fn a_load_that_has_not_recorded_its_outcome_is_not_started_again() {
        let server = MockServer::start().await;
        tv_page_mock(None).mount(&server).await;
        player_js_mock(PLAYER_PATH, ResponseTemplate::new(404))
            .expect(0)
            .mount(&server)
            .await;
        let cache = Arc::new(PlayerCache::with_endpoints(endpoints(&server.uri())));
        // A failed download drops its token before its outcome is recorded.
        cache.state.lock().await.engines.push(EngineEntry {
            path: PLAYER_PATH.to_owned(),
            loading: true,
            token: Weak::new(),
        });

        let http = reqwest::Client::new();
        let session = tokio::time::timeout(Duration::from_millis(500), cache.session(&http));
        assert!(session.await.is_err(), "the session did not wait");
    }

    #[tokio::test]
    async fn no_more_engines_start_once_the_most_allowed_are_stuck() {
        let server = MockServer::start().await;
        tv_page_mock(None).mount(&server).await;
        mount_player(&server, PLAYER_PATH, SYNTHETIC_PLAYER).await;
        let cache = Arc::new(PlayerCache::with_endpoints(endpoints(&server.uri())));
        let stuck: Vec<EngineToken> = (0..MAX_ENGINES).map(|_| EngineToken::default()).collect();
        for (index, token) in stuck.iter().enumerate() {
            cache.state.lock().await.engines.push(EngineEntry {
                path: format!("/s/player/{index}"),
                loading: false,
                token: Arc::downgrade(token),
            });
        }

        let http = reqwest::Client::new();
        assert!(matches!(
            cache.session(&http).await,
            Err(ResolveError::PlayerUnavailable { transient: false })
        ));
        assert_eq!(requests(&server, PLAYER_PATH).await, 0);
        // An engine that ends makes room.
        drop(stuck);
        assert!(cache.session(&http).await.is_ok());
    }

    #[tokio::test]
    async fn reports_a_player_whose_functions_fail_on_every_stream() {
        // Passes the load-time probe, then fails on the streams' challenges.
        let mut player = loaded_player(player_with_n_prelude(
            "if (value === \"bad\") throw new Error(\"x\");
             if (value === \"slow\") for (;;) {}",
        ))
        .await;
        let partly = player
            .decode(vec![stream_url("bad"), stream_url("xyz")])
            .await
            .unwrap();
        assert_eq!(partly.urls[0], None);
        assert_eq!(
            partly.urls[1].as_deref(),
            Some("https://media.example/a?n=zyx_3")
        );
        assert!(matches!(partly.failure, Some(ChallengeError::Unsolved)));

        assert!(matches!(
            player.decode(vec![stream_url("bad"), None]).await,
            Err(ChallengeError::Unsolved)
        ));
        // A response without stream URLs is not a solver failure.
        let none = player.decode(vec![None]).await.unwrap();
        assert_eq!(none.urls, vec![None]);
        assert!(none.failure.is_none());

        // The time limit is told apart: another response would hit it too.
        player.solver = ChallengeSolver::load(
            player_with_n_prelude("if (value === \"slow\") for (;;) {}"),
            Limits {
                solve: Duration::from_millis(500),
                ..Limits::default()
            },
            EngineToken::default(),
        )
        .await
        .unwrap();
        assert!(matches!(
            player.decode(vec![stream_url("slow")]).await,
            Err(ChallengeError::Timeout)
        ));
    }

    #[tokio::test]
    async fn rejects_an_n_result_that_echoes_its_challenge() {
        // The player's n function catches its own exception and returns a
        // string ending in the challenge; that n is throttled, not solved.
        let player = loaded_player(player_with_n_prelude(
            "if (value === \"bad\") return \"enhanced_except_\" + value;",
        ))
        .await;
        let decoded = player
            .decode(vec![stream_url("bad"), stream_url("xyz")])
            .await
            .unwrap();
        assert_eq!(decoded.urls[0], None);
        assert_eq!(
            decoded.urls[1].as_deref(),
            Some("https://media.example/a?n=zyx_3")
        );
    }

    #[test]
    fn refuses_stream_urls_that_lead_elsewhere_than_the_internet() {
        for url in [
            "file:///etc/passwd",
            "http://127.0.0.1/a",
            "https://169.254.169.254/a",
            "https://user:pass@media.example/a",
        ] {
            assert!(EncodedUrl::parse(Some(url), None).is_none(), "{url}");
            let encoded: String = url::form_urlencoded::byte_serialize(url.as_bytes()).collect();
            let cipher = format!("s=abc&url={encoded}");
            assert!(EncodedUrl::parse(None, Some(&cipher)).is_none(), "{url}");
        }
    }

    #[test]
    fn reads_the_signature_timestamp_by_its_whole_name() {
        let code = "var a={requests:12345,sts:20802};";
        assert_eq!(capture(&SIGNATURE_TIMESTAMP, code), Some("20802"));
    }

    #[tokio::test]
    async fn a_player_stuck_in_native_code_is_not_used_again() {
        let server = MockServer::start().await;
        tv_page_mock(None).mount(&server).await;
        let code = player_with_n_prelude(&format!("if (value === \"bad\") {NATIVE_LOOP}"));
        mount_player(&server, PLAYER_PATH, &code).await;
        let cache = Arc::new(PlayerCache {
            limits: Limits {
                solve: Duration::from_millis(300),
                grace: Duration::from_millis(300),
                ..Limits::default()
            },
            ..PlayerCache::with_endpoints(endpoints(&server.uri()))
        });
        let http = reqwest::Client::new();

        let session = cache.session(&http).await.unwrap();
        let decode = session.player.decode(vec![stream_url("bad")]);
        let result = tokio::time::timeout(Duration::from_secs(20), decode)
            .await
            .expect("the decode never returned");
        assert!(matches!(result, Err(ChallengeError::Timeout)), "{result:?}");

        // No second engine starts to get stuck as well, and callers are told
        // instead of waiting.
        let session = tokio::time::timeout(Duration::from_secs(20), cache.session(&http));
        assert!(matches!(
            session.await.expect("the session never returned"),
            Err(ResolveError::PlayerUnavailable { transient: false })
        ));

        // A newer player still loads.
        mount_player(&server, NEWER_PLAYER_PATH, SYNTHETIC_PLAYER).await;
        rotate(&cache, NEWER_PLAYER_PATH).await;
        let session = cache.session(&http).await.unwrap();
        let decoded = session.player.decode(vec![stream_url("bad")]).await;
        assert_eq!(
            decoded.unwrap().urls[0].as_deref(),
            Some("https://media.example/a?n=dab_3")
        );
    }
}
