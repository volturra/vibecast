//! The YouTube TV client's player JavaScript and session config, as the
//! resolver needs them: fetched from `youtube.com/tv`, cached per player
//! version, and used to solve stream-URL challenges.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use regex::Regex;
use tokio::sync::{watch, Mutex};
use url::Url;

use crate::challenge::{ChallengeError, ChallengeKind, ChallengeSolver};
use crate::resolver::ResolveError;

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
/// How long a player that failed to load, or a failed TV config refresh,
/// waits before the next attempt.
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
    Regex::new(r#"(?:signatureTimestamp|sts)\s*:\s*([0-9]{5,8})"#).expect("valid regex")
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
/// body is refused once it passes this size.
const MAX_DOWNLOAD_BYTES: usize = 32 * 1024 * 1024;

/// Cache of the TV config and the current player, shared by every session of
/// the YouTube app. YouTube rotates players every few days, so holding one at
/// a time is enough.
#[derive(Default)]
pub(crate) struct PlayerCache {
    state: Mutex<CacheState>,
    /// `fetch_config` and `load` bump it each time they finish.
    changes: watch::Sender<u64>,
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
    /// With no config yet: until when the last failed fetch stands, and its
    /// protocol error (an unrecognized or oversized page), if it had one,
    /// and whether the failure was transient (see `is_transient`).
    config_failed: Option<(Instant, Option<&'static str>, bool)>,
    /// The player in use. After a rotation it keeps serving until the newer
    /// one is ready: YouTube keeps accepting older players' ciphers for the
    /// signature timestamp they report.
    player: Option<Arc<LoadedPlayer>>,
    /// The player being loaded.
    loading: Option<String>,
    /// The last player that failed to load, when to try it again, and whether
    /// the failure was transient (see `is_transient`).
    failed: Option<(String, Instant, bool)>,
}

impl PlayerCache {
    /// Makes the next session refresh the TV config.
    #[cfg(test)]
    pub(crate) async fn expire_config(&self) {
        if let Some(config) = self.state.lock().await.config.as_mut() {
            config.refresh_at = Instant::now();
        }
    }

    /// The current TV session. The TV config and players load in tasks of
    /// their own, outside the lock: a cancelled resolve never abandons one
    /// half done, and a slow refresh holds up no one while a config is in
    /// use. Callers with no config or player yet wait for it, unless its last
    /// attempt failed within its retry window.
    pub(crate) async fn session(
        self: &Arc<Self>,
        http: &reqwest::Client,
        endpoints: &PlayerEndpoints,
    ) -> Result<TvSession, ResolveError> {
        loop {
            // Subscribed before the state is read, so a fetch or load
            // finishing in between still wakes the wait below.
            let mut changes = self.changes.subscribe();
            let mut state = self.state.lock().await;
            let now = Instant::now();
            let config_failed = state
                .config_failed
                .filter(|(until, ..)| state.config.is_none() && now < *until);
            let config_due = state
                .config
                .as_ref()
                .is_none_or(|config| now >= config.refresh_at);
            if config_due && config_failed.is_none() && !state.fetching {
                state.fetching = true;
                tokio::spawn(self.clone().fetch_config(http.clone(), endpoints.clone()));
            }
            let Some(config) = state.config.clone() else {
                if let Some((_, protocol, transient)) = config_failed {
                    return Err(protocol.map_or(
                        ResolveError::ConfigUnavailable { transient },
                        ResolveError::Protocol,
                    ));
                }
                drop(state);
                let _ = changes.changed().await;
                continue;
            };

            let wanted = config.player_path;
            let current = state
                .player
                .as_ref()
                .is_some_and(|player| player.path == wanted);
            let player_failed = state
                .failed
                .as_ref()
                .filter(|(path, retry_at, _)| *path == wanted && now < *retry_at)
                .map(|(.., transient)| *transient);
            if !current
                && player_failed.is_none()
                && state.loading.as_deref() != Some(wanted.as_str())
            {
                state.loading = Some(wanted.clone());
                tokio::spawn(self.clone().load(http.clone(), endpoints.clone(), wanted));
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
            drop(state);
            // The cache owns the sender, so this only returns once a fetch or
            // load finishes; the next pass reads its outcome.
            let _ = changes.changed().await;
        }
    }

    /// Fetches the TV config. A failed refresh keeps the config in use, and
    /// its player, until the next attempt.
    async fn fetch_config(self: Arc<Self>, http: reqwest::Client, endpoints: PlayerEndpoints) {
        let fetched = tokio::spawn(async move { fetch_tv_config(&http, &endpoints).await })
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
                        state.config_failed =
                            Some((Instant::now() + retry_after(transient), protocol, transient));
                    }
                }
            }
        }
        drop(state);
        self.changes
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    async fn load(
        self: Arc<Self>,
        http: reqwest::Client,
        endpoints: PlayerEndpoints,
        path: String,
    ) {
        // Run in a task of its own so that even a panic ends in an outcome
        // that wakes the waiting sessions.
        let loaded = tokio::spawn({
            let path = path.clone();
            async move { load_player(&http, &endpoints, &path).await }
        })
        .await
        .unwrap_or(Err(ResolveError::PlayerUnavailable { transient: false }));
        let mut state = self.state.lock().await;
        if state.loading.as_deref() == Some(path.as_str()) {
            state.loading = None;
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
                state.failed = Some((path, Instant::now() + retry_after(transient), transient));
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

/// How long a failed download waits before the next attempt.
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
    let page = fetch_text(http, &endpoints.tv_page).await?;
    parse_tv_config(&page)
}

/// GETs a text body as the TV app, refusing one over [`MAX_DOWNLOAD_BYTES`].
async fn fetch_text(http: &reqwest::Client, url: &str) -> Result<String, ResolveError> {
    let mut response = http
        .get(url)
        .header("User-Agent", USER_AGENT)
        .send()
        .await?
        .error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_DOWNLOAD_BYTES {
            return Err(ResolveError::Protocol("YouTube sent an oversized page"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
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
) -> Result<LoadedPlayer, ResolveError> {
    let code = fetch_text(http, &format!("{}{player_path}", endpoints.origin)).await?;
    let signature_timestamp = capture(&SIGNATURE_TIMESTAMP, &code)
        .and_then(|sts| sts.parse().ok())
        .ok_or(ResolveError::Protocol(
            "player JavaScript has no signature timestamp",
        ))?;
    let started = Instant::now();
    let solver = ChallengeSolver::load(code).await?;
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
    /// Reads a format's plain `url`, or its `signatureCipher`.
    pub(crate) fn parse(url: Option<&str>, signature_cipher: Option<&str>) -> Option<Self> {
        if let Some(url) = url {
            return Some(Self {
                url: Url::parse(url).ok()?,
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
            url: Url::parse(&base?).ok()?,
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

impl LoadedPlayer {
    /// Decodes each URL with the player's challenge functions. A URL whose
    /// challenge cannot be solved becomes `None`: googlevideo would reject
    /// or throttle it. When no URL decodes at all, the player's functions are
    /// broken rather than the stream missing, which is an error.
    pub(crate) async fn decode(
        &self,
        urls: Vec<Option<EncodedUrl>>,
    ) -> Result<Vec<Option<String>>, ChallengeError> {
        let n_solutions = self
            .solve_all(
                ChallengeKind::N,
                urls.iter().flatten().filter_map(EncodedUrl::n),
            )
            .await?;
        let sig_solutions = self
            .solve_all(
                ChallengeKind::Sig,
                urls.iter()
                    .flatten()
                    .filter_map(|url| url.signature.as_ref().map(|(s, _)| s.clone())),
            )
            .await?;
        let encoded = urls.iter().flatten().count();
        let decoded: Vec<Option<String>> = urls
            .into_iter()
            .map(|url| url?.decoded(&n_solutions, &sig_solutions))
            .collect();
        if encoded > 0 && decoded.iter().all(Option::is_none) {
            return Err(ChallengeError::Unsolved);
        }
        Ok(decoded)
    }

    async fn solve_all(
        &self,
        kind: ChallengeKind,
        challenges: impl Iterator<Item = String>,
    ) -> Result<HashMap<String, String>, ChallengeError> {
        let challenges: Vec<String> = challenges.collect::<HashSet<_>>().into_iter().collect();
        let solutions = self.solver.solve(kind, challenges.clone()).await?;
        let mut solved = HashMap::with_capacity(challenges.len());
        let mut failed = 0usize;
        for (challenge, solution) in challenges.into_iter().zip(solutions) {
            match solution {
                // An n function that hits its own exception handler returns
                // a string ending in the challenge (yt-dlp rejects it too).
                Ok(value) if kind == ChallengeKind::N && value.ends_with(&challenge) => failed += 1,
                Ok(value) => {
                    solved.insert(challenge, value);
                }
                Err(_) => failed += 1,
            }
        }
        if failed > 0 {
            // The error text can quote the challenge, so log only the count.
            tracing::warn!(
                ?kind,
                failed,
                "could not solve some YouTube stream challenges"
            );
        }
        Ok(solved)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::challenge::tests::SYNTHETIC_PLAYER;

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
        let player = LoadedPlayer {
            path: PLAYER_PATH.to_owned(),
            signature_timestamp: 20802001,
            solver: ChallengeSolver::load(SYNTHETIC_PLAYER.to_owned())
                .await
                .unwrap(),
        };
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
            .unwrap();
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

    #[tokio::test]
    async fn a_failed_player_download_is_retried_soon() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/tv"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(tv_page(None)))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::path(PLAYER_PATH))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let endpoints = PlayerEndpoints {
            tv_page: format!("{}/tv", server.uri()),
            origin: server.uri(),
        };
        let cache = Arc::new(PlayerCache::default());

        let session = cache.session(&reqwest::Client::new(), &endpoints).await;
        // Reported as worth retrying, as the cache itself retries soon.
        assert!(matches!(
            session,
            Err(ResolveError::PlayerUnavailable { transient: true })
        ));
        // A server error or network failure is not the player's fault: no
        // ten-minute wait.
        let (_, retry_at, _) = cache.state.lock().await.failed.clone().unwrap();
        assert!(retry_at <= Instant::now() + DOWNLOAD_RETRY_AFTER);
    }

    #[tokio::test]
    async fn a_rate_limited_player_download_is_retried_soon() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/tv"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(tv_page(None)))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::path(PLAYER_PATH))
            .respond_with(wiremock::ResponseTemplate::new(429))
            .mount(&server)
            .await;
        let endpoints = PlayerEndpoints {
            tv_page: format!("{}/tv", server.uri()),
            origin: server.uri(),
        };
        let cache = Arc::new(PlayerCache::default());

        let session = cache.session(&reqwest::Client::new(), &endpoints).await;
        assert!(matches!(
            session,
            Err(ResolveError::PlayerUnavailable { transient: true })
        ));
    }

    #[tokio::test]
    async fn a_failed_first_config_fetch_waits_by_its_cause() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/down"))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::path("/changed"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("<html></html>"))
            .mount(&server)
            .await;
        for (page, longest) in [
            ("/down", DOWNLOAD_RETRY_AFTER),
            ("/changed", FAILED_RETRY_AFTER),
        ] {
            let endpoints = PlayerEndpoints {
                tv_page: format!("{}{page}", server.uri()),
                origin: server.uri(),
            };
            let cache = Arc::new(PlayerCache::default());
            let _ = cache.session(&reqwest::Client::new(), &endpoints).await;
            let (retry_at, ..) = cache.state.lock().await.config_failed.unwrap();
            let wait = retry_at - Instant::now();
            assert!(wait <= longest && wait > longest / 2, "{page}: {wait:?}");
        }
    }

    #[tokio::test]
    async fn reports_a_player_whose_functions_fail_on_every_stream() {
        // Passes the load-time probe, then throws on the streams' challenges.
        let code = SYNTHETIC_PLAYER.replace(
            "var unthrottle = function (value) {",
            "var unthrottle = function (value) { if (value === \"bad\") throw new Error(\"x\");",
        );
        let player = LoadedPlayer {
            path: PLAYER_PATH.to_owned(),
            signature_timestamp: 20802001,
            solver: ChallengeSolver::load(code).await.unwrap(),
        };
        let url =
            |n: &str| EncodedUrl::parse(Some(&format!("https://media.example/a?n={n}")), None);

        let partly = player.decode(vec![url("bad"), url("xyz")]).await.unwrap();
        assert_eq!(partly[0], None);
        assert_eq!(
            partly[1].as_deref(),
            Some("https://media.example/a?n=zyx_3")
        );

        assert!(matches!(
            player.decode(vec![url("bad"), None]).await,
            Err(ChallengeError::Unsolved)
        ));
        // A response without stream URLs is not a solver failure.
        assert_eq!(player.decode(vec![None]).await.unwrap(), vec![None]);
    }

    #[tokio::test]
    async fn rejects_an_n_result_that_echoes_its_challenge() {
        // The player's n function catches its own exception and returns a
        // string ending in the challenge; that n is throttled, not solved.
        let code = SYNTHETIC_PLAYER.replace(
            "var unthrottle = function (value) {",
            "var unthrottle = function (value) { if (value === \"bad\") return \"enhanced_except_\" + value;",
        );
        let player = LoadedPlayer {
            path: PLAYER_PATH.to_owned(),
            signature_timestamp: 20802001,
            solver: ChallengeSolver::load(code).await.unwrap(),
        };
        let url =
            |n: &str| EncodedUrl::parse(Some(&format!("https://media.example/a?n={n}")), None);

        let decoded = player.decode(vec![url("bad"), url("xyz")]).await.unwrap();
        assert_eq!(decoded[0], None);
        assert_eq!(
            decoded[1].as_deref(),
            Some("https://media.example/a?n=zyx_3")
        );
    }
}
