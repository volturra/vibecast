//! The YouTube TV client's player JavaScript and session config, as the
//! resolver needs them: fetched from `youtube.com/tv`, cached per player
//! version, and used to solve stream-URL challenges.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use regex::Regex;
use tokio::sync::Mutex;
use url::Url;

use crate::challenge::{ChallengeError, ChallengeKind, ChallengeSolver};
use crate::resolver::ResolveError;

/// The YouTube TV app on a Samsung Tizen TV, as yt-dlp's default
/// `tv_samsung` client presents it. Its stream URLs carry player-JS challenges
/// but need no GVS PO token. The device fields matter: without `deviceMake`
/// YouTube serves the TV client SABR-only formats with no URLs. The current
/// `7.x` TV app version gets SABR-only formats for some videos too.
pub(crate) const CLIENT_NAME: &str = "TVHTML5";
pub(crate) const CLIENT_NAME_HEADER: &str = "7";
pub(crate) const CLIENT_VERSION: &str = "5.20260707";
pub(crate) const DEVICE_MAKE: &str = "Samsung";
pub(crate) const DEVICE_MODEL: &str = "UKS9800";
pub(crate) const OS_NAME: &str = "Tizen";
pub(crate) const OS_VERSION: &str = "2.4.0";
pub(crate) const USER_AGENT: &str = "Mozilla/5.0 (SMART-TV; Linux; Tizen 2.4.0) \
     AppleWebKit/538.1 (KHTML, like Gecko) Version/2.4.0 TV Safari/538.1";
/// How long one fetched TV config stays in use before the next resolve
/// fetches it again, picking up a newer player.
const CONFIG_TTL: Duration = Duration::from_secs(60 * 60);
/// How long to keep using the current player after a newer one failed to load.
const FAILED_RETRY_AFTER: Duration = Duration::from_secs(10 * 60);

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

struct TvConfig {
    player_path: String,
    visitor_data: Option<String>,
    fetched_at: Instant,
}

/// Process-wide cache of the TV config and the current player. YouTube
/// rotates players every few days, so holding one at a time is enough.
#[derive(Default)]
pub(crate) struct PlayerCache {
    state: Mutex<CacheState>,
}

impl std::fmt::Debug for PlayerCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlayerCache").finish_non_exhaustive()
    }
}

#[derive(Default)]
struct CacheState {
    config: Option<TvConfig>,
    player: Option<Arc<LoadedPlayer>>,
    /// A newer player loading in the background. The current player stays in
    /// use until it is ready: YouTube keeps serving older players' ciphers
    /// for the signature timestamp they report.
    loading: Option<String>,
    /// The last player that failed to load in the background, and when.
    failed: Option<(String, Instant)>,
}

impl PlayerCache {
    /// The current TV session. The first call fetches the config and loads
    /// the player; concurrent callers wait for that one load. Later calls
    /// refresh the config hourly and load a rotated player in the background.
    pub(crate) async fn session(
        self: &Arc<Self>,
        http: &reqwest::Client,
        endpoints: &PlayerEndpoints,
    ) -> Result<TvSession, ResolveError> {
        let mut state = self.state.lock().await;
        let stale = state
            .config
            .as_ref()
            .is_none_or(|config| config.fetched_at.elapsed() >= CONFIG_TTL);
        if stale {
            state.config = Some(fetch_tv_config(http, endpoints).await?);
        }
        let Some(config) = state.config.as_ref() else {
            return Err(ResolveError::Protocol("missing TV config"));
        };
        let wanted = config.player_path.clone();
        let session = |player: Arc<LoadedPlayer>| TvSession {
            visitor_data: config.visitor_data.clone(),
            player,
        };

        match state.player.clone() {
            Some(player) if player.path == wanted => Ok(session(player)),
            Some(current) => {
                let session = session(current);
                let recently_failed = state
                    .failed
                    .as_ref()
                    .is_some_and(|(id, at)| *id == wanted && at.elapsed() < FAILED_RETRY_AFTER);
                if state.loading.as_deref() != Some(wanted.as_str()) && !recently_failed {
                    state.loading = Some(wanted.clone());
                    tokio::spawn(self.clone().load_in_background(
                        http.clone(),
                        endpoints.clone(),
                        wanted,
                    ));
                }
                Ok(session)
            }
            None => {
                let player = Arc::new(load_player(http, endpoints, &wanted).await?);
                let session = session(player.clone());
                state.player = Some(player);
                Ok(session)
            }
        }
    }

    async fn load_in_background(
        self: Arc<Self>,
        http: reqwest::Client,
        endpoints: PlayerEndpoints,
        player_path: String,
    ) {
        let loaded = load_player(&http, &endpoints, &player_path).await;
        let mut state = self.state.lock().await;
        state.loading = None;
        match loaded {
            Ok(player) => state.player = Some(Arc::new(player)),
            Err(error) => {
                tracing::warn!(player = %player_path, %error, "could not load the new YouTube player");
                state.failed = Some((player_path, Instant::now()));
            }
        }
    }
}

async fn fetch_tv_config(
    http: &reqwest::Client,
    endpoints: &PlayerEndpoints,
) -> Result<TvConfig, ResolveError> {
    let page = http
        .get(&endpoints.tv_page)
        .header("User-Agent", USER_AGENT)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    parse_tv_config(&page)
}

fn parse_tv_config(page: &str) -> Result<TvConfig, ResolveError> {
    let player_path = capture(&PLAYER_PATH, page).ok_or(ResolveError::Protocol(
        "TV config has no recognized player URL",
    ))?;
    Ok(TvConfig {
        player_path: player_path.to_owned(),
        visitor_data: capture(&VISITOR_DATA, page).map(str::to_owned),
        fetched_at: Instant::now(),
    })
}

async fn load_player(
    http: &reqwest::Client,
    endpoints: &PlayerEndpoints,
    player_path: &str,
) -> Result<LoadedPlayer, ResolveError> {
    let url = format!("{}{player_path}", endpoints.origin);
    let code = http
        .get(url)
        .header("User-Agent", USER_AGENT)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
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
    /// or throttle it.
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
        Ok(urls
            .into_iter()
            .map(|url| url?.decoded(&n_solutions, &sig_solutions))
            .collect())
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
mod tests {
    use super::*;
    use crate::challenge::tests::SYNTHETIC_PLAYER;

    const PLAYER_PATH: &str = "/s/player/deadbeef/tv-player-ias.vflset/tv-player-ias.js";

    fn tv_page(visitor_data: Option<&str>) -> String {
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

        // A challenge without a solution drops its URL rather than passing
        // on one googlevideo would reject.
        let url = EncodedUrl::parse(Some("https://media.example/b?n=xyz"), None).unwrap();
        assert_eq!(url.decoded(&HashMap::new(), &HashMap::new()), None);
    }
}
