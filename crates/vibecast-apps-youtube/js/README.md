# Vendored JavaScript: YouTube challenge solver

`src/challenge.rs` embeds these files with `include_str!` and runs them, with
YouTube's player JavaScript, in a sandboxed QuickJS engine (`rquickjs`). The
engine has no filesystem, network, or module loader. `Limits` in `challenge.rs`
caps its memory and run time; the module doc there names the one exception.

| File | Upstream | Version | License |
| --- | --- | --- | --- |
| `yt.solver.core.js` | [yt-dlp/ejs](https://github.com/yt-dlp/ejs), as vendored by yt-dlp in `yt_dlp/extractor/youtube/jsc/_builtin/vendor/` | 0.9.0 | Unlicense (SPDX header in file) |
| `acorn.js` | [acorn](https://github.com/acornjs/acorn) `dist/acorn.js` | 8.16.0 | MIT (`LICENSE-acorn`) |
| `astring.js` | [astring](https://github.com/davidbonnet/astring) `dist/astring.js` | 1.9.0 | MIT (`LICENSE-astring`) |

Files are unmodified. `yt.solver.core.js` matches the SHA3-512 that yt-dlp
pins in `yt_dlp/extractor/youtube/jsc/_builtin/vendor/_info.py`
(`740a88b7…1471320`, EJS 0.9.0, yt-dlp master after 2026.12.12).

The EJS solver parses the player with an ESTree parser, finds the signature
and `n` transforms by their AST shape, and returns the player rewritten so that
both transforms are callable. Upstream uses `meriyah` as the parser. Here,
`SHIM` in `challenge.rs` provides `acorn` as `meriyah.parse`; both emit ESTree.

## Updating

When YouTube changes its player and solving breaks, yt-dlp ships a new EJS
release. Replace `yt.solver.core.js` with the copy from yt-dlp's `vendor/`
directory and update the version and SHA3-512 above. Then run the ignored
live test in a release build (a debug build loads a player far more slowly):

```sh
cargo test --release -p vibecast-apps-youtube -- --ignored --nocapture live_audio
```

`live_audio_urls_download_in_full` resolves real videos and downloads every
audio URL in full (`VIBECAST_LIVE_VIDEOS`, `VIBECAST_LIVE_ROUNDS` override the
defaults). `live_matches_yt_dlp_vectors` checks yt-dlp's test vectors for
player `3661b2b3`. Save that player's `tv-player-ias.js` (URL in the test's
doc comment), set `VIBECAST_PLAYER_3661B2B3` to its path, and run it with
the filter `live_matches`.
