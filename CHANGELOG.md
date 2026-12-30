# Changelog

## [0.4.3](https://github.com/volturra/vibecast/compare/v0.4.2...v0.4.3) (2026-12-30)


### Features

* **audible:** add Audible Cast receiver app provider ([#40](https://github.com/volturra/vibecast/issues/40)) ([d85cd59](https://github.com/volturra/vibecast/commit/d85cd59482eb2da0836362ae93eaa70cd240ee28))
* **audiobookshelf:** add Audiobookshelf Cast receiver (FD1F76C5) ([#65](https://github.com/volturra/vibecast/issues/65)) ([7e8f58c](https://github.com/volturra/vibecast/commit/7e8f58cb709f105da059f254cb25afb949ecb56b))
* **capture:** add multi-target capture daemon, CLI, and device bundle export ([#42](https://github.com/volturra/vibecast/issues/42)) ([f6ad6f0](https://github.com/volturra/vibecast/commit/f6ad6f0e9a78ddd195f714c7db00d5a8045af13b))
* **core,messages:** add multi-item Cast media queue support ([#67](https://github.com/volturra/vibecast/issues/67)) ([0c02cf0](https://github.com/volturra/vibecast/commit/0c02cf0c00b28483095b9814e92c32a17048a939))


### Bug Fixes

* address high-value hardening follow-ups ([#61](https://github.com/volturra/vibecast/issues/61)) ([8725f20](https://github.com/volturra/vibecast/commit/8725f204cb1de8289aacb7905d10d842c2dcd419))
* **android,ffi,ci,docs:** harden Android app, FFI facades, CI and docs ([#60](https://github.com/volturra/vibecast/issues/60)) ([b47e6e2](https://github.com/volturra/vibecast/commit/b47e6e266a18460884b84e61a5cdd4fd41bf7fb5))
* **apps:** harden Viaplay, TV4 Play, Audible and Spotify sessions ([#50](https://github.com/volturra/vibecast/issues/50)) ([c664ac4](https://github.com/volturra/vibecast/commit/c664ac4686acb6bd0cb7a0dd38f5b2a2d9c591b2))
* **audible:** align Audible receiver with Cast protocol and live capture ([#45](https://github.com/volturra/vibecast/issues/45)) ([1edf198](https://github.com/volturra/vibecast/commit/1edf19846296b709d2b51ca55c6f9282add6b0b4))
* **audio,sinks:** harden the audio daemon, AirPlay, DLNA, Sonos and command sinks ([#56](https://github.com/volturra/vibecast/issues/56)) ([78c9c3c](https://github.com/volturra/vibecast/commit/78c9c3c5b48cfbc14af36511418ded95b78210c0))
* **audio:** harden the media proxy, relay and ffmpeg processor ([#58](https://github.com/volturra/vibecast/issues/58)) ([4e642dd](https://github.com/volturra/vibecast/commit/4e642ddefeeab68cc42f54fb328f3d5c53b742e1))
* **bridge:** harden the player bridge, proxies and browser player ([#52](https://github.com/volturra/vibecast/issues/52)) ([97f9133](https://github.com/volturra/vibecast/commit/97f9133cee884004230a36ae16eb97c63c6b2408))
* **cast,discovery:** harden CastV2 transport, mDNS discovery and message parsing ([#53](https://github.com/volturra/vibecast/issues/53)) ([ba52b72](https://github.com/volturra/vibecast/commit/ba52b7282f6b85f6959f51638d3b206209fd1c88))
* **core,youtube:** harden load handling, stream resolver and shutdown ([#49](https://github.com/volturra/vibecast/issues/49)) ([3d481c1](https://github.com/volturra/vibecast/commit/3d481c14b73e85fdc9a3f4b2632b26201070f24a))
* keep Lounge commands on failed posts and protect the media route ([#44](https://github.com/volturra/vibecast/issues/44)) ([566f6b8](https://github.com/volturra/vibecast/commit/566f6b8b969005798d30d14ecf506fda4edb213d))
* **kodi,tools:** harden the Kodi add-on and capture tools ([#57](https://github.com/volturra/vibecast/issues/57)) ([4642419](https://github.com/volturra/vibecast/commit/46424199c3881d5deb0196ac682efb585e0119b5))
* **platform,cli,ffi:** harden player receivers, cert rotation and shutdown ([#55](https://github.com/volturra/vibecast/issues/55)) ([9d6be6c](https://github.com/volturra/vibecast/commit/9d6be6cb9115b8f0273443e444ad2948f5d1f913))
* **sdk,apps:** harden SDK, settings, media checks, Prime Video and DAZN ([#54](https://github.com/volturra/vibecast/issues/54)) ([ca98ab1](https://github.com/volturra/vibecast/commit/ca98ab142cb6ed31e9c5f273a91ec5bedfba0d66))
* **signer:** harden key, token and certificate handling ([#48](https://github.com/volturra/vibecast/issues/48)) ([4abb5e8](https://github.com/volturra/vibecast/commit/4abb5e8f1399a266c3da3046454bb64ebab97691))
* **youtube,bridge:** keep paused-start seeks in sync with remote and player ([#59](https://github.com/volturra/vibecast/issues/59)) ([3cf1204](https://github.com/volturra/vibecast/commit/3cf1204cd57025525b4b22f0b99326b0f8ceb724))
* **youtube:** harden the Lounge session, queue and SponsorBlock ([#51](https://github.com/volturra/vibecast/issues/51)) ([32fba73](https://github.com/volturra/vibecast/commit/32fba73d21f7d502f7f12df1e9441d98a442bc93))
* **youtube:** respect paused playbackState, echo expanded playlist, and clean up Lounge parsing ([#46](https://github.com/volturra/vibecast/issues/46)) ([2704c73](https://github.com/volturra/vibecast/commit/2704c733e0969e7ffa07b8afd5b7a3953efa2596))
* **youtube:** retain playlist ctt across auto-advanced tracks ([#39](https://github.com/volturra/vibecast/issues/39)) ([04af56d](https://github.com/volturra/vibecast/commit/04af56d3b52cda8fa64d2947e05aa5f5a80775ac))


### Refactors

* address actionable DRY hardening follow-ups ([#63](https://github.com/volturra/vibecast/issues/63)) ([c06d593](https://github.com/volturra/vibecast/commit/c06d5934b7a7da872e5bf9bd5662d6ef3315148a))

## [0.4.2](https://github.com/volturra/vibecast/compare/v0.4.1...v0.4.2) (2026-12-21)


### Features

* **messages:** support Cast music track metadata fields ([#32](https://github.com/volturra/vibecast/issues/32)) ([4d16261](https://github.com/volturra/vibecast/commit/4d162619683e1bb50ab3fa1a8e963df88144999a))
* **spotify:** add ByteSource range relay, mDNS subtypes, and Cast adapter ([#36](https://github.com/volturra/vibecast/issues/36)) ([a6a5cdd](https://github.com/volturra/vibecast/commit/a6a5cdd84c433a65c878ffbb4a8e43de7aa291f3))
* **youtube:** handle Lounge setVolume and queue editing commands ([#35](https://github.com/volturra/vibecast/issues/35)) ([5734266](https://github.com/volturra/vibecast/commit/5734266c037017eba76ecbc6ca32275c7c885647))


### Bug Fixes

* **core:** accept receiver STOP without sessionId ([#25](https://github.com/volturra/vibecast/issues/25)) ([f4bfdcb](https://github.com/volturra/vibecast/commit/f4bfdcbb4024b494c8fa3301b4bcae22f1272a95))
* **core:** align QUEUE_GET_ITEM_IDS with currentItemId and handle QUEUE_GET_ITEMS ([#27](https://github.com/volturra/vibecast/issues/27)) ([d9cd94e](https://github.com/volturra/vibecast/commit/d9cd94efb8a22c7f33bac164ed1fd05e60422b2a))
* **core:** echo requestId only to requesting sender on status broadcasts ([#34](https://github.com/volturra/vibecast/issues/34)) ([ea41721](https://github.com/volturra/vibecast/commit/ea41721fcadeedbdbb176132aa900c8826ac3354))
* **core:** handle QUEUE_UPDATE on media namespace ([#29](https://github.com/volturra/vibecast/issues/29)) ([3967441](https://github.com/volturra/vibecast/commit/3967441ec19fdda5764837cebd6ed68714b21fd6))
* **core:** include detailedErrorCode in LOAD_FAILED responses ([#30](https://github.com/volturra/vibecast/issues/30)) ([8dd309d](https://github.com/volturra/vibecast/commit/8dd309d88c90735970a43362e1e314e4a4d62ae8))
* **core:** keep receiver-0 subscription when a sender joins an app ([#23](https://github.com/volturra/vibecast/issues/23)) ([bb5badf](https://github.com/volturra/vibecast/commit/bb5badf3f490e13d26e86f783a1ff8423a956016))
* **core:** send tp.connection CLOSE on session teardown and unknown transports ([#33](https://github.com/volturra/vibecast/issues/33)) ([789caf9](https://github.com/volturra/vibecast/commit/789caf9c3fa74cbdd07aef0bfaa7e26c33d1433f))
* **core:** validate mediaSessionId and loaded state and honor SEEK resumeState ([#31](https://github.com/volturra/vibecast/issues/31)) ([d62cf1d](https://github.com/volturra/vibecast/commit/d62cf1df0fd9345586c20f908f87bcc0c4c14198))
* **discovery:** stop advertising Cast Connect capability ([#28](https://github.com/volturra/vibecast/issues/28)) ([76d2a7f](https://github.com/volturra/vibecast/commit/76d2a7fa3f509a2f9f29fac08caa97c35ef6543f))
* **youtube:** address PR [#37](https://github.com/volturra/vibecast/issues/37) deferred lows ([#38](https://github.com/volturra/vibecast/issues/38)) ([8f59437](https://github.com/volturra/vibecast/commit/8f594375e13fc5595e5eacc1b5ba518598f26e6f))
* **youtube:** answer CUSTOM_DATA requests on com.google.cast.customdata ([#26](https://github.com/volturra/vibecast/issues/26)) ([83d14a3](https://github.com/volturra/vibecast/commit/83d14a31b477b3524d0e751e5c5f624e3bc3d4b8))
* **youtube:** auto-advance Lounge playlists and filter stale playback reports ([#37](https://github.com/volturra/vibecast/issues/37)) ([fb9ed00](https://github.com/volturra/vibecast/commit/fb9ed0089286192516f5e3a31069cfac39d11fdc))

## [0.4.1](https://github.com/volturra/vibecast/compare/v0.4.0...v0.4.1) (2026-12-21)


### Bug Fixes

* **signer:** start serving when the donor is unreachable at boot ([#19](https://github.com/volturra/vibecast/issues/19)) ([e870085](https://github.com/volturra/vibecast/commit/e870085e5c27bc68862e29ce18f3a4e09181b688))
* **sinks-audio:** batch bursts of volume commands into fewer output writes ([#22](https://github.com/volturra/vibecast/issues/22)) ([ef0b1f0](https://github.com/volturra/vibecast/commit/ef0b1f01408923d57a71e499afdea21709182cc4))
* **youtube:** report the real receiver volume to the Lounge remote ([#21](https://github.com/volturra/vibecast/issues/21)) ([2a56e16](https://github.com/volturra/vibecast/commit/2a56e16ce269f1511a0642409b126348f44ef04d))

## [0.4.0](https://github.com/volturra/vibecast/compare/v0.3.1...v0.4.0) (2026-12-20)


### Features

* **signer:** add native Rust donor Cast signing bridge ([#17](https://github.com/volturra/vibecast/issues/17)) ([be6d051](https://github.com/volturra/vibecast/commit/be6d051d96b3b66bc2f0186bc6019db7614f34b0))


### Bug Fixes

* **audio:** relay DASH-extracted audio to Sonos and DLNA speakers (stacked on [#11](https://github.com/volturra/vibecast/issues/11)) ([#13](https://github.com/volturra/vibecast/issues/13)) ([337e78f](https://github.com/volturra/vibecast/commit/337e78f00a6e1658f43eb460431f4b79518e0722))
* **core:** relay Cast volume between senders and players both ways ([#14](https://github.com/volturra/vibecast/issues/14)) ([09c0995](https://github.com/volturra/vibecast/commit/09c099556bde9424c707f52f8ff5883e66a68521))
* **sinks-audio:** apply a slider level set during track start-up ([#16](https://github.com/volturra/vibecast/issues/16)) ([8e6499c](https://github.com/volturra/vibecast/commit/8e6499c12830540b4847e9e6ab88753fbb073a58))
* **youtube:** report the loaded track extent to the Lounge remote ([#9](https://github.com/volturra/vibecast/issues/9)) ([c29c792](https://github.com/volturra/vibecast/commit/c29c7929d9fb9dbdabfb66b0dc84c07f92f4338b))


### Refactors

* **signer:** address 61 polish lows across shared crates, proto, donor, http, and tests ([#18](https://github.com/volturra/vibecast/issues/18)) ([6424359](https://github.com/volturra/vibecast/commit/64243598254a0946af2c9a21d4290e50b56ba9a2))


### Miscellaneous

* release 0.4.0 ([26fa2dd](https://github.com/volturra/vibecast/commit/26fa2dd88dc8a3f3459b71c0905f5009a28b6894))

## [0.3.1](https://github.com/volturra/vibecast/compare/v0.3.0...v0.3.1) (2026-12-19)


### Bug Fixes

* **core:** enable tokio fs feature used by the hub ([4381657](https://github.com/volturra/vibecast/commit/43816576d32eebde3049b78062fae8326ec823da))
* **youtube:** route YouTube Music casts to the YouTube provider ([629bc2a](https://github.com/volturra/vibecast/commit/629bc2af28bc3956522485dbad58c346455b08b2))
* **youtube:** route YouTube Music casts to the YouTube provider ([88dcd9e](https://github.com/volturra/vibecast/commit/88dcd9e973630c779f49ceeed5f3516ab52b2741))


### Documentation

* **youtube:** note the source of the YouTube Music app id ([584d6ca](https://github.com/volturra/vibecast/commit/584d6cad7b4014b84189032b5ee2c0eff56d63a4))

## [0.3.0](https://github.com/volturra/vibecast/compare/v0.2.1...v0.3.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* **settings:** add typed per-player app settings ([#76](https://github.com/volturra/vibecast/issues/76))
* `PlatformInputs` and the FFI `ServerConfig` gain a `local_ip` field, and `CastAdvertisement` no longer owns the mDNS responder (use `MdnsResponder` under the `mdns` feature).

### Features

* add pluggable media pipeline, multi-sink audio/video, and DefaultMedia ([68a2595](https://github.com/volturra/vibecast/commit/68a259507982c3e30c35917016e71171fe596c39))
* **android:** always-on receiver with log dashboard ([#132](https://github.com/volturra/vibecast/issues/132)) ([a647eb8](https://github.com/volturra/vibecast/commit/a647eb8f3c2dc59f98debe9d457f77f134557aa0))
* **dazn:** add DAZN app provider ([#94](https://github.com/volturra/vibecast/issues/94)) ([d6061c0](https://github.com/volturra/vibecast/commit/d6061c0f5ebfdf6f9248a8364ed91475a6d623f0))
* **ffi:** add log sink callback ([#131](https://github.com/volturra/vibecast/issues/131)) ([88b8a5c](https://github.com/volturra/vibecast/commit/88b8a5cc85fdbd4e5766c59ae1705ae2bb876c4f))
* **kodi:** selectable player settings and HDMI HDCP reporting ([#127](https://github.com/volturra/vibecast/issues/127)) ([91176bf](https://github.com/volturra/vibecast/commit/91176bf57703a4facd116dbe3eb4d140dd29f6e3))
* **platform:** add bearer token auth for external IdentityProvider ([6740397](https://github.com/volturra/vibecast/commit/67403973b93d50ab90cd340fb9f3a6a07c02f33f))
* **platform:** add pluggable IdentityProvider with manifest and external HTTP backends ([ae5602d](https://github.com/volturra/vibecast/commit/ae5602d9e8ee694003eba5e7b4bf192650728ba6))
* **settings:** add typed per-player app settings ([#76](https://github.com/volturra/vibecast/issues/76)) ([bdc8cdb](https://github.com/volturra/vibecast/commit/bdc8cdb469cd429f351425ccb8c0b83e21bb5dc5))
* **tools:** standalone Cast dev tooling + primitives FFI facade ([#73](https://github.com/volturra/vibecast/issues/73)) ([e334de9](https://github.com/volturra/vibecast/commit/e334de954c578a4e86dca8627fc9eb04a16104e2))
* **youtube:** add optional SponsorBlock skipping ([#78](https://github.com/volturra/vibecast/issues/78)) ([1f89fba](https://github.com/volturra/vibecast/commit/1f89fba49289be2d9e88824a4140a5cbbb2a341c))
* **youtube:** YouTube receiver app with adaptive DASH streaming ([#74](https://github.com/volturra/vibecast/issues/74)) ([872c901](https://github.com/volturra/vibecast/commit/872c9015231608def674657ad81f2c8c5879df17))


### Bug Fixes

* **android:** resolve ktlint chain-method-continuation violation ([d896f44](https://github.com/volturra/vibecast/commit/d896f441f80616e7be5bf450f6a1b4c178435ffd))
* **audio:** address review hardening findings across audio crates ([80354ca](https://github.com/volturra/vibecast/commit/80354ca96ff1c88f06f514269dd35b7a8f2cf9e7))
* **audio:** bug fixes and hardening across audio crates ([33043b8](https://github.com/volturra/vibecast/commit/33043b8099aa13e383f83368e1e1f9f31f693e69))
* **audio:** harden proxy CUE/protocol security, AirPlay lifecycle, ctrl queueing, and UPnP relay ([749de65](https://github.com/volturra/vibecast/commit/749de658f7fd15ed8be0a453d86a2371554fe8e8))
* **audio:** harden proxy CUE/protocol security, AirPlay lifecycle, ctrl queueing, and UPnP relay ([00e6a20](https://github.com/volturra/vibecast/commit/00e6a20ecce1ca64c21c392a954462df29c4b209))
* **ci:** correct Android path filter; document CI/CD in AGENTS.md ([#69](https://github.com/volturra/vibecast/issues/69)) ([250bd67](https://github.com/volturra/vibecast/commit/250bd676aea9bbfa408ad273950d9039d1adab71))
* **discovery:** stable per-player identity and base-only mDNS advertisement ([#72](https://github.com/volturra/vibecast/issues/72)) ([8af03f6](https://github.com/volturra/vibecast/commit/8af03f67d98dc6abea274c365bfb6bb613bdaa57)), closes [#49](https://github.com/volturra/vibecast/issues/49)
* harden pluggable media pipeline, auth rotation, proxy SSRF, and sink lifecycle ([e6d3a30](https://github.com/volturra/vibecast/commit/e6d3a30f31110258bacdfb8c9b29a7f0b8277b56))
* **platform:** wait out concurrent installation-id publication on read ([#134](https://github.com/volturra/vibecast/issues/134)) ([6eb242f](https://github.com/volturra/vibecast/commit/6eb242fa7f324839c0f2d653c12aa7329f3f750e))
* **platform:** widen concurrent installation-id creation retry window ([#102](https://github.com/volturra/vibecast/issues/102)) ([4a73ca9](https://github.com/volturra/vibecast/commit/4a73ca985b10563f7a213b23dcec5fb78bff20da))
* **primevideo:** update to Amazon's current receiver protocol ([#126](https://github.com/volturra/vibecast/issues/126)) ([f17f0f1](https://github.com/volturra/vibecast/commit/f17f0f17afdbf2a5728940f16932c7ae428cc997))
* **release:** enable force-tag-creation for draft releases ([#106](https://github.com/volturra/vibecast/issues/106)) ([4cde20b](https://github.com/volturra/vibecast/commit/4cde20b3f49b296debec8cb9a2badb51c7bae940))
* **youtube:** playable streams via ANDROID client + Lounge control fixes ([#97](https://github.com/volturra/vibecast/issues/97)) ([c46d05d](https://github.com/volturra/vibecast/commit/c46d05dc9b451e328f6aafb91b1eff676b55eec8))
* **youtube:** session parity with a real Cast device (Now playing, reconnect, bot check) ([#98](https://github.com/volturra/vibecast/issues/98)) ([85c8074](https://github.com/volturra/vibecast/commit/85c807402cdce388182cf5e82a08e980bc14c9b9))
* **youtube:** stop Lounge discovery request loop ([#77](https://github.com/volturra/vibecast/issues/77)) ([b4616f8](https://github.com/volturra/vibecast/commit/b4616f8f399be706a1409ed21922aa2df892e303))


### Refactors

* gate mdns-sd behind a feature and inject reported LAN IP ([#51](https://github.com/volturra/vibecast/issues/51)) ([56bc33a](https://github.com/volturra/vibecast/commit/56bc33acd43e1c258d0cfc85ff1dd22cbdc2a6ed))


### Documentation

* **agents:** adopt conventional commits and PR title format ([#50](https://github.com/volturra/vibecast/issues/50)) ([0901aff](https://github.com/volturra/vibecast/commit/0901affa3c88ba4bb6a2d269a291dea8d542badc))
* rewrite README and Android README ([#99](https://github.com/volturra/vibecast/issues/99)) ([4a5acb8](https://github.com/volturra/vibecast/commit/4a5acb8f243d38881b76febb66da053cc10dde8d))

## [0.2.1](https://github.com/emilsvennesson/vibecast/compare/v0.2.0...v0.2.1) (2026-12-05)


### Features

* **kodi:** selectable player settings and HDMI HDCP reporting ([#127](https://github.com/emilsvennesson/vibecast/issues/127)) ([91176bf](https://github.com/emilsvennesson/vibecast/commit/91176bf57703a4facd116dbe3eb4d140dd29f6e3))


### Bug Fixes

* **primevideo:** update to Amazon's current receiver protocol ([#126](https://github.com/emilsvennesson/vibecast/issues/126)) ([f17f0f1](https://github.com/emilsvennesson/vibecast/commit/f17f0f17afdbf2a5728940f16932c7ae428cc997))
* **release:** enable force-tag-creation for draft releases ([#106](https://github.com/emilsvennesson/vibecast/issues/106)) ([4cde20b](https://github.com/emilsvennesson/vibecast/commit/4cde20b3f49b296debec8cb9a2badb51c7bae940))

## [0.2.0](https://github.com/emilsvennesson/vibecast/compare/v0.1.0...v0.2.0) (2026-09-27)


### ⚠ BREAKING CHANGES

* **settings:** add typed per-player app settings ([#76](https://github.com/emilsvennesson/vibecast/issues/76))

### Features

* **dazn:** add DAZN app provider ([#94](https://github.com/emilsvennesson/vibecast/issues/94)) ([d6061c0](https://github.com/emilsvennesson/vibecast/commit/d6061c0f5ebfdf6f9248a8364ed91475a6d623f0))
* **settings:** add typed per-player app settings ([#76](https://github.com/emilsvennesson/vibecast/issues/76)) ([bdc8cdb](https://github.com/emilsvennesson/vibecast/commit/bdc8cdb469cd429f351425ccb8c0b83e21bb5dc5))
* **tools:** standalone Cast dev tooling + primitives FFI facade ([#73](https://github.com/emilsvennesson/vibecast/issues/73)) ([e334de9](https://github.com/emilsvennesson/vibecast/commit/e334de954c578a4e86dca8627fc9eb04a16104e2))
* **youtube:** add optional SponsorBlock skipping ([#78](https://github.com/emilsvennesson/vibecast/issues/78)) ([1f89fba](https://github.com/emilsvennesson/vibecast/commit/1f89fba49289be2d9e88824a4140a5cbbb2a341c))
* **youtube:** YouTube receiver app with adaptive DASH streaming ([#74](https://github.com/emilsvennesson/vibecast/issues/74)) ([872c901](https://github.com/emilsvennesson/vibecast/commit/872c9015231608def674657ad81f2c8c5879df17))


### Bug Fixes

* **ci:** correct Android path filter; document CI/CD in AGENTS.md ([#69](https://github.com/emilsvennesson/vibecast/issues/69)) ([250bd67](https://github.com/emilsvennesson/vibecast/commit/250bd676aea9bbfa408ad273950d9039d1adab71))
* **discovery:** stable per-player identity and base-only mDNS advertisement ([#72](https://github.com/emilsvennesson/vibecast/issues/72)) ([8af03f6](https://github.com/emilsvennesson/vibecast/commit/8af03f67d98dc6abea274c365bfb6bb613bdaa57)), closes [#49](https://github.com/emilsvennesson/vibecast/issues/49)
* **platform:** widen concurrent installation-id creation retry window ([#102](https://github.com/emilsvennesson/vibecast/issues/102)) ([4a73ca9](https://github.com/emilsvennesson/vibecast/commit/4a73ca985b10563f7a213b23dcec5fb78bff20da))
* **youtube:** playable streams via ANDROID client + Lounge control fixes ([#97](https://github.com/emilsvennesson/vibecast/issues/97)) ([c46d05d](https://github.com/emilsvennesson/vibecast/commit/c46d05dc9b451e328f6aafb91b1eff676b55eec8))
* **youtube:** session parity with a real Cast device (Now playing, reconnect, bot check) ([#98](https://github.com/emilsvennesson/vibecast/issues/98)) ([85c8074](https://github.com/emilsvennesson/vibecast/commit/85c807402cdce388182cf5e82a08e980bc14c9b9))
* **youtube:** stop Lounge discovery request loop ([#77](https://github.com/emilsvennesson/vibecast/issues/77)) ([b4616f8](https://github.com/emilsvennesson/vibecast/commit/b4616f8f399be706a1409ed21922aa2df892e303))


### Documentation

* rewrite README and Android README ([#99](https://github.com/emilsvennesson/vibecast/issues/99)) ([4a5acb8](https://github.com/emilsvennesson/vibecast/commit/4a5acb8f243d38881b76febb66da053cc10dde8d))

## [0.1.0](https://github.com/emilsvennesson/vibecast/releases/tag/v0.1.0) (2026-07-09)

Initial release of **vibecast** — a native Google Cast receiver written in Rust
that turns any computer into a Chromecast.

### Features

* Full CastV2 TLS protocol: device authentication, heartbeat, and the receiver
  namespace.
* Advertises as a Chromecast over mDNS and the eureka `/setup/eureka_info`
  HTTP/HTTPS endpoints.
* **Per-player receivers** — each connected player (browser Shaka page, Kodi
  add-on, native frontend) registers its capabilities and gets its own dedicated
  Cast device advertising that player's real DRM systems, codecs, resolution,
  HDR, and HDCP.
* Embedded Shaka Player bridge over HTTP/WebSocket with DRM license and
  DASH/HLS manifest proxying + normalization.
* Bundled apps: SVT Play, TV4 Play, Viaplay, and Prime Video.
* Desktop server (the `vibecast` CLI, Linux/macOS) and a native Android TV
  frontend via a UniFFI facade.
* Kodi add-on client for boxes that prefer Kodi's player.

### Artifacts

* Linux binaries (`x86_64`, `aarch64`) and a macOS binary (Apple Silicon).
* Multi-arch container image on GHCR (`linux/amd64`, `linux/arm64`).
* Signed Android APK.
* Homebrew formula (`brew install emilsvennesson/vibecast/vibecast`).
