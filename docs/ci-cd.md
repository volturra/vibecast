# CI/CD

vibecast has one GitHub Actions workflow for validation, one for releasing and a
scheduled security audit.

## Workflows

| Workflow | File | Triggers | Purpose |
| --- | --- | --- | --- |
| **CI** | `.github/workflows/ci.yml` | `pull_request`; `push` to `main` | Format, lint, test, MSRV, supply chain, Android, Kodi add-on, dev tools, Docker recipe. Path-filtered. |
| **Release** | `.github/workflows/release.yml` | `push` to `main` (via release-please); `workflow_dispatch` to [retry](#retrying-a-failed-release) | Build + publish binaries, APK, container images, and the Homebrew formula. |
| **Security audit** | `.github/workflows/audit.yml` | weekly `schedule`; `workflow_dispatch` | Re-run `cargo deny check advisories bans` independent of code changes. It does not cover the patched `vendor/mdns-sd`. |

Actions are **pinned to commit SHAs** (with a `# vX.Y.Z` comment) and kept
current by Dependabot (`.github/dependabot.yml`: cargo, github-actions, gradle).

### CI details

A `changes` job (`dorny/paths-filter`) computes the booleans that gate the
rest, so unrelated edits skip irrelevant work. A change to `ci.yml` itself runs
every job. Otherwise:

- **rust** — `crates/**`, `vendor/**`, `Cargo.toml`, `Cargo.lock`, `deny.toml`,
  `rustfmt.toml`, `rust-toolchain.toml`, `.config/nextest.toml`,
  `config.audio.example.toml`.
- **android** — `android/**`, `crates/**`, `vendor/**`, `Cargo.toml`, `Cargo.lock`
  and `rust-toolchain.toml`. The Android app bundles the whole workspace via the FFI cdylib, so any crate change can affect
  it. Docs-only, Kodi-only, and other non-code changes skip Android. (We can't
  cleanly exclude `vibecast-cli` here: dorny/paths-filter ORs its patterns, so a
  `!exclude` would match nearly everything.)
- **kodi** — `kodi/**`. `service.py` and `protocol.py` also count as **rust**, because
  a bridge test compares them with the wire protocol.
- **tools** — `tools/**`, `vendor/**`, `Cargo.toml`, `Cargo.lock`,
  `rust-toolchain.toml` and the crates behind the Python bindings of `tools/capture`.
- **docker** — `Dockerfile`, `docker/**`, `.dockerignore` only (the release
  image is built from prebuilt binaries; the Rust jobs already prove the code
  compiles).

Jobs: `fmt-clippy` (with rustdoc), `test` (Ubuntu; nextest + doctests, JUnit artifact), `msrv`,
`deny`, `android` (Gradle assemble + Android Lint + ktlint + detekt), `kodi` and
`tools` (Python unit tests), `docker-build` (from-source image, amd64, no push).

The macOS test job is turned off on this fork (hosted runner capacity). `msrv`
installs Rust 1.87, but `rust-toolchain.toml` makes it build with stable, so it does
not check the declared `rust-version` yet. A build with 1.87 itself fails today: some
locked dependencies need a newer Rust.

`ci-success` is an always-run aggregate gate that fails if any needed job
failed/was cancelled (a legitimately *skipped* job counts as success).
**Make `ci-success` the only required status check** in branch protection —
this is what makes path-filtered skips safe (individually-required,
path-filtered checks otherwise leave PRs stuck "waiting").

Caching: `Swatinem/rust-cache` (CI saves only from `main`), `gradle/actions`.

## How releases work

Releasing is driven by [release-please](https://github.com/googleapis/release-please)
and your Conventional Commits.

1. Every push to `main` updates a **release PR** ("chore(main): release X.Y.Z") that
   bumps versions + `CHANGELOG.md` from the commits since the last release.
2. **Merging that PR** cuts a **draft** GitHub release + tag `vX.Y.Z`, which
   triggers the build/publish jobs against the release commit.
3. Artifacts build in parallel; `publish` attaches them and only then does the
   **promote** step run: tag the image `:latest` +
   `:MAJOR.MINOR`, undraft the release + mark it latest. `homebrew` then updates
   the tap. If any build fails, the release stays a hidden draft and neither
   `:latest` nor the tap move — **no partial/inconsistent release is visible**.

`release-please-config.json` sets `force-tag-creation: true` because GitHub
creates tags for draft releases only at publish time ("lazy tags"), so without
it release-please cannot see the just-cut release in the same run and opens a
spurious duplicate release PR re-collecting the whole history
([googleapis/release-please#1650](https://github.com/googleapis/release-please/issues/1650)).

### Published artifacts

- Linux binaries of `vibecast`, `vibecast-audio-daemon` and `vibecast-signer`:
  `<binary>-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` and
  `<binary>-vX.Y.Z-aarch64-unknown-linux-gnu.tar.gz`
- Android: `vibecast-vX.Y.Z.apk` (release-signed), if the `ANDROID_*` secrets are set
- `vibecast-vX.Y.Z-SHA256SUMS.txt`
- Container image: `ghcr.io/emilsvennesson/vibecast:{X.Y.Z, X.Y, sha-<sha>, latest}`
  (multi-arch: `linux/amd64` + `linux/arm64`)
- SLSA build-provenance attestations for the binaries, the APK and the image.

There is no macOS binary: `build-macos` in `release.yml` is turned off on this fork.

Artifacts are built once and reused: the container image copies the prebuilt
Linux binaries (`docker/release.Dockerfile`) rather than recompiling.

### Versioning

One version drives everything, kept in sync by release-please:

- `[workspace.package] version` in `Cargo.toml` — all crates inherit it via
  `version.workspace = true`. release-please bumps it with a `toml` updater
  (`jsonpath: $.workspace.package.version`).
- `Cargo.lock` — the workspace-member entries are re-synced by
  `cargo update --workspace` on the release PR branch (a step in the
  `release-please` job). The `cargo-workspace` plugin can't be used because it
  rejects `version.workspace = true`, so cargo itself is the source of truth.
- Android `versionName` in `android/app/build.gradle.kts` — bumped by a
  `generic` updater keyed on the `// x-release-please-version` annotation;
  `versionCode` is derived from it (`MAJOR*10000 + MINOR*100 + PATCH`), so the
  build fails if `MINOR` or `PATCH` reaches 100.

Because all crates share one version, `release-type` is `simple` (not `rust`).
Commit → bump mapping (Conventional Commits): `fix:` → patch, `feat:` → minor,
`!`/`BREAKING CHANGE:` → major. While the version is `0.x`, everything shifts
down one level (`bump-minor-pre-major` + `bump-patch-for-minor-pre-major`):
breaking → minor, `feat:` → patch. Force a version with a `Release-As: X.Y.Z`
commit footer.

## Required secrets & configuration

Repo settings:
- Repository is **public** (required for unauthenticated `brew`/asset/image
  pulls and free arm64 runners).
- Actions → Workflow permissions → **Allow GitHub Actions to create and approve
  pull requests** (so release-please can open its PR).
- Branch protection on `main`: require the **`ci-success`** check.
- For Homebrew only: a **public** tap repo `<owner>/homebrew-vibecast`.

Secrets (Settings → Secrets and variables → Actions). Without all four `ANDROID_*`
secrets a release has no APK, and without `HOMEBREW_TAP_DEPLOY_KEY` the tap is not
updated. Leave that key unset while `build-macos` is off: the formula needs the macOS
binary, so the `homebrew` job would fail after each release. `publish` does not wait for
`build-macos` either: add the job to its `needs` and `if` when you turn it on.

| Secret | Used by | Notes |
| --- | --- | --- |
| `ANDROID_KEYSTORE_BASE64` | build-android | base64 of the release keystore (`.jks`) |
| `ANDROID_KEYSTORE_PASSWORD` | build-android | keystore password |
| `ANDROID_KEY_ALIAS` | build-android | signing key alias |
| `ANDROID_KEY_PASSWORD` | build-android | key password |
| `HOMEBREW_TAP_DEPLOY_KEY` | homebrew | private ed25519 deploy key with write to the tap repo |
| `GITHUB_TOKEN` | most jobs | automatic; GHCR push, release upload, release-please |

### Branch protection + the release PR

The release PR is opened by `github-actions[bot]` with the automatic
`GITHUB_TOKEN` — no PAT secret is needed. GitHub's anti-recursion rules still
apply, with one carve-out: `pull_request` events (`opened`, `synchronize`,
`reopened`) from `GITHUB_TOKEN`-created PRs **do** create CI runs, but in an
*approval-required* state. Approve them once via the "Approve workflows to
run" banner in the PR merge box and the `ci-success` check passes like any
other PR. If branch protection requires the check and the runs are never
approved, the release PR stays blocked (admin-merge also works).

The Android keystore is stable across releases — losing it blocks future signed
upgrades. Keep the `.jks` + passwords somewhere safe.

## Running the equivalent checks locally

| Check | Command |
| --- | --- |
| Format | `cargo fmt --all --check` |
| Lint | `cargo clippy --all-targets --all-features -- -D warnings` |
| Rustdoc | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features` |
| Tests (need node and ffmpeg) | `cargo nextest run --all-features --profile ci` |
| Doctests | `cargo test --doc --all-features` |
| Supply chain | `cargo deny check` |
| Kodi add-on | `python3 -m unittest discover -s kodi/service.vibecast/tests` |
| Capture tool (needs uv) | `tools/capture/regenerate-bindings.sh && (cd tools/capture && uv run --locked python -m unittest discover -s tests)` |
| castreg | `python3 -m unittest discover -s tools/castreg/tests` |
| Android | `cd android && ./gradlew :app:assembleDebug lintDebug ktlintCheck detekt` |
| Fix Kotlin style | `cd android && ./gradlew ktlintFormat` |
| Docker (from source) | `docker build -t vibecast .` |
| Lint workflows | `actionlint` |
| Release dry-run | `npx release-please@17 release-pr --dry-run --repo-url=emilsvennesson/vibecast --token=$(gh auth token) --config-file=release-please-config.json --manifest-file=.release-please-manifest.json` |

## Running the container

```sh
# mDNS discovery needs host networking; mount a data dir for config + certs. It must
# exist and belong to the user the container runs as.
mkdir -p "$HOME/.vibecast"
docker run --rm --network host \
  --user "$(id -u):$(id -g)" \
  -v "$HOME/.vibecast:/data" \
  ghcr.io/emilsvennesson/vibecast:latest --data-dir /data
```

## Retrying a failed release

If a build fails, the release stays a hidden **draft** and neither `:latest` nor the
Homebrew tap move. If the last step of `publish` fails, `:latest` may have moved
already, so retry that release rather than wait for the next one. Rebuild and publish the draft:

```sh
TAG=vX.Y.Z   # the tag of the draft
gh workflow run release.yml --ref "$TAG" -f tag="$TAG"
```

This runs the workflow as it was at the tag. If the failure was in the workflow
itself, fix it on `main` and leave out `--ref`; the image's `sha-` tag and the
attestations then name the head of `main` instead of the released commit.

They can also name a later commit without a retry: if more commits reach `main` while
another release run is active, GitHub drops the waiting run of the release commit, and
the run of the last commit builds the release. The binaries always come from the tag.

Wait until no other release run is active: the two would race for `:latest`. Use only
the tag of the newest draft: the workflow does not check it. A published tag gets its
assets replaced, and any older version takes over `:latest` and the "latest" mark.

**Do not delete the tag.** release-please starts its next scan from it; without the
tag it scans the whole history again and opens a release PR with a wrong version.

If the code at the tag is broken, a retry fails again. Fix it on `main` and merge the
next release PR; the draft stays hidden.
